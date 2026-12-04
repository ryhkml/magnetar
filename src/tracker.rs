use crate::attribution::{AttributionSource, Attributor, Endpoint, EndpointKind};
use crate::capture::CaptureStatus;
use crate::packet::{IpProtocol, Packet, TrafficDirection};
use crate::storage::Storage;
use crate::watchlist::{
    Label, MatchedLabel, RuleDirection, WatchlistEngine, WatchlistRuleSnapshot, resolve_candidates,
};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const RATE_WINDOW: Duration = Duration::from_secs(5);
const RATE_BUCKET_COUNT: usize = 5;
const MAX_METADATA_EVENTS: usize = 64;
const MAX_PREVIEW_PATH_CHARS: usize = 80;
const MAX_PREVIEW_NAME_CHARS: usize = 253;
const MAX_COUNTERS: usize = 50_000;
const MAX_RATE_COUNTERS: usize = 50_000;
const COUNTER_EVICTION_BATCH: usize = 512;
const COUNTER_CAP_LOG_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortMode {
    DownloadRate,
    UploadRate,
    Downloaded,
    Uploaded,
    Name,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchlistFilter {
    Default,
    All,
    Watched,
    Trusted,
    Ignored,
    Unlabeled,
}

impl WatchlistFilter {
    #[must_use]
    pub fn next(self) -> Self {
        match self {
            Self::Default => Self::All,
            Self::All => Self::Watched,
            Self::Watched => Self::Trusted,
            Self::Trusted => Self::Ignored,
            Self::Ignored => Self::Unlabeled,
            Self::Unlabeled => Self::Default,
        }
    }

    #[must_use]
    pub fn display_label(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::All => "all",
            Self::Watched => "watched",
            Self::Trusted => "trusted",
            Self::Ignored => "ignored",
            Self::Unlabeled => "unlabeled",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowFilter {
    All,
    In,
    Out,
    InOut,
}

impl FlowFilter {
    #[must_use]
    pub fn next(self) -> Self {
        match self {
            Self::All => Self::In,
            Self::In => Self::Out,
            Self::Out => Self::InOut,
            Self::InOut => Self::All,
        }
    }

    #[must_use]
    pub fn display_label(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::In => "in",
            Self::Out => "out",
            Self::InOut => "in/out",
        }
    }

    #[must_use]
    pub fn rule_direction(self) -> Option<RuleDirection> {
        match self {
            Self::In => Some(RuleDirection::In),
            Self::Out => Some(RuleDirection::Out),
            Self::All | Self::InOut => None,
        }
    }
}

pub struct Tracker {
    attributor: Attributor,
    counters: HashMap<Endpoint, Counter>,
    rate_counters: HashMap<Endpoint, RateCounter>,
    metadata_events: VecDeque<PayloadMetadataEvent>,
    rate_started: Instant,
    last_counter_cap_log: Option<Instant>,
    watchlist: Arc<WatchlistEngine>,
    show_hidden: bool,
    watchlist_filter: WatchlistFilter,
    flow_filter: FlowFilter,
    endpoint_query: String,
    sort_mode: SortMode,
}

#[derive(Debug, Clone)]
struct Counter {
    download_total: u64,
    upload_total: u64,
    flushed_download: u64,
    flushed_upload: u64,
    first_seen: SystemTime,
    last_seen: SystemTime,
    watchlist_label: Option<MatchedLabel>,
    watchlist_label_in: Option<MatchedLabel>,
    watchlist_label_out: Option<MatchedLabel>,
}

#[derive(Debug, Clone)]
struct RateCounter {
    buckets: [RateBucket; RATE_BUCKET_COUNT],
}

#[derive(Debug, Clone, Copy)]
struct RateBucket {
    slot: u64,
    download_bytes: u64,
    upload_bytes: u64,
}

impl RateBucket {
    const fn empty() -> Self {
        Self {
            slot: u64::MAX,
            download_bytes: 0,
            upload_bytes: 0,
        }
    }
}

impl Default for RateCounter {
    fn default() -> Self {
        Self {
            buckets: [RateBucket::empty(); RATE_BUCKET_COUNT],
        }
    }
}

impl RateCounter {
    fn record(&mut self, slot: u64, direction: TrafficDirection, bytes: u64) {
        let index = usize::try_from(slot % RATE_BUCKET_COUNT as u64).unwrap_or_default();
        let bucket = &mut self.buckets[index];
        if bucket.slot != slot {
            *bucket = RateBucket {
                slot,
                download_bytes: 0,
                upload_bytes: 0,
            };
        }

        match direction {
            TrafficDirection::Download => bucket.download_bytes += bytes,
            TrafficDirection::Upload => bucket.upload_bytes += bytes,
        }
    }

    /// Newest bucket slot this counter holds; `0` when it has never recorded anything.
    fn newest_slot(&self) -> u64 {
        self.buckets
            .iter()
            .filter(|bucket| bucket.slot != u64::MAX)
            .map(|bucket| bucket.slot)
            .max()
            .unwrap_or(0)
    }

    #[allow(
        clippy::cast_precision_loss,
        reason = "a rate is an approximate display value, and one window holds far fewer than 2^52 bytes"
    )]
    fn rate(&self, current_slot: u64) -> (f64, f64) {
        let mut download_bytes = 0;
        let mut upload_bytes = 0;
        for bucket in self.buckets {
            if bucket.slot == u64::MAX {
                continue;
            }
            if current_slot.saturating_sub(bucket.slot) < RATE_BUCKET_COUNT as u64 {
                download_bytes += bucket.download_bytes;
                upload_bytes += bucket.upload_bytes;
            }
        }

        (
            download_bytes as f64 / RATE_WINDOW.as_secs_f64(),
            upload_bytes as f64 / RATE_WINDOW.as_secs_f64(),
        )
    }
}

#[derive(Debug, Clone)]
pub struct TrafficRow {
    pub endpoint: Endpoint,
    pub display_name: String,
    pub depth: usize,
    pub is_group: bool,
    pub download_total: u64,
    pub upload_total: u64,
    pub download_rate: f64,
    pub upload_rate: f64,
    pub last_seen: SystemTime,
    pub watchlist_label: Option<MatchedLabel>,
    pub watchlist_label_in: Option<MatchedLabel>,
    pub watchlist_label_out: Option<MatchedLabel>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PayloadMetadataEvent {
    pub endpoint: Endpoint,
    pub group_name: String,
    pub display_name: String,
    pub seen_at: u64,
    pub line: String,
}

impl TrafficRow {
    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.download_total.saturating_add(self.upload_total)
    }
}

#[derive(Debug, Clone)]
pub struct TrafficSnapshot {
    pub endpoint: Endpoint,
    pub download_delta: u64,
    pub upload_delta: u64,
    pub first_seen: SystemTime,
    pub last_seen: SystemTime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveSnapshot {
    pub capture_status: CaptureStatus,
    pub generated_at: u64,
    pub endpoints: Vec<EndpointUsageSnapshot>,
    #[serde(default)]
    pub metadata_events: Vec<PayloadMetadataEvent>,
    #[serde(default)]
    pub watchlist_editing: bool,
    #[serde(default)]
    pub watchlist_rules: Vec<WatchlistRuleSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointUsageSnapshot {
    pub endpoint: Endpoint,
    pub download_total: u64,
    pub upload_total: u64,
    pub download_rate: f64,
    pub upload_rate: f64,
    pub last_seen: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watchlist_label: Option<MatchedLabel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watchlist_label_in: Option<MatchedLabel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watchlist_label_out: Option<MatchedLabel>,
}

impl Tracker {
    #[must_use]
    pub fn new(show_hidden: bool) -> Self {
        Self::with_watchlist(show_hidden, Arc::new(WatchlistEngine::default()))
    }

    #[must_use]
    pub fn with_watchlist(show_hidden: bool, watchlist: Arc<WatchlistEngine>) -> Self {
        let now = Instant::now();
        Self {
            attributor: Attributor::default(),
            counters: HashMap::new(),
            rate_counters: HashMap::new(),
            metadata_events: VecDeque::new(),
            rate_started: now,
            last_counter_cap_log: None,
            watchlist,
            show_hidden,
            watchlist_filter: WatchlistFilter::Default,
            flow_filter: FlowFilter::All,
            endpoint_query: String::new(),
            sort_mode: SortMode::DownloadRate,
        }
    }

    pub fn record_packet(&mut self, packet: &Packet<'_>, now: Instant) {
        self.record_packet_at(packet, now, SystemTime::now());
    }

    // Attribution only ever applies forward, never retroactively.
    // A raw-IP endpoint is named `remote_ip:port`, so every TCP connection to the same
    // address shares one counter; moving that counter when one connection learns its SNI
    // would relabel bytes that other connections to the same address contributed, and a
    // single CDN address serves many names.
    // The cost of not moving them is that the pre-attribution bytes of a connection stay on
    // the IP row, which the monthly report already separates from attributed totals.
    pub fn record_packet_at(&mut self, packet: &Packet<'_>, now: Instant, wall_time: SystemTime) {
        let endpoint = self.attributor.attribute(packet, now);
        self.prepare_counter_slot(&endpoint, now);

        let watchlist = &self.watchlist;
        let counter = self
            .counters
            .entry(endpoint.clone())
            .or_insert_with(|| new_counter(watchlist, &endpoint, wall_time, wall_time));

        match packet.direction {
            TrafficDirection::Download => counter.download_total += packet.byte_len,
            TrafficDirection::Upload => counter.upload_total += packet.byte_len,
        }
        counter.last_seen = wall_time;

        self.record_rate(&endpoint, packet.direction, packet.byte_len, now);
        self.cap_rate_counters();
        self.record_metadata(packet, &endpoint, wall_time);
    }

    pub fn reset_for_month(&mut self, snapshots: Vec<TrafficSnapshot>) {
        self.counters.clear();
        self.rate_counters.clear();
        self.metadata_events.clear();
        self.restore(snapshots);
    }

    pub fn restore(&mut self, snapshots: Vec<TrafficSnapshot>) {
        for snapshot in snapshots {
            let endpoint = snapshot.endpoint;
            let watchlist = &self.watchlist;
            let counter = self.counters.entry(endpoint.clone()).or_insert_with(|| {
                new_counter(
                    watchlist,
                    &endpoint,
                    snapshot.first_seen,
                    snapshot.last_seen,
                )
            });

            counter.download_total += snapshot.download_delta;
            counter.upload_total += snapshot.upload_delta;
            counter.flushed_download += snapshot.download_delta;
            counter.flushed_upload += snapshot.upload_delta;
            counter.first_seen = counter.first_seen.min(snapshot.first_seen);
            counter.last_seen = counter.last_seen.max(snapshot.last_seen);
        }

        // Restored rows are all flushed by definition, so trimming here is lossless. Without
        // it a month with more than MAX_COUNTERS endpoints starts over the cap and stays
        // there, because eviction only runs when a *new* endpoint arrives.
        while self.counters.len() > MAX_COUNTERS && self.evict_flushed_counters() > 0 {}
    }

    pub fn rows(&mut self, now: Instant) -> Vec<TrafficRow> {
        let endpoints = self.collect_endpoint_snapshots(now);

        rows_from_endpoint_snapshots(
            &endpoints,
            self.show_hidden,
            self.watchlist_filter,
            self.flow_filter,
            &self.endpoint_query,
            self.sort_mode,
        )
    }

    pub fn live_snapshot(&mut self, now: Instant, capture_status: CaptureStatus) -> LiveSnapshot {
        let endpoints = self.collect_endpoint_snapshots(now);

        LiveSnapshot {
            capture_status,
            generated_at: epoch_seconds(SystemTime::now()),
            endpoints,
            metadata_events: self.metadata_events(),
            watchlist_editing: true,
            watchlist_rules: self.watchlist_rule_snapshots(),
        }
    }

    fn collect_endpoint_snapshots(&self, now: Instant) -> Vec<EndpointUsageSnapshot> {
        let current_slot = self.rate_slot(now);
        self.counters
            .iter()
            .map(|(endpoint, counter)| {
                let (download_rate, upload_rate) = self.rate_for(endpoint, current_slot);
                EndpointUsageSnapshot {
                    endpoint: endpoint.clone(),
                    download_total: counter.download_total,
                    upload_total: counter.upload_total,
                    download_rate,
                    upload_rate,
                    last_seen: epoch_seconds(counter.last_seen),
                    watchlist_label: counter.watchlist_label,
                    watchlist_label_in: counter.watchlist_label_in,
                    watchlist_label_out: counter.watchlist_label_out,
                }
            })
            .collect()
    }

    #[must_use]
    pub fn metadata_events(&self) -> Vec<PayloadMetadataEvent> {
        self.metadata_events.iter().cloned().collect()
    }

    pub fn watchlist_rule_snapshots(&self) -> Vec<WatchlistRuleSnapshot> {
        let mut rules = self
            .watchlist
            .rules()
            .map(WatchlistRuleSnapshot::from)
            .collect::<Vec<_>>();
        rules.sort_by_key(|rule| rule.id.get());
        rules
    }

    pub fn flush(&mut self, storage: &mut Storage) -> rusqlite::Result<()> {
        let snapshots = self.snapshots();
        if snapshots.is_empty() {
            return Ok(());
        }
        storage.flush(&snapshots)?;

        for snapshot in snapshots {
            if let Some(counter) = self.counters.get_mut(&snapshot.endpoint) {
                counter.flushed_download += snapshot.download_delta;
                counter.flushed_upload += snapshot.upload_delta;
            }
        }

        Ok(())
    }

    pub fn set_sort_mode(&mut self, sort_mode: SortMode) {
        self.sort_mode = sort_mode;
    }

    pub fn toggle_hidden(&mut self) {
        self.show_hidden = !self.show_hidden;
    }

    #[must_use]
    pub fn show_hidden(&self) -> bool {
        self.show_hidden
    }

    pub fn cycle_watchlist_filter(&mut self) {
        self.watchlist_filter = self.watchlist_filter.next();
    }

    #[must_use]
    pub fn watchlist_filter(&self) -> WatchlistFilter {
        self.watchlist_filter
    }

    pub fn cycle_flow_filter(&mut self) {
        self.flow_filter = self.flow_filter.next();
    }

    #[must_use]
    pub fn flow_filter(&self) -> FlowFilter {
        self.flow_filter
    }

    pub fn set_endpoint_query(&mut self, query: String) {
        self.endpoint_query = query;
    }

    #[must_use]
    pub fn endpoint_query(&self) -> &str {
        &self.endpoint_query
    }

    pub fn replace_watchlist(&mut self, watchlist: Arc<WatchlistEngine>) {
        let engine = Arc::clone(&watchlist);
        for (endpoint, counter) in &mut self.counters {
            counter.watchlist_label_in =
                engine.match_endpoint_direction(endpoint, TrafficDirection::Download);
            counter.watchlist_label_out =
                engine.match_endpoint_direction(endpoint, TrafficDirection::Upload);
            counter.watchlist_label = resolve_candidates(
                [counter.watchlist_label_in, counter.watchlist_label_out]
                    .into_iter()
                    .flatten(),
            );
        }
        self.watchlist = watchlist;
    }

    #[must_use]
    pub fn sort_mode(&self) -> SortMode {
        self.sort_mode
    }

    fn snapshots(&self) -> Vec<TrafficSnapshot> {
        self.counters
            .iter()
            .filter_map(|(endpoint, counter)| {
                let download_delta = counter.download_total - counter.flushed_download;
                let upload_delta = counter.upload_total - counter.flushed_upload;
                if download_delta == 0 && upload_delta == 0 {
                    return None;
                }

                Some(TrafficSnapshot {
                    endpoint: endpoint.clone(),
                    download_delta,
                    upload_delta,
                    first_seen: counter.first_seen,
                    last_seen: counter.last_seen,
                })
            })
            .collect()
    }

    fn record_rate(
        &mut self,
        endpoint: &Endpoint,
        direction: TrafficDirection,
        bytes: u64,
        now: Instant,
    ) {
        let slot = self.rate_slot(now);
        self.rate_counters
            .entry(endpoint.clone())
            .or_default()
            .record(slot, direction, bytes);
    }

    fn prepare_counter_slot(&mut self, endpoint: &Endpoint, now: Instant) {
        if self.counters.contains_key(endpoint) || self.counters.len() < MAX_COUNTERS {
            return;
        }

        if self.evict_flushed_counters() == 0 && self.should_log_counter_cap(now) {
            eprintln!(
                "warn: endpoint counter cap reached; preserving unflushed counters to avoid data loss"
            );
        }
    }

    fn should_log_counter_cap(&mut self, now: Instant) -> bool {
        let due = self
            .last_counter_cap_log
            .is_none_or(|last| now.saturating_duration_since(last) >= COUNTER_CAP_LOG_INTERVAL);
        if due {
            self.last_counter_cap_log = Some(now);
        }
        due
    }

    /// Evict the oldest flushed counters, in one batch.
    ///
    /// Finding a single victim costs a full scan of the map, so evicting one per new endpoint
    /// made endpoint churn at the cap O(n) per packet.
    /// Freeing a slice of the cap at once amortises that scan over the whole batch.
    fn evict_flushed_counters(&mut self) -> usize {
        let mut victims: Vec<(Endpoint, u64)> = self
            .counters
            .iter()
            .filter(|(_, counter)| counter_is_flushed(counter))
            .map(|(endpoint, counter)| (endpoint.clone(), epoch_seconds(counter.last_seen)))
            .collect();
        if victims.is_empty() {
            return 0;
        }
        let target = COUNTER_EVICTION_BATCH.min(victims.len());
        if target < victims.len() {
            victims.select_nth_unstable_by_key(target, |(_, last_seen)| *last_seen);
            victims.truncate(target);
        }

        let evicted: HashSet<Endpoint> =
            victims.into_iter().map(|(endpoint, _)| endpoint).collect();
        for endpoint in &evicted {
            self.counters.remove(endpoint);
            self.rate_counters.remove(endpoint);
        }
        self.attributor.forget_connections_for_endpoints(&evicted);
        evicted.len()
    }

    /// Drop the stalest rate counters when over the cap.
    ///
    /// The old cap removed whatever the hash order produced first, which could zero the
    /// displayed rate of an endpoint that was actively transferring.
    fn cap_rate_counters(&mut self) {
        if self.rate_counters.len() <= MAX_RATE_COUNTERS {
            return;
        }

        let target = MAX_RATE_COUNTERS.saturating_sub(COUNTER_EVICTION_BATCH);
        let excess = self.rate_counters.len() - target;
        let mut victims: Vec<(Endpoint, u64)> = self
            .rate_counters
            .iter()
            .map(|(endpoint, counter)| (endpoint.clone(), counter.newest_slot()))
            .collect();
        if excess < victims.len() {
            victims.select_nth_unstable_by_key(excess, |(_, slot)| *slot);
        }
        for (endpoint, _) in victims.into_iter().take(excess) {
            self.rate_counters.remove(&endpoint);
        }
    }

    fn rate_for(&self, endpoint: &Endpoint, current_slot: u64) -> (f64, f64) {
        self.rate_counters
            .get(endpoint)
            .map_or((0.0, 0.0), |counter| counter.rate(current_slot))
    }

    fn rate_slot(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.rate_started).as_secs()
    }

    fn record_metadata(&mut self, packet: &Packet<'_>, endpoint: &Endpoint, wall_time: SystemTime) {
        let seen_at = epoch_seconds(wall_time);
        let line = if let Some(line) = interesting_metadata_line(packet, endpoint) {
            line
        } else {
            // The generic TCP/UDP fallback fires for nearly every packet, yet only 64
            // events are ever retained. Collapse a burst from the same endpoint within
            // the same second into one event so the per-packet `format!`/SocketAddr
            // allocation is skipped on the hot path.
            if self
                .metadata_events
                .iter()
                .rev()
                .take_while(|event| event.seen_at == seen_at)
                .any(|event| event.endpoint == *endpoint)
            {
                return;
            }
            generic_metadata_line(packet)
        };

        self.metadata_events.push_back(PayloadMetadataEvent {
            endpoint: endpoint.clone(),
            group_name: group_key(endpoint).display_name,
            display_name: endpoint_display_name(endpoint),
            seen_at,
            line,
        });

        while self.metadata_events.len() > MAX_METADATA_EVENTS {
            self.metadata_events.pop_front();
        }
    }
}

fn counter_is_flushed(counter: &Counter) -> bool {
    counter.download_total == counter.flushed_download
        && counter.upload_total == counter.flushed_upload
}

fn new_counter(
    watchlist: &WatchlistEngine,
    endpoint: &Endpoint,
    first_seen: SystemTime,
    last_seen: SystemTime,
) -> Counter {
    let watchlist_label_in =
        watchlist.match_endpoint_direction(endpoint, TrafficDirection::Download);
    let watchlist_label_out =
        watchlist.match_endpoint_direction(endpoint, TrafficDirection::Upload);
    Counter {
        download_total: 0,
        upload_total: 0,
        flushed_download: 0,
        flushed_upload: 0,
        first_seen,
        last_seen,
        watchlist_label: resolve_candidates(
            [watchlist_label_in, watchlist_label_out]
                .into_iter()
                .flatten(),
        ),
        watchlist_label_in,
        watchlist_label_out,
    }
}

pub(crate) fn system_time_from_epoch_u64(seconds: u64) -> SystemTime {
    UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds))
        .unwrap_or(UNIX_EPOCH)
}

#[must_use]
pub fn rows_from_endpoint_snapshots(
    endpoints: &[EndpointUsageSnapshot],
    show_hidden: bool,
    watchlist_filter: WatchlistFilter,
    flow_filter: FlowFilter,
    endpoint_query: &str,
    sort_mode: SortMode,
) -> Vec<TrafficRow> {
    let query = endpoint_query.to_lowercase();
    let raw_rows = endpoints
        .iter()
        // Idle IP fallback and DNS rows stay hidden, but a row with a live rate is traffic
        // happening right now, so it must not be invisible in the default view.
        .filter(|row| {
            show_hidden
                || row.endpoint.kind == EndpointKind::Domain
                || row.download_rate > 0.0
                || row.upload_rate > 0.0
        })
        .filter(|row| flow_filter_matches(row, flow_filter))
        .filter(|row| endpoint_query_matches(&row.endpoint.name, &query))
        .filter(|row| {
            watchlist_filter_matches(row_label_for_flow(row, flow_filter), watchlist_filter)
        })
        .map(|row| TrafficRow {
            endpoint: row.endpoint.clone(),
            display_name: endpoint_display_name(&row.endpoint),
            depth: 1,
            is_group: false,
            download_total: row.download_total,
            upload_total: row.upload_total,
            download_rate: row.download_rate,
            upload_rate: row.upload_rate,
            last_seen: system_time_from_epoch_u64(row.last_seen),
            watchlist_label: row_label_for_flow(row, flow_filter),
            watchlist_label_in: row.watchlist_label_in,
            watchlist_label_out: row.watchlist_label_out,
        })
        .collect::<Vec<_>>();

    group_rows(raw_rows, sort_mode)
}

fn row_label_for_flow(
    row: &EndpointUsageSnapshot,
    flow_filter: FlowFilter,
) -> Option<MatchedLabel> {
    match flow_filter {
        FlowFilter::In => row.watchlist_label_in,
        FlowFilter::Out => row.watchlist_label_out,
        FlowFilter::All | FlowFilter::InOut => row.watchlist_label,
    }
}

fn flow_filter_matches(row: &EndpointUsageSnapshot, flow_filter: FlowFilter) -> bool {
    match flow_filter {
        FlowFilter::All => true,
        FlowFilter::In => row.download_total > 0,
        FlowFilter::Out => row.upload_total > 0,
        FlowFilter::InOut => row.download_total > 0 && row.upload_total > 0,
    }
}

/// Case-insensitive substring match against the full endpoint name (`domain`, `ip:port`,
/// `[ipv6]:port`), so a port number or a partial address both work.
fn endpoint_query_matches(name: &str, query: &str) -> bool {
    query.is_empty() || name.to_lowercase().contains(query)
}

fn watchlist_filter_matches(
    label: Option<MatchedLabel>,
    watchlist_filter: WatchlistFilter,
) -> bool {
    match watchlist_filter {
        WatchlistFilter::Default => label.is_none_or(|label| label.label != Label::Ignored),
        WatchlistFilter::All => true,
        WatchlistFilter::Watched => label.is_some_and(|label| label.label == Label::Watched),
        WatchlistFilter::Trusted => label.is_some_and(|label| label.label == Label::Trusted),
        WatchlistFilter::Ignored => label.is_some_and(|label| label.label == Label::Ignored),
        WatchlistFilter::Unlabeled => label.is_none(),
    }
}

fn compare_rows(a: &TrafficRow, b: &TrafficRow, sort_mode: SortMode) -> Ordering {
    let ordering = match sort_mode {
        SortMode::DownloadRate => b
            .download_rate
            .partial_cmp(&a.download_rate)
            .unwrap_or(Ordering::Equal),
        SortMode::UploadRate => b
            .upload_rate
            .partial_cmp(&a.upload_rate)
            .unwrap_or(Ordering::Equal),
        SortMode::Downloaded => b.download_total.cmp(&a.download_total),
        SortMode::Uploaded => b.upload_total.cmp(&a.upload_total),
        SortMode::Name => a.display_name.cmp(&b.display_name),
    };

    ordering
        .then_with(|| b.total_bytes().cmp(&a.total_bytes()))
        .then_with(|| a.display_name.cmp(&b.display_name))
}

fn group_rows(rows: Vec<TrafficRow>, sort_mode: SortMode) -> Vec<TrafficRow> {
    let mut groups: HashMap<GroupKey, Vec<TrafficRow>> = HashMap::new();

    for row in rows {
        groups
            .entry(group_key(&row.endpoint))
            .or_default()
            .push(row);
    }

    let mut grouped = Vec::new();
    for (group, mut children) in groups {
        sort_child_rows(&mut children, sort_mode);
        let summary = group_summary(&group, &children);
        grouped.push((summary, children));
    }

    grouped.sort_by(|(a, _), (b, _)| compare_rows(a, b, sort_mode));

    let mut output = Vec::new();
    for (summary, children) in grouped {
        output.push(summary);
        output.extend(children);
    }

    output
}

fn sort_child_rows(children: &mut [TrafficRow], sort_mode: SortMode) {
    match sort_mode {
        SortMode::Name => children.sort_by(|a, b| {
            a.display_name
                .cmp(&b.display_name)
                .then_with(|| a.endpoint.source.cmp(&b.endpoint.source))
                .then_with(|| {
                    protocol_rank(a.endpoint.protocol).cmp(&protocol_rank(b.endpoint.protocol))
                })
        }),
        _ => children.sort_by(|a, b| {
            b.total_bytes()
                .cmp(&a.total_bytes())
                .then_with(|| a.display_name.cmp(&b.display_name))
                .then_with(|| a.endpoint.source.cmp(&b.endpoint.source))
                .then_with(|| {
                    protocol_rank(a.endpoint.protocol).cmp(&protocol_rank(b.endpoint.protocol))
                })
        }),
    }
}

/// Stable ordering for the transports, so a TCP and a UDP child with the same name do not
/// swap places between redraws.
fn protocol_rank(protocol: IpProtocol) -> u8 {
    match protocol {
        IpProtocol::Tcp => 0,
        IpProtocol::Udp => 1,
        IpProtocol::Other(_) => 2,
    }
}

fn epoch_seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn interesting_metadata_line(packet: &Packet<'_>, endpoint: &Endpoint) -> Option<String> {
    let direction = direction_label(packet.direction);

    if packet.protocol == IpProtocol::Tcp && packet.direction == TrafficDirection::Upload {
        if let Some((method, path)) = parse_http_request(packet.payload) {
            let host = if endpoint.source == AttributionSource::HttpHost {
                endpoint.name.clone()
            } else {
                crate::attribution::parse_http_host(packet.payload)
                    .unwrap_or_else(|| endpoint.name.clone())
            };
            return Some(format!("{direction} HTTP {method} {path} host={host}"));
        }

        if endpoint.source == AttributionSource::TlsSni && packet.payload.first() == Some(&22) {
            return Some(format!("{direction} TLS ClientHello sni={}", endpoint.name));
        }

        if let Some(sni) = crate::attribution::parse_tls_sni(packet.payload) {
            return Some(format!("{direction} TLS ClientHello sni={sni}"));
        }
    }

    if endpoint.source == AttributionSource::DnsTraffic {
        if let Some(name) = crate::dns::parse_query_name(packet.payload) {
            return Some(format!(
                "{direction} DNS query name={} bytes={}",
                sanitize_preview_name(&name),
                packet.byte_len
            ));
        }

        let answers = crate::dns::parse_response(packet.payload);
        if !answers.is_empty() {
            let name = answers.first().map_or("unknown", |(_, name)| name.as_str());
            return Some(format!(
                "{direction} DNS response name={} answers={} bytes={}",
                sanitize_preview_name(name),
                answers.len(),
                packet.byte_len
            ));
        }
    }

    None
}

/// DNS labels are arbitrary bytes that only have to be valid UTF-8 to reach here, while every
/// other name in the preview has been through `normalize_hostname`.
/// Keep them to the same character set so one unusual query cannot reshape the popup.
fn sanitize_preview_name(name: &str) -> String {
    name.chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
                ch
            } else {
                '?'
            }
        })
        .take(MAX_PREVIEW_NAME_CHARS)
        .collect()
}

fn generic_metadata_line(packet: &Packet<'_>) -> String {
    format!(
        "{} {} remote={} bytes={}",
        direction_label(packet.direction),
        protocol_label(packet.protocol),
        remote_endpoint(packet),
        packet.byte_len
    )
}

fn parse_http_request(payload: &[u8]) -> Option<(&'static str, String)> {
    let method = crate::attribution::match_http_method(payload)?;

    let request = std::str::from_utf8(crate::attribution::http_header_block(payload)).ok()?;
    let path = request
        .lines()
        .next()?
        .split_whitespace()
        .nth(1)
        .map(sanitize_path)?;

    Some((method, path))
}

fn sanitize_path(path: &str) -> String {
    let path = path
        .split(['?', '#'])
        .next()
        .filter(|path| !path.is_empty())
        .unwrap_or("/");
    let mut value = path
        .chars()
        .take(MAX_PREVIEW_PATH_CHARS)
        .map(|ch| if ch.is_control() { '?' } else { ch })
        .collect::<String>();
    if path.chars().count() > MAX_PREVIEW_PATH_CHARS {
        value.push_str("...");
    }
    value
}

fn remote_endpoint(packet: &Packet<'_>) -> String {
    let (addr, port) = packet.remote_socket();
    port.map_or_else(
        || addr.to_string(),
        |port| SocketAddr::new(addr, port).to_string(),
    )
}

fn direction_label(direction: TrafficDirection) -> &'static str {
    match direction {
        TrafficDirection::Download => "in",
        TrafficDirection::Upload => "out",
    }
}

fn protocol_label(protocol: IpProtocol) -> String {
    match protocol {
        IpProtocol::Tcp => "TCP".to_string(),
        IpProtocol::Udp => "UDP".to_string(),
        IpProtocol::Other(value) => format!("IP-{value}"),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct GroupKey {
    kind: EndpointKind,
    display_name: String,
}

fn group_key(endpoint: &Endpoint) -> GroupKey {
    let display_name = match endpoint.kind {
        EndpointKind::Domain => canonical_domain_group(&endpoint.name),
        EndpointKind::Ip => ip_group_name(&endpoint.name),
        EndpointKind::Dns => endpoint.name.clone(),
    };

    GroupKey {
        kind: endpoint.kind,
        display_name,
    }
}

fn endpoint_display_name(endpoint: &Endpoint) -> String {
    match endpoint.kind {
        EndpointKind::Ip => ip_child_name(&endpoint.name),
        EndpointKind::Domain | EndpointKind::Dns => endpoint.name.clone(),
    }
}

pub(crate) fn ip_group_name(name: &str) -> String {
    parse_ip_endpoint(name).map_or_else(|| name.to_string(), |endpoint| endpoint.addr.to_string())
}

pub(crate) fn ip_child_name(name: &str) -> String {
    parse_ip_endpoint(name)
        .and_then(|endpoint| endpoint.port)
        .map_or_else(|| name.to_string(), |port| format!(":{port}"))
}

/// Split an IP endpoint name into address and optional port.
///
/// Endpoint names are produced by `SocketAddr`/`IpAddr` formatting, so both `1.2.3.4:443` and
/// `[2001:db8::1]:443` round-trip; the trailing `rsplit_once` only catches names that were
/// never formatted that way.
/// This is the one place that walk lives — the watchlist matcher and the watchlist CLI used
/// to carry their own near-identical copies.
#[must_use]
pub fn parse_ip_endpoint(name: &str) -> Option<IpEndpoint> {
    if let Ok(addr) = name.parse::<SocketAddr>() {
        return Some(IpEndpoint {
            addr: addr.ip(),
            port: Some(addr.port()),
        });
    }

    if let Ok(addr) = name.parse::<IpAddr>() {
        return Some(IpEndpoint { addr, port: None });
    }

    let (addr, port) = name.rsplit_once(':')?;
    Some(IpEndpoint {
        addr: addr.parse().ok()?,
        port: port.parse().ok(),
    })
}

pub struct IpEndpoint {
    pub addr: IpAddr,
    pub port: Option<u16>,
}

fn group_summary(group: &GroupKey, children: &[TrafficRow]) -> TrafficRow {
    let mut last_seen = SystemTime::UNIX_EPOCH;
    let mut download_total = 0;
    let mut upload_total = 0;
    let mut download_rate = 0.0;
    let mut upload_rate = 0.0;
    let mut watchlist_label = children[0].watchlist_label;
    let mut watchlist_label_in = children[0].watchlist_label_in;
    let mut watchlist_label_out = children[0].watchlist_label_out;

    for child in children {
        download_total = u64::saturating_add(download_total, child.download_total);
        upload_total = u64::saturating_add(upload_total, child.upload_total);
        download_rate += child.download_rate;
        upload_rate += child.upload_rate;
        last_seen = last_seen.max(child.last_seen);
        if watchlist_label != child.watchlist_label {
            watchlist_label = None;
        }
        if watchlist_label_in != child.watchlist_label_in {
            watchlist_label_in = None;
        }
        if watchlist_label_out != child.watchlist_label_out {
            watchlist_label_out = None;
        }
    }

    TrafficRow {
        endpoint: Endpoint {
            kind: group.kind,
            name: group.display_name.clone(),
            source: children[0].endpoint.source,
            protocol: children[0].endpoint.protocol,
        },
        display_name: group.display_name.clone(),
        depth: 0,
        is_group: true,
        download_total,
        upload_total,
        download_rate,
        upload_rate,
        last_seen,
        watchlist_label,
        watchlist_label_in,
        watchlist_label_out,
    }
}

pub(crate) fn canonical_domain_group(domain: &str) -> String {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();

    if domain.parse::<IpAddr>().is_ok() || is_numeric_hostname(&domain) {
        return domain;
    }

    registrable_domain_fallback(&domain)
}

fn is_numeric_hostname(domain: &str) -> bool {
    let mut has_label = false;
    for label in domain.split('.') {
        if label.is_empty() || !label.bytes().all(|byte| byte.is_ascii_digit()) {
            return false;
        }
        has_label = true;
    }

    has_label
}

fn registrable_domain_fallback(domain: &str) -> String {
    let labels = domain.split('.').collect::<Vec<_>>();
    if labels.len() < 2 {
        return domain.to_string();
    }

    let suffix_len = public_suffix_len(&labels);
    let group_len = (suffix_len + 1).min(labels.len());
    labels[labels.len() - group_len..].join(".")
}

fn public_suffix_len(labels: &[&str]) -> usize {
    if labels.len() < 2 {
        return labels.len();
    }

    let last = labels[labels.len() - 1];
    let second_last = labels[labels.len() - 2];
    let suffix = format!("{second_last}.{last}");

    if COMMON_TWO_LEVEL_SUFFIXES.contains(&suffix.as_str()) {
        2
    } else {
        1
    }
}

const COMMON_TWO_LEVEL_SUFFIXES: &[&str] = &[
    "ac.id",
    "co.id",
    "or.id",
    "go.id",
    "sch.id",
    "web.id",
    "my.id",
    "biz.id",
    "ponpes.id",
    "desa.id",
    "com.au",
    "net.au",
    "org.au",
    "edu.au",
    "gov.au",
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "com.br",
    "net.br",
    "org.br",
    "com.cn",
    "net.cn",
    "org.cn",
    "com.hk",
    "net.hk",
    "org.hk",
    "com.my",
    "net.my",
    "org.my",
    "edu.my",
    "gov.my",
    "com.sg",
    "net.sg",
    "org.sg",
    "edu.sg",
    "gov.sg",
    "co.jp",
    "ne.jp",
    "or.jp",
    "ac.jp",
    "go.jp",
    "co.kr",
    "ne.kr",
    "or.kr",
    "ac.kr",
    "go.kr",
    "com.tr",
    "net.tr",
    "org.tr",
    "edu.tr",
    "gov.tr",
    "com.tw",
    "net.tw",
    "org.tw",
    "edu.tw",
    "gov.tw",
    "co.nz",
    "org.nz",
    "ac.nz",
    "govt.nz",
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attribution::{AttributionSource, EndpointKind};
    use crate::packet::{IpProtocol, Packet, TrafficDirection};
    use crate::watchlist::{Label, Rule, RuleTarget, WatchlistEngine};
    use std::num::NonZeroU32;
    use std::sync::Arc;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn reset_for_month_clears_previous_month_counters_and_restores_new_snapshots() {
        let mut tracker = Tracker::new(false);
        let old_endpoint = Endpoint {
            kind: EndpointKind::Domain,
            name: "old.example.com".to_string(),
            source: AttributionSource::TlsSni,
            protocol: IpProtocol::Tcp,
        };
        let new_endpoint = Endpoint {
            kind: EndpointKind::Domain,
            name: "new.example.com".to_string(),
            source: AttributionSource::TlsSni,
            protocol: IpProtocol::Tcp,
        };
        tracker.restore(vec![TrafficSnapshot {
            endpoint: old_endpoint,
            download_delta: 500,
            upload_delta: 100,
            first_seen: UNIX_EPOCH + Duration::from_secs(60),
            last_seen: UNIX_EPOCH + Duration::from_secs(60),
        }]);

        tracker.reset_for_month(vec![TrafficSnapshot {
            endpoint: new_endpoint,
            download_delta: 40,
            upload_delta: 10,
            first_seen: UNIX_EPOCH + Duration::from_secs(120),
            last_seen: UNIX_EPOCH + Duration::from_secs(120),
        }]);

        let rows = tracker.rows(Instant::now());
        assert!(!rows.iter().any(|r| r.display_name == "old.example.com"));
        assert!(
            rows.iter()
                .any(|r| r.display_name == "new.example.com" && r.download_total == 40)
        );
    }

    fn watchlist_rule(id: u32, target: RuleTarget, label: Label) -> Rule {
        Rule {
            id: NonZeroU32::new(id).unwrap(),
            target,
            label,
            protocol: None,
            direction: None,
            created_at: UNIX_EPOCH,
        }
    }

    fn matched_label(id: u32, label: Label) -> MatchedLabel {
        MatchedLabel {
            rule_id: NonZeroU32::new(id).unwrap(),
            label,
            specificity: 9_999,
        }
    }

    #[test]
    fn restore_hydrates_totals_without_reflushing() {
        let endpoint = Endpoint {
            kind: EndpointKind::Domain,
            name: "example.com".to_string(),
            source: AttributionSource::TlsSni,
            protocol: IpProtocol::Tcp,
        };
        let mut tracker = Tracker::new(false);

        tracker.restore(vec![TrafficSnapshot {
            endpoint,
            download_delta: 100,
            upload_delta: 20,
            first_seen: UNIX_EPOCH + Duration::from_secs(60),
            last_seen: UNIX_EPOCH + Duration::from_secs(120),
        }]);

        let rows = tracker.rows(Instant::now());
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].download_total, 100);
        assert_eq!(rows[0].upload_total, 20);
        assert!(tracker.snapshots().is_empty());
    }

    #[test]
    fn restore_caches_watchlist_label_on_rows_and_snapshots() {
        let endpoint = Endpoint {
            kind: EndpointKind::Domain,
            name: "api.example.com".to_string(),
            source: AttributionSource::TlsSni,
            protocol: IpProtocol::Tcp,
        };
        let engine = WatchlistEngine::from_rules([watchlist_rule(
            7,
            RuleTarget::DomainSuffix("example.com".to_string()),
            Label::Watched,
        )]);
        let mut tracker = Tracker::with_watchlist(false, Arc::new(engine));

        tracker.restore(vec![TrafficSnapshot {
            endpoint: endpoint.clone(),
            download_delta: 100,
            upload_delta: 20,
            first_seen: UNIX_EPOCH + Duration::from_secs(60),
            last_seen: UNIX_EPOCH + Duration::from_secs(120),
        }]);

        let rows = tracker.rows(Instant::now());
        let child = rows.iter().find(|row| !row.is_group).unwrap();
        assert_eq!(child.watchlist_label.unwrap().label, Label::Watched);

        let snapshot = tracker.live_snapshot(Instant::now(), CaptureStatus::NoInterface);
        let endpoint_snapshot = snapshot
            .endpoints
            .iter()
            .find(|row| row.endpoint == endpoint)
            .unwrap();
        assert_eq!(
            endpoint_snapshot.watchlist_label.unwrap().label,
            Label::Watched
        );
        assert_eq!(snapshot.watchlist_rules.len(), 1);
        assert_eq!(snapshot.watchlist_rules[0].id.get(), 7);
        assert_eq!(snapshot.watchlist_rules[0].target_kind, "domain_suffix");
        assert_eq!(snapshot.watchlist_rules[0].target_value, "example.com");
    }

    #[test]
    fn replacing_watchlist_engine_recomputes_cached_counter_labels() {
        let endpoint = Endpoint {
            kind: EndpointKind::Domain,
            name: "api.example.com".to_string(),
            source: AttributionSource::TlsSni,
            protocol: IpProtocol::Tcp,
        };
        let mut tracker = Tracker::new(false);
        tracker.restore(vec![TrafficSnapshot {
            endpoint: endpoint.clone(),
            download_delta: 100,
            upload_delta: 20,
            first_seen: UNIX_EPOCH + Duration::from_secs(60),
            last_seen: UNIX_EPOCH + Duration::from_secs(120),
        }]);
        assert!(
            tracker
                .rows(Instant::now())
                .iter()
                .all(|row| row.watchlist_label.is_none())
        );

        let engine = WatchlistEngine::from_rules([watchlist_rule(
            11,
            RuleTarget::ExactDomain("api.example.com".to_string()),
            Label::Trusted,
        )]);
        tracker.replace_watchlist(Arc::new(engine));

        let rows = tracker.rows(Instant::now());
        let child = rows.iter().find(|row| !row.is_group).unwrap();
        assert_eq!(child.endpoint, endpoint);
        assert_eq!(child.watchlist_label.unwrap().label, Label::Trusted);

        tracker.replace_watchlist(Arc::new(WatchlistEngine::default()));
        assert!(
            tracker
                .rows(Instant::now())
                .iter()
                .all(|row| row.watchlist_label.is_none())
        );
    }

    #[test]
    fn live_snapshot_deserializes_without_watchlist_label_field() {
        let json = r#"{
            "capture_status": "NoInterface",
            "generated_at": 60,
            "endpoints": [{
                "endpoint": {
                    "kind": "Domain",
                    "name": "example.com",
                    "source": "TlsSni",
                    "protocol": "Tcp"
                },
                "download_total": 100,
                "upload_total": 20,
                "download_rate": 0.0,
                "upload_rate": 0.0,
                "last_seen": 120
            }],
            "metadata_events": []
        }"#;

        let snapshot = serde_json::from_str::<LiveSnapshot>(json).unwrap();
        assert_eq!(snapshot.endpoints[0].watchlist_label, None);
        assert!(!snapshot.watchlist_editing);
        assert_eq!(snapshot.watchlist_rules, Vec::new());
    }

    #[test]
    fn hidden_rows_with_a_live_rate_stay_visible() {
        let endpoint = |name: &str, download_rate: f64| EndpointUsageSnapshot {
            endpoint: Endpoint {
                kind: EndpointKind::Ip,
                name: name.to_string(),
                source: AttributionSource::RawIp,
                protocol: IpProtocol::Udp,
            },
            download_total: 500,
            upload_total: 40,
            download_rate,
            upload_rate: 0.0,
            last_seen: 120,
            watchlist_label: None,
            watchlist_label_in: None,
            watchlist_label_out: None,
        };
        let endpoints = vec![
            endpoint("[2404:6800:4003:c01::64]:443", 12.0),
            endpoint("[2404:6800:4003:c02::64]:443", 0.0),
        ];

        let rows = rows_from_endpoint_snapshots(
            &endpoints,
            false,
            WatchlistFilter::Default,
            FlowFilter::All,
            "",
            SortMode::DownloadRate,
        );

        let names = rows
            .iter()
            .map(|row| row.endpoint.name.as_str())
            .collect::<Vec<_>>();
        assert!(names.contains(&"[2404:6800:4003:c01::64]:443"));
        assert!(!names.contains(&"[2404:6800:4003:c02::64]:443"));
    }

    #[test]
    fn watchlist_default_filter_hides_ignored_rows() {
        let endpoints = vec![
            EndpointUsageSnapshot {
                endpoint: Endpoint {
                    kind: EndpointKind::Domain,
                    name: "api.example.com".to_string(),
                    source: AttributionSource::TlsSni,
                    protocol: IpProtocol::Tcp,
                },
                download_total: 100,
                upload_total: 20,
                download_rate: 0.0,
                upload_rate: 0.0,
                last_seen: 120,
                watchlist_label: Some(matched_label(1, Label::Watched)),
                watchlist_label_in: Some(matched_label(1, Label::Watched)),
                watchlist_label_out: Some(matched_label(1, Label::Watched)),
            },
            EndpointUsageSnapshot {
                endpoint: Endpoint {
                    kind: EndpointKind::Domain,
                    name: "ads.example.com".to_string(),
                    source: AttributionSource::TlsSni,
                    protocol: IpProtocol::Tcp,
                },
                download_total: 300,
                upload_total: 40,
                download_rate: 0.0,
                upload_rate: 0.0,
                last_seen: 120,
                watchlist_label: Some(matched_label(2, Label::Ignored)),
                watchlist_label_in: Some(matched_label(2, Label::Ignored)),
                watchlist_label_out: Some(matched_label(2, Label::Ignored)),
            },
        ];

        let rows = rows_from_endpoint_snapshots(
            &endpoints,
            false,
            WatchlistFilter::Default,
            FlowFilter::All,
            "",
            SortMode::Name,
        );

        assert!(rows.iter().any(|row| row.display_name == "api.example.com"));
        assert!(!rows.iter().any(|row| row.display_name == "ads.example.com"));
    }

    #[test]
    fn watchlist_filter_selects_specific_labels() {
        let endpoints = vec![
            EndpointUsageSnapshot {
                endpoint: Endpoint {
                    kind: EndpointKind::Domain,
                    name: "watched.example.com".to_string(),
                    source: AttributionSource::TlsSni,
                    protocol: IpProtocol::Tcp,
                },
                download_total: 100,
                upload_total: 20,
                download_rate: 0.0,
                upload_rate: 0.0,
                last_seen: 120,
                watchlist_label: Some(matched_label(1, Label::Watched)),
                watchlist_label_in: Some(matched_label(1, Label::Watched)),
                watchlist_label_out: Some(matched_label(1, Label::Watched)),
            },
            EndpointUsageSnapshot {
                endpoint: Endpoint {
                    kind: EndpointKind::Domain,
                    name: "trusted.example.com".to_string(),
                    source: AttributionSource::TlsSni,
                    protocol: IpProtocol::Tcp,
                },
                download_total: 300,
                upload_total: 40,
                download_rate: 0.0,
                upload_rate: 0.0,
                last_seen: 120,
                watchlist_label: Some(matched_label(2, Label::Trusted)),
                watchlist_label_in: Some(matched_label(2, Label::Trusted)),
                watchlist_label_out: Some(matched_label(2, Label::Trusted)),
            },
            EndpointUsageSnapshot {
                endpoint: Endpoint {
                    kind: EndpointKind::Domain,
                    name: "plain.example.com".to_string(),
                    source: AttributionSource::TlsSni,
                    protocol: IpProtocol::Tcp,
                },
                download_total: 500,
                upload_total: 60,
                download_rate: 0.0,
                upload_rate: 0.0,
                last_seen: 120,
                watchlist_label: None,
                watchlist_label_in: None,
                watchlist_label_out: None,
            },
        ];

        let watched = rows_from_endpoint_snapshots(
            &endpoints,
            false,
            WatchlistFilter::Watched,
            FlowFilter::All,
            "",
            SortMode::Name,
        );
        let unlabeled = rows_from_endpoint_snapshots(
            &endpoints,
            false,
            WatchlistFilter::Unlabeled,
            FlowFilter::All,
            "",
            SortMode::Name,
        );

        assert!(
            watched
                .iter()
                .any(|row| row.display_name == "watched.example.com")
        );
        assert!(
            !watched
                .iter()
                .any(|row| row.display_name == "trusted.example.com")
        );
        assert!(
            unlabeled
                .iter()
                .any(|row| row.display_name == "plain.example.com")
        );
        assert!(
            !unlabeled
                .iter()
                .any(|row| row.display_name == "watched.example.com")
        );
    }

    #[test]
    fn flow_filter_selects_rows_by_directional_totals() {
        let endpoint = |name: &str, download_total, upload_total| EndpointUsageSnapshot {
            endpoint: Endpoint {
                kind: EndpointKind::Domain,
                name: name.to_string(),
                source: AttributionSource::TlsSni,
                protocol: IpProtocol::Tcp,
            },
            download_total,
            upload_total,
            download_rate: 0.0,
            upload_rate: 0.0,
            last_seen: 120,
            watchlist_label: None,
            watchlist_label_in: None,
            watchlist_label_out: None,
        };
        let endpoints = vec![
            endpoint("download.example.com", 100, 0),
            endpoint("upload.example.com", 0, 100),
            endpoint("both.example.com", 100, 100),
        ];

        let inbound = rows_from_endpoint_snapshots(
            &endpoints,
            false,
            WatchlistFilter::All,
            FlowFilter::In,
            "",
            SortMode::Name,
        );
        let outbound = rows_from_endpoint_snapshots(
            &endpoints,
            false,
            WatchlistFilter::All,
            FlowFilter::Out,
            "",
            SortMode::Name,
        );
        let bidirectional = rows_from_endpoint_snapshots(
            &endpoints,
            false,
            WatchlistFilter::All,
            FlowFilter::InOut,
            "",
            SortMode::Name,
        );

        assert!(
            inbound
                .iter()
                .any(|row| row.display_name == "download.example.com")
        );
        assert!(
            !inbound
                .iter()
                .any(|row| row.display_name == "upload.example.com")
        );
        assert!(
            outbound
                .iter()
                .any(|row| row.display_name == "upload.example.com")
        );
        assert!(
            !outbound
                .iter()
                .any(|row| row.display_name == "download.example.com")
        );
        assert!(
            bidirectional
                .iter()
                .any(|row| row.display_name == "both.example.com")
        );
        assert_eq!(bidirectional.iter().filter(|row| !row.is_group).count(), 1);
    }

    #[test]
    fn endpoint_query_matches_case_insensitively_and_drops_empty_groups() {
        let endpoint = |name: &str| EndpointUsageSnapshot {
            endpoint: Endpoint {
                kind: EndpointKind::Domain,
                name: name.to_string(),
                source: AttributionSource::TlsSni,
                protocol: IpProtocol::Tcp,
            },
            download_total: 100,
            upload_total: 10,
            download_rate: 0.0,
            upload_rate: 0.0,
            last_seen: 120,
            watchlist_label: None,
            watchlist_label_in: None,
            watchlist_label_out: None,
        };
        let endpoints = vec![
            endpoint("api.Example.com"),
            endpoint("cdn.example.com"),
            endpoint("unrelated.test"),
        ];

        let rows = rows_from_endpoint_snapshots(
            &endpoints,
            false,
            WatchlistFilter::All,
            FlowFilter::All,
            "example",
            SortMode::Name,
        );

        let names = rows
            .iter()
            .map(|row| row.display_name.as_str())
            .collect::<Vec<_>>();
        assert!(names.contains(&"api.Example.com"));
        assert!(names.contains(&"cdn.example.com"));
        assert!(names.contains(&"example.com"));
        assert!(!names.iter().any(|name| name.contains("unrelated")));
    }

    #[test]
    fn endpoint_query_matches_ip_and_port_but_not_hidden_idle_rows() {
        let endpoint = |name: &str, download_rate: f64| EndpointUsageSnapshot {
            endpoint: Endpoint {
                kind: EndpointKind::Ip,
                name: name.to_string(),
                source: AttributionSource::RawIp,
                protocol: IpProtocol::Tcp,
            },
            download_total: 500,
            upload_total: 40,
            download_rate,
            upload_rate: 0.0,
            last_seen: 120,
            watchlist_label: None,
            watchlist_label_in: None,
            watchlist_label_out: None,
        };
        let endpoints = vec![
            endpoint("1.2.3.4:443", 12.0),
            endpoint("1.2.3.5:443", 0.0),
            endpoint("10.0.0.1:53", 12.0),
        ];

        let rows = rows_from_endpoint_snapshots(
            &endpoints,
            false,
            WatchlistFilter::All,
            FlowFilter::All,
            "3.4",
            SortMode::Name,
        );

        let names = rows
            .iter()
            .filter(|row| !row.is_group)
            .map(|row| row.endpoint.name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(names, ["1.2.3.4:443"]);
        let groups = rows
            .iter()
            .filter(|row| row.is_group)
            .map(|row| row.display_name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(groups, ["1.2.3.4"]);

        let hidden_match = rows_from_endpoint_snapshots(
            &endpoints,
            false,
            WatchlistFilter::All,
            FlowFilter::All,
            "1.2.3.5",
            SortMode::Name,
        );
        assert!(hidden_match.is_empty());
    }

    #[test]
    fn restore_trims_down_to_the_counter_cap() {
        let mut tracker = Tracker::new(true);
        let snapshots = (0..MAX_COUNTERS + 200)
            .map(|i| TrafficSnapshot {
                endpoint: Endpoint {
                    kind: EndpointKind::Domain,
                    name: format!("host{i}.example.com"),
                    source: AttributionSource::TlsSni,
                    protocol: IpProtocol::Tcp,
                },
                download_delta: 1,
                upload_delta: 0,
                first_seen: UNIX_EPOCH + Duration::from_secs(i as u64),
                last_seen: UNIX_EPOCH + Duration::from_secs(i as u64),
            })
            .collect::<Vec<_>>();

        tracker.restore(snapshots);

        assert!(
            tracker.counters.len() <= MAX_COUNTERS,
            "restore left {} counters over the {MAX_COUNTERS} cap",
            tracker.counters.len()
        );
        // Restored rows are already flushed, so trimming must not create a pending delta.
        assert!(tracker.snapshots().is_empty());
    }

    #[test]
    fn rate_counter_cap_keeps_the_freshest_entries() {
        let mut tracker = Tracker::new(true);
        for i in 0..MAX_RATE_COUNTERS + 10 {
            let endpoint = Endpoint {
                kind: EndpointKind::Domain,
                name: format!("host{i}.example.com"),
                source: AttributionSource::TlsSni,
                protocol: IpProtocol::Tcp,
            };
            // Older entries get older slots; the newest 10 are the busiest.
            tracker.rate_counters.entry(endpoint).or_default().record(
                i as u64,
                TrafficDirection::Download,
                1,
            );
        }
        tracker.cap_rate_counters();

        assert_eq!(
            tracker.rate_counters.len(),
            MAX_RATE_COUNTERS - COUNTER_EVICTION_BATCH
        );
        let newest = format!("host{}.example.com", MAX_RATE_COUNTERS + 9);
        assert!(
            tracker
                .rate_counters
                .keys()
                .any(|endpoint| endpoint.name == newest),
            "the most recently active endpoint must survive the cap"
        );
    }

    #[test]
    fn cap_rate_counters_evicts_a_batch_instead_of_one() {
        let mut tracker = Tracker::new(true);
        for i in 0..=MAX_RATE_COUNTERS {
            let endpoint = Endpoint {
                kind: EndpointKind::Domain,
                name: format!("host{i}.example.com"),
                source: AttributionSource::TlsSni,
                protocol: IpProtocol::Tcp,
            };
            tracker.rate_counters.entry(endpoint).or_default().record(
                i as u64,
                TrafficDirection::Download,
                1,
            );
        }

        tracker.cap_rate_counters();

        assert_eq!(
            tracker.rate_counters.len(),
            MAX_RATE_COUNTERS - COUNTER_EVICTION_BATCH
        );
        for i in (MAX_RATE_COUNTERS - 10)..=MAX_RATE_COUNTERS {
            let name = format!("host{i}.example.com");
            assert!(
                tracker
                    .rate_counters
                    .keys()
                    .any(|endpoint| endpoint.name == name),
                "newest entry {name} must survive the batch eviction"
            );
        }
    }

    #[test]
    fn counter_cap_warning_is_throttled() {
        let mut tracker = Tracker::new(true);
        let t0 = Instant::now();

        assert!(tracker.should_log_counter_cap(t0));
        assert!(!tracker.should_log_counter_cap(t0 + Duration::from_secs(10)));
        assert!(tracker.should_log_counter_cap(t0 + Duration::from_secs(60)));
    }

    #[test]
    fn attribution_applies_forward_without_relabelling_earlier_bytes() {
        let mut tracker = Tracker::new(true);
        // Same connection: unidentifiable bytes first, then a readable Host header.
        let first = packet(
            TrafficDirection::Upload,
            [192, 168, 1, 10],
            49152,
            [93, 184, 216, 34],
            80,
            b"\x00\x01\x02\x03",
        );
        let second = packet(
            TrafficDirection::Upload,
            [192, 168, 1, 10],
            49152,
            [93, 184, 216, 34],
            80,
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        );

        tracker.record_packet(&first, Instant::now());
        tracker.record_packet(&second, Instant::now() + Duration::from_secs(1));

        let rows = tracker.rows(Instant::now() + Duration::from_secs(2));
        let uploaded = |name: &str| {
            rows.iter()
                .find(|row| !row.is_group && row.display_name == name)
                .map(|row| row.upload_total)
        };

        // The bytes seen before the host was readable stay on the IP row. Moving them would
        // mean relabelling traffic from every other connection sharing that `ip:port`.
        assert_eq!(uploaded(":80"), Some(first.payload.len() as u64));
        assert_eq!(uploaded("example.com"), Some(second.payload.len() as u64));
    }

    #[test]
    fn metadata_preview_sanitizes_http_query_string() {
        let mut tracker = Tracker::new(true);
        let packet = packet(
            TrafficDirection::Upload,
            [192, 168, 1, 10],
            49152,
            [93, 184, 216, 34],
            80,
            b"GET /search?q=secret#frag HTTP/1.1\r\nHost: example.com\r\n\r\n",
        );

        tracker.record_packet(&packet, Instant::now());

        let events = tracker.metadata_events();
        assert_eq!(events.len(), 1);
        assert!(events[0].line.contains("HTTP GET /search host=example.com"));
        assert!(!events[0].line.contains("q=secret"));
    }

    #[test]
    fn sanitize_path_strips_control_and_escape_characters() {
        assert_eq!(
            sanitize_path("/ok/path\x1b]52;c;abc\x07?token=1"),
            "/ok/path?]52;c;abc?"
        );
        assert_eq!(sanitize_path("/a\r\nb\x7f"), "/a??b?");
    }

    #[test]
    fn http_metadata_ignores_download_packets() {
        let payload = b"GET /\x1b[2J HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let packet = Packet {
            protocol: IpProtocol::Tcp,
            source: IpAddr::from([93, 184, 216, 34]),
            destination: IpAddr::from([192, 168, 1, 10]),
            source_port: Some(80),
            destination_port: Some(50000),
            direction: TrafficDirection::Download,
            byte_len: payload.len() as u64,
            payload,
        };
        let endpoint = Endpoint {
            kind: EndpointKind::Domain,
            name: "example.com".to_string(),
            source: AttributionSource::HttpHost,
            protocol: IpProtocol::Tcp,
        };
        assert!(interesting_metadata_line(&packet, &endpoint).is_none());
    }

    #[test]
    fn rows_from_endpoint_snapshots_clamps_overflowing_last_seen() {
        let snapshots = vec![EndpointUsageSnapshot {
            endpoint: Endpoint {
                kind: EndpointKind::Domain,
                name: "example.com".to_string(),
                source: AttributionSource::TlsSni,
                protocol: IpProtocol::Tcp,
            },
            download_total: 10,
            upload_total: 5,
            download_rate: 0.0,
            upload_rate: 0.0,
            last_seen: u64::MAX,
            watchlist_label: None,
            watchlist_label_in: None,
            watchlist_label_out: None,
        }];
        let rows = rows_from_endpoint_snapshots(
            &snapshots,
            false,
            WatchlistFilter::Default,
            FlowFilter::All,
            "",
            SortMode::Name,
        );
        assert_eq!(rows[0].last_seen, UNIX_EPOCH);
    }

    #[test]
    fn rates_use_fixed_endpoint_buckets_instead_of_packet_samples() {
        let start = Instant::now();
        let mut tracker = Tracker::new(true);
        tracker.rate_started = start;
        let first = packet(
            TrafficDirection::Download,
            [93, 184, 216, 34],
            443,
            [192, 168, 1, 10],
            49152,
            b"abcde",
        );
        let second = packet(
            TrafficDirection::Download,
            [93, 184, 216, 34],
            443,
            [192, 168, 1, 10],
            49152,
            b"abcdefghij",
        );

        tracker.record_packet_at(&first, start, UNIX_EPOCH);
        tracker.record_packet_at(&second, start + Duration::from_secs(1), UNIX_EPOCH);

        let rows = tracker.rows(start + Duration::from_secs(1));
        let child = rows.iter().find(|row| !row.is_group).unwrap();
        assert_eq!(child.download_rate, 3.0);

        let rows = tracker.rows(start + Duration::from_secs(5));
        let child = rows.iter().find(|row| !row.is_group).unwrap();
        assert_eq!(child.download_rate, 2.0);
    }

    #[test]
    fn rate_counters_stay_subset_of_counters_under_load() {
        let start = Instant::now();
        let mut tracker = Tracker::new(true);
        tracker.rate_started = start;

        for i in 0u16..2_000 {
            let b = i.to_be_bytes();
            let pkt = packet(
                TrafficDirection::Download,
                [10, 0, b[0], b[1]],
                40_000 + (i % 1024),
                [192, 168, b[0], b[1]],
                443,
                b"abcd",
            );
            tracker.record_packet_at(&pkt, start, UNIX_EPOCH + Duration::from_secs(u64::from(i)));
        }

        assert!(!tracker.rate_counters.is_empty());
        for endpoint in tracker.rate_counters.keys() {
            assert!(
                tracker.counters.contains_key(endpoint),
                "orphan rate_counter entry: {endpoint:?}",
            );
        }
        assert!(tracker.rate_counters.len() <= MAX_RATE_COUNTERS);
    }

    #[test]
    fn download_rate_sort_uses_total_bytes_as_tiebreaker() {
        let mut tracker = Tracker::new(false);
        tracker.restore(vec![
            TrafficSnapshot {
                endpoint: Endpoint {
                    kind: EndpointKind::Domain,
                    name: "small.example".to_string(),
                    source: AttributionSource::TlsSni,
                    protocol: IpProtocol::Tcp,
                },
                download_delta: 10,
                upload_delta: 5,
                first_seen: UNIX_EPOCH + Duration::from_secs(60),
                last_seen: UNIX_EPOCH + Duration::from_secs(120),
            },
            TrafficSnapshot {
                endpoint: Endpoint {
                    kind: EndpointKind::Domain,
                    name: "large.example".to_string(),
                    source: AttributionSource::TlsSni,
                    protocol: IpProtocol::Tcp,
                },
                download_delta: 100,
                upload_delta: 50,
                first_seen: UNIX_EPOCH + Duration::from_secs(60),
                last_seen: UNIX_EPOCH + Duration::from_secs(120),
            },
        ]);

        let rows = tracker.rows(Instant::now());
        assert_eq!(rows[0].display_name, "large.example");
    }

    #[test]
    fn downloaded_sort_uses_download_total() {
        let mut tracker = Tracker::new(false);
        tracker.set_sort_mode(SortMode::Downloaded);
        tracker.restore(vec![
            TrafficSnapshot {
                endpoint: Endpoint {
                    kind: EndpointKind::Domain,
                    name: "upload-heavy.example".to_string(),
                    source: AttributionSource::TlsSni,
                    protocol: IpProtocol::Tcp,
                },
                download_delta: 10,
                upload_delta: 1_000,
                first_seen: UNIX_EPOCH + Duration::from_secs(60),
                last_seen: UNIX_EPOCH + Duration::from_secs(120),
            },
            TrafficSnapshot {
                endpoint: Endpoint {
                    kind: EndpointKind::Domain,
                    name: "download-heavy.example".to_string(),
                    source: AttributionSource::TlsSni,
                    protocol: IpProtocol::Tcp,
                },
                download_delta: 1_000,
                upload_delta: 10,
                first_seen: UNIX_EPOCH + Duration::from_secs(60),
                last_seen: UNIX_EPOCH + Duration::from_secs(120),
            },
        ]);

        let rows = tracker.rows(Instant::now());
        assert_eq!(rows[0].display_name, "download-heavy.example");
    }

    #[test]
    fn uploaded_sort_uses_upload_total() {
        let mut tracker = Tracker::new(false);
        tracker.set_sort_mode(SortMode::Uploaded);
        tracker.restore(vec![
            TrafficSnapshot {
                endpoint: Endpoint {
                    kind: EndpointKind::Domain,
                    name: "download-heavy.example".to_string(),
                    source: AttributionSource::TlsSni,
                    protocol: IpProtocol::Tcp,
                },
                download_delta: 1_000,
                upload_delta: 10,
                first_seen: UNIX_EPOCH + Duration::from_secs(60),
                last_seen: UNIX_EPOCH + Duration::from_secs(120),
            },
            TrafficSnapshot {
                endpoint: Endpoint {
                    kind: EndpointKind::Domain,
                    name: "upload-heavy.example".to_string(),
                    source: AttributionSource::TlsSni,
                    protocol: IpProtocol::Tcp,
                },
                download_delta: 10,
                upload_delta: 1_000,
                first_seen: UNIX_EPOCH + Duration::from_secs(60),
                last_seen: UNIX_EPOCH + Duration::from_secs(120),
            },
        ]);

        let rows = tracker.rows(Instant::now());
        assert_eq!(rows[0].display_name, "upload-heavy.example");
    }

    #[test]
    fn groups_domains_by_registrable_domain_without_product_aliases() {
        let mut tracker = Tracker::new(false);
        tracker.restore(vec![
            TrafficSnapshot {
                endpoint: Endpoint {
                    kind: EndpointKind::Domain,
                    name: "i.ytimg.com".to_string(),
                    source: AttributionSource::TlsSni,
                    protocol: IpProtocol::Tcp,
                },
                download_delta: 100,
                upload_delta: 10,
                first_seen: UNIX_EPOCH + Duration::from_secs(60),
                last_seen: UNIX_EPOCH + Duration::from_secs(120),
            },
            TrafficSnapshot {
                endpoint: Endpoint {
                    kind: EndpointKind::Domain,
                    name: "rr2---sn.example.googlevideo.com".to_string(),
                    source: AttributionSource::TlsSni,
                    protocol: IpProtocol::Tcp,
                },
                download_delta: 300,
                upload_delta: 20,
                first_seen: UNIX_EPOCH + Duration::from_secs(60),
                last_seen: UNIX_EPOCH + Duration::from_secs(120),
            },
        ]);

        let rows = tracker.rows(Instant::now());
        let group_names = rows
            .iter()
            .filter(|row| row.is_group)
            .map(|row| row.display_name.as_str())
            .collect::<std::collections::HashSet<_>>();

        assert!(group_names.contains("ytimg.com"));
        assert!(group_names.contains("googlevideo.com"));
        assert!(!group_names.contains("youtube.com"));
    }

    #[test]
    fn groups_same_domain_across_sources_and_protocols() {
        let mut tracker = Tracker::new(false);
        tracker.restore(vec![
            TrafficSnapshot {
                endpoint: Endpoint {
                    kind: EndpointKind::Domain,
                    name: "gew4-spclient.spotify.com".to_string(),
                    source: AttributionSource::TlsSni,
                    protocol: IpProtocol::Tcp,
                },
                download_delta: 100,
                upload_delta: 10,
                first_seen: UNIX_EPOCH + Duration::from_secs(60),
                last_seen: UNIX_EPOCH + Duration::from_secs(120),
            },
            TrafficSnapshot {
                endpoint: Endpoint {
                    kind: EndpointKind::Domain,
                    name: "apresolve.spotify.com".to_string(),
                    source: AttributionSource::DnsCache,
                    protocol: IpProtocol::Udp,
                },
                download_delta: 300,
                upload_delta: 20,
                first_seen: UNIX_EPOCH + Duration::from_secs(60),
                last_seen: UNIX_EPOCH + Duration::from_secs(120),
            },
        ]);

        let rows = tracker.rows(Instant::now());
        let group_count = rows
            .iter()
            .filter(|row| row.is_group && row.display_name == "spotify.com")
            .count();
        let group = rows
            .iter()
            .find(|row| row.is_group && row.display_name == "spotify.com")
            .unwrap();
        let child_sources = rows
            .iter()
            .filter(|row| {
                !row.is_group && canonical_domain_group(&row.endpoint.name) == "spotify.com"
            })
            .map(|row| row.endpoint.source)
            .collect::<std::collections::HashSet<_>>();

        assert_eq!(group_count, 1);
        assert_eq!(group.download_total, 400);
        assert_eq!(group.upload_total, 30);
        assert!(child_sources.contains(&AttributionSource::TlsSni));
        assert!(child_sources.contains(&AttributionSource::DnsCache));
    }

    #[test]
    fn name_sort_orders_children_by_display_name_within_group() {
        let mut tracker = Tracker::new(false);
        tracker.set_sort_mode(SortMode::Name);
        tracker.restore(vec![
            TrafficSnapshot {
                endpoint: Endpoint {
                    kind: EndpointKind::Domain,
                    name: "c.google.com".to_string(),
                    source: AttributionSource::TlsSni,
                    protocol: IpProtocol::Tcp,
                },
                download_delta: 1_000,
                upload_delta: 10,
                first_seen: UNIX_EPOCH + Duration::from_secs(60),
                last_seen: UNIX_EPOCH + Duration::from_secs(120),
            },
            TrafficSnapshot {
                endpoint: Endpoint {
                    kind: EndpointKind::Domain,
                    name: "a.google.com".to_string(),
                    source: AttributionSource::TlsSni,
                    protocol: IpProtocol::Tcp,
                },
                download_delta: 10,
                upload_delta: 10,
                first_seen: UNIX_EPOCH + Duration::from_secs(60),
                last_seen: UNIX_EPOCH + Duration::from_secs(120),
            },
            TrafficSnapshot {
                endpoint: Endpoint {
                    kind: EndpointKind::Domain,
                    name: "b.google.com".to_string(),
                    source: AttributionSource::TlsSni,
                    protocol: IpProtocol::Tcp,
                },
                download_delta: 100,
                upload_delta: 10,
                first_seen: UNIX_EPOCH + Duration::from_secs(60),
                last_seen: UNIX_EPOCH + Duration::from_secs(120),
            },
        ]);

        let rows = tracker.rows(Instant::now());

        assert_eq!(rows[0].display_name, "google.com");
        assert_eq!(rows[1].display_name, "a.google.com");
        assert_eq!(rows[2].display_name, "b.google.com");
        assert_eq!(rows[3].display_name, "c.google.com");
    }

    #[test]
    fn keeps_root_domain_as_child_when_it_has_direct_traffic() {
        let mut tracker = Tracker::new(false);
        tracker.set_sort_mode(SortMode::Name);
        tracker.restore(vec![
            TrafficSnapshot {
                endpoint: Endpoint {
                    kind: EndpointKind::Domain,
                    name: "api.example.com".to_string(),
                    source: AttributionSource::TlsSni,
                    protocol: IpProtocol::Tcp,
                },
                download_delta: 100,
                upload_delta: 10,
                first_seen: UNIX_EPOCH + Duration::from_secs(60),
                last_seen: UNIX_EPOCH + Duration::from_secs(120),
            },
            TrafficSnapshot {
                endpoint: Endpoint {
                    kind: EndpointKind::Domain,
                    name: "example.com".to_string(),
                    source: AttributionSource::TlsSni,
                    protocol: IpProtocol::Tcp,
                },
                download_delta: 300,
                upload_delta: 20,
                first_seen: UNIX_EPOCH + Duration::from_secs(60),
                last_seen: UNIX_EPOCH + Duration::from_secs(120),
            },
        ]);

        let rows = tracker.rows(Instant::now());

        assert_eq!(rows[0].display_name, "example.com");
        assert!(rows[0].is_group);
        assert_eq!(rows[0].download_total, 400);
        assert_eq!(rows[1].display_name, "api.example.com");
        assert!(!rows[1].is_group);
        assert_eq!(rows[2].display_name, "example.com");
        assert!(!rows[2].is_group);
        assert_eq!(rows[2].download_total, 300);
    }

    #[test]
    fn keeps_tcp_and_udp_child_rows_separate() {
        let mut tracker = Tracker::new(false);
        tracker.restore(vec![
            TrafficSnapshot {
                endpoint: Endpoint {
                    kind: EndpointKind::Domain,
                    name: "mozilla.cloudflare-dns.com".to_string(),
                    source: AttributionSource::DnsCache,
                    protocol: IpProtocol::Tcp,
                },
                download_delta: 100,
                upload_delta: 10,
                first_seen: UNIX_EPOCH + Duration::from_secs(60),
                last_seen: UNIX_EPOCH + Duration::from_secs(120),
            },
            TrafficSnapshot {
                endpoint: Endpoint {
                    kind: EndpointKind::Domain,
                    name: "mozilla.cloudflare-dns.com".to_string(),
                    source: AttributionSource::DnsCache,
                    protocol: IpProtocol::Udp,
                },
                download_delta: 300,
                upload_delta: 20,
                first_seen: UNIX_EPOCH + Duration::from_secs(180),
                last_seen: UNIX_EPOCH + Duration::from_secs(240),
            },
        ]);

        let rows = tracker.rows(Instant::now());
        let child_rows = rows
            .iter()
            .filter(|row| !row.is_group && row.display_name == "mozilla.cloudflare-dns.com")
            .collect::<Vec<_>>();

        assert_eq!(child_rows.len(), 2);
        let tcp = child_rows
            .iter()
            .find(|row| row.endpoint.protocol == IpProtocol::Tcp)
            .unwrap();
        let udp = child_rows
            .iter()
            .find(|row| row.endpoint.protocol == IpProtocol::Udp)
            .unwrap();
        assert_eq!(tcp.download_total, 100);
        assert_eq!(tcp.upload_total, 10);
        assert_eq!(udp.download_total, 300);
        assert_eq!(udp.upload_total, 20);
        // The group summary still totals both transports.
        let group = rows
            .iter()
            .find(|row| row.is_group && row.display_name == "cloudflare-dns.com")
            .unwrap();
        assert_eq!(group.download_total, 400);
        assert_eq!(group.upload_total, 30);
    }

    #[test]
    fn groups_ip_endpoints_by_address_and_shows_child_ports() {
        let mut tracker = Tracker::new(true);
        tracker.restore(vec![
            TrafficSnapshot {
                endpoint: Endpoint {
                    kind: EndpointKind::Ip,
                    name: "192.168.19.19:9000".to_string(),
                    source: AttributionSource::RawIp,
                    protocol: IpProtocol::Tcp,
                },
                download_delta: 100,
                upload_delta: 10,
                first_seen: UNIX_EPOCH + Duration::from_secs(60),
                last_seen: UNIX_EPOCH + Duration::from_secs(120),
            },
            TrafficSnapshot {
                endpoint: Endpoint {
                    kind: EndpointKind::Ip,
                    name: "192.168.19.19:443".to_string(),
                    source: AttributionSource::RawIp,
                    protocol: IpProtocol::Tcp,
                },
                download_delta: 300,
                upload_delta: 20,
                first_seen: UNIX_EPOCH + Duration::from_secs(60),
                last_seen: UNIX_EPOCH + Duration::from_secs(120),
            },
        ]);

        let rows = tracker.rows(Instant::now());

        assert_eq!(rows[0].display_name, "192.168.19.19");
        assert!(rows[0].is_group);
        assert_eq!(rows[0].download_total, 400);
        assert_eq!(rows[1].display_name, ":443");
        assert_eq!(rows[2].display_name, ":9000");
    }

    #[test]
    fn parses_ip_endpoint_parts_without_requiring_socketaddr_only() {
        let endpoint = parse_ip_endpoint("192.168.19.117:9000").unwrap();
        assert_eq!(endpoint.addr.to_string(), "192.168.19.117");
        assert_eq!(endpoint.port, Some(9000));

        let endpoint = parse_ip_endpoint("192.168.19.117").unwrap();
        assert_eq!(endpoint.addr.to_string(), "192.168.19.117");
        assert_eq!(endpoint.port, None);
    }

    #[test]
    fn groups_common_public_suffix_domains() {
        assert_eq!(canonical_domain_group("repository.ub.ac.id"), "ub.ac.id");
        assert_eq!(canonical_domain_group("cloud.google.com"), "google.com");
        assert_eq!(
            canonical_domain_group("service.example.co.id"),
            "example.co.id"
        );
    }

    #[test]
    fn keeps_numeric_hostname_domains_as_full_group_names() {
        assert_eq!(canonical_domain_group("192.168.19.117"), "192.168.19.117");
        assert_eq!(canonical_domain_group("192.168.19"), "192.168.19");
    }

    fn packet(
        direction: TrafficDirection,
        source: [u8; 4],
        source_port: u16,
        destination: [u8; 4],
        destination_port: u16,
        payload: &[u8],
    ) -> Packet<'_> {
        Packet {
            protocol: IpProtocol::Tcp,
            source: source.into(),
            destination: destination.into(),
            source_port: Some(source_port),
            destination_port: Some(destination_port),
            direction,
            byte_len: payload.len() as u64,
            payload,
        }
    }

    #[test]
    fn generic_metadata_collapses_same_endpoint_within_one_second() {
        let mut tracker = Tracker::new(true);
        let now = Instant::now();
        let wall = UNIX_EPOCH + Duration::from_secs(1000);
        // Plain payload: no HTTP/TLS/DNS attribution, so it takes the generic fallback arm.
        let pkt = packet(
            TrafficDirection::Download,
            [93, 184, 216, 34],
            443,
            [192, 168, 1, 10],
            49152,
            b"abcde",
        );

        tracker.record_packet_at(&pkt, now, wall);
        tracker.record_packet_at(&pkt, now, wall);
        assert_eq!(
            tracker.metadata_events().len(),
            1,
            "a burst from one endpoint within the same second collapses to one event"
        );

        tracker.record_packet_at(&pkt, now, wall + Duration::from_secs(1));
        assert_eq!(
            tracker.metadata_events().len(),
            2,
            "a later second records a fresh event"
        );
    }
}
