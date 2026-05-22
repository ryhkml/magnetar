use crate::anomaly::{AnomalyAlert, AnomalySeverity, AnomalySummary};
use crate::attribution::{AttributionSource, Attributor, Endpoint, EndpointKind};
use crate::capture::CaptureStatus;
use crate::packet::{IpProtocol, Packet, TrafficDirection};
use crate::storage::Storage;
use crate::watchlist::{
    Label, MatchedLabel, RuleDirection, WatchlistEngine, WatchlistRuleSnapshot,
};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const RATE_WINDOW: Duration = Duration::from_secs(5);
const RATE_BUCKET_COUNT: usize = 5;
const MAX_METADATA_EVENTS: usize = 64;
const MAX_PREVIEW_PATH_CHARS: usize = 80;
const MAX_COUNTERS: usize = 50_000;
const MAX_RATE_COUNTERS: usize = 50_000;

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
pub enum AnomalyFilter {
    All,
    Active,
    High,
}

impl AnomalyFilter {
    pub fn next(self) -> Self {
        match self {
            Self::All => Self::Active,
            Self::Active => Self::High,
            Self::High => Self::All,
        }
    }

    pub fn display_label(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Active => "active",
            Self::High => "high",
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
    pub fn next(self) -> Self {
        match self {
            Self::All => Self::In,
            Self::In => Self::Out,
            Self::Out => Self::InOut,
            Self::InOut => Self::All,
        }
    }

    pub fn display_label(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::In => "in",
            Self::Out => "out",
            Self::InOut => "in/out",
        }
    }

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
    watchlist: Arc<WatchlistEngine>,
    anomaly_alerts: HashMap<Endpoint, Vec<AnomalyAlert>>,
    show_hidden: bool,
    watchlist_filter: WatchlistFilter,
    flow_filter: FlowFilter,
    anomaly_filter: AnomalyFilter,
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
        let bucket = &mut self.buckets[slot as usize % RATE_BUCKET_COUNT];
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

    fn merge_from(&mut self, other: RateCounter) {
        for bucket in other.buckets {
            if bucket.slot == u64::MAX {
                continue;
            }
            let target = &mut self.buckets[bucket.slot as usize % RATE_BUCKET_COUNT];
            if target.slot != bucket.slot {
                *target = RateBucket {
                    slot: bucket.slot,
                    download_bytes: 0,
                    upload_bytes: 0,
                };
            }
            target.download_bytes += bucket.download_bytes;
            target.upload_bytes += bucket.upload_bytes;
        }
    }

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
    pub anomaly_summary: Option<AnomalySummary>,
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
    pub fn total_bytes(&self) -> u64 {
        self.download_total + self.upload_total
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anomaly_summary: Option<AnomalySummary>,
}

impl Tracker {
    pub fn new(show_hidden: bool) -> Self {
        Self::with_watchlist(show_hidden, Arc::new(WatchlistEngine::default()))
    }

    pub fn with_watchlist(show_hidden: bool, watchlist: Arc<WatchlistEngine>) -> Self {
        let now = Instant::now();
        Self {
            attributor: Attributor::default(),
            counters: HashMap::new(),
            rate_counters: HashMap::new(),
            metadata_events: VecDeque::new(),
            rate_started: now,
            watchlist,
            anomaly_alerts: HashMap::new(),
            show_hidden,
            watchlist_filter: WatchlistFilter::Default,
            flow_filter: FlowFilter::All,
            anomaly_filter: AnomalyFilter::All,
            sort_mode: SortMode::DownloadRate,
        }
    }

    pub fn set_anomaly_alerts(&mut self, alerts: Vec<AnomalyAlert>) {
        let mut index: HashMap<Endpoint, Vec<AnomalyAlert>> = HashMap::new();
        for alert in alerts {
            index
                .entry(alert.key.endpoint.clone())
                .or_default()
                .push(alert);
        }
        self.anomaly_alerts = index;
    }

    pub fn record_packet(&mut self, packet: &Packet<'_>, now: Instant) {
        self.record_packet_at(packet, now, SystemTime::now());
    }

    pub fn record_packet_at(&mut self, packet: &Packet<'_>, now: Instant, wall_time: SystemTime) {
        let previous = packet
            .connection_key()
            .and_then(|key| self.attributor.previous_endpoint_for(&key));
        let endpoint = self.attributor.attribute(packet, now);
        self.prepare_counter_slot(&endpoint);
        if let Some(previous) = previous
            && previous != endpoint
        {
            self.migrate_endpoint(&previous, &endpoint);
        }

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

    fn migrate_endpoint(&mut self, from: &Endpoint, to: &Endpoint) {
        let Some(from_counter) = self.counters.remove(from) else {
            return;
        };

        let watchlist = &self.watchlist;
        let to_counter = self.counters.entry(to.clone()).or_insert_with(|| {
            new_counter(
                watchlist,
                to,
                from_counter.first_seen,
                from_counter.last_seen,
            )
        });

        to_counter.download_total += from_counter.download_total;
        to_counter.upload_total += from_counter.upload_total;
        to_counter.flushed_download += from_counter.flushed_download;
        to_counter.flushed_upload += from_counter.flushed_upload;
        to_counter.first_seen = to_counter.first_seen.min(from_counter.first_seen);
        to_counter.last_seen = to_counter.last_seen.max(from_counter.last_seen);
        if to_counter.watchlist_label.is_none() {
            to_counter.watchlist_label = from_counter.watchlist_label;
        }
        if to_counter.watchlist_label_in.is_none() {
            to_counter.watchlist_label_in = from_counter.watchlist_label_in;
        }
        if to_counter.watchlist_label_out.is_none() {
            to_counter.watchlist_label_out = from_counter.watchlist_label_out;
        }

        if let Some(rate_counter) = self.rate_counters.remove(from) {
            self.rate_counters
                .entry(to.clone())
                .or_default()
                .merge_from(rate_counter);
        }

        for event in &mut self.metadata_events {
            if event.endpoint == *from {
                event.endpoint = to.clone();
                event.group_name = group_key(to).display_name;
                event.display_name = endpoint_display_name(to);
            }
        }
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
    }

    pub fn rows(&mut self, now: Instant) -> Vec<TrafficRow> {
        let endpoints = self.collect_endpoint_snapshots(now);

        rows_from_endpoint_snapshots(
            &endpoints,
            self.show_hidden,
            self.watchlist_filter,
            self.flow_filter,
            self.anomaly_filter,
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
                let anomaly_summary = self
                    .anomaly_alerts
                    .get(endpoint)
                    .map(|alerts| endpoint_anomaly_summary(alerts.clone()));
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
                    anomaly_summary,
                }
            })
            .collect()
    }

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

    pub fn show_hidden(&self) -> bool {
        self.show_hidden
    }

    pub fn cycle_watchlist_filter(&mut self) {
        self.watchlist_filter = self.watchlist_filter.next();
    }

    pub fn watchlist_filter(&self) -> WatchlistFilter {
        self.watchlist_filter
    }

    pub fn cycle_flow_filter(&mut self) {
        self.flow_filter = self.flow_filter.next();
    }

    pub fn flow_filter(&self) -> FlowFilter {
        self.flow_filter
    }

    pub fn cycle_anomaly_filter(&mut self) {
        self.anomaly_filter = self.anomaly_filter.next();
    }

    pub fn anomaly_filter(&self) -> AnomalyFilter {
        self.anomaly_filter
    }

    pub fn watchlist(&self) -> Arc<WatchlistEngine> {
        Arc::clone(&self.watchlist)
    }

    pub fn replace_watchlist(&mut self, watchlist: Arc<WatchlistEngine>) {
        let engine = Arc::clone(&watchlist);
        for (endpoint, counter) in &mut self.counters {
            counter.watchlist_label_in =
                engine.match_endpoint_direction(endpoint, TrafficDirection::Download);
            counter.watchlist_label_out =
                engine.match_endpoint_direction(endpoint, TrafficDirection::Upload);
            counter.watchlist_label =
                resolve_watchlist_labels(counter.watchlist_label_in, counter.watchlist_label_out);
        }
        self.watchlist = watchlist;
    }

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

    fn prepare_counter_slot(&mut self, endpoint: &Endpoint) {
        if self.counters.contains_key(endpoint) || self.counters.len() < MAX_COUNTERS {
            return;
        }

        if !self.evict_oldest_flushed_counter() {
            eprintln!(
                "warn: endpoint counter cap reached; preserving unflushed counters to avoid data loss"
            );
        }
    }

    fn evict_oldest_flushed_counter(&mut self) -> bool {
        let Some(endpoint) = self
            .counters
            .iter()
            .filter(|(_, counter)| counter_is_flushed(counter))
            .min_by_key(|(_, counter)| epoch_seconds(counter.last_seen))
            .map(|(endpoint, _)| endpoint.clone())
        else {
            return false;
        };

        self.counters.remove(&endpoint);
        self.rate_counters.remove(&endpoint);
        self.attributor.forget_connections_for_endpoint(&endpoint);
        true
    }

    fn cap_rate_counters(&mut self) {
        if self.rate_counters.len() <= MAX_RATE_COUNTERS {
            return;
        }
        let excess = self.rate_counters.len() - MAX_RATE_COUNTERS;
        let victims: Vec<Endpoint> = self.rate_counters.keys().take(excess).cloned().collect();
        for endpoint in victims {
            self.rate_counters.remove(&endpoint);
        }
    }

    fn rate_for(&self, endpoint: &Endpoint, current_slot: u64) -> (f64, f64) {
        self.rate_counters
            .get(endpoint)
            .map(|counter| counter.rate(current_slot))
            .unwrap_or_default()
    }

    fn rate_slot(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.rate_started).as_secs()
    }

    fn record_metadata(&mut self, packet: &Packet<'_>, endpoint: &Endpoint, wall_time: SystemTime) {
        let Some(line) = metadata_line(packet, endpoint) else {
            return;
        };

        self.metadata_events.push_back(PayloadMetadataEvent {
            endpoint: endpoint.clone(),
            group_name: group_key(endpoint).display_name,
            display_name: endpoint_display_name(endpoint),
            seen_at: epoch_seconds(wall_time),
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
        watchlist_label: resolve_watchlist_labels(watchlist_label_in, watchlist_label_out),
        watchlist_label_in,
        watchlist_label_out,
    }
}

fn resolve_watchlist_labels(
    in_label: Option<MatchedLabel>,
    out_label: Option<MatchedLabel>,
) -> Option<MatchedLabel> {
    let labels = [in_label, out_label]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    let max_score = labels.iter().map(|label| label.specificity).max()?;
    let tied = labels
        .into_iter()
        .filter(|label| label.specificity == max_score)
        .collect::<Vec<_>>();
    let has_non_ignored = tied.iter().any(|label| label.label != Label::Ignored);
    let pool = if has_non_ignored {
        tied.into_iter()
            .filter(|label| label.label != Label::Ignored)
            .collect::<Vec<_>>()
    } else {
        tied
    };
    pool.into_iter().min_by_key(|label| match label.label {
        Label::Watched => 0u8,
        Label::Trusted => 1,
        Label::Ignored => 2,
    })
}

pub fn rows_from_endpoint_snapshots(
    endpoints: &[EndpointUsageSnapshot],
    show_hidden: bool,
    watchlist_filter: WatchlistFilter,
    flow_filter: FlowFilter,
    anomaly_filter: AnomalyFilter,
    sort_mode: SortMode,
) -> Vec<TrafficRow> {
    let raw_rows = endpoints
        .iter()
        .filter(|row| show_hidden || row.endpoint.kind == EndpointKind::Domain)
        .filter(|row| flow_filter_matches(row, flow_filter))
        .filter(|row| {
            watchlist_filter_matches(row_label_for_flow(row, flow_filter), watchlist_filter)
        })
        .filter(|row| anomaly_filter_matches(row.anomaly_summary.as_ref(), anomaly_filter))
        .map(|row| TrafficRow {
            endpoint: row.endpoint.clone(),
            display_name: endpoint_display_name(&row.endpoint),
            depth: 1,
            is_group: false,
            download_total: row.download_total,
            upload_total: row.upload_total,
            download_rate: row.download_rate,
            upload_rate: row.upload_rate,
            last_seen: UNIX_EPOCH + Duration::from_secs(row.last_seen),
            watchlist_label: row_label_for_flow(row, flow_filter),
            watchlist_label_in: row.watchlist_label_in,
            watchlist_label_out: row.watchlist_label_out,
            anomaly_summary: row.anomaly_summary.clone(),
        })
        .collect::<Vec<_>>();

    group_rows(raw_rows, sort_mode)
}

fn endpoint_anomaly_summary(alerts: Vec<AnomalyAlert>) -> AnomalySummary {
    if alerts.is_empty() {
        return AnomalySummary::default();
    }
    let max_severity = alerts.iter().map(|a| a.severity).max();
    let latest_observed_at = alerts.iter().map(|a| a.observed_at).max();
    AnomalySummary {
        max_severity,
        alerts,
        child_alert_count: 0,
        latest_observed_at,
    }
}

fn group_anomaly_summary(children: &[TrafficRow]) -> Option<AnomalySummary> {
    let mut max_severity: Option<AnomalySeverity> = None;
    let mut latest_observed_at: Option<i64> = None;
    let mut child_alert_count: u32 = 0;

    for child in children {
        let Some(summary) = child.anomaly_summary.as_ref() else {
            continue;
        };
        if summary.is_empty() {
            continue;
        }
        max_severity = match (max_severity, summary.max_severity) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, b) => b,
        };
        latest_observed_at = match (latest_observed_at, summary.latest_observed_at) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, b) => b,
        };
        child_alert_count = child_alert_count.saturating_add(summary.alerts.len() as u32);
    }

    if max_severity.is_none() && child_alert_count == 0 {
        return None;
    }

    Some(AnomalySummary {
        max_severity,
        alerts: Vec::new(),
        child_alert_count,
        latest_observed_at,
    })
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

fn anomaly_filter_matches(summary: Option<&AnomalySummary>, anomaly_filter: AnomalyFilter) -> bool {
    match anomaly_filter {
        AnomalyFilter::All => true,
        AnomalyFilter::Active => summary.is_some_and(|s| !s.is_empty()),
        AnomalyFilter::High => summary
            .and_then(|s| s.max_severity)
            .is_some_and(|severity| severity == AnomalySeverity::High),
    }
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
    for (group, children) in groups {
        let mut children = merge_child_rows(children);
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

fn merge_child_rows(rows: Vec<TrafficRow>) -> Vec<TrafficRow> {
    let mut merged: HashMap<ChildKey, TrafficRow> = HashMap::new();

    for row in rows {
        let key = ChildKey::new(&row);
        let Some(existing) = merged.get_mut(&key) else {
            merged.insert(key, row);
            continue;
        };

        existing.download_total += row.download_total;
        existing.upload_total += row.upload_total;
        existing.download_rate += row.download_rate;
        existing.upload_rate += row.upload_rate;
        existing.last_seen = existing.last_seen.max(row.last_seen);
        if existing.watchlist_label.is_none() {
            existing.watchlist_label = row.watchlist_label;
        }
        if existing.watchlist_label_in.is_none() {
            existing.watchlist_label_in = row.watchlist_label_in;
        }
        if existing.watchlist_label_out.is_none() {
            existing.watchlist_label_out = row.watchlist_label_out;
        }
    }

    merged.into_values().collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ChildKey {
    kind: EndpointKind,
    display_name: String,
    source: crate::attribution::AttributionSource,
}

impl ChildKey {
    fn new(row: &TrafficRow) -> Self {
        Self {
            kind: row.endpoint.kind,
            display_name: row.display_name.clone(),
            source: row.endpoint.source,
        }
    }
}

fn sort_child_rows(children: &mut [TrafficRow], sort_mode: SortMode) {
    match sort_mode {
        SortMode::Name => children.sort_by(|a, b| {
            a.display_name
                .cmp(&b.display_name)
                .then_with(|| a.endpoint.source.cmp(&b.endpoint.source))
        }),
        _ => children.sort_by(|a, b| {
            b.total_bytes()
                .cmp(&a.total_bytes())
                .then_with(|| a.display_name.cmp(&b.display_name))
                .then_with(|| a.endpoint.source.cmp(&b.endpoint.source))
        }),
    }
}

fn epoch_seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn metadata_line(packet: &Packet<'_>, endpoint: &Endpoint) -> Option<String> {
    let direction = direction_label(packet.direction);

    if let Some((method, path)) = parse_http_request(packet.payload) {
        let host = if endpoint.source == AttributionSource::HttpHost {
            endpoint.name.clone()
        } else {
            crate::attribution::parse_http_host(packet.payload)
                .unwrap_or_else(|| endpoint.name.clone())
        };
        return Some(format!("{direction} HTTP {method} {path} host={host}"));
    }

    if packet.direction == TrafficDirection::Upload
        && endpoint.source == AttributionSource::TlsSni
        && packet.payload.first() == Some(&22)
    {
        return Some(format!("{direction} TLS ClientHello sni={}", endpoint.name));
    }

    if let Some(sni) = crate::attribution::parse_tls_sni(packet.payload) {
        return Some(format!("{direction} TLS ClientHello sni={sni}"));
    }

    if endpoint.source == AttributionSource::DnsTraffic {
        if let Some(name) = crate::dns::parse_query_name(packet.payload) {
            return Some(format!(
                "{direction} DNS query name={name} bytes={}",
                packet.byte_len
            ));
        }

        let answers = crate::dns::parse_response(packet.payload);
        if !answers.is_empty() {
            let name = answers
                .first()
                .map(|(_, name)| name.as_str())
                .unwrap_or("unknown");
            return Some(format!(
                "{direction} DNS response name={name} answers={} bytes={}",
                answers.len(),
                packet.byte_len
            ));
        }
    }

    Some(format!(
        "{} {} remote={} bytes={}",
        direction,
        protocol_label(packet.protocol),
        remote_endpoint(packet),
        packet.byte_len
    ))
}

fn parse_http_request(payload: &[u8]) -> Option<(&'static str, String)> {
    let method = [
        ("GET", b"GET ".as_slice()),
        ("POST", b"POST ".as_slice()),
        ("PUT", b"PUT ".as_slice()),
        ("DELETE", b"DELETE ".as_slice()),
        ("HEAD", b"HEAD ".as_slice()),
        ("OPTIONS", b"OPTIONS ".as_slice()),
        ("PATCH", b"PATCH ".as_slice()),
    ]
    .into_iter()
    .find_map(|(method, prefix)| payload.starts_with(prefix).then_some(method))?;

    let request = std::str::from_utf8(payload).ok()?;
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
        .collect::<String>();
    if path.chars().count() > MAX_PREVIEW_PATH_CHARS {
        value.push_str("...");
    }
    value
}

fn remote_endpoint(packet: &Packet<'_>) -> String {
    let (addr, port) = packet.remote_socket();
    port.map(|port| SocketAddr::new(addr, port).to_string())
        .unwrap_or_else(|| addr.to_string())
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
    parse_ip_endpoint(name)
        .map(|endpoint| endpoint.addr.to_string())
        .unwrap_or_else(|| name.to_string())
}

pub(crate) fn ip_child_name(name: &str) -> String {
    parse_ip_endpoint(name)
        .and_then(|endpoint| endpoint.port)
        .map(|port| format!(":{port}"))
        .unwrap_or_else(|| name.to_string())
}

fn parse_ip_endpoint(name: &str) -> Option<IpEndpoint> {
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

struct IpEndpoint {
    addr: IpAddr,
    port: Option<u16>,
}

fn group_summary(group: &GroupKey, children: &[TrafficRow]) -> TrafficRow {
    let mut first_seen = SystemTime::now();
    let mut last_seen = SystemTime::UNIX_EPOCH;
    let mut download_total = 0;
    let mut upload_total = 0;
    let mut download_rate = 0.0;
    let mut upload_rate = 0.0;
    let mut watchlist_label = children[0].watchlist_label;
    let mut watchlist_label_in = children[0].watchlist_label_in;
    let mut watchlist_label_out = children[0].watchlist_label_out;

    for child in children {
        download_total += child.download_total;
        upload_total += child.upload_total;
        download_rate += child.download_rate;
        upload_rate += child.upload_rate;
        first_seen = first_seen.min(child.last_seen);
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
        last_seen: if last_seen == SystemTime::UNIX_EPOCH {
            first_seen
        } else {
            last_seen
        },
        watchlist_label,
        watchlist_label_in,
        watchlist_label_out,
        anomaly_summary: group_anomaly_summary(children),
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
    fn migrated_counter_reuses_source_watchlist_label_when_destination_has_none() {
        let from = Endpoint {
            kind: EndpointKind::Ip,
            name: "93.184.216.34:443".to_string(),
            source: AttributionSource::RawIp,
            protocol: IpProtocol::Tcp,
        };
        let to = Endpoint {
            kind: EndpointKind::Domain,
            name: "example.com".to_string(),
            source: AttributionSource::TlsSni,
            protocol: IpProtocol::Tcp,
        };
        let engine = WatchlistEngine::from_rules([watchlist_rule(
            9,
            RuleTarget::ExactIp("93.184.216.34".parse().unwrap()),
            Label::Watched,
        )]);
        let mut tracker = Tracker::with_watchlist(true, Arc::new(engine));

        tracker.restore(vec![TrafficSnapshot {
            endpoint: from.clone(),
            download_delta: 100,
            upload_delta: 20,
            first_seen: UNIX_EPOCH + Duration::from_secs(60),
            last_seen: UNIX_EPOCH + Duration::from_secs(120),
        }]);
        tracker.migrate_endpoint(&from, &to);

        let rows = tracker.rows(Instant::now());
        let child = rows.iter().find(|row| !row.is_group).unwrap();
        assert_eq!(child.endpoint, to);
        assert_eq!(child.watchlist_label.unwrap().label, Label::Watched);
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
        assert!(snapshot.watchlist_rules.is_empty());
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
                anomaly_summary: None,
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
                anomaly_summary: None,
            },
        ];

        let rows = rows_from_endpoint_snapshots(
            &endpoints,
            false,
            WatchlistFilter::Default,
            FlowFilter::All,
            AnomalyFilter::All,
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
                anomaly_summary: None,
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
                anomaly_summary: None,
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
                anomaly_summary: None,
            },
        ];

        let watched = rows_from_endpoint_snapshots(
            &endpoints,
            false,
            WatchlistFilter::Watched,
            FlowFilter::All,
            AnomalyFilter::All,
            SortMode::Name,
        );
        let unlabeled = rows_from_endpoint_snapshots(
            &endpoints,
            false,
            WatchlistFilter::Unlabeled,
            FlowFilter::All,
            AnomalyFilter::All,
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
            anomaly_summary: None,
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
            AnomalyFilter::All,
            SortMode::Name,
        );
        let outbound = rows_from_endpoint_snapshots(
            &endpoints,
            false,
            WatchlistFilter::All,
            FlowFilter::Out,
            AnomalyFilter::All,
            SortMode::Name,
        );
        let bidirectional = rows_from_endpoint_snapshots(
            &endpoints,
            false,
            WatchlistFilter::All,
            FlowFilter::InOut,
            AnomalyFilter::All,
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
    fn migrates_existing_connection_counter_when_domain_becomes_known() {
        let mut tracker = Tracker::new(true);
        let first = packet(
            TrafficDirection::Upload,
            [192, 168, 1, 10],
            49152,
            [93, 184, 216, 34],
            80,
            b"",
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

        assert!(rows.iter().any(|row| row.display_name == "example.com"));
        assert!(!rows.iter().any(|row| row.endpoint.kind == EndpointKind::Ip));
        assert_eq!(rows[0].upload_total, second.payload.len() as u64);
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
    fn merges_duplicate_child_rows_with_same_display_name_and_source() {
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

        assert_eq!(child_rows.len(), 1);
        assert_eq!(child_rows[0].download_total, 400);
        assert_eq!(child_rows[0].upload_total, 30);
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

    #[test]
    fn rows_attach_per_endpoint_anomaly_summary_and_group_aggregate() {
        use crate::anomaly::{
            AnomalyAlert, AnomalyKey, AnomalyReason, AnomalySeverity, SCORE_HIGH_THRESHOLD,
            SCORE_WARNING_THRESHOLD,
        };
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

        let alert_high = AnomalyAlert {
            key: AnomalyKey::new(endpoint.clone(), TrafficDirection::Download),
            window_start: 300,
            reason: AnomalyReason::VolumeSpike,
            severity: AnomalySeverity::High,
            score: SCORE_HIGH_THRESHOLD,
            current_bytes: 10_000_000,
            baseline_bytes: Some(100_000),
            baseline_samples: Some(20),
            ratio: Some(100.0),
            mad_score: Some(50.0),
            observed_at: 600,
        };
        let alert_warn = AnomalyAlert {
            key: AnomalyKey::new(endpoint.clone(), TrafficDirection::Upload),
            window_start: 300,
            reason: AnomalyReason::FirstSeen,
            severity: AnomalySeverity::Warning,
            score: SCORE_WARNING_THRESHOLD,
            current_bytes: 5_000,
            baseline_bytes: None,
            baseline_samples: None,
            ratio: None,
            mad_score: None,
            observed_at: 500,
        };
        tracker.set_anomaly_alerts(vec![alert_high.clone(), alert_warn.clone()]);

        let rows = tracker.rows(Instant::now());
        let child = rows
            .iter()
            .find(|row| !row.is_group && row.endpoint == endpoint)
            .expect("child row present");
        let child_summary = child
            .anomaly_summary
            .as_ref()
            .expect("child summary attached");
        assert_eq!(child_summary.max_severity, Some(AnomalySeverity::High));
        assert_eq!(child_summary.alerts.len(), 2);
        assert_eq!(child_summary.latest_observed_at, Some(600));
        assert_eq!(child_summary.child_alert_count, 0);

        let group = rows
            .iter()
            .find(|row| row.is_group && row.display_name == "example.com")
            .expect("group row present");
        let group_summary = group
            .anomaly_summary
            .as_ref()
            .expect("group summary aggregated");
        assert_eq!(group_summary.max_severity, Some(AnomalySeverity::High));
        assert_eq!(group_summary.child_alert_count, 2);
        assert_eq!(group_summary.latest_observed_at, Some(600));
        assert!(group_summary.alerts.is_empty());
    }

    #[test]
    fn anomaly_filter_cycles_through_all_active_high() {
        assert_eq!(AnomalyFilter::All.next(), AnomalyFilter::Active);
        assert_eq!(AnomalyFilter::Active.next(), AnomalyFilter::High);
        assert_eq!(AnomalyFilter::High.next(), AnomalyFilter::All);
    }

    #[test]
    fn rows_anomaly_filter_active_keeps_only_alerted_rows() {
        use crate::anomaly::{AnomalyAlert, AnomalyKey, AnomalyReason, AnomalySeverity};
        let alerted = Endpoint {
            kind: EndpointKind::Domain,
            name: "alert.example.com".to_string(),
            source: AttributionSource::TlsSni,
            protocol: IpProtocol::Tcp,
        };
        let quiet = Endpoint {
            kind: EndpointKind::Domain,
            name: "quiet.example.com".to_string(),
            source: AttributionSource::TlsSni,
            protocol: IpProtocol::Tcp,
        };
        let mut tracker = Tracker::new(false);
        tracker.restore(vec![
            TrafficSnapshot {
                endpoint: alerted.clone(),
                download_delta: 100,
                upload_delta: 20,
                first_seen: UNIX_EPOCH + Duration::from_secs(60),
                last_seen: UNIX_EPOCH + Duration::from_secs(120),
            },
            TrafficSnapshot {
                endpoint: quiet.clone(),
                download_delta: 100,
                upload_delta: 20,
                first_seen: UNIX_EPOCH + Duration::from_secs(60),
                last_seen: UNIX_EPOCH + Duration::from_secs(120),
            },
        ]);
        tracker.set_anomaly_alerts(vec![AnomalyAlert {
            key: AnomalyKey::new(alerted.clone(), TrafficDirection::Download),
            window_start: 300,
            reason: AnomalyReason::VolumeSpike,
            severity: AnomalySeverity::Warning,
            score: 60,
            current_bytes: 1_000_000,
            baseline_bytes: Some(100_000),
            baseline_samples: Some(20),
            ratio: Some(10.0),
            mad_score: Some(5.0),
            observed_at: 500,
        }]);

        tracker.cycle_anomaly_filter();
        assert_eq!(tracker.anomaly_filter(), AnomalyFilter::Active);

        let rows = tracker.rows(Instant::now());
        assert!(rows.iter().any(|row| row.endpoint == alerted));
        assert!(!rows.iter().any(|row| row.endpoint == quiet));
    }

    #[test]
    fn rows_anomaly_filter_high_keeps_only_high_severity_rows() {
        use crate::anomaly::{AnomalyAlert, AnomalyKey, AnomalyReason, AnomalySeverity};
        let high_endpoint = Endpoint {
            kind: EndpointKind::Domain,
            name: "high.example.com".to_string(),
            source: AttributionSource::TlsSni,
            protocol: IpProtocol::Tcp,
        };
        let warn_endpoint = Endpoint {
            kind: EndpointKind::Domain,
            name: "warn.example.com".to_string(),
            source: AttributionSource::TlsSni,
            protocol: IpProtocol::Tcp,
        };
        let mut tracker = Tracker::new(false);
        tracker.restore(vec![
            TrafficSnapshot {
                endpoint: high_endpoint.clone(),
                download_delta: 100,
                upload_delta: 20,
                first_seen: UNIX_EPOCH + Duration::from_secs(60),
                last_seen: UNIX_EPOCH + Duration::from_secs(120),
            },
            TrafficSnapshot {
                endpoint: warn_endpoint.clone(),
                download_delta: 100,
                upload_delta: 20,
                first_seen: UNIX_EPOCH + Duration::from_secs(60),
                last_seen: UNIX_EPOCH + Duration::from_secs(120),
            },
        ]);
        tracker.set_anomaly_alerts(vec![
            AnomalyAlert {
                key: AnomalyKey::new(high_endpoint.clone(), TrafficDirection::Download),
                window_start: 300,
                reason: AnomalyReason::VolumeSpike,
                severity: AnomalySeverity::High,
                score: 90,
                current_bytes: 5_000_000,
                baseline_bytes: Some(100_000),
                baseline_samples: Some(20),
                ratio: Some(50.0),
                mad_score: Some(40.0),
                observed_at: 500,
            },
            AnomalyAlert {
                key: AnomalyKey::new(warn_endpoint.clone(), TrafficDirection::Download),
                window_start: 300,
                reason: AnomalyReason::VolumeSpike,
                severity: AnomalySeverity::Warning,
                score: 50,
                current_bytes: 500_000,
                baseline_bytes: Some(100_000),
                baseline_samples: Some(20),
                ratio: Some(5.0),
                mad_score: Some(3.0),
                observed_at: 500,
            },
        ]);

        tracker.cycle_anomaly_filter();
        tracker.cycle_anomaly_filter();
        assert_eq!(tracker.anomaly_filter(), AnomalyFilter::High);

        let rows = tracker.rows(Instant::now());
        assert!(rows.iter().any(|row| row.endpoint == high_endpoint));
        assert!(!rows.iter().any(|row| row.endpoint == warn_endpoint));
    }

    #[test]
    fn rows_have_no_anomaly_summary_when_unaffected() {
        let endpoint = Endpoint {
            kind: EndpointKind::Domain,
            name: "api.example.com".to_string(),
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
        assert!(rows.iter().all(|row| row.anomaly_summary.is_none()));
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
}
