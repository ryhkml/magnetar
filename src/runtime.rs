use magnetar::anomaly::{ANALYSIS_WINDOW_SECONDS, align_window_start, detect_anomalies};
use magnetar::capture::{CaptureManager, CaptureMode, permission_help};
use magnetar::storage::Storage;
use magnetar::tracker::{LiveSnapshot, Tracker};
use magnetar::watchlist::WatchlistEngine;
use std::io;
use std::os::fd::RawFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(crate) const MAX_PACKETS_PER_TICK: usize = 2048;
pub(crate) const DB_FLUSH_INTERVAL: Duration = Duration::from_secs(1);
pub(crate) const REPORT_AND_PRUNE_INTERVAL: Duration = Duration::from_secs(60 * 60);
pub(crate) const INTERFACE_REFRESH_INTERVAL: Duration = Duration::from_secs(2);
pub(crate) const ANOMALY_BASELINE_WINDOWS: usize = 288;

pub(crate) struct CaptureRuntime {
    pub capture: CaptureManager,
    pub storage: Storage,
    pub tracker: Tracker,
    last_interface_refresh: Instant,
    last_flush: Instant,
    last_prune: Instant,
    last_analyzed_window_start: i64,
}

impl CaptureRuntime {
    pub fn new(
        interface: Option<String>,
        db_path: Option<PathBuf>,
        show_hidden: bool,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let capture_mode = interface
            .map(CaptureMode::Fixed)
            .unwrap_or(CaptureMode::Auto);
        let mut capture = CaptureManager::new(capture_mode);
        refresh_capture(&mut capture)?;
        let storage = Storage::open(db_path)?;
        let watchlist = Arc::new(WatchlistEngine::from_rules(storage.list_watchlist_rules()?));
        let mut tracker = Tracker::with_watchlist(show_hidden, watchlist);
        tracker.restore(storage.load_current_month()?);
        tracker.set_anomaly_alerts(storage.load_current_month_alerts()?);

        Ok(Self {
            capture,
            storage,
            tracker,
            last_interface_refresh: Instant::now(),
            last_flush: Instant::now(),
            last_prune: Instant::now(),
            last_analyzed_window_start: align_window_start(epoch_seconds_now()),
        })
    }

    pub fn run_periodics(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        if self.last_interface_refresh.elapsed() >= INTERFACE_REFRESH_INTERVAL {
            refresh_capture(&mut self.capture)?;
            self.last_interface_refresh = Instant::now();
        }

        if self.last_flush.elapsed() >= DB_FLUSH_INTERVAL {
            if let Err(err) = self.flush() {
                eprintln!("warn: failed to flush traffic buckets: {err}");
                return Err(err.into());
            }
            self.last_flush = Instant::now();
            if let Err(err) = self.analyze_completed_windows() {
                eprintln!("warn: failed to analyze anomaly windows: {err}");
            }
        }

        if self.last_prune.elapsed() >= REPORT_AND_PRUNE_INTERVAL {
            if let Err(err) = self.storage.generate_monthly_reports() {
                eprintln!("warn: failed to generate monthly reports: {err}");
                return Err(err.into());
            }
            if let Err(err) = self.storage.prune() {
                eprintln!("warn: failed to prune storage: {err}");
                return Err(err.into());
            }
            self.last_prune = Instant::now();
        }

        Ok(())
    }

    pub fn drain_packets(&mut self) -> io::Result<bool> {
        let now = Instant::now();
        let wall_time = SystemTime::now();
        let mut received_packets = false;
        for _ in 0..MAX_PACKETS_PER_TICK {
            let Some(captured) = self.capture.next_packet()? else {
                break;
            };
            received_packets = true;
            if let Some(packet) = captured.parse() {
                self.tracker.record_packet_at(&packet, now, wall_time);
            }
        }
        Ok(received_packets)
    }

    pub fn next_poll_timeout_ms(&self) -> i32 {
        let now = Instant::now();
        let remaining = |last: Instant, interval: Duration| {
            interval
                .saturating_sub(now.saturating_duration_since(last))
                .as_millis()
        };
        let next = remaining(self.last_flush, DB_FLUSH_INTERVAL).min(remaining(
            self.last_interface_refresh,
            INTERFACE_REFRESH_INTERVAL,
        ));
        next.min(i32::MAX as u128) as i32
    }

    pub fn capture_fd(&self) -> Option<RawFd> {
        self.capture.raw_fd()
    }

    pub fn live_snapshot(&mut self) -> LiveSnapshot {
        self.tracker
            .live_snapshot(Instant::now(), self.capture.status())
    }

    pub fn flush(&mut self) -> rusqlite::Result<()> {
        self.tracker.flush(&mut self.storage)
    }

    pub fn analyze_completed_windows(&mut self) -> rusqlite::Result<usize> {
        let now = epoch_seconds_now();
        let current_window = align_window_start(now);
        if current_window <= self.last_analyzed_window_start {
            return Ok(0);
        }
        let watchlist = self.tracker.watchlist();
        let mut total = 0;
        let mut window_start = self.last_analyzed_window_start;
        while window_start < current_window {
            let observations = self.storage.observations_for_window(window_start)?;
            if !observations.is_empty() {
                let history = self
                    .storage
                    .collect_anomaly_history(&observations, ANOMALY_BASELINE_WINDOWS)?;
                let engine = Arc::clone(&watchlist);
                let alerts = detect_anomalies(
                    &observations,
                    &history,
                    |endpoint| engine.match_endpoint(endpoint).map(|matched| matched.label),
                    now,
                );
                if !alerts.is_empty() {
                    total += alerts.len();
                    self.storage.insert_anomaly_alerts(&alerts)?;
                }
            }
            window_start += ANALYSIS_WINDOW_SECONDS;
        }
        self.last_analyzed_window_start = current_window;
        if total > 0 {
            self.tracker
                .set_anomaly_alerts(self.storage.load_current_month_alerts()?);
        }
        Ok(total)
    }
}

fn epoch_seconds_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub(crate) fn refresh_capture(
    capture: &mut CaptureManager,
) -> Result<(), Box<dyn std::error::Error>> {
    let previous_status = capture.status();
    match capture.refresh() {
        Ok(()) => {
            let current_status = capture.status();
            if current_status != previous_status {
                eprintln!("info: capture status changed: {current_status:?}");
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            Err(permission_help("/usr/bin/magnetar").into())
        }
        Err(err) => Err(err.into()),
    }
}
