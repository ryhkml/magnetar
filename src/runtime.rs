use magnetar::capture::{CaptureManager, CaptureMode, permission_help};
use magnetar::storage::Storage;
use magnetar::tracker::{LiveSnapshot, Tracker};
use magnetar::watchlist::WatchlistEngine;
use std::io;
use std::os::fd::RawFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

pub(crate) const MAX_PACKETS_PER_TICK: usize = 2048;
pub(crate) const DB_FLUSH_INTERVAL: Duration = Duration::from_secs(1);
#[allow(
    clippy::duration_suboptimal_units,
    reason = "Duration::from_hours needs Rust 1.91 and the crate declares no minimum rust-version"
)]
pub(crate) const REPORT_AND_PRUNE_INTERVAL: Duration = Duration::from_secs(60 * 60);
pub(crate) const INTERFACE_REFRESH_INTERVAL: Duration = Duration::from_secs(2);

pub(crate) struct CaptureRuntime {
    pub capture: CaptureManager,
    pub storage: Storage,
    pub tracker: Tracker,
    last_interface_refresh: Instant,
    last_flush: Instant,
    last_prune: Instant,
    active_month: String,
    maintenance_pending: bool,
}

impl CaptureRuntime {
    pub(crate) fn new(
        interface: Option<String>,
        db_path: Option<PathBuf>,
        show_hidden: bool,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let capture_mode = interface.map_or(CaptureMode::Auto, CaptureMode::Fixed);
        let mut capture = CaptureManager::new(capture_mode);
        refresh_capture(&mut capture)?;
        let storage = Storage::open(db_path)?;
        storage.run_maintenance()?;
        let active_month = storage.current_month()?;
        let watchlist = Arc::new(WatchlistEngine::from_rules(storage.list_watchlist_rules()?));
        let mut tracker = Tracker::with_watchlist(show_hidden, watchlist);
        tracker.restore(storage.load_current_month()?);

        Ok(Self {
            capture,
            storage,
            tracker,
            last_interface_refresh: Instant::now(),
            last_flush: Instant::now(),
            last_prune: Instant::now(),
            active_month,
            maintenance_pending: false,
        })
    }

    pub(crate) fn run_periodics(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        if self.last_interface_refresh.elapsed() >= INTERFACE_REFRESH_INTERVAL {
            refresh_capture(&mut self.capture)?;
            self.last_interface_refresh = Instant::now();
        }

        if self.last_flush.elapsed() >= DB_FLUSH_INTERVAL {
            match self.flush() {
                Ok(()) => {
                    self.roll_over_month_if_needed()?;
                    if self.maintenance_pending
                        || self.last_prune.elapsed() >= REPORT_AND_PRUNE_INTERVAL
                    {
                        self.run_maintenance()?;
                    }
                }
                // Lock contention (e.g. a concurrent `watchlist --db`) is transient: the
                // flush rolls back without touching flushed markers, so unflushed deltas
                // survive and the next tick retries. Don't take the daemon down for it.
                Err(err) if is_transient_sqlite_error(&err) => {
                    eprintln!("warn: traffic flush deferred (database busy): {err}");
                }
                Err(err) => {
                    eprintln!("warn: failed to flush traffic buckets: {err}");
                    return Err(err.into());
                }
            }
            self.last_flush = Instant::now();
        }

        self.capture.log_dropped_packets(Instant::now());

        Ok(())
    }

    fn roll_over_month_if_needed(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        let month = self.storage.current_month()?;
        if month == self.active_month {
            return Ok(());
        }
        let snapshots = match self.storage.load_current_month() {
            Ok(snapshots) => snapshots,
            Err(err) if is_transient_sqlite_error(&err) => {
                eprintln!("warn: month rollover deferred (database busy): {err}");
                return Ok(());
            }
            Err(err) => return Err(err.into()),
        };
        self.tracker.reset_for_month(snapshots);
        self.active_month = month;
        self.maintenance_pending = true;
        Ok(())
    }

    fn run_maintenance(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        match self.storage.run_maintenance() {
            Ok(()) => {
                self.last_prune = Instant::now();
                self.maintenance_pending = false;
                Ok(())
            }
            Err(err) if is_transient_sqlite_error(&err) => {
                eprintln!("warn: storage maintenance deferred (database busy): {err}");
                self.maintenance_pending = true;
                Ok(())
            }
            Err(err) => {
                eprintln!("warn: failed to run storage maintenance: {err}");
                Err(err.into())
            }
        }
    }

    pub(crate) fn drain_packets(&mut self) -> io::Result<bool> {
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

    pub(crate) fn next_poll_timeout_ms(&self) -> i32 {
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
        i32::try_from(next).unwrap_or(i32::MAX)
    }

    pub(crate) fn capture_fd(&self) -> Option<RawFd> {
        self.capture.raw_fd()
    }

    pub(crate) fn live_snapshot(&mut self) -> LiveSnapshot {
        self.tracker
            .live_snapshot(Instant::now(), self.capture.status())
    }

    pub(crate) fn flush(&mut self) -> rusqlite::Result<()> {
        self.tracker.flush(&mut self.storage)
    }
}

fn is_transient_sqlite_error(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(e, _)
            if matches!(
                e.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            )
    )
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
