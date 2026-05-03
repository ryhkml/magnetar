use magnetar::app::{App, SortMode};
use magnetar::capture::{CaptureManager, CaptureMode, permission_help};
use magnetar::cli::Cli;
use magnetar::ipc::{IpcServer, default_socket_path, fetch_snapshot, snapshot_to_view};
use magnetar::storage::Storage;
use magnetar::ui::{TrafficView, Ui, UiAction};
use std::io::{self, IsTerminal};
use std::os::fd::RawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

const MAX_PACKETS_PER_TICK: usize = 2048;
const INPUT_POLL_INTERVAL: Duration = Duration::from_millis(1);
const DB_FLUSH_INTERVAL: Duration = Duration::from_secs(1);
const REPORT_AND_PRUNE_INTERVAL: Duration = Duration::from_secs(60 * 60);
const INTERFACE_REFRESH_INTERVAL: Duration = Duration::from_secs(2);
const TUI_REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const LOOP_IDLE_SLEEP: Duration = Duration::from_millis(5);

fn main() {
    if let Err(err) = run() {
        eprintln!("{err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = match Cli::parse() {
        Ok(cli) => cli,
        Err(message) => {
            eprintln!("{message}");
            return Ok(());
        }
    };

    if is_interactive_terminal() {
        let socket_path = default_socket_path();
        match fetch_snapshot(&socket_path) {
            Ok(_) => run_viewer(socket_path),
            Err(err) if daemon_unavailable(&err) => {
                eprintln!("info: daemon unavailable; running capture in user TUI mode");
                run_user_tui(cli)
            }
            Err(err) => Err(err.into()),
        }
    } else {
        eprintln!("info: starting magnetar daemon mode");
        run_daemon(cli)
    }
}

fn run_daemon(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let socket_path = default_socket_path();
    eprintln!("info: binding daemon socket at {}", socket_path.display());
    let server = IpcServer::bind(&socket_path)?;
    let mut runtime = CaptureRuntime::new(cli.interface, cli.db_path, false)?;
    let listener_fd = server.raw_fd();

    loop {
        runtime.run_periodics()?;

        let mut pfds = [
            libc::pollfd {
                fd: listener_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: -1,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let nfds: libc::nfds_t = if let Some(fd) = runtime.capture_fd() {
            pfds[1].fd = fd;
            2
        } else {
            1
        };

        let timeout_ms = runtime.next_poll_timeout_ms();
        let ret = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, timeout_ms) };
        if ret < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err.into());
        }

        if pfds[0].revents & libc::POLLIN != 0 {
            server.serve_pending(|| runtime.live_snapshot())?;
        }
        if nfds == 2
            && pfds[1].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP) != 0
        {
            runtime.drain_packets()?;
        }
    }
}

fn run_user_tui(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let mut runtime = CaptureRuntime::new(cli.interface, cli.db_path, false)?;
    let mut ui = Ui::enter()?;
    let mut last_draw = Instant::now();

    loop {
        if let Some(action) = ui.poll_action(INPUT_POLL_INTERVAL)? {
            if let Some(should_quit) = handle_common_ui_action(&mut ui, action) {
                if should_quit {
                    break;
                }
                ui.draw(&mut runtime.app, &runtime.capture.status())?;
                last_draw = Instant::now();
            } else {
                let changed = match action {
                    UiAction::Sort(sort_mode) => {
                        if runtime.app.sort_mode() == sort_mode {
                            false
                        } else {
                            runtime.app.set_sort_mode(sort_mode);
                            true
                        }
                    }
                    UiAction::ToggleHidden => {
                        runtime.app.toggle_hidden();
                        true
                    }
                    _ => unreachable!("common UI actions are handled before app actions"),
                };
                if changed {
                    ui.reset_scroll();
                    ui.draw(&mut runtime.app, &runtime.capture.status())?;
                    last_draw = Instant::now();
                }
            }
        }

        let received_packets = runtime.tick()?;

        if last_draw.elapsed() >= TUI_REFRESH_INTERVAL {
            ui.draw(&mut runtime.app, &runtime.capture.status())?;
            last_draw = Instant::now();
        }

        if !received_packets {
            std::thread::sleep(LOOP_IDLE_SLEEP);
        }
    }

    runtime.flush()?;
    Ok(())
}

fn run_viewer(socket_path: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    let mut state = ViewerState::new();
    let mut ui = Ui::enter()?;
    let mut view = state.fetch_view(&socket_path);
    ui.draw_view(&view)?;
    let mut last_draw = Instant::now();

    loop {
        if let Some(action) = ui.poll_action(INPUT_POLL_INTERVAL)? {
            if let Some(should_quit) = handle_common_ui_action(&mut ui, action) {
                if should_quit {
                    break;
                }
                ui.draw_view(&view)?;
                last_draw = Instant::now();
            } else {
                let changed = match action {
                    UiAction::Sort(sort_mode) => {
                        if state.sort_mode == sort_mode {
                            false
                        } else {
                            state.sort_mode = sort_mode;
                            true
                        }
                    }
                    UiAction::ToggleHidden => {
                        state.show_hidden = !state.show_hidden;
                        true
                    }
                    _ => unreachable!("common UI actions are handled before viewer actions"),
                };
                if changed {
                    ui.reset_scroll();
                    view = state.fetch_view(&socket_path);
                    ui.draw_view(&view)?;
                    last_draw = Instant::now();
                }
            }
        }

        if last_draw.elapsed() >= TUI_REFRESH_INTERVAL {
            view = state.fetch_view(&socket_path);
            ui.draw_view(&view)?;
            last_draw = Instant::now();
        }
    }

    Ok(())
}

struct CaptureRuntime {
    capture: CaptureManager,
    storage: Storage,
    app: App,
    last_interface_refresh: Instant,
    last_flush: Instant,
    last_prune: Instant,
}

impl CaptureRuntime {
    fn new(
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
        let mut app = App::new(show_hidden);
        app.restore(storage.load_current_month()?);

        Ok(Self {
            capture,
            storage,
            app,
            last_interface_refresh: Instant::now(),
            last_flush: Instant::now(),
            last_prune: Instant::now(),
        })
    }

    fn tick(&mut self) -> Result<bool, Box<dyn std::error::Error>> {
        self.run_periodics()?;
        Ok(self.drain_packets()?)
    }

    fn run_periodics(&mut self) -> Result<(), Box<dyn std::error::Error>> {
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

    fn drain_packets(&mut self) -> io::Result<bool> {
        let now = Instant::now();
        let wall_time = SystemTime::now();
        let mut received_packets = false;
        for _ in 0..MAX_PACKETS_PER_TICK {
            let Some(captured) = self.capture.next_packet()? else {
                break;
            };
            received_packets = true;
            if let Some(packet) = captured.parse() {
                self.app.record_packet_at(&packet, now, wall_time);
            }
        }
        Ok(received_packets)
    }

    fn next_poll_timeout_ms(&self) -> i32 {
        let now = Instant::now();
        let remaining = |last: Instant, interval: Duration| {
            interval
                .saturating_sub(now.saturating_duration_since(last))
                .as_millis()
        };
        let next = remaining(self.last_flush, DB_FLUSH_INTERVAL)
            .min(remaining(self.last_interface_refresh, INTERFACE_REFRESH_INTERVAL));
        next.min(i32::MAX as u128) as i32
    }

    fn capture_fd(&self) -> Option<RawFd> {
        self.capture.raw_fd()
    }

    fn live_snapshot(&mut self) -> magnetar::app::LiveSnapshot {
        self.app
            .live_snapshot(Instant::now(), self.capture.status())
    }

    fn flush(&mut self) -> rusqlite::Result<()> {
        self.app.flush(&mut self.storage)
    }
}

struct ViewerState {
    show_hidden: bool,
    sort_mode: SortMode,
}

impl ViewerState {
    fn new() -> Self {
        Self {
            show_hidden: false,
            sort_mode: SortMode::DownloadRate,
        }
    }

    fn fetch_view(&self, socket_path: &Path) -> TrafficView {
        match fetch_snapshot(socket_path) {
            Ok(snapshot) => snapshot_to_view(&snapshot, self.show_hidden, self.sort_mode),
            Err(_) => magnetar::ipc::unavailable_view(),
        }
    }
}

fn is_interactive_terminal() -> bool {
    io::stdin().is_terminal() && io::stdout().is_terminal()
}

fn handle_common_ui_action(ui: &mut Ui, action: UiAction) -> Option<bool> {
    match action {
        UiAction::Quit => Some(true),
        UiAction::ToggleHelp => {
            ui.toggle_help();
            Some(false)
        }
        UiAction::ToggleInfo => {
            ui.toggle_info();
            Some(false)
        }
        UiAction::ToggleMetadata => {
            ui.toggle_metadata();
            Some(false)
        }
        UiAction::MoveUp => {
            ui.move_up();
            Some(false)
        }
        UiAction::MoveDown => {
            ui.move_down();
            Some(false)
        }
        UiAction::Sort(_) | UiAction::ToggleHidden => None,
    }
}

fn refresh_capture(capture: &mut CaptureManager) -> Result<(), Box<dyn std::error::Error>> {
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
            Err(permission_help("/usr/local/bin/magnetar").into())
        }
        Err(err) => Err(err.into()),
    }
}

fn daemon_unavailable(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
    )
}
