use crate::runtime::CaptureRuntime;
use crate::watchlist_ctl::{
    add_watchlist_label_for_row, add_watchlist_label_via_ipc, handle_watchlist_ipc_request,
    remove_watchlist_rule_for_row, remove_watchlist_rule_via_ipc,
};
use magnetar::cli::Cli;
use magnetar::ipc::{
    IpcRequest, IpcServer, IpcServerResponse, default_socket_path, fetch_snapshot,
    snapshot_to_view, unavailable_view,
};
use magnetar::tracker::{FlowFilter, SortMode, WatchlistFilter};
use magnetar::ui::{TrafficView, Ui, UiAction};
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const TUI_REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const SELECTION_LOST: &str = "Selected row is no longer listed; press again";

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn on_shutdown_signal(_signal: libc::c_int) {
    SHUTDOWN.store(true, Ordering::Relaxed);
}

/// Ask for SIGTERM/SIGINT to set a flag instead of killing the process outright, so the
/// daemon can flush the counters accumulated since the last 1 s tick before it exits.
fn install_shutdown_handler() {
    for signal in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: the handler only stores into a static AtomicBool, which is async-signal-safe.
        unsafe {
            libc::signal(
                signal,
                on_shutdown_signal as *const () as libc::sighandler_t,
            )
        };
    }
}

fn stdin_fd() -> RawFd {
    io::stdin().as_raw_fd()
}

fn redraw_timeout_ms(last_draw: Instant) -> i32 {
    i32::try_from(
        TUI_REFRESH_INTERVAL
            .saturating_sub(last_draw.elapsed())
            .as_millis(),
    )
    .unwrap_or(i32::MAX)
}

fn poll_fds(pfds: &mut [libc::pollfd], timeout_ms: i32) -> io::Result<bool> {
    let ret = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms) };
    if ret < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(err);
    }
    Ok(true)
}

pub(crate) fn run_daemon(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let socket_path = default_socket_path();
    eprintln!("info: binding daemon socket at {}", socket_path.display());
    let server = IpcServer::bind(&socket_path)?;
    let mut runtime = CaptureRuntime::new(cli.interface, cli.db_path, false)?;
    let listener_fd = server.raw_fd();
    install_shutdown_handler();

    while !SHUTDOWN.load(Ordering::Relaxed) {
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
        let nfds: usize = if let Some(fd) = runtime.capture_fd() {
            pfds[1].fd = fd;
            2
        } else {
            1
        };

        let timeout_ms = runtime.next_poll_timeout_ms();
        if !poll_fds(&mut pfds[..nfds], timeout_ms)? {
            continue;
        }

        if pfds[0].revents & libc::POLLIN != 0 {
            let mut snapshot = None;
            server.serve_pending(|request| match request {
                IpcRequest::Snapshot => {
                    let snapshot = snapshot
                        .get_or_insert_with(|| runtime.live_snapshot())
                        .clone();
                    IpcServerResponse::Snapshot(snapshot)
                }
                request => {
                    let response = handle_watchlist_ipc_request(&mut runtime, request);
                    snapshot = None;
                    IpcServerResponse::Edit(response)
                }
            })?;
        }
        if nfds == 2 && pfds[1].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP) != 0 {
            runtime.drain_packets()?;
        }
    }

    eprintln!("info: shutting down; flushing traffic buckets");
    runtime.flush()?;
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "single event loop whose actions share the loop's local state"
)]
pub(crate) fn run_user_tui(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let mut runtime = CaptureRuntime::new(cli.interface, cli.db_path, false)?;
    let mut ui = Ui::enter()?;
    let mut last_draw = Instant::now();
    let stdin = stdin_fd();

    loop {
        runtime.run_periodics()?;

        let mut pfds = [
            libc::pollfd {
                fd: stdin,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: -1,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let nfds = if let Some(fd) = runtime.capture_fd() {
            pfds[1].fd = fd;
            2
        } else {
            1
        };
        let timeout_ms = runtime
            .next_poll_timeout_ms()
            .min(redraw_timeout_ms(last_draw));
        if !poll_fds(&mut pfds[..nfds], timeout_ms)? {
            continue;
        }

        let mut quit = false;
        while pfds[0].revents & libc::POLLIN != 0
            && let Some(action) = ui.poll_action(Duration::ZERO)?
        {
            if let Some(should_quit) = handle_common_ui_action(&mut ui, action) {
                if should_quit {
                    quit = true;
                    break;
                }
                ui.draw(&mut runtime.tracker, &runtime.capture.status())?;
                last_draw = Instant::now();
            } else {
                let mut reset_scroll = false;
                let changed = match action {
                    UiAction::Sort(sort_mode) => {
                        if runtime.tracker.sort_mode() == sort_mode {
                            false
                        } else {
                            runtime.tracker.set_sort_mode(sort_mode);
                            reset_scroll = true;
                            true
                        }
                    }
                    UiAction::ToggleHidden => {
                        runtime.tracker.toggle_hidden();
                        reset_scroll = true;
                        true
                    }
                    UiAction::ToggleWatchlistFilter => {
                        runtime.tracker.cycle_watchlist_filter();
                        reset_scroll = true;
                        true
                    }
                    UiAction::ToggleFlowFilter => {
                        runtime.tracker.cycle_flow_filter();
                        reset_scroll = true;
                        true
                    }
                    UiAction::SetSearchQuery => {
                        runtime
                            .tracker
                            .set_endpoint_query(ui.search_query().to_string());
                        reset_scroll = true;
                        true
                    }
                    UiAction::SetWatchlistLabel(label) => {
                        let rows = runtime.tracker.rows(Instant::now());
                        let direction = runtime.tracker.flow_filter().rule_direction();
                        let message = match ui.selected_row(&rows) {
                            Some(row) => {
                                add_watchlist_label_for_row(&mut runtime, row, label, direction)
                                    .unwrap_or_else(|err| err)
                            }
                            None => SELECTION_LOST.to_string(),
                        };
                        ui.set_status_message(message);
                        true
                    }
                    UiAction::RemoveWatchlistRule => {
                        let rows = runtime.tracker.rows(Instant::now());
                        let message = match ui.selected_row(&rows) {
                            Some(row) => remove_watchlist_rule_for_row(&mut runtime, row)
                                .unwrap_or_else(|err| err),
                            None => SELECTION_LOST.to_string(),
                        };
                        ui.set_status_message(message);
                        true
                    }
                    _ => unreachable!("common UI actions are handled before tracker actions"),
                };
                if changed {
                    if reset_scroll {
                        ui.reset_scroll();
                    }
                    ui.draw(&mut runtime.tracker, &runtime.capture.status())?;
                    last_draw = Instant::now();
                }
            }
        }

        if quit {
            break;
        }

        if nfds == 2 && pfds[1].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP) != 0 {
            runtime.drain_packets()?;
        }

        if last_draw.elapsed() >= TUI_REFRESH_INTERVAL {
            ui.draw(&mut runtime.tracker, &runtime.capture.status())?;
            last_draw = Instant::now();
        }
    }

    runtime.flush()?;
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "single event loop whose actions share the loop's local state"
)]
pub(crate) fn run_viewer(socket_path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let mut state = ViewerState::new();
    let mut ui = Ui::enter()?;
    let mut view = state.fetch_view(socket_path);
    ui.draw_view(&view)?;
    let mut last_draw = Instant::now();
    let stdin = stdin_fd();

    loop {
        let mut pfds = [libc::pollfd {
            fd: stdin,
            events: libc::POLLIN,
            revents: 0,
        }];
        if !poll_fds(&mut pfds, redraw_timeout_ms(last_draw))? {
            continue;
        }

        let mut quit = false;
        while pfds[0].revents & libc::POLLIN != 0
            && let Some(action) = ui.poll_action(Duration::ZERO)?
        {
            if let Some(should_quit) = handle_common_ui_action(&mut ui, action) {
                if should_quit {
                    quit = true;
                    break;
                }
                ui.draw_view(&view)?;
                last_draw = Instant::now();
            } else {
                let mut reset_scroll = false;
                let changed = match action {
                    UiAction::Sort(sort_mode) => {
                        if state.sort_mode == sort_mode {
                            false
                        } else {
                            state.sort_mode = sort_mode;
                            reset_scroll = true;
                            true
                        }
                    }
                    UiAction::ToggleHidden => {
                        state.show_hidden = !state.show_hidden;
                        reset_scroll = true;
                        true
                    }
                    UiAction::ToggleWatchlistFilter => {
                        state.watchlist_filter = state.watchlist_filter.next();
                        reset_scroll = true;
                        true
                    }
                    UiAction::ToggleFlowFilter => {
                        state.flow_filter = state.flow_filter.next();
                        reset_scroll = true;
                        true
                    }
                    UiAction::SetSearchQuery => {
                        state.endpoint_query = ui.search_query().to_string();
                        reset_scroll = true;
                        true
                    }
                    UiAction::SetWatchlistLabel(label) => {
                        let message = if state.watchlist_editing {
                            match ui.selected_row(&view.rows) {
                                Some(row) => add_watchlist_label_via_ipc(
                                    socket_path,
                                    row,
                                    label,
                                    state.flow_filter.rule_direction(),
                                )
                                .unwrap_or_else(|err| err),
                                None => SELECTION_LOST.to_string(),
                            }
                        } else {
                            "Daemon does not support watchlist editing".to_string()
                        };
                        ui.set_status_message(message);
                        view = state.fetch_view(socket_path);
                        true
                    }
                    UiAction::RemoveWatchlistRule => {
                        let message = if state.watchlist_editing {
                            match ui.selected_row(&view.rows) {
                                Some(row) => remove_watchlist_rule_via_ipc(socket_path, row)
                                    .unwrap_or_else(|err| err),
                                None => SELECTION_LOST.to_string(),
                            }
                        } else {
                            "Daemon does not support watchlist editing".to_string()
                        };
                        ui.set_status_message(message);
                        view = state.fetch_view(socket_path);
                        true
                    }
                    _ => unreachable!("common UI actions are handled before viewer actions"),
                };
                if changed {
                    if reset_scroll {
                        ui.reset_scroll();
                        view = state.fetch_view(socket_path);
                    }
                    ui.draw_view(&view)?;
                    last_draw = Instant::now();
                }
            }
        }

        if quit {
            break;
        }

        if last_draw.elapsed() >= TUI_REFRESH_INTERVAL {
            view = state.fetch_view(socket_path);
            ui.draw_view(&view)?;
            last_draw = Instant::now();
        }
    }

    Ok(())
}

struct ViewerState {
    show_hidden: bool,
    watchlist_filter: WatchlistFilter,
    flow_filter: FlowFilter,
    endpoint_query: String,
    sort_mode: SortMode,
    watchlist_editing: bool,
}

impl ViewerState {
    fn new() -> Self {
        Self {
            show_hidden: false,
            watchlist_filter: WatchlistFilter::Default,
            flow_filter: FlowFilter::All,
            endpoint_query: String::new(),
            sort_mode: SortMode::DownloadRate,
            watchlist_editing: false,
        }
    }

    fn fetch_view(&mut self, socket_path: &Path) -> TrafficView {
        if let Ok(snapshot) = fetch_snapshot(socket_path) {
            self.watchlist_editing = snapshot.watchlist_editing;
            snapshot_to_view(
                &snapshot,
                self.show_hidden,
                self.watchlist_filter,
                self.flow_filter,
                &self.endpoint_query,
                self.sort_mode,
            )
        } else {
            self.watchlist_editing = false;
            unavailable_view()
        }
    }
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
        UiAction::StartSearch => {
            ui.start_search();
            Some(false)
        }
        UiAction::EndSearch => {
            ui.end_search();
            Some(false)
        }
        UiAction::Sort(_)
        | UiAction::ToggleHidden
        | UiAction::ToggleWatchlistFilter
        | UiAction::ToggleFlowFilter
        | UiAction::SetSearchQuery
        | UiAction::SetWatchlistLabel(_)
        | UiAction::RemoveWatchlistRule => None,
    }
}
