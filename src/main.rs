use magnetar::app::{App, FlowFilter, SortMode, TrafficRow, WatchlistFilter};
use magnetar::attribution::EndpointKind;
use magnetar::capture::{CaptureManager, CaptureMode, permission_help};
use magnetar::cli::{Cli, Command};
use magnetar::ipc::{
    IpcEditResponse, IpcRequest, IpcServer, IpcServerResponse, default_socket_path, fetch_snapshot,
    send_watchlist_remove, send_watchlist_set, snapshot_to_view,
};
use magnetar::storage::Storage;
use magnetar::ui::{TrafficView, Ui, UiAction};
use magnetar::watchlist::{
    Label, Rule, RuleDirection, RuleTarget, WatchlistEngine, parse_protocol, parse_target,
};
use std::io::{self, IsTerminal};
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::os::fd::RawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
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

    if let Some(command) = cli.command.clone() {
        return run_watchlist_command(command, cli.db_path.clone());
    }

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
            let mut snapshot = None;
            server.serve_pending(|request| match request {
                IpcRequest::Snapshot => {
                    let snapshot = snapshot
                        .get_or_insert_with(|| runtime.live_snapshot())
                        .clone();
                    IpcServerResponse::Snapshot(snapshot)
                }
                request => {
                    IpcServerResponse::Edit(handle_watchlist_ipc_request(&mut runtime, request))
                }
            })?;
        }
        if nfds == 2 && pfds[1].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP) != 0 {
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
                let mut reset_scroll = false;
                let changed = match action {
                    UiAction::Sort(sort_mode) => {
                        if runtime.app.sort_mode() == sort_mode {
                            false
                        } else {
                            runtime.app.set_sort_mode(sort_mode);
                            reset_scroll = true;
                            true
                        }
                    }
                    UiAction::ToggleHidden => {
                        runtime.app.toggle_hidden();
                        reset_scroll = true;
                        true
                    }
                    UiAction::ToggleWatchlistFilter => {
                        runtime.app.cycle_watchlist_filter();
                        reset_scroll = true;
                        true
                    }
                    UiAction::ToggleFlowFilter => {
                        runtime.app.cycle_flow_filter();
                        reset_scroll = true;
                        true
                    }
                    UiAction::SetWatchlistLabel(label) => {
                        let rows = runtime.app.rows(Instant::now());
                        let direction = runtime.app.flow_filter().rule_direction();
                        let message = add_watchlist_label_for_selected_row(
                            &mut runtime,
                            &rows,
                            ui.selected_index(),
                            label,
                            direction,
                        )
                        .unwrap_or_else(|err| err);
                        ui.set_status_message(message);
                        true
                    }
                    UiAction::RemoveWatchlistRule => {
                        let rows = runtime.app.rows(Instant::now());
                        let message = remove_watchlist_rule_for_selected_row(
                            &mut runtime,
                            &rows,
                            ui.selected_index(),
                        )
                        .unwrap_or_else(|err| err);
                        ui.set_status_message(message);
                        true
                    }
                    _ => unreachable!("common UI actions are handled before app actions"),
                };
                if changed {
                    if reset_scroll {
                        ui.reset_scroll();
                    }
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
                    UiAction::SetWatchlistLabel(label) => {
                        let message = if state.watchlist_editing {
                            add_watchlist_label_via_ipc(
                                &socket_path,
                                &view.rows,
                                ui.selected_index(),
                                label,
                                state.flow_filter.rule_direction(),
                            )
                            .unwrap_or_else(|err| err)
                        } else {
                            "Daemon does not support watchlist editing".to_string()
                        };
                        ui.set_status_message(message);
                        view = state.fetch_view(&socket_path);
                        true
                    }
                    UiAction::RemoveWatchlistRule => {
                        let message = if state.watchlist_editing {
                            remove_watchlist_rule_via_ipc(
                                &socket_path,
                                &view.rows,
                                ui.selected_index(),
                            )
                            .unwrap_or_else(|err| err)
                        } else {
                            "Daemon does not support watchlist editing".to_string()
                        };
                        ui.set_status_message(message);
                        view = state.fetch_view(&socket_path);
                        true
                    }
                    _ => unreachable!("common UI actions are handled before viewer actions"),
                };
                if changed {
                    if reset_scroll {
                        ui.reset_scroll();
                        view = state.fetch_view(&socket_path);
                    }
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
        let watchlist = Arc::new(WatchlistEngine::from_rules(storage.list_watchlist_rules()?));
        let mut app = App::with_watchlist(show_hidden, watchlist);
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
        let next = remaining(self.last_flush, DB_FLUSH_INTERVAL).min(remaining(
            self.last_interface_refresh,
            INTERFACE_REFRESH_INTERVAL,
        ));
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
    watchlist_filter: WatchlistFilter,
    flow_filter: FlowFilter,
    sort_mode: SortMode,
    watchlist_editing: bool,
}

impl ViewerState {
    fn new() -> Self {
        Self {
            show_hidden: false,
            watchlist_filter: WatchlistFilter::Default,
            flow_filter: FlowFilter::All,
            sort_mode: SortMode::DownloadRate,
            watchlist_editing: false,
        }
    }

    fn fetch_view(&mut self, socket_path: &Path) -> TrafficView {
        match fetch_snapshot(socket_path) {
            Ok(snapshot) => {
                self.watchlist_editing = snapshot.watchlist_editing;
                snapshot_to_view(
                    &snapshot,
                    self.show_hidden,
                    self.watchlist_filter,
                    self.flow_filter,
                    self.sort_mode,
                )
            }
            Err(_) => {
                self.watchlist_editing = false;
                magnetar::ipc::unavailable_view()
            }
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
        UiAction::Sort(_)
        | UiAction::ToggleHidden
        | UiAction::ToggleWatchlistFilter
        | UiAction::ToggleFlowFilter
        | UiAction::SetWatchlistLabel(_)
        | UiAction::RemoveWatchlistRule => None,
    }
}

fn add_watchlist_label_for_selected_row(
    runtime: &mut CaptureRuntime,
    rows: &[TrafficRow],
    selected_index: usize,
    label: Label,
    direction: Option<RuleDirection>,
) -> Result<String, String> {
    let row = selected_row(rows, selected_index)?;
    let target = watchlist_target_for_row(row)?;
    set_watchlist_rule(runtime, &target, label, None, direction)
}

fn remove_watchlist_rule_for_selected_row(
    runtime: &mut CaptureRuntime,
    rows: &[TrafficRow],
    selected_index: usize,
) -> Result<String, String> {
    let row = selected_row(rows, selected_index)?;
    let Some(matched) = row.watchlist_label else {
        return Err("Selected row has no watchlist rule".to_string());
    };
    remove_watchlist_rule(runtime, matched.rule_id)
}

fn add_watchlist_label_via_ipc(
    socket_path: &Path,
    rows: &[TrafficRow],
    selected_index: usize,
    label: Label,
    direction: Option<RuleDirection>,
) -> Result<String, String> {
    let row = selected_row(rows, selected_index)?;
    let target = watchlist_target_for_row(row)?;
    edit_response_message(send_watchlist_set(
        socket_path,
        &target,
        label,
        None,
        direction,
    ))
}

fn remove_watchlist_rule_via_ipc(
    socket_path: &Path,
    rows: &[TrafficRow],
    selected_index: usize,
) -> Result<String, String> {
    let row = selected_row(rows, selected_index)?;
    let Some(matched) = row.watchlist_label else {
        return Err("Selected row has no watchlist rule".to_string());
    };
    edit_response_message(send_watchlist_remove(socket_path, matched.rule_id))
}

fn handle_watchlist_ipc_request(
    runtime: &mut CaptureRuntime,
    request: IpcRequest,
) -> IpcEditResponse {
    match request {
        IpcRequest::WatchlistSet {
            target_kind,
            target_value,
            label,
            protocol,
            direction,
        } => {
            let target = match RuleTarget::from_storage(&target_kind, &target_value) {
                Ok(target) => target,
                Err(err) => return edit_error(format!("Invalid watchlist target: {err}")),
            };
            match set_watchlist_rule(runtime, &target, label, protocol, direction) {
                Ok(message) => edit_ok(message),
                Err(message) => edit_error(message),
            }
        }
        IpcRequest::WatchlistRemove { rule_id } => match remove_watchlist_rule(runtime, rule_id) {
            Ok(message) => edit_ok(message),
            Err(message) => edit_error(message),
        },
        IpcRequest::Snapshot => edit_error("Invalid watchlist edit request".to_string()),
    }
}

fn set_watchlist_rule(
    runtime: &mut CaptureRuntime,
    target: &RuleTarget,
    label: Label,
    protocol: Option<magnetar::packet::IpProtocol>,
    direction: Option<RuleDirection>,
) -> Result<String, String> {
    let id = runtime
        .storage
        .set_watchlist_rule(target, label, protocol, direction)
        .map_err(|err| format!("Failed to set watchlist rule: {err}"))?;
    reload_watchlist(runtime)?;
    let direction_suffix = direction
        .map(|direction| format!(" {}", direction.as_str()))
        .unwrap_or_default();
    Ok(format!(
        "Set {}{} rule #{} for {}",
        label.as_str(),
        direction_suffix,
        id.get(),
        target.value_str()
    ))
}

fn remove_watchlist_rule(
    runtime: &mut CaptureRuntime,
    rule_id: NonZeroU32,
) -> Result<String, String> {
    let removed = runtime
        .storage
        .remove_watchlist_rule(rule_id)
        .map_err(|err| format!("Failed to remove watchlist rule: {err}"))?;
    if !removed {
        return Err(format!("No rule with id {}", rule_id.get()));
    }
    reload_watchlist(runtime)?;
    Ok(format!("Removed rule #{}", rule_id.get()))
}

fn edit_response_message(response: io::Result<IpcEditResponse>) -> Result<String, String> {
    let response =
        response.map_err(|err| format!("Failed to edit watchlist through daemon: {err}"))?;
    if response.ok {
        Ok(response.message)
    } else {
        Err(response.message)
    }
}

fn edit_ok(message: String) -> IpcEditResponse {
    IpcEditResponse { ok: true, message }
}

fn edit_error(message: String) -> IpcEditResponse {
    IpcEditResponse { ok: false, message }
}

fn selected_row(rows: &[TrafficRow], selected_index: usize) -> Result<&TrafficRow, String> {
    rows.get(selected_index)
        .ok_or_else(|| "No row selected".to_string())
}

fn reload_watchlist(runtime: &mut CaptureRuntime) -> Result<(), String> {
    let engine = WatchlistEngine::from_rules(
        runtime
            .storage
            .list_watchlist_rules()
            .map_err(|err| format!("Failed to reload watchlist rules: {err}"))?,
    );
    runtime.app.replace_watchlist(Arc::new(engine));
    Ok(())
}

fn watchlist_target_for_row(row: &TrafficRow) -> Result<RuleTarget, String> {
    match row.endpoint.kind {
        EndpointKind::Domain if row.is_group => {
            RuleTarget::from_storage("domain_suffix", &row.display_name)
                .map_err(|err| format!("Invalid domain group target: {err}"))
        }
        EndpointKind::Domain => RuleTarget::from_storage("exact_domain", &row.endpoint.name)
            .map_err(|err| format!("Invalid domain target: {err}")),
        EndpointKind::Ip => {
            let ip = ip_addr_from_endpoint_name(&row.endpoint.name)
                .ok_or_else(|| format!("Invalid IP target '{}'", row.display_name))?;
            Ok(RuleTarget::ExactIp(ip))
        }
        EndpointKind::Dns => Err("DNS traffic rows cannot be labeled".to_string()),
    }
}

fn ip_addr_from_endpoint_name(name: &str) -> Option<IpAddr> {
    if let Ok(socket) = name.parse::<SocketAddr>() {
        return Some(socket.ip());
    }
    if let Ok(ip) = name.parse::<IpAddr>() {
        return Some(ip);
    }
    let (addr, port) = name.rsplit_once(':')?;
    if !port.chars().all(|ch| ch.is_ascii_digit()) {
        return None;
    }
    addr.parse().ok()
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

fn run_watchlist_command(
    command: Command,
    db_path: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        Command::WatchlistAdd {
            target,
            label,
            protocol,
        } => {
            let parsed_target = parse_target(&target).map_err(io::Error::other)?;
            let parsed_label = Label::parse(&label).ok_or_else(|| {
                io::Error::other(format!(
                    "invalid label '{label}' (use watched, trusted, or ignored)"
                ))
            })?;
            let parsed_protocol = match protocol {
                Some(value) => Some(parse_protocol(&value).map_err(io::Error::other)?),
                None => None,
            };
            if db_path.is_none()
                && let Some(response) =
                    try_daemon_watchlist_set(&parsed_target, parsed_label, parsed_protocol)?
            {
                print_edit_response(response);
                return Ok(());
            }

            let storage = Storage::open(db_path)?;
            let id =
                storage.set_watchlist_rule(&parsed_target, parsed_label, parsed_protocol, None)?;
            println!(
                "set rule #{} {} {} {}",
                id.get(),
                parsed_target.kind_str(),
                parsed_target.value_str(),
                parsed_label.as_str()
            );
        }
        Command::WatchlistList { label } => {
            let filter = match label {
                Some(value) => Some(Label::parse(&value).ok_or_else(|| {
                    io::Error::other(format!(
                        "invalid label '{value}' (use watched, trusted, or ignored)"
                    ))
                })?),
                None => None,
            };
            let storage = Storage::open(db_path)?;
            let rules = storage.list_watchlist_rules()?;
            print_rules(rules.into_iter().filter(|rule| match filter {
                Some(label) => rule.label == label,
                None => true,
            }));
        }
        Command::WatchlistRm { id } => {
            let id = NonZeroU32::new(id).ok_or_else(|| io::Error::other("invalid id 0"))?;
            if db_path.is_none()
                && let Some(response) = try_daemon_watchlist_remove(id)?
            {
                print_edit_response(response);
                return Ok(());
            }

            let storage = Storage::open(db_path)?;
            if storage.remove_watchlist_rule(id)? {
                println!("removed rule #{}", id.get());
            } else {
                eprintln!("no rule with id {}", id.get());
                std::process::exit(1);
            }
        }
    }
    Ok(())
}

fn try_daemon_watchlist_set(
    target: &RuleTarget,
    label: Label,
    protocol: Option<magnetar::packet::IpProtocol>,
) -> Result<Option<IpcEditResponse>, Box<dyn std::error::Error>> {
    let socket_path = default_socket_path();
    match fetch_snapshot(&socket_path) {
        Ok(snapshot) if snapshot.watchlist_editing => Ok(Some(send_watchlist_set(
            &socket_path,
            target,
            label,
            protocol,
            None,
        )?)),
        Ok(_) => Err(io::Error::other(
            "daemon does not support watchlist editing; stop daemon or upgrade it",
        )
        .into()),
        Err(err) if daemon_unavailable(&err) => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn try_daemon_watchlist_remove(
    rule_id: NonZeroU32,
) -> Result<Option<IpcEditResponse>, Box<dyn std::error::Error>> {
    let socket_path = default_socket_path();
    match fetch_snapshot(&socket_path) {
        Ok(snapshot) if snapshot.watchlist_editing => {
            Ok(Some(send_watchlist_remove(&socket_path, rule_id)?))
        }
        Ok(_) => Err(io::Error::other(
            "daemon does not support watchlist editing; stop daemon or upgrade it",
        )
        .into()),
        Err(err) if daemon_unavailable(&err) => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn print_edit_response(response: IpcEditResponse) {
    if response.ok {
        println!("{}", response.message);
    } else {
        eprintln!("{}", response.message);
        std::process::exit(1);
    }
}

fn print_rules<I: IntoIterator<Item = Rule>>(rules: I) {
    let collected: Vec<Rule> = rules.into_iter().collect();
    if collected.is_empty() {
        println!("no rules");
        return;
    }
    println!(
        "{:>4}  {:<14}  {:<40}  {:<8}  PROTO",
        "ID", "KIND", "TARGET", "LABEL"
    );
    for rule in collected {
        let proto = rule
            .protocol
            .map(|p| match p {
                magnetar::packet::IpProtocol::Tcp => "tcp",
                magnetar::packet::IpProtocol::Udp => "udp",
                magnetar::packet::IpProtocol::Other(_) => "other",
            })
            .unwrap_or("-");
        println!(
            "{:>4}  {:<14}  {:<40}  {:<8}  {}",
            rule.id.get(),
            rule.target.kind_str(),
            rule.target.value_str(),
            rule.label.as_str(),
            proto,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use magnetar::attribution::{AttributionSource, Endpoint};
    use magnetar::packet::IpProtocol;

    fn row(kind: EndpointKind, name: &str, is_group: bool) -> TrafficRow {
        TrafficRow {
            endpoint: Endpoint {
                kind,
                name: name.to_string(),
                source: if kind == EndpointKind::Ip {
                    AttributionSource::RawIp
                } else {
                    AttributionSource::TlsSni
                },
                protocol: IpProtocol::Tcp,
            },
            display_name: name.to_string(),
            depth: if is_group { 0 } else { 1 },
            is_group,
            download_total: 100,
            upload_total: 20,
            download_rate: 0.0,
            upload_rate: 0.0,
            last_seen: SystemTime::UNIX_EPOCH,
            watchlist_label: None,
            watchlist_label_in: None,
            watchlist_label_out: None,
        }
    }

    #[test]
    fn child_domain_row_maps_to_exact_domain_rule_target() {
        let target =
            watchlist_target_for_row(&row(EndpointKind::Domain, "api.example.com", false)).unwrap();

        assert_eq!(target.kind_str(), "exact_domain");
        assert_eq!(target.value_str(), "api.example.com");
    }

    #[test]
    fn ip_rows_map_to_exact_ip_rule_targets() {
        let child =
            watchlist_target_for_row(&row(EndpointKind::Ip, "192.0.2.10:443", false)).unwrap();
        let group = watchlist_target_for_row(&row(EndpointKind::Ip, "192.0.2.10", true)).unwrap();

        assert_eq!(child, RuleTarget::ExactIp("192.0.2.10".parse().unwrap()));
        assert_eq!(group, RuleTarget::ExactIp("192.0.2.10".parse().unwrap()));
    }

    #[test]
    fn domain_group_row_maps_to_domain_suffix_rule_target() {
        let target =
            watchlist_target_for_row(&row(EndpointKind::Domain, "example.com", true)).unwrap();

        assert_eq!(target, RuleTarget::DomainSuffix("example.com".to_string()));
    }

    #[test]
    fn dns_rows_are_not_label_targets() {
        assert_eq!(
            watchlist_target_for_row(&row(EndpointKind::Dns, "dns_traffic", false)).unwrap_err(),
            "DNS traffic rows cannot be labeled"
        );
    }
}
