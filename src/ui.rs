use crate::attribution::{AttributionSource, Endpoint};
use crate::capture::CaptureStatus;
use crate::format::{format_age, format_bytes, format_rate};
use crate::packet::IpProtocol;
use crate::tracker::{
    FlowFilter, PayloadMetadataEvent, SortMode, Tracker, TrafficRow, WatchlistFilter,
};
use crate::watchlist::{Label, MatchedLabel, WatchlistRuleSnapshot};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table};
use std::io;
use std::time::{Duration, Instant};

const KEY_REPEAT_GUARD: Duration = Duration::from_millis(100);
const STATUS_MESSAGE_TTL: Duration = Duration::from_secs(3);
const MAX_DOMAIN_DISPLAY_CHARS: usize = 41;

#[derive(Default)]
struct KeyDebounce {
    last_code: Option<KeyCode>,
    last_at: Option<Instant>,
}

#[derive(Default)]
struct SearchInput {
    query: String,
    editing: bool,
}

impl SearchInput {
    fn start(&mut self) {
        self.editing = true;
    }

    fn clear(&mut self) {
        self.query.clear();
        self.editing = false;
    }
}

/// Interprets one key press while the search input is open.
///
/// Every printable character is text, so hotkeys like `q` or `w` do not fire until the
/// input closes. Esc clears the query as well, which makes it the single "undo" gesture.
fn search_key_action(input: &mut SearchInput, key: KeyEvent) -> Option<UiAction> {
    match key.code {
        KeyCode::Esc => {
            input.clear();
            Some(UiAction::SetSearchQuery)
        }
        KeyCode::Enter => {
            input.editing = false;
            Some(UiAction::EndSearch)
        }
        KeyCode::Backspace => {
            input.query.pop();
            Some(UiAction::SetSearchQuery)
        }
        KeyCode::Char(character)
            if !key
                .modifiers
                .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT | KeyModifiers::SUPER) =>
        {
            input.query.push(character);
            Some(UiAction::SetSearchQuery)
        }
        _ => None,
    }
}

impl KeyDebounce {
    fn should_block(&mut self, code: KeyCode, now: Instant) -> bool {
        if matches!(code, KeyCode::Up | KeyCode::Down) {
            return false;
        }
        if let (Some(prev_code), Some(prev_at)) = (self.last_code, self.last_at)
            && prev_code == code
            && now.duration_since(prev_at) < KEY_REPEAT_GUARD
        {
            self.last_at = Some(now);
            return true;
        }
        self.last_code = Some(code);
        self.last_at = Some(now);
        false
    }
}

pub struct Ui {
    terminal: Terminal<CrosstermBackend<io::Stdout>>,
    scroll_offset: usize,
    selected_index: usize,
    show_help: bool,
    show_info: bool,
    show_metadata: bool,
    selected_target: Option<PreviewTarget>,
    preview_target: Option<PreviewTarget>,
    status_message: Option<String>,
    status_message_at: Option<Instant>,
    search: SearchInput,
    debounce: KeyDebounce,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PreviewTarget {
    is_group: bool,
    endpoint: Endpoint,
    display_name: String,
}

impl PreviewTarget {
    fn from_row(row: &TrafficRow) -> Self {
        Self {
            is_group: row.is_group,
            endpoint: row.endpoint.clone(),
            display_name: row.display_name.clone(),
        }
    }

    fn matches(&self, row: &TrafficRow) -> bool {
        self.is_group == row.is_group
            && self.display_name == row.display_name
            && self.endpoint == row.endpoint
    }

    fn find<'a>(&self, rows: &'a [TrafficRow]) -> Option<&'a TrafficRow> {
        rows.iter().find(|row| self.matches(row))
    }
}

pub struct TrafficView {
    pub rows: Vec<TrafficRow>,
    pub capture_status: CaptureStatus,
    pub metadata_events: Vec<PayloadMetadataEvent>,
    pub watchlist_rules: Vec<WatchlistRuleSnapshot>,
    pub watchlist_filter: WatchlistFilter,
    pub flow_filter: FlowFilter,
}

impl Ui {
    pub fn enter() -> io::Result<Self> {
        install_panic_hook();
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen)?;
        let backend = CrosstermBackend::new(stdout);
        let terminal = Terminal::new(backend)?;

        Ok(Self {
            terminal,
            scroll_offset: 0,
            selected_index: 0,
            show_help: false,
            show_info: false,
            show_metadata: false,
            selected_target: None,
            preview_target: None,
            status_message: None,
            status_message_at: None,
            search: SearchInput::default(),
            debounce: KeyDebounce::default(),
        })
    }

    pub fn draw(
        &mut self,
        tracker: &mut Tracker,
        capture_status: &CaptureStatus,
    ) -> io::Result<()> {
        let view = TrafficView {
            rows: tracker.rows(Instant::now()),
            capture_status: capture_status.clone(),
            metadata_events: tracker.metadata_events(),
            watchlist_rules: tracker.watchlist_rule_snapshots(),
            watchlist_filter: tracker.watchlist_filter(),
            flow_filter: tracker.flow_filter(),
        };
        self.draw_view(&view)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "the whole frame is laid out inside one ratatui draw closure that shares its locals"
    )]
    pub fn draw_view(&mut self, view: &TrafficView) -> io::Result<()> {
        self.clear_expired_status_message(Instant::now());
        let rows = &view.rows;
        let interface_status = interface_status(&view.capture_status);
        let total_rows = rows.len();
        let totals_text = totals_summary(rows);
        let mut scroll_offset = self.scroll_offset;
        let selected_index = self.selected_index.min(total_rows.saturating_sub(1));
        self.selected_target = rows.get(selected_index).map(PreviewTarget::from_row);
        if self.show_metadata
            && !self
                .preview_target
                .as_ref()
                .is_some_and(|target| rows.iter().any(|row| target.matches(row)))
        {
            self.show_metadata = false;
            self.preview_target = None;
        }
        let preview_row = self
            .preview_target
            .as_ref()
            .and_then(|target| rows.iter().find(|row| target.matches(row)))
            .cloned();
        let show_help = self.show_help;
        let show_info = self.show_info;
        let show_metadata = self.show_metadata;
        let status_message = self.status_message.clone();
        let search_query = self.search.query.clone();
        let search_editing = self.search.editing;

        self.terminal.draw(|frame| {
            let [body, footer] =
                Layout::vertical([Constraint::Min(1), Constraint::Length(2)]).areas(frame.area());
            let visible_rows = body.height.saturating_sub(3) as usize;
            if selected_index < scroll_offset {
                scroll_offset = selected_index;
            } else if visible_rows > 0 && selected_index >= scroll_offset + visible_rows {
                scroll_offset = selected_index + 1 - visible_rows;
            }
            let max_offset = total_rows.saturating_sub(visible_rows);
            scroll_offset = scroll_offset.min(max_offset);

            let table_rows = rows
                .iter()
                .enumerate()
                .skip(scroll_offset)
                .map(|(index, row)| {
                    table_row(row, is_last_child(rows, index), index == selected_index)
                });
            let table = Table::new(
                table_rows,
                [
                    Constraint::Percentage(30),
                    Constraint::Length(6),
                    Constraint::Length(11),
                    Constraint::Length(11),
                    Constraint::Length(12),
                    Constraint::Length(12),
                    Constraint::Length(7),
                    Constraint::Length(11),
                    Constraint::Length(10),
                ],
            )
            .header(
                Row::new([
                    "Endpoint",
                    "Proto",
                    "Down/s",
                    "Up/s",
                    "Downloaded",
                    "Uploaded",
                    "Flow",
                    "Last Seen",
                    "Source",
                ])
                .style(Style::new().add_modifier(Modifier::BOLD)),
            )
            .block(Block::new().title(" Magnetar ").borders(Borders::ALL));

            let totals_width = u16::try_from(
                totals_text
                    .lines()
                    .map(|line| line.chars().count())
                    .max()
                    .unwrap_or(0),
            )
            .unwrap_or(u16::MAX)
            .min(footer.width);
            let [controls, totals] =
                Layout::horizontal([Constraint::Min(1), Constraint::Length(totals_width)])
                    .areas(footer);
            let search_marker = if search_query.is_empty() {
                String::new()
            } else {
                format!(" /({search_query})")
            };
            let controls_line = Line::from(vec![
                Span::styled(
                    format!("Interface: {interface_status}"),
                    Style::new().fg(Color::Green),
                ),
                Span::raw(format!(
                    " | h Help | f({}) g({}){} | {}/{}",
                    view.watchlist_filter.display_label(),
                    view.flow_filter.display_label(),
                    search_marker,
                    total_rows.min(selected_index + 1),
                    total_rows,
                )),
            ]);
            let status_line = if search_editing {
                Line::from(Span::styled(
                    format!("Search: {search_query}"),
                    Style::new().fg(Color::Cyan),
                ))
            } else {
                Line::from(Span::styled(
                    status_message.unwrap_or_default(),
                    Style::new().fg(Color::Yellow),
                ))
            };

            frame.render_widget(table, body);
            frame.render_widget(
                Paragraph::new(Text::from(vec![controls_line, status_line])),
                controls,
            );
            frame.render_widget(
                Paragraph::new(totals_text.as_str()).alignment(Alignment::Right),
                totals,
            );

            if show_help {
                let area = centered_rect(58, 22, frame.area());
                let help = Paragraph::new(help_text(view.watchlist_filter, view.flow_filter))
                    .block(Block::new().title(" Help ").borders(Borders::ALL));
                frame.render_widget(Clear, area);
                frame.render_widget(help, area);
            }

            if show_info {
                let area = centered_rect(88, 18, frame.area());
                let info = Paragraph::new(info_text())
                    .block(Block::new().title(" Source Info ").borders(Borders::ALL));
                frame.render_widget(Clear, area);
                frame.render_widget(info, area);
            }

            if show_metadata {
                let area = centered_rect(92, 22, frame.area());
                let metadata = Paragraph::new(metadata_text(view, preview_row.as_ref())).block(
                    Block::new()
                        .title(" Payload Metadata ")
                        .borders(Borders::ALL),
                );
                frame.render_widget(Clear, area);
                frame.render_widget(metadata, area);
            }
        })?;

        self.scroll_offset = scroll_offset;
        self.selected_index = selected_index;
        Ok(())
    }

    pub fn poll_action(&mut self, timeout: Duration) -> io::Result<Option<UiAction>> {
        if !event::poll(timeout)? {
            return Ok(None);
        }

        let Event::Key(key) = event::read()? else {
            return Ok(None);
        };
        if !matches!(key.kind, KeyEventKind::Press) {
            return Ok(None);
        }
        if self.search.editing {
            return Ok(search_key_action(&mut self.search, key));
        }
        if self.debounce.should_block(key.code, Instant::now()) {
            return Ok(None);
        }

        if self.show_help {
            return match key.code {
                KeyCode::Char('h') | KeyCode::Esc => Ok(Some(UiAction::ToggleHelp)),
                KeyCode::Char('q') => Ok(Some(UiAction::Quit)),
                _ => Ok(None),
            };
        }

        if self.show_info {
            return match key.code {
                KeyCode::Char('i') | KeyCode::Esc => Ok(Some(UiAction::ToggleInfo)),
                KeyCode::Char('q') => Ok(Some(UiAction::Quit)),
                _ => Ok(None),
            };
        }

        if self.show_metadata {
            return match key.code {
                KeyCode::Enter | KeyCode::Esc => Ok(Some(UiAction::ToggleMetadata)),
                KeyCode::Char('q') => Ok(Some(UiAction::Quit)),
                _ => Ok(None),
            };
        }

        let Some(action) = ui_action_for_key(key.code) else {
            return Ok(None);
        };

        Ok(Some(action))
    }
}

fn ui_action_for_key(code: KeyCode) -> Option<UiAction> {
    Some(match code {
        KeyCode::Char('q') => UiAction::Quit,
        KeyCode::Char('d') => UiAction::Sort(SortMode::DownloadRate),
        KeyCode::Char('u') => UiAction::Sort(SortMode::UploadRate),
        KeyCode::Char('D') => UiAction::Sort(SortMode::Downloaded),
        KeyCode::Char('U') => UiAction::Sort(SortMode::Uploaded),
        KeyCode::Char('n') => UiAction::Sort(SortMode::Name),
        KeyCode::Char('h') => UiAction::ToggleHelp,
        KeyCode::Char('i') => UiAction::ToggleInfo,
        KeyCode::Char('/') => UiAction::StartSearch,
        KeyCode::Char('f') => UiAction::ToggleWatchlistFilter,
        KeyCode::Char('g') => UiAction::ToggleFlowFilter,
        KeyCode::Char('v') => UiAction::ToggleHidden,
        KeyCode::Char('w') => UiAction::SetWatchlistLabel(Label::Watched),
        KeyCode::Char('t') => UiAction::SetWatchlistLabel(Label::Trusted),
        KeyCode::Char('x') => UiAction::SetWatchlistLabel(Label::Ignored),
        KeyCode::Char('r') => UiAction::RemoveWatchlistRule,
        KeyCode::Enter => UiAction::ToggleMetadata,
        KeyCode::Up => UiAction::MoveUp,
        KeyCode::Down => UiAction::MoveDown,
        _ => return None,
    })
}

fn interface_status(status: &CaptureStatus) -> String {
    match status {
        CaptureStatus::Active(interface) => interface.clone(),
        CaptureStatus::Reconnecting => "reconnecting".to_string(),
        CaptureStatus::NoInterface => "no interface".to_string(),
    }
}

fn centered_rect(width: u16, height: u16, area: Rect) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);
    Rect {
        x: area.x + area.width.saturating_sub(width) / 2,
        y: area.y + area.height.saturating_sub(height) / 2,
        width,
        height,
    }
}

fn help_text(watchlist_filter: WatchlistFilter, flow_filter: FlowFilter) -> String {
    format!(
        "\
q       Quit
Up      Move selected row up
Down    Move selected row down
Enter   Show payload metadata for selected row
i       Toggle source info
d       Sort by download rate
u       Sort by upload rate
D       Sort by total downloaded
U       Sort by total uploaded
n       Sort by domain/name
v       Toggle hidden DNS/IP rows
/       Filter by endpoint name (Esc clears)
f       Cycle watchlist filter (now: {})
g       Cycle flow filter (now: {})
w       Mark selected row as watched
t       Mark selected row as trusted
x       Mark selected row as ignored
r       Remove selected row watchlist rule

h/Esc   Close help",
        watchlist_filter.display_label(),
        flow_filter.display_label(),
    )
}

fn info_text() -> &'static str {
    "\
Group       Aggregated parent row for one domain or endpoint group
HttpHost    Domain read from plaintext HTTP Host header
TlsSni      Domain read from TLS ClientHello Server Name Indication
DnsTraffic  DNS request/response traffic itself, hidden by default
DnsCache    Domain inferred from recent DNS response cache
IpAddress   Remote IP address fallback when no domain signal is available

i/Esc       Close info"
}

fn metadata_text(view: &TrafficView, row: Option<&TrafficRow>) -> String {
    let Some(row) = row else {
        return "No row selected.\nEsc       Close preview".to_string();
    };

    let mut text = format!(
        "Name: {}\nSource: {}\n",
        row.display_name,
        if row.is_group {
            "Group"
        } else {
            source_label(row.endpoint.source)
        }
    );
    if !row.is_group {
        text.extend([format!(
            "Protocol: {}\n",
            protocol_label(row.endpoint.protocol)
        )]);
    }
    if let Some(matched) = row.watchlist_label {
        text.extend([format!("Watchlist: {}\n", watchlist_detail(view, matched))]);
    }
    text.extend([format!(
        "Flow: {}\nDownloaded: {}\nUploaded: {}\nLast Seen: {}\n\nRecent Metadata:\n",
        flow_label(row),
        format_bytes(row.download_total),
        format_bytes(row.upload_total),
        format_age(row.last_seen),
    )]);

    let mut matched = view
        .metadata_events
        .iter()
        .rev()
        .filter(|event| metadata_event_matches_row(event, row))
        .take(12)
        .collect::<Vec<_>>();
    matched.reverse();

    if matched.is_empty() {
        text.push_str("No live metadata captured for this row yet.\n");
    } else {
        text.extend(
            matched
                .into_iter()
                .map(|event| format!("{}  {}\n", format_event_age(event.seen_at), event.line)),
        );
    }

    text.push_str("\nEsc/Enter Close preview");
    text
}

fn watchlist_detail(view: &TrafficView, matched: MatchedLabel) -> String {
    let Some(rule) = view
        .watchlist_rules
        .iter()
        .find(|rule| rule.id == matched.rule_id)
    else {
        return format!(
            "{} (rule #{})",
            matched.label.as_str(),
            matched.rule_id.get()
        );
    };

    let mut detail = format!(
        "{} (rule #{}, {}:{})",
        matched.label.as_str(),
        matched.rule_id.get(),
        rule.target_kind,
        rule.target_value
    );
    for part in [
        rule.protocol.as_deref(),
        rule.direction.map(crate::watchlist::RuleDirection::as_str),
    ]
    .into_iter()
    .flatten()
    {
        detail.insert_str(detail.len() - 1, &format!(", {part}"));
    }
    detail
}

fn metadata_event_matches_row(event: &PayloadMetadataEvent, row: &TrafficRow) -> bool {
    if row.is_group {
        return event.endpoint.kind == row.endpoint.kind && event.group_name == row.display_name;
    }

    event.endpoint == row.endpoint
}

fn format_event_age(seen_at: u64) -> String {
    let seen_at = crate::tracker::system_time_from_epoch_u64(seen_at);
    format!("{:>6}", format_age(seen_at))
}

impl Ui {
    pub fn reset_scroll(&mut self) {
        self.scroll_offset = 0;
        self.selected_index = 0;
        self.show_metadata = false;
        self.preview_target = None;
    }

    pub fn toggle_help(&mut self) {
        self.show_help = !self.show_help;
        if self.show_help {
            self.show_info = false;
            self.show_metadata = false;
            self.preview_target = None;
        }
    }

    pub fn toggle_info(&mut self) {
        self.show_info = !self.show_info;
        if self.show_info {
            self.show_help = false;
            self.show_metadata = false;
            self.preview_target = None;
        }
    }

    /// Opens the endpoint search input, closing any modal that would otherwise swallow keys.
    pub fn start_search(&mut self) {
        self.search.start();
        self.show_help = false;
        self.show_info = false;
        self.show_metadata = false;
        self.preview_target = None;
    }

    pub fn end_search(&mut self) {
        self.search.editing = false;
    }

    #[must_use]
    pub fn search_query(&self) -> &str {
        &self.search.query
    }

    pub fn toggle_metadata(&mut self) {
        if self.show_metadata {
            self.show_metadata = false;
            self.preview_target = None;
            return;
        }
        let Some(target) = self.selected_target.clone() else {
            self.set_status_message("Nothing to preview");
            return;
        };
        self.show_metadata = true;
        self.show_help = false;
        self.show_info = false;
        self.preview_target = Some(target);
    }

    /// The row the user is actually looking at, resolved by identity instead of by position.
    ///
    /// `selected_index` only means anything for the row set that was last drawn.
    /// Rows are rebuilt and re-sorted on every redraw — the default sort is a live rate, and
    /// a newly seen domain inserts a whole group — so indexing a freshly built list with it
    /// can land on a different endpoint than the highlighted one.
    /// Returning `None` when the row is gone is the safe outcome for an action that writes a
    /// watchlist rule with no confirmation step: refuse rather than guess.
    #[must_use]
    pub fn selected_row<'a>(&self, rows: &'a [TrafficRow]) -> Option<&'a TrafficRow> {
        self.selected_target.as_ref()?.find(rows)
    }

    pub fn set_status_message(&mut self, message: impl Into<String>) {
        self.status_message = Some(message.into());
        self.status_message_at = Some(Instant::now());
    }

    fn clear_expired_status_message(&mut self, now: Instant) {
        if self
            .status_message_at
            .is_some_and(|shown_at| now.duration_since(shown_at) >= STATUS_MESSAGE_TTL)
        {
            self.status_message = None;
            self.status_message_at = None;
        }
    }
}

// `panic = "abort"` skips destructors, so `Ui::drop` never runs on panic. A panic hook
// runs *before* the abort, so it is the only chance to take the terminal out of raw mode
// and the alternate screen — otherwise the user is left with a broken, invisible prompt.
fn install_panic_hook() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        prev(info);
    }));
}

impl Drop for Ui {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiAction {
    Quit,
    Sort(SortMode),
    ToggleHelp,
    ToggleInfo,
    ToggleMetadata,
    ToggleHidden,
    ToggleWatchlistFilter,
    ToggleFlowFilter,
    StartSearch,
    EndSearch,
    SetSearchQuery,
    SetWatchlistLabel(Label),
    RemoveWatchlistRule,
    MoveUp,
    MoveDown,
}

impl Ui {
    pub fn move_up(&mut self) {
        self.selected_index = self.selected_index.saturating_sub(1);
    }

    pub fn move_down(&mut self) {
        self.selected_index = self.selected_index.saturating_add(1);
    }
}

fn table_row(row: &TrafficRow, is_last_child: bool, is_selected: bool) -> Row<'static> {
    let is_group = row.is_group;
    let marker_width = if row.watchlist_label.is_some() { 2 } else { 0 };
    let tree_prefix = if row.depth == 0 {
        ""
    } else if is_last_child {
        "└─ "
    } else {
        "├─ "
    };
    let display_budget = MAX_DOMAIN_DISPLAY_CHARS
        .saturating_sub(marker_width + tree_prefix.chars().count())
        .max(3);
    let display_name = truncate_chars(&row.display_name, display_budget);
    let name = format!("{tree_prefix}{display_name}");
    let source = if row.is_group {
        "Group".to_string()
    } else {
        source_label(row.endpoint.source).to_string()
    };
    let active_rate = Style::new().fg(Color::Green);
    let down_rate = if row.download_rate > 0.0 {
        Cell::from(format_rate(row.download_rate)).style(active_rate)
    } else {
        Cell::from(format_rate(row.download_rate))
    };
    let up_rate = if row.upload_rate > 0.0 {
        Cell::from(format_rate(row.upload_rate)).style(active_rate)
    } else {
        Cell::from(format_rate(row.upload_rate))
    };
    let flow_cell = Cell::from(flow_label(row));

    let group_style = Style::new().add_modifier(Modifier::BOLD);
    let name_cell = if let Some(matched) = row.watchlist_label {
        let (marker, style) = watchlist_marker(matched.label);
        Cell::from(Line::from(vec![
            Span::styled(format!("{marker} "), style),
            Span::styled(name, if is_group { group_style } else { Style::new() }),
        ]))
    } else if is_group {
        Cell::from(name).style(group_style)
    } else {
        Cell::from(name)
    };
    let source_cell = if is_group {
        Cell::from(source).style(group_style)
    } else {
        Cell::from(source)
    };
    let proto_cell = if is_group {
        Cell::from("")
    } else {
        Cell::from(protocol_label(row.endpoint.protocol))
    };

    let table_row = Row::new([
        name_cell,
        proto_cell,
        down_rate,
        up_rate,
        Cell::from(format_bytes(row.download_total)),
        Cell::from(format_bytes(row.upload_total)),
        flow_cell,
        Cell::from(format_age(row.last_seen)),
        source_cell,
    ]);

    if is_selected {
        table_row.style(Style::new().bg(Color::DarkGray))
    } else {
        table_row
    }
}

fn watchlist_marker(label: Label) -> (char, Style) {
    match label {
        Label::Watched => ('*', Style::new().add_modifier(Modifier::BOLD)),
        Label::Trusted => ('~', Style::new().add_modifier(Modifier::DIM)),
        Label::Ignored => ('-', Style::new().add_modifier(Modifier::ITALIC)),
    }
}

#[cfg(test)]
fn truncate_domain_display_name(name: &str) -> String {
    truncate_chars(name, MAX_DOMAIN_DISPLAY_CHARS)
}

fn truncate_chars(value: &str, max_chars: usize) -> String {
    let char_count = value.chars().count();
    if char_count <= max_chars {
        return value.to_string();
    }

    let keep_chars = max_chars.saturating_sub(3);
    let mut truncated = value.chars().take(keep_chars).collect::<String>();
    truncated.push_str("...");
    truncated
}

fn flow_label(row: &TrafficRow) -> &'static str {
    match (row.download_total > 0, row.upload_total > 0) {
        (true, true) => "in/out",
        (true, false) => "in",
        (false, true) => "out",
        (false, false) => "-",
    }
}

fn source_label(source: AttributionSource) -> &'static str {
    source.display_label()
}

fn is_last_child(rows: &[TrafficRow], index: usize) -> bool {
    let Some(row) = rows.get(index) else {
        return false;
    };
    if row.depth == 0 {
        return false;
    }

    rows.get(index + 1).is_none_or(|next| next.depth == 0)
}

/// Footer summary on one line: overall totals plus the TCP and UDP split.
///
/// Other transports stay in the overall totals but get no segment of their own, because they
/// are rare and a third number would push the line past the width of a normal terminal.
fn totals_summary(rows: &[TrafficRow]) -> String {
    let (total_downloaded, total_uploaded) = visible_totals(rows);
    let protocol_totals = protocol_totals(rows);
    format!(
        "Total ↓ {} ↑ {} | TCP ↓ {} ↑ {} | UDP ↓ {} ↑ {}",
        format_bytes(total_downloaded),
        format_bytes(total_uploaded),
        format_bytes(protocol_totals[0].0),
        format_bytes(protocol_totals[0].1),
        format_bytes(protocol_totals[1].0),
        format_bytes(protocol_totals[1].1),
    )
}

fn protocol_label(protocol: IpProtocol) -> &'static str {
    match protocol {
        IpProtocol::Tcp => "TCP",
        IpProtocol::Udp => "UDP",
        IpProtocol::Other(_) => "OTHER",
    }
}

/// Download and upload totals per transport, indexed TCP and UDP.
///
/// Endpoint rows are summed rather than group rows, because a group summary folds every
/// transport into one number and would make a per-protocol split impossible.
fn protocol_totals(rows: &[TrafficRow]) -> [(u64, u64); 2] {
    let mut totals = [(0u64, 0u64); 2];
    for row in rows.iter().filter(|row| !row.is_group) {
        let index = match row.endpoint.protocol {
            IpProtocol::Tcp => 0,
            IpProtocol::Udp => 1,
            IpProtocol::Other(_) => continue,
        };
        totals[index].0 = totals[index].0.saturating_add(row.download_total);
        totals[index].1 = totals[index].1.saturating_add(row.upload_total);
    }
    totals
}

fn visible_totals(rows: &[TrafficRow]) -> (u64, u64) {
    rows.iter()
        .filter(|row| row.is_group)
        .fold((0, 0), |(downloaded, uploaded), row| {
            (
                downloaded.saturating_add(row.download_total),
                uploaded.saturating_add(row.upload_total),
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attribution::{AttributionSource, Endpoint, EndpointKind};
    use crate::packet::IpProtocol;
    use std::num::NonZeroU32;
    use std::time::UNIX_EPOCH;

    #[test]
    fn first_press_passes() {
        let mut debounce = KeyDebounce::default();
        assert!(!debounce.should_block(KeyCode::Char('n'), Instant::now()));
    }

    #[test]
    fn rapid_same_key_is_blocked() {
        let mut debounce = KeyDebounce::default();
        let t0 = Instant::now();
        assert!(!debounce.should_block(KeyCode::Char('n'), t0));
        assert!(debounce.should_block(KeyCode::Char('n'), t0 + Duration::from_millis(50)));
    }

    #[test]
    fn same_key_after_window_passes() {
        let mut debounce = KeyDebounce::default();
        let t0 = Instant::now();
        assert!(!debounce.should_block(KeyCode::Char('n'), t0));
        assert!(!debounce.should_block(KeyCode::Char('n'), t0 + Duration::from_millis(120)));
    }

    #[test]
    fn different_key_passes_immediately() {
        let mut debounce = KeyDebounce::default();
        let t0 = Instant::now();
        assert!(!debounce.should_block(KeyCode::Char('n'), t0));
        assert!(!debounce.should_block(KeyCode::Char('d'), t0 + Duration::from_millis(10)));
    }

    #[test]
    fn arrow_keys_never_blocked() {
        let mut debounce = KeyDebounce::default();
        let t0 = Instant::now();
        for offset in [0u64, 5, 10, 15, 20] {
            assert!(!debounce.should_block(KeyCode::Up, t0 + Duration::from_millis(offset)));
        }
        for offset in [25u64, 30, 35] {
            assert!(!debounce.should_block(KeyCode::Down, t0 + Duration::from_millis(offset)));
        }
    }

    #[test]
    fn held_key_stays_blocked_under_continuous_repeat() {
        let mut debounce = KeyDebounce::default();
        let t0 = Instant::now();
        assert!(!debounce.should_block(KeyCode::Char('n'), t0));
        for i in 1u64..30 {
            let t = t0 + Duration::from_millis(33 * i);
            assert!(
                debounce.should_block(KeyCode::Char('n'), t),
                "repeat #{i} at +{}ms should be blocked",
                33 * i
            );
        }
    }

    #[test]
    fn arrow_key_does_not_reset_other_key_debounce() {
        let mut debounce = KeyDebounce::default();
        let t0 = Instant::now();
        assert!(!debounce.should_block(KeyCode::Char('n'), t0));
        assert!(!debounce.should_block(KeyCode::Up, t0 + Duration::from_millis(20)));
        assert!(debounce.should_block(KeyCode::Char('n'), t0 + Duration::from_millis(50)));
    }

    #[test]
    fn watchlist_shortcut_keys_map_to_actions() {
        assert_eq!(
            ui_action_for_key(KeyCode::Char('w')),
            Some(UiAction::SetWatchlistLabel(Label::Watched))
        );
        assert_eq!(
            ui_action_for_key(KeyCode::Char('t')),
            Some(UiAction::SetWatchlistLabel(Label::Trusted))
        );
        assert_eq!(
            ui_action_for_key(KeyCode::Char('x')),
            Some(UiAction::SetWatchlistLabel(Label::Ignored))
        );
        assert_eq!(
            ui_action_for_key(KeyCode::Char('r')),
            Some(UiAction::RemoveWatchlistRule)
        );
        assert_eq!(
            ui_action_for_key(KeyCode::Char('g')),
            Some(UiAction::ToggleFlowFilter)
        );
    }

    #[test]
    fn search_shortcut_key_maps_to_action() {
        assert_eq!(
            ui_action_for_key(KeyCode::Char('/')),
            Some(UiAction::StartSearch)
        );
    }

    #[test]
    fn search_input_treats_hotkeys_as_text() {
        let mut input = SearchInput::default();
        input.start();

        assert_eq!(
            search_key_action(&mut input, KeyEvent::from(KeyCode::Char('w'))),
            Some(UiAction::SetSearchQuery)
        );
        assert_eq!(input.query, "w");

        assert_eq!(
            search_key_action(&mut input, KeyEvent::from(KeyCode::Char('q'))),
            Some(UiAction::SetSearchQuery)
        );
        assert_eq!(input.query, "wq");
    }

    #[test]
    fn search_enter_keeps_query_and_esc_clears_it() {
        let mut input = SearchInput::default();
        input.start();
        input.query.push_str("example");

        assert_eq!(
            search_key_action(&mut input, KeyEvent::from(KeyCode::Enter)),
            Some(UiAction::EndSearch)
        );
        assert!(!input.editing);
        assert_eq!(input.query, "example");

        input.start();
        assert_eq!(
            search_key_action(&mut input, KeyEvent::from(KeyCode::Esc)),
            Some(UiAction::SetSearchQuery)
        );
        assert!(!input.editing);
        assert_eq!(input.query, "");
    }

    #[test]
    fn search_backspace_edits_and_modifier_chords_are_ignored() {
        let mut input = SearchInput::default();
        input.start();
        input.query.push_str("api");

        assert_eq!(
            search_key_action(&mut input, KeyEvent::from(KeyCode::Backspace)),
            Some(UiAction::SetSearchQuery)
        );
        assert_eq!(input.query, "ap");

        let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert_eq!(search_key_action(&mut input, ctrl_c), None);
        assert_eq!(input.query, "ap");
    }

    #[test]
    fn help_text_mentions_watchlist_shortcuts_and_filter_state() {
        let text = help_text(WatchlistFilter::Watched, FlowFilter::In);

        assert!(text.contains("w       Mark selected row as watched"));
        assert!(text.contains("t       Mark selected row as trusted"));
        assert!(text.contains("x       Mark selected row as ignored"));
        assert!(text.contains("r       Remove selected row watchlist rule"));
        assert!(text.contains("f       Cycle watchlist filter (now: watched)"));
        assert!(text.contains("g       Cycle flow filter (now: in)"));
        assert!(text.contains("/       Filter by endpoint name"));
    }

    #[test]
    fn visible_totals_sum_group_rows_without_double_counting_children() {
        let rows = vec![
            traffic_row("example.com", true, 400, 40),
            traffic_row("api.example.com", false, 100, 10),
            traffic_row("cdn.example.com", false, 300, 30),
            traffic_row("other.test", true, 200, 20),
            traffic_row("api.other.test", false, 200, 20),
        ];

        assert_eq!(visible_totals(&rows), (600, 60));
    }

    #[test]
    fn protocol_totals_split_endpoint_rows_without_double_counting_groups() {
        let rows = vec![
            traffic_row("example.com", true, 400, 40),
            traffic_row_with_protocol("api.example.com", false, IpProtocol::Tcp, 100, 10),
            traffic_row_with_protocol("cdn.example.com", false, IpProtocol::Udp, 300, 30),
            traffic_row_with_protocol("random.example.com", false, IpProtocol::Udp, 50, 5),
            traffic_row_with_protocol("icmp.example.com", false, IpProtocol::Other(58), 7, 3),
        ];

        assert_eq!(protocol_totals(&rows), [(100, 10), (350, 35)]);
    }

    #[test]
    fn totals_summary_fits_on_one_line() {
        let rows = vec![
            traffic_row("example.com", true, 4_096, 2_048),
            traffic_row_with_protocol("api.example.com", false, IpProtocol::Tcp, 1_024, 512),
            traffic_row_with_protocol("cdn.example.com", false, IpProtocol::Udp, 3_072, 1_536),
            traffic_row_with_protocol("icmp.example.com", false, IpProtocol::Other(58), 7, 3),
        ];

        let text = totals_summary(&rows);

        assert!(!text.contains('\n'), "footer totals must not stack");
        assert!(text.contains("Total ↓"));
        assert!(text.contains("TCP ↓"));
        assert!(text.contains("UDP ↓"));
        assert!(!text.contains("Other"));
    }

    #[test]
    fn metadata_event_matches_only_same_ip_port_for_child_row() {
        let row = TrafficRow {
            endpoint: Endpoint {
                kind: EndpointKind::Ip,
                name: "140.248.128.158:443".to_string(),
                source: AttributionSource::RawIp,
                protocol: IpProtocol::Tcp,
            },
            display_name: ":443".to_string(),
            depth: 2,
            is_group: false,
            download_total: 0,
            upload_total: 0,
            download_rate: 0.0,
            upload_rate: 0.0,
            last_seen: UNIX_EPOCH,
            watchlist_label: None,
            watchlist_label_in: None,
            watchlist_label_out: None,
        };

        let matching = PayloadMetadataEvent {
            endpoint: row.endpoint.clone(),
            group_name: "140.248.128.158".to_string(),
            display_name: ":443".to_string(),
            seen_at: 0,
            line: String::new(),
        };

        let different_ip_same_port = PayloadMetadataEvent {
            endpoint: Endpoint {
                kind: EndpointKind::Ip,
                name: "162.159.140.229:443".to_string(),
                source: AttributionSource::RawIp,
                protocol: IpProtocol::Tcp,
            },
            group_name: "162.159.140.229".to_string(),
            display_name: ":443".to_string(),
            seen_at: 0,
            line: String::new(),
        };

        assert!(metadata_event_matches_row(&matching, &row));
        assert!(!metadata_event_matches_row(&different_ip_same_port, &row));
    }

    #[test]
    fn metadata_text_includes_watchlist_label() {
        let view = TrafficView {
            rows: vec![TrafficRow {
                endpoint: Endpoint {
                    kind: EndpointKind::Domain,
                    name: "api.example.com".to_string(),
                    source: AttributionSource::TlsSni,
                    protocol: IpProtocol::Tcp,
                },
                display_name: "api.example.com".to_string(),
                depth: 1,
                is_group: false,
                download_total: 100,
                upload_total: 20,
                download_rate: 0.0,
                upload_rate: 0.0,
                last_seen: UNIX_EPOCH + Duration::from_secs(120),
                watchlist_label: Some(MatchedLabel {
                    rule_id: NonZeroU32::new(7).unwrap(),
                    label: Label::Watched,
                    specificity: 9_999,
                }),
                watchlist_label_in: None,
                watchlist_label_out: None,
            }],
            capture_status: CaptureStatus::NoInterface,
            metadata_events: Vec::new(),
            watchlist_rules: Vec::new(),
            watchlist_filter: WatchlistFilter::Default,
            flow_filter: FlowFilter::All,
        };

        let text = metadata_text(&view, view.rows.first());

        assert!(text.contains("Watchlist: watched (rule #7)"));
    }

    #[test]
    fn metadata_text_includes_watchlist_rule_target_detail() {
        let view = TrafficView {
            rows: vec![TrafficRow {
                endpoint: Endpoint {
                    kind: EndpointKind::Domain,
                    name: "api.example.com".to_string(),
                    source: AttributionSource::TlsSni,
                    protocol: IpProtocol::Tcp,
                },
                display_name: "api.example.com".to_string(),
                depth: 1,
                is_group: false,
                download_total: 100,
                upload_total: 20,
                download_rate: 0.0,
                upload_rate: 0.0,
                last_seen: UNIX_EPOCH + Duration::from_secs(120),
                watchlist_label: Some(MatchedLabel {
                    rule_id: NonZeroU32::new(7).unwrap(),
                    label: Label::Trusted,
                    specificity: 9_999,
                }),
                watchlist_label_in: None,
                watchlist_label_out: None,
            }],
            capture_status: CaptureStatus::NoInterface,
            metadata_events: Vec::new(),
            watchlist_rules: vec![WatchlistRuleSnapshot {
                id: NonZeroU32::new(7).unwrap(),
                target_kind: "exact_domain".to_string(),
                target_value: "api.example.com".to_string(),
                label: Some(Label::Watched),
                protocol: Some("tcp".to_string()),
                direction: None,
            }],
            watchlist_filter: WatchlistFilter::Default,
            flow_filter: FlowFilter::All,
        };

        let text = metadata_text(&view, view.rows.first());

        assert!(text.contains("Watchlist: trusted (rule #7, exact_domain:api.example.com, tcp)"));
    }

    #[test]
    fn truncates_long_domain_display_names_with_ellipsis() {
        assert_eq!(
            truncate_domain_display_name("k8s-ingressn-nginxing-1501ca8f91-1c71765a.example.com"),
            "k8s-ingressn-nginxing-1501ca8f91-1c717..."
        );
    }

    #[test]
    fn keeps_short_domain_display_names_unchanged() {
        assert_eq!(
            truncate_domain_display_name("api.anthropic.com"),
            "api.anthropic.com"
        );
    }

    #[test]
    fn format_event_age_handles_u64_max_without_panicking() {
        assert_ne!(format_event_age(u64::MAX), "");
    }

    #[test]
    fn selected_target_follows_its_row_when_the_table_is_resorted() {
        let drawn = [
            traffic_row("busy.example.com", false, 900, 0),
            traffic_row("quiet.example.com", false, 100, 0),
        ];
        // The user highlights the second row, then rates change and the list is rebuilt in
        // the opposite order before the keypress is handled.
        let target = PreviewTarget::from_row(&drawn[1]);
        let resorted = vec![drawn[1].clone(), drawn[0].clone()];

        assert_eq!(resorted[1].display_name, "busy.example.com");
        assert_eq!(
            target.find(&resorted).map(|row| row.display_name.as_str()),
            Some("quiet.example.com"),
            "the highlighted endpoint must win over whatever now sits at that index"
        );
        // A row that left the table refuses rather than resolving to a neighbour.
        assert!(target.find(&drawn[..1]).is_none());
    }

    fn traffic_row(
        name: &str,
        is_group: bool,
        download_total: u64,
        upload_total: u64,
    ) -> TrafficRow {
        traffic_row_with_protocol(
            name,
            is_group,
            IpProtocol::Tcp,
            download_total,
            upload_total,
        )
    }

    fn traffic_row_with_protocol(
        name: &str,
        is_group: bool,
        protocol: IpProtocol,
        download_total: u64,
        upload_total: u64,
    ) -> TrafficRow {
        TrafficRow {
            endpoint: Endpoint {
                kind: EndpointKind::Domain,
                name: name.to_string(),
                source: AttributionSource::TlsSni,
                protocol,
            },
            display_name: name.to_string(),
            depth: usize::from(!is_group),
            is_group,
            download_total,
            upload_total,
            download_rate: 0.0,
            upload_rate: 0.0,
            last_seen: UNIX_EPOCH,
            watchlist_label: None,
            watchlist_label_in: None,
            watchlist_label_out: None,
        }
    }
}
