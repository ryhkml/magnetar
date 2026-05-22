use crate::anomaly::{AnomalyReason, AnomalySeverity, AnomalySummary};
use crate::attribution::{AttributionSource, Endpoint};
use crate::capture::CaptureStatus;
use crate::format::{format_age, format_bytes, format_rate};
use crate::tracker::{
    AnomalyFilter, FlowFilter, PayloadMetadataEvent, SortMode, Tracker, TrafficRow, WatchlistFilter,
};
use crate::watchlist::{Label, MatchedLabel, WatchlistRuleSnapshot};
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Layout, Rect};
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
}

pub struct TrafficView {
    pub rows: Vec<TrafficRow>,
    pub capture_status: CaptureStatus,
    pub metadata_events: Vec<PayloadMetadataEvent>,
    pub watchlist_rules: Vec<WatchlistRuleSnapshot>,
    pub watchlist_filter: WatchlistFilter,
    pub flow_filter: FlowFilter,
    pub anomaly_filter: AnomalyFilter,
}

impl Ui {
    pub fn enter() -> io::Result<Self> {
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
            anomaly_filter: tracker.anomaly_filter(),
        };
        self.draw_view(&view)
    }

    pub fn draw_view(&mut self, view: &TrafficView) -> io::Result<()> {
        self.clear_expired_status_message(Instant::now());
        let rows = &view.rows;
        let interface_status = interface_status(&view.capture_status);
        let total_rows = rows.len();
        let (total_downloaded, total_uploaded) = visible_totals(rows);
        let totals_text = format!(
            "Downloaded {} | Uploaded {}",
            format_bytes(total_downloaded),
            format_bytes(total_uploaded),
        );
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

            let totals_width = totals_text.chars().count().min(usize::from(footer.width)) as u16;
            let [controls, totals] =
                Layout::horizontal([Constraint::Min(1), Constraint::Length(totals_width)])
                    .areas(footer);
            let controls_line = Line::from(vec![
                Span::styled(
                    format!("Interface: {interface_status}"),
                    Style::new().fg(Color::Green),
                ),
                Span::raw(format!(
                    " | h Help | i Info | f Filter:{} | g Flow:{} | a Anomaly:{} | Enter Preview | {}/{}",
                    view.watchlist_filter.display_label(),
                    view.flow_filter.display_label(),
                    view.anomaly_filter.display_label(),
                    total_rows.min(selected_index + 1),
                    total_rows,
                )),
            ]);
            let status_line = Line::from(Span::styled(
                status_message.unwrap_or_default(),
                Style::new().fg(Color::Yellow),
            ));

            frame.render_widget(table, body);
            frame.render_widget(
                Paragraph::new(Text::from(vec![controls_line, status_line])),
                controls,
            );
            frame.render_widget(Paragraph::new(totals_text.as_str()), totals);

            if show_help {
                let area = centered_rect(58, 19, frame.area());
                let help = Paragraph::new(help_text())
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
        KeyCode::Char('f') => UiAction::ToggleWatchlistFilter,
        KeyCode::Char('g') => UiAction::ToggleFlowFilter,
        KeyCode::Char('a') => UiAction::ToggleAnomalyFilter,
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

fn help_text() -> &'static str {
    "\
q       Quit
Up      Move selected row up
Down    Move selected row down
Enter   Show payload metadata for selected row
d       Sort by download rate
u       Sort by upload rate
D       Sort by total downloaded
U       Sort by total uploaded
n       Sort by domain/name
v       Toggle hidden DNS/IP rows
f       Cycle watchlist filter
g       Cycle flow filter
a       Cycle anomaly filter
w       Mark selected row as watched
t       Mark selected row as trusted
x       Mark selected row as ignored
r       Remove selected row watchlist rule

h/Esc   Close help"
}

fn info_text() -> &'static str {
    "\
Group       Aggregated parent row for one domain or endpoint group
HttpHost    Domain read from plaintext HTTP Host header
TlsSni      Domain read from TLS ClientHello Server Name Indication
DnsTraffic  DNS request/response traffic itself, hidden by default
DnsCache    Domain inferred from recent DNS response cache
IpAddress   Remote IP address fallback when no domain signal is available
ReverseDns  Reserved source for future reverse DNS attribution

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
    if let Some(matched) = row.watchlist_label {
        text.push_str(&format!("Watchlist: {}\n", watchlist_detail(view, matched)));
    }
    if let Some(summary) = row.anomaly_summary.as_ref()
        && !summary.is_empty()
    {
        text.push_str(&format!("Anomaly: {}\n", anomaly_summary_detail(summary)));
    }
    text.push_str(&format!(
        "Flow: {}\nDownloaded: {}\nUploaded: {}\nLast Seen: {}\n\nRecent Metadata:\n",
        flow_label(row),
        format_bytes(row.download_total),
        format_bytes(row.upload_total),
        format_age(row.last_seen),
    ));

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
        for event in matched {
            text.push_str(&format!(
                "{}  {}\n",
                format_event_age(event.seen_at),
                event.line
            ));
        }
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
        rule.direction.map(|direction| direction.as_str()),
    ]
    .into_iter()
    .flatten()
    {
        detail.insert_str(detail.len() - 1, &format!(", {part}"));
    }
    detail
}

fn anomaly_summary_detail(summary: &AnomalySummary) -> String {
    let severity = summary
        .max_severity
        .map(anomaly_severity_label)
        .unwrap_or("info");
    let total_alerts = summary
        .alerts
        .len()
        .saturating_add(summary.child_alert_count as usize);
    let mut first_seen = 0u32;
    let mut volume_spike = 0u32;
    for alert in &summary.alerts {
        match alert.reason {
            AnomalyReason::FirstSeen => first_seen = first_seen.saturating_add(1),
            AnomalyReason::VolumeSpike => volume_spike = volume_spike.saturating_add(1),
        }
    }
    let mut breakdown_parts: Vec<String> = Vec::new();
    if first_seen > 0 {
        breakdown_parts.push(format!(
            "{} {}",
            first_seen,
            anomaly_reason_label(AnomalyReason::FirstSeen)
        ));
    }
    if volume_spike > 0 {
        breakdown_parts.push(format!(
            "{} {}",
            volume_spike,
            anomaly_reason_label(AnomalyReason::VolumeSpike)
        ));
    }
    if summary.child_alert_count > 0 {
        breakdown_parts.push(format!("{} from children", summary.child_alert_count));
    }
    let breakdown = if breakdown_parts.is_empty() {
        String::new()
    } else {
        format!(" [{}]", breakdown_parts.join(", "))
    };
    let age = summary
        .latest_observed_at
        .map(|observed_at| {
            let seen_at = std::time::UNIX_EPOCH + Duration::from_secs(observed_at as u64);
            format!(", latest {}", format_age(seen_at))
        })
        .unwrap_or_default();
    format!(
        "{} ({} alert{}{}{})",
        severity,
        total_alerts,
        if total_alerts == 1 { "" } else { "s" },
        breakdown,
        age
    )
}

fn metadata_event_matches_row(event: &PayloadMetadataEvent, row: &TrafficRow) -> bool {
    if row.is_group {
        return event.endpoint.kind == row.endpoint.kind && event.group_name == row.display_name;
    }

    event.endpoint == row.endpoint
}

fn format_event_age(seen_at: u64) -> String {
    let seen_at = std::time::UNIX_EPOCH + Duration::from_secs(seen_at);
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

    pub fn selected_index(&self) -> usize {
        self.selected_index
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
    ToggleAnomalyFilter,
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
    let anomaly_marker = anomaly_row_marker(row.anomaly_summary.as_ref());
    let anomaly_width = if anomaly_marker.is_some() { 2 } else { 0 };
    let watchlist_width = if row.watchlist_label.is_some() { 2 } else { 0 };
    let tree_prefix = if row.depth == 0 {
        ""
    } else if is_last_child {
        "└─ "
    } else {
        "├─ "
    };
    let display_budget = MAX_DOMAIN_DISPLAY_CHARS
        .saturating_sub(anomaly_width + watchlist_width + tree_prefix.chars().count())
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
    let mut spans: Vec<Span<'static>> = Vec::new();
    if let Some((marker, style)) = anomaly_marker {
        spans.push(Span::styled(format!("{marker} "), style));
    }
    if let Some(matched) = row.watchlist_label {
        let (marker, style) = watchlist_marker(matched.label);
        spans.push(Span::styled(format!("{marker} "), style));
    }
    spans.push(Span::styled(
        name,
        if is_group { group_style } else { Style::new() },
    ));
    let name_cell = if spans.len() == 1
        && !is_group
        && anomaly_marker.is_none()
        && row.watchlist_label.is_none()
    {
        Cell::from(spans.remove(0).content.into_owned())
    } else if spans.len() == 1 && is_group {
        Cell::from(spans.remove(0).content.into_owned()).style(group_style)
    } else {
        Cell::from(Line::from(spans))
    };
    let source_cell = if is_group {
        Cell::from(source).style(group_style)
    } else {
        Cell::from(source)
    };

    let table_row = Row::new([
        name_cell,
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

fn anomaly_row_marker(summary: Option<&AnomalySummary>) -> Option<(char, Style)> {
    let summary = summary?;
    if summary.is_empty() {
        return None;
    }
    let severity = summary.max_severity?;
    Some(anomaly_severity_marker(severity))
}

fn anomaly_severity_marker(severity: AnomalySeverity) -> (char, Style) {
    match severity {
        AnomalySeverity::High => (
            '!',
            Style::new().fg(Color::Red).add_modifier(Modifier::BOLD),
        ),
        AnomalySeverity::Warning => ('!', Style::new().fg(Color::Yellow)),
        AnomalySeverity::Info => ('i', Style::new().fg(Color::Cyan)),
    }
}

fn anomaly_severity_label(severity: AnomalySeverity) -> &'static str {
    match severity {
        AnomalySeverity::High => "high",
        AnomalySeverity::Warning => "warning",
        AnomalySeverity::Info => "info",
    }
}

fn anomaly_reason_label(reason: AnomalyReason) -> &'static str {
    match reason {
        AnomalyReason::FirstSeen => "first-seen",
        AnomalyReason::VolumeSpike => "volume-spike",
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

    rows.get(index + 1)
        .map(|next| next.depth == 0)
        .unwrap_or(true)
}

fn visible_totals(rows: &[TrafficRow]) -> (u64, u64) {
    rows.iter()
        .filter(|row| row.is_group)
        .fold((0, 0), |(downloaded, uploaded), row| {
            (downloaded + row.download_total, uploaded + row.upload_total)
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
        assert_eq!(
            ui_action_for_key(KeyCode::Char('a')),
            Some(UiAction::ToggleAnomalyFilter)
        );
    }

    #[test]
    fn help_text_mentions_watchlist_shortcuts() {
        let text = help_text();

        assert!(text.contains("w       Mark selected row as watched"));
        assert!(text.contains("t       Mark selected row as trusted"));
        assert!(text.contains("x       Mark selected row as ignored"));
        assert!(text.contains("r       Remove selected row watchlist rule"));
        assert!(text.contains("g       Cycle flow filter"));
        assert!(text.contains("a       Cycle anomaly filter"));
    }

    #[test]
    fn anomaly_row_marker_reflects_severity() {
        assert!(anomaly_row_marker(None).is_none());
        let empty = AnomalySummary::default();
        assert!(anomaly_row_marker(Some(&empty)).is_none());
        let high = AnomalySummary {
            max_severity: Some(AnomalySeverity::High),
            alerts: Vec::new(),
            child_alert_count: 1,
            latest_observed_at: Some(120),
        };
        assert_eq!(anomaly_row_marker(Some(&high)).unwrap().0, '!');
        let warning = AnomalySummary {
            max_severity: Some(AnomalySeverity::Warning),
            alerts: Vec::new(),
            child_alert_count: 1,
            latest_observed_at: Some(120),
        };
        assert_eq!(anomaly_row_marker(Some(&warning)).unwrap().0, '!');
        let info = AnomalySummary {
            max_severity: Some(AnomalySeverity::Info),
            alerts: Vec::new(),
            child_alert_count: 1,
            latest_observed_at: Some(120),
        };
        assert_eq!(anomaly_row_marker(Some(&info)).unwrap().0, 'i');
    }

    #[test]
    fn metadata_text_includes_anomaly_section_when_summary_present() {
        use crate::anomaly::{AnomalyAlert, AnomalyKey};
        use crate::packet::TrafficDirection;

        let endpoint = Endpoint {
            kind: EndpointKind::Domain,
            name: "api.example.com".to_string(),
            source: AttributionSource::TlsSni,
            protocol: IpProtocol::Tcp,
        };
        let alert = AnomalyAlert {
            key: AnomalyKey::new(endpoint.clone(), TrafficDirection::Download),
            window_start: 0,
            reason: AnomalyReason::VolumeSpike,
            severity: AnomalySeverity::Warning,
            score: 60,
            current_bytes: 1_000_000,
            baseline_bytes: Some(100_000),
            baseline_samples: Some(48),
            ratio: Some(10.0),
            mad_score: Some(5.0),
            observed_at: 120,
        };
        let summary = AnomalySummary {
            max_severity: Some(AnomalySeverity::Warning),
            alerts: vec![alert],
            child_alert_count: 0,
            latest_observed_at: Some(120),
        };
        let view = TrafficView {
            rows: vec![TrafficRow {
                endpoint: endpoint.clone(),
                display_name: "api.example.com".to_string(),
                depth: 1,
                is_group: false,
                download_total: 1_000_000,
                upload_total: 0,
                download_rate: 0.0,
                upload_rate: 0.0,
                last_seen: UNIX_EPOCH + Duration::from_secs(120),
                watchlist_label: None,
                watchlist_label_in: None,
                watchlist_label_out: None,
                anomaly_summary: Some(summary),
            }],
            capture_status: CaptureStatus::NoInterface,
            metadata_events: Vec::new(),
            watchlist_rules: Vec::new(),
            watchlist_filter: WatchlistFilter::Default,
            flow_filter: FlowFilter::All,
            anomaly_filter: AnomalyFilter::Active,
        };

        let text = metadata_text(&view, view.rows.first());

        assert!(text.contains("Anomaly: warning (1 alert"));
        assert!(text.contains("volume-spike"));
    }

    #[test]
    fn metadata_text_omits_anomaly_section_when_summary_empty() {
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
                watchlist_label: None,
                watchlist_label_in: None,
                watchlist_label_out: None,
                anomaly_summary: None,
            }],
            capture_status: CaptureStatus::NoInterface,
            metadata_events: Vec::new(),
            watchlist_rules: Vec::new(),
            watchlist_filter: WatchlistFilter::Default,
            flow_filter: FlowFilter::All,
            anomaly_filter: AnomalyFilter::All,
        };

        let text = metadata_text(&view, view.rows.first());

        assert!(!text.contains("Anomaly:"));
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
            anomaly_summary: None,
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
                anomaly_summary: None,
            }],
            capture_status: CaptureStatus::NoInterface,
            metadata_events: Vec::new(),
            watchlist_rules: Vec::new(),
            watchlist_filter: WatchlistFilter::Default,
            flow_filter: FlowFilter::All,
            anomaly_filter: AnomalyFilter::All,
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
                anomaly_summary: None,
            }],
            capture_status: CaptureStatus::NoInterface,
            metadata_events: Vec::new(),
            watchlist_rules: vec![WatchlistRuleSnapshot {
                id: NonZeroU32::new(7).unwrap(),
                target_kind: "exact_domain".to_string(),
                target_value: "api.example.com".to_string(),
                protocol: Some("tcp".to_string()),
                direction: None,
            }],
            watchlist_filter: WatchlistFilter::Default,
            flow_filter: FlowFilter::All,
            anomaly_filter: AnomalyFilter::All,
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

    fn traffic_row(
        name: &str,
        is_group: bool,
        download_total: u64,
        upload_total: u64,
    ) -> TrafficRow {
        TrafficRow {
            endpoint: Endpoint {
                kind: EndpointKind::Domain,
                name: name.to_string(),
                source: AttributionSource::TlsSni,
                protocol: IpProtocol::Tcp,
            },
            display_name: name.to_string(),
            depth: if is_group { 0 } else { 1 },
            is_group,
            download_total,
            upload_total,
            download_rate: 0.0,
            upload_rate: 0.0,
            last_seen: UNIX_EPOCH,
            watchlist_label: None,
            watchlist_label_in: None,
            watchlist_label_out: None,
            anomaly_summary: None,
        }
    }
}
