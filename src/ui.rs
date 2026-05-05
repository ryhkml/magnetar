use crate::app::{App, PayloadMetadataEvent, SortMode, TrafficRow};
use crate::attribution::AttributionSource;
use crate::capture::CaptureStatus;
use crate::format::{format_age, format_bits_from_bytes, format_rate};
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table};
use std::io;
use std::time::{Duration, Instant};

const KEY_REPEAT_GUARD: Duration = Duration::from_millis(100);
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
    debounce: KeyDebounce,
}

pub struct TrafficView {
    pub rows: Vec<TrafficRow>,
    pub capture_status: CaptureStatus,
    pub metadata_events: Vec<PayloadMetadataEvent>,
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
            debounce: KeyDebounce::default(),
        })
    }

    pub fn draw(&mut self, app: &mut App, capture_status: &CaptureStatus) -> io::Result<()> {
        let view = TrafficView {
            rows: app.rows(Instant::now()),
            capture_status: capture_status.clone(),
            metadata_events: app.metadata_events(),
        };
        self.draw_view(&view)
    }

    pub fn draw_view(&mut self, view: &TrafficView) -> io::Result<()> {
        let rows = &view.rows;
        let interface_status = interface_status(&view.capture_status);
        let total_rows = rows.len();
        let (total_downloaded, total_uploaded) = visible_totals(rows);
        let totals_text = format!(
            "Downloaded {} | Uploaded {}",
            format_bits_from_bytes(total_downloaded),
            format_bits_from_bytes(total_uploaded),
        );
        let mut scroll_offset = self.scroll_offset;
        let mut selected_index = self.selected_index;
        let show_help = self.show_help;
        let show_info = self.show_info;
        let show_metadata = self.show_metadata;

        self.terminal.draw(|frame| {
            let [body, footer] =
                Layout::vertical([Constraint::Min(1), Constraint::Length(2)]).areas(frame.area());
            let visible_rows = body.height.saturating_sub(3) as usize;
            selected_index = selected_index.min(total_rows.saturating_sub(1));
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
                    "Domain",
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
                    " | h Help | i Info | Enter Preview | {}/{}",
                    total_rows.min(selected_index + 1),
                    total_rows,
                )),
            ]);

            frame.render_widget(table, body);
            frame.render_widget(Paragraph::new(controls_line), controls);
            frame.render_widget(Paragraph::new(totals_text.as_str()), totals);

            if show_help {
                let area = centered_rect(54, 15, frame.area());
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
                let metadata = Paragraph::new(metadata_text(view, selected_index)).block(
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

        let action = match key.code {
            KeyCode::Char('q') => UiAction::Quit,
            KeyCode::Char('d') => UiAction::Sort(SortMode::DownloadRate),
            KeyCode::Char('u') => UiAction::Sort(SortMode::UploadRate),
            KeyCode::Char('D') => UiAction::Sort(SortMode::Downloaded),
            KeyCode::Char('U') => UiAction::Sort(SortMode::Uploaded),
            KeyCode::Char('n') => UiAction::Sort(SortMode::Name),
            KeyCode::Char('h') => UiAction::ToggleHelp,
            KeyCode::Char('i') => UiAction::ToggleInfo,
            KeyCode::Char('v') => UiAction::ToggleHidden,
            KeyCode::Enter => UiAction::ToggleMetadata,
            KeyCode::Up => UiAction::MoveUp,
            KeyCode::Down => UiAction::MoveDown,
            _ => return Ok(None),
        };

        Ok(Some(action))
    }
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

fn metadata_text(view: &TrafficView, selected_index: usize) -> String {
    let Some(row) = view.rows.get(selected_index) else {
        return "No row selected.\nEsc       Close preview".to_string();
    };

    let mut text = format!(
        "Name: {}\nSource: {}\nFlow: {}\nDownloaded: {}\nUploaded: {}\nLast Seen: {}\n\nRecent Metadata:\n",
        row.display_name,
        if row.is_group {
            "Group"
        } else {
            source_label(row.endpoint.source)
        },
        flow_label(row),
        format_bits_from_bytes(row.download_total),
        format_bits_from_bytes(row.upload_total),
        format_age(row.last_seen),
    );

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

fn metadata_event_matches_row(event: &PayloadMetadataEvent, row: &TrafficRow) -> bool {
    if row.is_group {
        return event.endpoint.kind == row.endpoint.kind && event.group_name == row.display_name;
    }

    event.endpoint.kind == row.endpoint.kind
        && event.endpoint.source == row.endpoint.source
        && event.display_name == row.display_name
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
    }

    pub fn toggle_help(&mut self) {
        self.show_help = !self.show_help;
        if self.show_help {
            self.show_info = false;
            self.show_metadata = false;
        }
    }

    pub fn toggle_info(&mut self) {
        self.show_info = !self.show_info;
        if self.show_info {
            self.show_help = false;
            self.show_metadata = false;
        }
    }

    pub fn toggle_metadata(&mut self) {
        self.show_metadata = !self.show_metadata;
        if self.show_metadata {
            self.show_help = false;
            self.show_info = false;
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
    let display_name = truncate_domain_display_name(&row.display_name);
    let name = if row.depth == 0 {
        display_name
    } else if is_last_child {
        format!("└─ {display_name}")
    } else {
        format!("├─ {display_name}")
    };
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
    let name_cell = if is_group {
        Cell::from(name).style(group_style)
    } else {
        Cell::from(name)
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
        Cell::from(format_bits_from_bytes(row.download_total)),
        Cell::from(format_bits_from_bytes(row.upload_total)),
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
}
