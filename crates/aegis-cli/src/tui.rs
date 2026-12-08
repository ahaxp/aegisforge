//! Interactive terminal dashboard.
//!
//! Bare `aegis` opens the welcome screen and then the dashboard; `aegis tui`
//! skips the greeting. Read-only by design: the dashboard renders the store
//! snapshot and never starts tools.
//!
//! Keys: `q`/`Esc` quit, `←`/`→`/`Tab` switch tabs, `↑`/`↓` or `j`/`k` move the
//! selection, `Home`/`End` jump to the first/last row, `l` toggles the interface
//! language, `r` reloads the snapshot.

use std::time::{Duration as StdDuration, Instant};

use aegis_core::model::{Finding, RunStatus, Severity, ToolRun};
use aegis_core::{translate, Lang, TargetScope};
use aegis_db::{Stats, Store};
use chrono::Local;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use ratatui::buffer::Buffer;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Cell, Paragraph, Row, Table, Tabs, Widget, Wrap,
};
use ratatui::Frame;

use crate::app::App;
use crate::error::CliError;

const TAB_COUNT: usize = 3;
/// How long the welcome screen stays up before the dashboard takes over.
const SPLASH_DURATION: StdDuration = StdDuration::from_millis(2_400);
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Hacker-green accent: the banner, active tabs and counters.
const NEON: Color = Color::Rgb(0, 255, 170);
/// Secondary accent for taglines and borders.
const CYAN: Color = Color::Rgb(70, 210, 255);
/// Labels, separators and hints.
const DIM: Color = Color::Rgb(110, 122, 135);
/// Warning accent for a missing scope file and the blinking hint.
const AMBER: Color = Color::Rgb(255, 200, 90);
/// Background of the selected table row and of the key chips.
const SELECTED_BG: Color = Color::Rgb(22, 52, 62);
/// Near-black teal behind the welcome card, so the rain stays behind it.
const CARD_BG: Color = Color::Rgb(6, 14, 18);
/// Panel borders.
const FRAME: Color = Color::Rgb(0, 120, 100);

/// Banner glyphs: five letters, five rows each, one column of air between them.
const GLYPHS: [&[&str; 5]; 5] = [
    &[" ███ ", "█   █", "█████", "█   █", "█   █"],
    &["█████", "█    ", "████ ", "█    ", "█████"],
    &[" ████", "█    ", "█  ██", "█   █", " ████"],
    &["█████", "  █  ", "  █  ", "  █  ", "█████"],
    &[" ████", "█    ", " ███ ", "    █", "████ "],
];

/// Glyphs of the rain: bytes, so a column does not need a table of strings.
const RAIN: &[u8] = b"01<>[]{}()/\\|=+-*#$%&@abcdefxyz";

#[derive(Debug)]
struct Dashboard {
    tab: usize,
    lang: Lang,
    stats: Stats,
    findings: Vec<Finding>,
    runs: Vec<ToolRun>,
    selection: usize,
    /// The welcome screen is up until it times out or a key is pressed.
    splash: bool,
    scope_ready: bool,
    engagement: Option<String>,
    started: Instant,
}

impl Dashboard {
    /// Takes the snapshot the dashboard renders, without touching the store.
    fn open(app: &App, store: &Store, splash: bool) -> Result<Self, CliError> {
        let scope_path = app.resolve(&app.config.scope_path);
        let engagement = std::fs::read_to_string(&scope_path)
            .ok()
            .and_then(|text| serde_json::from_str::<TargetScope>(&text).ok())
            .map(|scope| scope.engagement);
        Ok(Dashboard {
            tab: 0,
            lang: app.lang,
            stats: store.stats()?,
            findings: store.list_findings()?,
            runs: store.list_runs()?,
            selection: 0,
            splash,
            scope_ready: scope_path.is_file(),
            engagement,
            started: Instant::now(),
        })
    }

    /// Number of selectable rows on the active tab.
    fn rows(&self) -> usize {
        match self.tab {
            1 => self.findings.len(),
            2 => self.runs.len(),
            _ => 0,
        }
    }

    fn select_tab(&mut self, tab: usize) {
        self.tab = tab;
        self.selection = 0;
    }

    fn move_selection(&mut self, delta: isize) {
        let rows = self.rows();
        if rows == 0 {
            self.selection = 0;
            return;
        }
        let next = self.selection as isize + delta;
        self.selection = next.clamp(0, rows as isize - 1) as usize;
    }

    /// Jumps to the last row of the active table.
    fn select_last(&mut self) {
        self.selection = self.rows().saturating_sub(1);
    }

    /// Re-reads the store, so evidence written by another terminal shows up.
    fn reload(&mut self, store: &Store) -> Result<(), CliError> {
        self.stats = store.stats()?;
        self.findings = store.list_findings()?;
        self.runs = store.list_runs()?;
        let rows = self.rows();
        if self.selection >= rows {
            self.selection = rows.saturating_sub(1);
        }
        Ok(())
    }
}

/// Runs the dashboard until the operator quits.
pub fn run(app: &App, splash: bool) -> Result<u8, CliError> {
    let store = app.store()?;
    let mut dashboard = Dashboard::open(app, &store, splash)?;
    let mut terminal = ratatui::init();
    let result = event_loop(&mut terminal, &mut dashboard, &store);
    ratatui::restore();
    result
}

fn event_loop(
    terminal: &mut ratatui::DefaultTerminal,
    dashboard: &mut Dashboard,
    store: &Store,
) -> Result<u8, CliError> {
    loop {
        terminal.draw(|frame| draw(frame, dashboard))?;
        if dashboard.splash && dashboard.started.elapsed() >= SPLASH_DURATION {
            dashboard.splash = false;
        }
        if !event::poll(StdDuration::from_millis(120))? {
            continue;
        }
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.kind != KeyEventKind::Press {
            continue;
        }
        // The greeting is dismissed by any key, including `q`: the operator
        // asked for the workbench, not for a shortcut quiz.
        if dashboard.splash {
            dashboard.splash = false;
            continue;
        }
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => return Ok(0),
            KeyCode::Right | KeyCode::Tab => dashboard.select_tab(next_tab(dashboard.tab)),
            KeyCode::Left | KeyCode::BackTab => dashboard.select_tab(previous_tab(dashboard.tab)),
            KeyCode::Up | KeyCode::Char('k') => dashboard.move_selection(-1),
            KeyCode::Down | KeyCode::Char('j') => dashboard.move_selection(1),
            KeyCode::Home => dashboard.selection = 0,
            KeyCode::End => dashboard.select_last(),
            KeyCode::Char('l') => dashboard.lang = dashboard.lang.toggled(),
            KeyCode::Char('r') => dashboard.reload(store)?,
            _ => {}
        }
    }
}

fn next_tab(current: usize) -> usize {
    (current + 1) % TAB_COUNT
}

fn previous_tab(current: usize) -> usize {
    (current + TAB_COUNT - 1) % TAB_COUNT
}

fn draw(frame: &mut Frame<'_>, dashboard: &Dashboard) {
    if dashboard.splash {
        draw_splash(frame, dashboard);
        return;
    }

    let areas = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(5),
            Constraint::Length(1),
        ])
        .split(frame.area());

    header(frame, areas[0], dashboard);
    tabs(frame, areas[1], dashboard);

    match dashboard.tab {
        0 => overview(frame, areas[2], dashboard),
        1 => findings_view(frame, areas[2], dashboard),
        _ => frame.render_widget(runs_table(dashboard), areas[2]),
    }

    footer(frame, areas[3], dashboard);
}

// ---------------------------------------------------------------- welcome ---

/// The greeting: ASCII banner over a code rain, a boot bar, then a way in.
fn draw_splash(frame: &mut Frame<'_>, dashboard: &Dashboard) {
    let area = frame.area();
    if area.width < 46 || area.height < 16 {
        compact_splash(frame, dashboard);
        return;
    }

    let elapsed = dashboard.started.elapsed().as_millis() as u64;
    frame.render_widget(Rain { tick: elapsed / 90 }, area);

    let lines = splash_lines(dashboard, elapsed);
    let width = area.width.min(66);
    let height = (lines.len() as u16 + 2).min(area.height);
    let card = centered(area, width, height);
    // Fill the card first: without it the rain would show through the text.
    frame.render_widget(CardFill, card);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(NEON))
        .title(Span::styled(
            format!(" AEGISFORGE · v{VERSION} "),
            Style::default().fg(NEON).add_modifier(Modifier::BOLD),
        ));
    let inner = block.inner(card);
    frame.render_widget(block, card);
    frame.render_widget(Paragraph::new(lines).alignment(Alignment::Center), inner);
}

/// Everything inside the welcome card, revealed a line at a time.
fn splash_lines(dashboard: &Dashboard, elapsed: u64) -> Vec<Line<'static>> {
    let banner = banner_lines();
    let revealed = (1 + elapsed / 90).min(banner.len() as u64) as usize;

    let mut lines: Vec<Line> = vec![Line::from("")];
    for (index, line) in banner.iter().take(revealed).enumerate() {
        lines.push(Line::from(Span::styled(
            line.clone(),
            Style::default().fg(gradient(index, banner.len())),
        )));
    }
    for _ in revealed..banner.len() {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(Span::styled(
        "F  O  R  G  E",
        Style::default().fg(DIM).add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(Span::styled(
        translate(dashboard.lang, "tui.subtitle"),
        Style::default().fg(CYAN),
    )));
    lines.push(Line::from(""));
    lines.push(boot_line(dashboard, elapsed));
    lines.push(status_line(dashboard));
    lines.push(Line::from(""));
    let blink = elapsed / 520 % 2 == 0;
    let hint = if blink {
        Style::default().fg(AMBER).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(DIM)
    };
    lines.push(Line::from(Span::styled(
        translate(dashboard.lang, "tui.welcome.press"),
        hint,
    )));
    lines
}

/// `initializing workbench ███████░░░░░ 58%` — the bar fills over the splash.
fn boot_line(dashboard: &Dashboard, elapsed: u64) -> Line<'static> {
    const WIDTH: u64 = 20;
    let total = SPLASH_DURATION.as_millis() as u64;
    let percent = (elapsed * 100 / total).min(100);
    let filled = (percent * WIDTH / 100) as usize;
    let mut bar = String::with_capacity(WIDTH as usize);
    bar.push_str(&"█".repeat(filled));
    bar.push_str(&"░".repeat(WIDTH as usize - filled));
    Line::from(vec![
        Span::styled(
            format!("{} ", translate(dashboard.lang, "tui.boot")),
            Style::default().fg(CYAN),
        ),
        Span::styled(bar, Style::default().fg(NEON)),
        Span::styled(format!(" {percent:>3}%"), Style::default().fg(DIM)),
    ])
}

/// No room for the banner: a short greeting still beats a blank screen.
fn compact_splash(frame: &mut Frame<'_>, dashboard: &Dashboard) {
    let elapsed = dashboard.started.elapsed().as_millis() as u64;
    let lines = vec![
        Line::from(Span::styled(
            "AEGISFORGE",
            Style::default().fg(NEON).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            translate(dashboard.lang, "tui.subtitle"),
            Style::default().fg(CYAN),
        )),
        Line::from(""),
        boot_line(dashboard, elapsed),
        Line::from(""),
        Line::from(Span::styled(
            translate(dashboard.lang, "tui.welcome.press"),
            Style::default().fg(AMBER),
        )),
    ];
    frame.render_widget(
        Paragraph::new(lines).alignment(Alignment::Center),
        frame.area(),
    );
}

/// Clears the cells behind the welcome card, symbols included.
struct CardFill;

impl Widget for CardFill {
    fn render(self, area: Rect, buf: &mut Buffer) {
        for y in area.top()..area.bottom() {
            for x in area.left()..area.right() {
                let cell = &mut buf[(x, y)];
                cell.set_symbol(" ");
                cell.set_style(Style::default().bg(CARD_BG));
            }
        }
    }
}

/// Code rain behind the greeting: one falling column every few cells.
struct Rain {
    tick: u64,
}

impl Widget for Rain {
    fn render(self, area: Rect, buf: &mut Buffer) {
        if area.width < 24 || area.height < 10 {
            return;
        }
        for column in (area.x..area.right()).step_by(3) {
            let seed = (column as u64)
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .wrapping_add(0x2545_F491);
            let seed = seed ^ (seed >> 17);
            let len = 4 + (seed % 8);
            let speed = 1 + (seed >> 8) % 3;
            let travel = area.height as u64 + len;
            let head = (self.tick / speed + (seed >> 16) % travel) % travel;
            for index in 0..len.min(head + 1) {
                let y = area.y + (head - index) as u16;
                if y >= buf.area.bottom() {
                    continue;
                }
                let fade = index as f32 / len as f32;
                let green = (150.0 * (1.0 - fade) + 24.0) as u8;
                let color = if index == 0 {
                    Color::Rgb(180, 255, 220)
                } else {
                    Color::Rgb(0, green, (green as f32 * 0.45) as u8)
                };
                let glyph = RAIN[((seed >> 3) as usize + index as usize * 5) % RAIN.len()] as char;
                let cell = &mut buf[(column, y)];
                cell.set_symbol(&glyph.to_string());
                cell.set_style(Style::default().fg(color));
            }
        }
    }
}

fn status_line(dashboard: &Dashboard) -> Line<'static> {
    let mut spans = vec![Span::styled(
        format!("{} ", translate(dashboard.lang, "tui.welcome.engagement")),
        Style::default().fg(DIM),
    )];
    match &dashboard.engagement {
        Some(name) => spans.push(Span::styled(
            name.clone(),
            Style::default().fg(NEON).add_modifier(Modifier::BOLD),
        )),
        None => spans.push(Span::styled("—", Style::default().fg(DIM))),
    }
    spans.push(Span::styled("   ·   ", Style::default().fg(DIM)));
    spans.push(Span::styled(
        format!("{} ", translate(dashboard.lang, "tui.welcome.scope")),
        Style::default().fg(DIM),
    ));
    if dashboard.scope_ready {
        spans.push(Span::styled(
            translate(dashboard.lang, "tui.welcome.scope_ready"),
            Style::default().fg(NEON).add_modifier(Modifier::BOLD),
        ));
    } else {
        spans.push(Span::styled(
            translate(dashboard.lang, "tui.welcome.scope_missing"),
            Style::default().fg(AMBER),
        ));
    }
    Line::from(spans)
}

fn banner_lines() -> Vec<String> {
    (0..5)
        .map(|row| {
            GLYPHS
                .iter()
                .map(|glyph| glyph[row])
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect()
}

/// Cyan-to-green sweep down the banner, so it reads like a neon sign.
fn gradient(row: usize, rows: usize) -> Color {
    let t = if rows <= 1 {
        0.0
    } else {
        row as f32 / (rows - 1) as f32
    };
    let mix = |start: u8, end: u8| (start as f32 + (end as f32 - start as f32) * t).round() as u8;
    Color::Rgb(mix(70, 0), mix(210, 255), mix(255, 170))
}

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);
    Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    }
}

// --------------------------------------------------------------- dashboard ---

fn header(frame: &mut Frame<'_>, area: Rect, dashboard: &Dashboard) {
    let block = panel("").border_style(Style::default().fg(FRAME));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let columns = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(24), Constraint::Length(38)])
        .split(inner);

    let title = Line::from(vec![
        Span::styled(
            "AEGISFORGE",
            Style::default().fg(NEON).add_modifier(Modifier::BOLD),
        ),
        Span::styled("  ·  ", Style::default().fg(DIM)),
        Span::styled(
            translate(dashboard.lang, "tui.subtitle"),
            Style::default().fg(CYAN),
        ),
    ]);
    frame.render_widget(Paragraph::new(title), columns[0]);

    // A slow pulse reads as "the workbench is alive" without moving numbers.
    let pulse = dashboard.started.elapsed().as_millis() / 600 % 2 == 0;
    let scope_color = if dashboard.scope_ready { NEON } else { AMBER };
    let dot = if pulse { scope_color } else { FRAME };
    let mut spans = vec![Span::styled("● ", Style::default().fg(dot))];
    match &dashboard.engagement {
        Some(engagement) => spans.push(Span::styled(
            truncate(engagement, 14),
            Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
        )),
        None => spans.push(Span::styled("—", Style::default().fg(DIM))),
    }
    spans.push(Span::styled(" ", Style::default()));
    spans.push(Span::styled(
        if dashboard.scope_ready { "✓" } else { "!" },
        Style::default()
            .fg(scope_color)
            .add_modifier(Modifier::BOLD),
    ));
    spans.push(Span::styled("  ·  ", Style::default().fg(FRAME)));
    spans.push(Span::styled(
        lang_code(dashboard.lang),
        Style::default().fg(NEON).add_modifier(Modifier::BOLD),
    ));
    spans.push(Span::styled("  ·  ", Style::default().fg(FRAME)));
    spans.push(Span::styled("◷ ", Style::default().fg(FRAME)));
    spans.push(Span::styled(
        Local::now().format("%H:%M:%S").to_string(),
        Style::default().fg(CYAN),
    ));
    spans.push(Span::styled(" ", Style::default()));
    frame.render_widget(
        Paragraph::new(Line::from(spans)).alignment(Alignment::Right),
        columns[1],
    );
}

fn tabs(frame: &mut Frame<'_>, area: Rect, dashboard: &Dashboard) {
    let titles = vec![
        Line::from(format!(
            " {} ",
            translate(dashboard.lang, "tui.tab.overview")
        )),
        Line::from(format!(
            " {} · {} ",
            translate(dashboard.lang, "tui.tab.findings"),
            dashboard.findings.len()
        )),
        Line::from(format!(
            " {} · {} ",
            translate(dashboard.lang, "tui.tab.runs"),
            dashboard.runs.len()
        )),
    ];
    let tabs = Tabs::new(titles)
        .select(dashboard.tab)
        .divider(Span::styled(" ", Style::default()))
        .block(panel(""))
        .style(Style::default().fg(DIM))
        .highlight_style(
            Style::default()
                .fg(CARD_BG)
                .bg(NEON)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_widget(tabs, area);
}

fn footer(frame: &mut Frame<'_>, area: Rect, dashboard: &Dashboard) {
    let columns = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(20), Constraint::Length(10)])
        .split(area);

    let keys = [
        ("q", "tui.key.quit"),
        ("←/→", "tui.key.tabs"),
        ("↑/↓", "tui.key.select"),
        ("l", "tui.key.lang"),
        ("r", "tui.key.refresh"),
    ];
    let mut spans = Vec::new();
    for (index, (key, label)) in keys.iter().enumerate() {
        if index > 0 {
            spans.push(Span::styled("  ", Style::default()));
        }
        spans.push(Span::styled(
            format!(" {key} "),
            Style::default()
                .fg(CARD_BG)
                .bg(SELECTED_BG)
                .add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(
            format!(" {}", translate(dashboard.lang, label)),
            Style::default().fg(DIM),
        ));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), columns[0]);
    frame.render_widget(
        Paragraph::new(format!("v{VERSION}"))
            .alignment(Alignment::Right)
            .style(Style::default().fg(DIM)),
        columns[1],
    );
}

/// Overview: counters and severity bars on the left, newest runs on the right.
fn overview(frame: &mut Frame<'_>, area: Rect, dashboard: &Dashboard) {
    let columns = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(area);

    let mut lines = totals_grid(&dashboard.stats);
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        translate(dashboard.lang, "tui.overview.risk").to_uppercase(),
        Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
    )));

    let bar_width = area.width.saturating_sub(18).clamp(4, 32) as usize;
    let max = Severity::ALL
        .iter()
        .map(|severity| count(dashboard, *severity))
        .max()
        .unwrap_or(0);
    for severity in Severity::ALL.iter().rev() {
        let total = count(dashboard, *severity);
        let filled = total
            .saturating_mul(bar_width)
            .checked_div(max)
            .unwrap_or(0);
        let bar = format!("{}{}", "█".repeat(filled), "·".repeat(bar_width - filled));
        lines.push(Line::from(vec![
            Span::styled(
                format!("{:<9}", severity.as_str().to_uppercase()),
                Style::default()
                    .fg(severity_color(*severity))
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!("{total:>4} "), Style::default().fg(Color::Gray)),
            Span::styled(bar, Style::default().fg(severity_color(*severity))),
        ]));
    }

    lines.push(Line::from(""));
    if dashboard.findings.is_empty() && dashboard.runs.is_empty() {
        lines.push(Line::from(Span::styled(
            translate(dashboard.lang, "tui.empty"),
            Style::default().fg(DIM),
        )));
    }
    frame.render_widget(
        Paragraph::new(lines).block(panel(translate(dashboard.lang, "tui.overview.title"))),
        columns[0],
    );

    let mut latest: Vec<Line> = Vec::new();
    for run in dashboard.runs.iter().rev().take(10) {
        latest.push(Line::from(vec![
            Span::styled("● ", Style::default().fg(status_color(run.status))),
            Span::styled(
                format!("{:<11}", run.status.as_str()),
                Style::default()
                    .fg(status_color(run.status))
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{} ", truncate(&run.tool_id, 10)),
                Style::default().fg(CYAN),
            ),
            Span::styled(truncate(&run.target, 18), Style::default().fg(DIM)),
        ]));
    }
    if latest.is_empty() {
        latest.push(Line::from(Span::styled(
            translate(dashboard.lang, "tui.empty"),
            Style::default().fg(DIM),
        )));
    }
    frame.render_widget(
        Paragraph::new(latest)
            .wrap(Wrap { trim: true })
            .block(panel(translate(dashboard.lang, "tui.runs.latest"))),
        columns[1],
    );
}

/// Counters in two columns, so five numbers do not spill out of the panel.
fn totals_grid(stats: &Stats) -> Vec<Line<'static>> {
    let cells = [
        ("RUNS", stats.runs),
        ("FINDINGS", stats.findings),
        ("ASSETS", stats.assets),
        ("ARTIFACTS", stats.artifacts),
        ("SERVICES", stats.services),
        ("HOSTS", stats.hosts),
    ];
    let mut lines = Vec::new();
    for pair in cells.chunks(2) {
        let mut spans = Vec::new();
        for (index, (label, value)) in pair.iter().enumerate() {
            if index > 0 {
                spans.push(Span::styled("     ", Style::default()));
            }
            spans.push(Span::styled(
                format!("{label:<10}"),
                Style::default().fg(DIM),
            ));
            spans.push(Span::styled(
                format!("{value:>5}"),
                Style::default().fg(NEON).add_modifier(Modifier::BOLD),
            ));
        }
        lines.push(Line::from(spans));
    }
    lines
}

fn count(dashboard: &Dashboard, severity: Severity) -> usize {
    dashboard
        .stats
        .by_severity
        .get(severity.as_str())
        .copied()
        .unwrap_or(0)
}

/// Findings table on the left, the selected finding on the right.
fn findings_view(frame: &mut Frame<'_>, area: Rect, dashboard: &Dashboard) {
    let columns = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(30), Constraint::Length(38)])
        .split(area);
    frame.render_widget(findings_table(dashboard), columns[0]);
    frame.render_widget(finding_detail(dashboard), columns[1]);
}

fn finding_detail(dashboard: &Dashboard) -> Paragraph<'static> {
    let block = panel(translate(dashboard.lang, "tui.detail.title"));
    let Some(finding) = dashboard.findings.get(dashboard.selection) else {
        return Paragraph::new(translate(dashboard.lang, "tui.detail.empty"))
            .style(Style::default().fg(DIM))
            .wrap(Wrap { trim: true })
            .block(block);
    };

    let mut lines: Vec<Line> = vec![
        Line::from(Span::styled(
            format!("{:<9}", finding.severity.as_str().to_uppercase()),
            Style::default()
                .fg(severity_color(finding.severity))
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
    ];
    for (label, value) in [
        ("FINDING", finding.title.clone()),
        ("TARGET", finding.target.clone()),
        ("TOOL", finding.tool_id.clone()),
        (
            "SEEN",
            finding.last_seen.format("%Y-%m-%d %H:%M UTC").to_string(),
        ),
    ] {
        lines.push(Line::from(Span::styled(label, Style::default().fg(DIM))));
        lines.push(Line::from(Span::styled(
            truncate(&value, 120),
            Style::default().fg(Color::Gray),
        )));
        lines.push(Line::from(""));
    }
    if !finding.description.trim().is_empty() {
        lines.push(Line::from(Span::styled(
            translate(dashboard.lang, "tui.detail.description"),
            Style::default().fg(DIM),
        )));
        lines.push(Line::from(Span::styled(
            truncate(&finding.description, 220),
            Style::default().fg(Color::Gray),
        )));
        lines.push(Line::from(""));
    }
    if let Some(evidence) = finding
        .evidence
        .as_deref()
        .filter(|text| !text.trim().is_empty())
    {
        lines.push(Line::from(Span::styled(
            translate(dashboard.lang, "tui.detail.evidence"),
            Style::default().fg(DIM),
        )));
        lines.push(Line::from(Span::styled(
            truncate(evidence, 220),
            Style::default().fg(AMBER),
        )));
    }
    Paragraph::new(lines).wrap(Wrap { trim: true }).block(block)
}

fn findings_table(dashboard: &Dashboard) -> Table<'static> {
    if dashboard.findings.is_empty() {
        return empty_table(dashboard, "tui.findings.title");
    }
    let header = Row::new(vec!["SEVERITY", "FINDING", "TARGET", "TOOL"])
        .style(Style::default().fg(CYAN).add_modifier(Modifier::BOLD));
    let rows = dashboard
        .findings
        .iter()
        .take(200)
        .enumerate()
        .map(|(index, finding)| {
            let row = Row::new(vec![
                Cell::from(finding.severity.as_str().to_uppercase())
                    .style(Style::default().fg(severity_color(finding.severity))),
                Cell::from(finding.title.clone()),
                Cell::from(finding.target.clone()).style(Style::default().fg(Color::Gray)),
                Cell::from(finding.tool_id.clone()).style(Style::default().fg(DIM)),
            ]);
            highlight_if_selected(row, index == dashboard.selection)
        });
    Table::new(
        rows,
        [
            Constraint::Length(9),
            Constraint::Min(20),
            Constraint::Min(12),
            Constraint::Length(8),
        ],
    )
    .header(header)
    .column_spacing(2)
    .block(panel(translate(dashboard.lang, "tui.findings.title")))
}

fn runs_table(dashboard: &Dashboard) -> Table<'static> {
    if dashboard.runs.is_empty() {
        return empty_table(dashboard, "tui.runs.title");
    }
    let header = Row::new(vec!["TOOL", "TARGET", "STATUS", "EXIT", "TIME"])
        .style(Style::default().fg(CYAN).add_modifier(Modifier::BOLD));
    let rows = dashboard
        .runs
        .iter()
        .rev()
        .take(200)
        .enumerate()
        .map(|(index, run)| {
            let row = Row::new(vec![
                Cell::from(run.tool_id.clone()).style(Style::default().fg(CYAN)),
                Cell::from(run.target.clone()).style(Style::default().fg(Color::Gray)),
                Cell::from(run.status.as_str().to_string())
                    .style(Style::default().fg(status_color(run.status))),
                Cell::from(
                    run.exit_code
                        .map(|code| code.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                )
                .style(Style::default().fg(DIM)),
                Cell::from(duration(run)).style(Style::default().fg(DIM)),
            ]);
            highlight_if_selected(row, index == dashboard.selection)
        });
    Table::new(
        rows,
        [
            Constraint::Length(16),
            Constraint::Min(18),
            Constraint::Length(11),
            Constraint::Length(5),
            Constraint::Length(8),
        ],
    )
    .header(header)
    .column_spacing(2)
    .block(panel(translate(dashboard.lang, "tui.runs.title")))
}

/// `3s`, `1m 04s`, `2h 11m` — a run without both timestamps shows a dash.
fn duration(run: &ToolRun) -> String {
    let (Some(start), Some(end)) = (run.started_at, run.finished_at) else {
        return "—".to_string();
    };
    let seconds = (end - start).num_seconds().max(0);
    if seconds >= 3_600 {
        format!("{}h {:02}m", seconds / 3_600, (seconds % 3_600) / 60)
    } else if seconds >= 60 {
        format!("{}m {:02}s", seconds / 60, seconds % 60)
    } else {
        format!("{seconds}s")
    }
}

fn empty_table(dashboard: &Dashboard, title: &'static str) -> Table<'static> {
    Table::new(Vec::<Row<'static>>::new(), [Constraint::Percentage(100)])
        .block(panel(translate(dashboard.lang, title)))
        .column_spacing(2)
}

fn highlight_if_selected(row: Row<'static>, selected: bool) -> Row<'static> {
    if selected {
        row.style(
            Style::default()
                .bg(SELECTED_BG)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        row
    }
}

/// Rounded panel with the shared border palette and an optional title.
fn panel(title: &'static str) -> Block<'static> {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(FRAME));
    if title.is_empty() {
        return block;
    }
    block.title(Span::styled(
        format!(" {title} "),
        Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
    ))
}

/// Keeps a cell value from pushing the layout around.
fn truncate(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_string();
    }
    let mut out: String = text.chars().take(limit).collect();
    out.push('…');
    out
}

fn lang_code(lang: Lang) -> &'static str {
    match lang {
        Lang::Pl => "PL",
        Lang::En => "EN",
        Lang::PlEn => "PL-EN",
    }
}

fn severity_color(severity: Severity) -> Color {
    match severity {
        Severity::Info => Color::Rgb(150, 160, 170),
        Severity::Low => Color::Rgb(90, 170, 255),
        Severity::Medium => Color::Rgb(255, 210, 90),
        Severity::High => Color::Rgb(255, 140, 80),
        Severity::Critical => Color::Rgb(255, 80, 80),
    }
}

fn status_color(status: RunStatus) -> Color {
    match status {
        RunStatus::Succeeded => Color::Rgb(0, 220, 130),
        RunStatus::Failed | RunStatus::Blocked | RunStatus::TimedOut => Color::Rgb(255, 90, 90),
        RunStatus::Interrupted => AMBER,
        RunStatus::Planned | RunStatus::Running => CYAN,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, Utc};

    fn dashboard(lang: Lang, splash: bool) -> Dashboard {
        Dashboard {
            tab: 0,
            lang,
            stats: Stats::default(),
            findings: Vec::new(),
            runs: Vec::new(),
            selection: 0,
            splash,
            scope_ready: true,
            engagement: Some("LAB-2026-001".to_string()),
            started: Instant::now(),
        }
    }

    fn render(dashboard: &Dashboard) -> String {
        let backend = ratatui::backend::TestBackend::new(100, 30);
        let mut terminal = ratatui::Terminal::new(backend).expect("terminal");
        terminal
            .draw(|frame| draw(frame, dashboard))
            .expect("render dashboard");
        terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect()
    }

    #[test]
    fn tabs_cycle_in_both_directions() {
        assert_eq!(next_tab(0), 1);
        assert_eq!(next_tab(TAB_COUNT - 1), 0);
        assert_eq!(previous_tab(0), TAB_COUNT - 1);
        assert_eq!(previous_tab(2), 1);
    }

    #[test]
    fn the_welcome_screen_shows_the_banner_and_the_engagement() {
        let text = render(&dashboard(Lang::En, true));
        assert!(text.contains("AEGISFORGE"));
        assert!(text.contains("LAB-2026-001"));
        assert!(text.contains("press any key"));
        assert!(text.contains("█████"), "banner glyphs should be drawn");
        assert!(text.contains("initializing workbench"));
        assert!(text.contains('%'), "the boot bar should show progress");
    }

    #[test]
    fn the_welcome_screen_falls_back_on_a_small_terminal() {
        let dashboard = dashboard(Lang::En, true);
        let backend = ratatui::backend::TestBackend::new(30, 10);
        let mut terminal = ratatui::Terminal::new(backend).expect("terminal");
        terminal
            .draw(|frame| draw(frame, &dashboard))
            .expect("render greeting");
        let text: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect();
        assert!(text.contains("AEGISFORGE"));
    }

    #[test]
    fn the_boot_bar_fills_over_the_splash() {
        let dashboard = dashboard(Lang::En, true);
        let early = boot_line(&dashboard, 0);
        let late = boot_line(&dashboard, SPLASH_DURATION.as_millis() as u64);
        let text = |line: &Line| -> String {
            line.spans
                .iter()
                .map(|span| span.content.as_ref())
                .collect()
        };
        assert!(text(&early).contains("  0%"));
        assert!(text(&late).contains("100%"));
        assert!(text(&late).contains("████████████████████"));
    }

    #[test]
    fn dashboard_renders_on_a_test_backend() {
        let text = render(&dashboard(Lang::En, false));
        assert!(text.contains("AEGISFORGE"));
        assert!(text.contains("Engagement overview"));
        assert!(text.contains("scope"));
        assert!(text.contains("Latest runs"));
    }

    #[test]
    fn the_findings_tab_shows_the_selected_finding() {
        let mut dashboard = dashboard(Lang::En, false);
        dashboard.tab = 1;
        dashboard.findings = vec![Finding::new(
            "Exposed admin panel",
            Severity::High,
            "nmap",
            "192.0.2.10",
        )];
        dashboard.findings[0].description = "The panel answers without authentication.".to_string();
        let text = render(&dashboard);
        assert!(text.contains("Exposed admin panel"));
        assert!(text.contains("Findings"));
        assert!(text.contains("Details"));
        assert!(text.contains("SEVERITY"));
    }

    #[test]
    fn duration_reads_in_seconds_minutes_and_hours() {
        let mut run = ToolRun::planned("nmap", "192.0.2.10");
        let start = Utc::now();
        run.started_at = Some(start);
        run.finished_at = Some(start);
        assert_eq!(duration(&run), "0s");
        run.finished_at = Some(start + Duration::seconds(75));
        assert_eq!(duration(&run), "1m 15s");
        run.finished_at = Some(start + Duration::seconds(7_920));
        assert_eq!(duration(&run), "2h 12m");
        run.started_at = None;
        assert_eq!(duration(&run), "—");
    }

    #[test]
    fn selection_stays_inside_the_active_table() {
        let mut dashboard = dashboard(Lang::En, false);
        dashboard.tab = 1;
        dashboard.findings = vec![
            Finding::new("first", Severity::High, "nmap", "192.0.2.10"),
            Finding::new("second", Severity::Low, "nmap", "192.0.2.11"),
        ];
        dashboard.move_selection(1);
        assert_eq!(dashboard.selection, 1);
        // One past the last row is clamped, not wrapped.
        dashboard.move_selection(1);
        assert_eq!(dashboard.selection, 1);
        dashboard.move_selection(-5);
        assert_eq!(dashboard.selection, 0);
        dashboard.select_last();
        assert_eq!(dashboard.selection, 1);
        // Switching tabs starts at the top again.
        dashboard.select_tab(0);
        assert_eq!(dashboard.selection, 0);
        assert_eq!(dashboard.rows(), 0);
    }

    #[test]
    fn the_banner_is_wider_than_it_is_tall_and_aligned() {
        let banner = banner_lines();
        assert_eq!(banner.len(), 5);
        let width = banner[0].chars().count();
        assert!(banner.iter().all(|line| line.chars().count() == width));
    }
}
