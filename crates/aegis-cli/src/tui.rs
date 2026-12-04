//! Interactive terminal dashboard.
//!
//! Read-only by design: the dashboard renders the store snapshot and never
//! starts tools. Keys: `q`/`Esc` quit, `Tab`/arrows switch tabs, `l` toggles
//! the interface language.

use std::time::Duration as StdDuration;

use aegis_core::model::{Finding, RunStatus, Severity, ToolRun};
use aegis_core::translate;
use aegis_db::Stats;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, Tabs};
use ratatui::Frame;

use crate::app::App;
use crate::error::CliError;

const TAB_COUNT: usize = 3;

#[derive(Debug)]
struct Dashboard {
    tab: usize,
    lang: aegis_core::Lang,
    stats: Stats,
    findings: Vec<Finding>,
    runs: Vec<ToolRun>,
}

/// Runs the dashboard until the operator quits.
pub fn run(app: &App) -> Result<u8, CliError> {
    let store = app.store()?;
    let mut dashboard = Dashboard {
        tab: 0,
        lang: app.lang,
        stats: store.stats()?,
        findings: store.list_findings()?,
        runs: store.list_runs()?,
    };
    let mut terminal = ratatui::init();
    let result = event_loop(&mut terminal, &mut dashboard);
    ratatui::restore();
    result
}

fn event_loop(
    terminal: &mut ratatui::DefaultTerminal,
    dashboard: &mut Dashboard,
) -> Result<u8, CliError> {
    loop {
        terminal.draw(|frame| draw(frame, dashboard))?;
        if !event::poll(StdDuration::from_millis(250))? {
            continue;
        }
        if let Event::Key(key) = event::read()? {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            match key.code {
                KeyCode::Char('q') | KeyCode::Esc => return Ok(0),
                KeyCode::Right | KeyCode::Tab => dashboard.tab = next_tab(dashboard.tab),
                KeyCode::Left | KeyCode::BackTab => dashboard.tab = previous_tab(dashboard.tab),
                KeyCode::Char('l') => dashboard.lang = dashboard.lang.toggled(),
                _ => {}
            }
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
    let areas = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(5),
            Constraint::Length(1),
        ])
        .split(frame.area());

    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            "AegisForge",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" — "),
        Span::raw(translate(dashboard.lang, "tui.title")),
    ]))
    .block(Block::default().borders(Borders::ALL));
    frame.render_widget(header, areas[0]);

    let titles = vec![
        Line::from("Overview"),
        Line::from(format!("Findings ({})", dashboard.findings.len())),
        Line::from(format!("Runs ({})", dashboard.runs.len())),
    ];
    let tabs = Tabs::new(titles)
        .select(dashboard.tab)
        .block(Block::default().borders(Borders::ALL))
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_widget(tabs, areas[1]);

    match dashboard.tab {
        0 => frame.render_widget(overview(dashboard), areas[2]),
        1 => frame.render_widget(findings_table(dashboard), areas[2]),
        _ => frame.render_widget(runs_table(dashboard), areas[2]),
    }

    let help = Paragraph::new(translate(dashboard.lang, "tui.help"))
        .style(Style::default().fg(Color::DarkGray));
    frame.render_widget(help, areas[3]);
}

fn overview(dashboard: &Dashboard) -> Paragraph<'_> {
    let mut lines = vec![
        Line::from(vec![
            Span::styled("runs ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                dashboard.stats.runs.to_string(),
                Style::default().fg(Color::Cyan),
            ),
            Span::raw("   "),
            Span::styled("assets ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                dashboard.stats.assets.to_string(),
                Style::default().fg(Color::Cyan),
            ),
            Span::raw("   "),
            Span::styled("services ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                dashboard.stats.services.to_string(),
                Style::default().fg(Color::Cyan),
            ),
            Span::raw("   "),
            Span::styled("artifacts ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                dashboard.stats.artifacts.to_string(),
                Style::default().fg(Color::Cyan),
            ),
        ]),
        Line::from(""),
    ];
    for severity in Severity::ALL.iter().rev() {
        let count = dashboard
            .stats
            .by_severity
            .get(severity.as_str())
            .copied()
            .unwrap_or(0);
        lines.push(Line::from(vec![
            Span::styled(
                format!("{:<10}", severity.as_str()),
                Style::default().fg(severity_color(*severity)),
            ),
            Span::raw(count.to_string()),
        ]));
    }
    lines.push(Line::from(""));
    if dashboard.findings.is_empty() && dashboard.runs.is_empty() {
        lines.push(Line::from(
            "No evidence yet — run a tool, then reopen the dashboard.",
        ));
    }
    Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Engagement overview"),
    )
}

fn findings_table(dashboard: &Dashboard) -> Table<'_> {
    let header = Row::new(vec!["Severity", "Finding", "Target", "Tool"]).style(
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    );
    let rows = dashboard.findings.iter().take(200).map(|finding| {
        Row::new(vec![
            Cell::from(finding.severity.as_str().to_string())
                .style(Style::default().fg(severity_color(finding.severity))),
            Cell::from(finding.title.clone()),
            Cell::from(finding.target.clone()),
            Cell::from(finding.tool_id.clone()),
        ])
    });
    Table::new(
        rows,
        [
            Constraint::Length(10),
            Constraint::Min(30),
            Constraint::Min(20),
            Constraint::Length(20),
        ],
    )
    .header(header)
    .column_spacing(1)
    .block(Block::default().borders(Borders::ALL).title("Findings"))
}

fn runs_table(dashboard: &Dashboard) -> Table<'_> {
    let header = Row::new(vec!["Tool", "Target", "Status", "Exit"]).style(
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    );
    let rows = dashboard.runs.iter().rev().take(200).map(|run| {
        Row::new(vec![
            Cell::from(run.tool_id.clone()),
            Cell::from(run.target.clone()),
            Cell::from(run.status.as_str().to_string())
                .style(Style::default().fg(status_color(run.status))),
            Cell::from(
                run.exit_code
                    .map(|code| code.to_string())
                    .unwrap_or_else(|| "-".to_string()),
            ),
        ])
    });
    Table::new(
        rows,
        [
            Constraint::Length(22),
            Constraint::Min(24),
            Constraint::Length(12),
            Constraint::Length(6),
        ],
    )
    .header(header)
    .column_spacing(1)
    .block(Block::default().borders(Borders::ALL).title("Tool runs"))
}

fn severity_color(severity: Severity) -> Color {
    match severity {
        Severity::Info => Color::Gray,
        Severity::Low => Color::Blue,
        Severity::Medium => Color::Yellow,
        Severity::High => Color::LightRed,
        Severity::Critical => Color::Red,
    }
}

fn status_color(status: RunStatus) -> Color {
    match status {
        RunStatus::Succeeded => Color::Green,
        RunStatus::Failed | RunStatus::Blocked | RunStatus::TimedOut => Color::Red,
        RunStatus::Interrupted => Color::Yellow,
        RunStatus::Planned | RunStatus::Running => Color::Cyan,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tabs_cycle_in_both_directions() {
        assert_eq!(next_tab(0), 1);
        assert_eq!(next_tab(TAB_COUNT - 1), 0);
        assert_eq!(previous_tab(0), TAB_COUNT - 1);
        assert_eq!(previous_tab(2), 1);
    }

    #[test]
    fn dashboard_renders_on_a_test_backend() {
        let dashboard = Dashboard {
            tab: 0,
            lang: aegis_core::Lang::En,
            stats: Stats::default(),
            findings: Vec::new(),
            runs: Vec::new(),
        };
        let backend = ratatui::backend::TestBackend::new(100, 30);
        let mut terminal = ratatui::Terminal::new(backend).expect("terminal");
        terminal
            .draw(|frame| draw(frame, &dashboard))
            .expect("render dashboard");
        let text: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect();
        assert!(text.contains("AegisForge"));
        assert!(text.contains("Engagement overview"));
    }
}
