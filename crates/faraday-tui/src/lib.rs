pub mod app;
pub mod theme;
pub mod ui;

pub use app::{App, TuiConfig, TuiTab};
pub use theme::Theme;

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use faraday_core::{FaradayError, Result, SelftestReport};
use ratatui::backend::{CrosstermBackend, TestBackend};
use ratatui::Terminal;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub type SelftestFn =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = SelftestReport> + Send>> + Send + Sync>;

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> Result<Self> {
        enable_raw_mode()
            .map_err(|e| FaradayError::fail_closed(format!("failed to enable raw mode: {e}")))?;
        let mut stdout = io::stdout();
        if let Err(e) = execute!(stdout, EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(FaradayError::fail_closed(format!("failed to enter alt screen: {e}")));
        }
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

/// Launch the interactive terminal-optimized Faraday management & real-time stats TUI.
pub async fn run_tui(cfg: TuiConfig, selftest_fn: SelftestFn) -> Result<()> {
    let orig_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        orig_hook(info);
    }));

    let _guard = TerminalGuard::enter()?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)
        .map_err(|e| FaradayError::fail_closed(format!("failed to initialize terminal: {e}")))?;
    let theme = Theme::detect();
    let mut app = App::new(cfg);

    let (st_tx, mut st_rx) = tokio::sync::mpsc::unbounded_channel::<SelftestReport>();
    let mut last_refresh = Instant::now();

    while !app.should_quit {
        while let Ok(report) = st_rx.try_recv() {
            app.selftest_running = false;
            app.status_message = Some(format!("Selftest finished: {}/{} passed", report.passed, report.total));
            app.selftest_report = Some(report);
        }

        if last_refresh.elapsed() >= Duration::from_secs(1) {
            app.refresh_live();
            last_refresh = Instant::now();
        }

        terminal
            .draw(|f| ui::render(f, &app, &theme))
            .map_err(|e| FaradayError::fail_closed(format!("TUI render error: {e}")))?;

        if event::poll(Duration::from_millis(200))
            .map_err(|e| FaradayError::fail_closed(format!("event poll error: {e}")))?
        {
            if let Event::Key(key) = event::read()
                .map_err(|e| FaradayError::fail_closed(format!("event read error: {e}")))?
            {
                if key.kind == KeyEventKind::Press {
                    handle_key(&mut app, key.code, key.modifiers, &selftest_fn, &st_tx);
                }
            }
        }
    }

    Ok(())
}

fn handle_key(
    app: &mut App,
    code: KeyCode,
    modifiers: KeyModifiers,
    selftest_fn: &SelftestFn,
    st_tx: &tokio::sync::mpsc::UnboundedSender<SelftestReport>,
) {
    if code == KeyCode::Char('c') && modifiers.contains(KeyModifiers::CONTROL) {
        app.should_quit = true;
        return;
    }

    if app.filter_mode {
        match code {
            KeyCode::Enter => app.filter_mode = false,
            KeyCode::Esc => {
                app.audit_filter.clear();
                app.filter_mode = false;
            }
            KeyCode::Backspace => {
                app.audit_filter.pop();
            }
            KeyCode::Char(c) => {
                app.audit_filter.push(c);
                app.selected_receipt_idx = 0;
            }
            _ => {}
        }
        return;
    }

    match code {
        KeyCode::Char('q') => app.should_quit = true,
        KeyCode::Char('?') => app.show_help = !app.show_help,
        KeyCode::Esc => app.show_help = false,
        KeyCode::Char('1') => app.active_tab = TuiTab::Overview,
        KeyCode::Char('2') => app.active_tab = TuiTab::Audit,
        KeyCode::Char('3') => app.active_tab = TuiTab::Policy,
        KeyCode::Char('4') => app.active_tab = TuiTab::Mdm,
        KeyCode::Char('5') => app.active_tab = TuiTab::Selftest,
        KeyCode::Tab => app.active_tab = app.active_tab.next(),
        KeyCode::BackTab => app.active_tab = app.active_tab.prev(),
        KeyCode::Char('r') => {
            app.refresh_live();
            app.status_message = Some("Reloaded live telemetry".to_string());
        }
        KeyCode::Char('v') => app.run_verify_receipts(),
        KeyCode::Char('/') => {
            app.active_tab = TuiTab::Audit;
            app.filter_mode = true;
        }
        KeyCode::Char('e') => {
            if let Err(e) = app.export_mdm_to_home() {
                app.status_message = Some(format!("MDM export failed: {e}"));
            }
        }
        KeyCode::Char('s') => {
            if !app.selftest_running {
                app.active_tab = TuiTab::Selftest;
                app.selftest_running = true;
                app.status_message = Some("Running 10-pt live red-team selftest...".to_string());
                let fut = (selftest_fn)();
                let tx = st_tx.clone();
                tokio::spawn(async move {
                    let report = fut.await;
                    let _ = tx.send(report);
                });
            }
        }
        KeyCode::Char('j') | KeyCode::Down => match app.active_tab {
            TuiTab::Audit => {
                let len = app.filtered_receipts().len();
                if len > 0 && app.selected_receipt_idx + 1 < len {
                    app.selected_receipt_idx += 1;
                }
            }
            TuiTab::Mdm => {
                if app.mdm_selected_harness + 1 < app.mdm_harnesses.len() {
                    app.mdm_selected_harness += 1;
                    app.mdm_selected_file = 0;
                    app.mdm_scroll = 0;
                }
            }
            _ => {}
        },
        KeyCode::Char('k') | KeyCode::Up => match app.active_tab {
            TuiTab::Audit => {
                app.selected_receipt_idx = app.selected_receipt_idx.saturating_sub(1);
            }
            TuiTab::Mdm => {
                if app.mdm_selected_harness > 0 {
                    app.mdm_selected_harness -= 1;
                    app.mdm_selected_file = 0;
                    app.mdm_scroll = 0;
                }
            }
            _ => {}
        },
        KeyCode::Char(']') | KeyCode::Char('l') | KeyCode::Right => {
            if app.active_tab == TuiTab::Mdm {
                if let Some(h) = app.mdm_harnesses.get(app.mdm_selected_harness) {
                    if app.mdm_selected_file + 1 < h.files.len() {
                        app.mdm_selected_file += 1;
                        app.mdm_scroll = 0;
                    }
                }
            }
        }
        KeyCode::Char('[') | KeyCode::Char('h') | KeyCode::Left => {
            if app.active_tab == TuiTab::Mdm && app.mdm_selected_file > 0 {
                app.mdm_selected_file -= 1;
                app.mdm_scroll = 0;
            }
        }
        KeyCode::PageDown => {
            if app.active_tab == TuiTab::Mdm {
                app.mdm_scroll = app.mdm_scroll.saturating_add(10);
            }
        }
        KeyCode::PageUp => {
            if app.active_tab == TuiTab::Mdm {
                app.mdm_scroll = app.mdm_scroll.saturating_sub(10);
            }
        }
        _ => {}
    }
}

/// Render a single static frame to a UTF-8 string using `TestBackend` (great for piping, CI, & QA).
pub fn render_once_string(
    cfg: &TuiConfig,
    width: u16,
    height: u16,
    tab: TuiTab,
    no_color: bool,
) -> Result<String> {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend)
        .map_err(|e| FaradayError::fail_closed(format!("test backend error: {e}")))?;
    let mut app_cfg = cfg.clone();
    app_cfg.initial_tab = tab;
    let app = App::new(app_cfg);
    let theme = Theme::new(no_color);
    terminal
        .draw(|f| ui::render(f, &app, &theme))
        .map_err(|e| FaradayError::fail_closed(format!("render_once error: {e}")))?;

    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        let mut line = String::new();
        for x in 0..buf.area.width {
            line.push_str(buf[(x, y)].symbol());
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use faraday_core::Policy;
    use std::path::PathBuf;

    #[test]
    fn renders_all_tabs_at_compact_and_wide_sizes_with_no_color() {
        let home = tempfile::tempdir().unwrap();
        let ws = tempfile::tempdir().unwrap();
        let cfg = TuiConfig {
            faraday_home: home.path().to_path_buf(),
            workspace_root: ws.path().to_path_buf(),
            policy: Policy::default(),
            faraday_bin: PathBuf::from("faraday"),
            initial_tab: TuiTab::Overview,
        };

        for (w, h) in [(80, 24), (140, 40)] {
            for tab in TuiTab::ALL {
                let s = render_once_string(&cfg, w, h, tab, true).unwrap();
                assert!(s.contains("FARADAY"), "missing header on {tab:?} {w}x{h}");
                assert!(s.lines().count() == h as usize, "height mismatch on {tab:?}");
            }
        }
    }
}
