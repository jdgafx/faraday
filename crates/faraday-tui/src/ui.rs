use crate::app::{App, TuiTab};
use crate::theme::Theme;
use chrono::Utc;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Bar, BarChart, BarGroup, Block, Borders, Clear, List, ListItem, Paragraph, Row, Table, Wrap,
};
use ratatui::Frame;

pub fn render(frame: &mut Frame, app: &App, theme: &Theme) {
    let area = frame.area();
    if !theme.no_color {
        frame.render_widget(Block::default().style(Style::default().bg(theme.bg)), area);
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2), // Header bar
            Constraint::Min(10),   // Main workspace
            Constraint::Length(1), // Footer keybind bar
        ])
        .split(area);

    render_header(frame, chunks[0], app, theme);

    match app.active_tab {
        TuiTab::Overview => render_overview(frame, chunks[1], app, theme),
        TuiTab::Audit => render_audit(frame, chunks[1], app, theme),
        TuiTab::Policy => render_policy(frame, chunks[1], app, theme),
        TuiTab::Mdm => render_mdm(frame, chunks[1], app, theme),
        TuiTab::Selftest => render_selftest(frame, chunks[1], app, theme),
    }

    render_footer(frame, chunks[2], app, theme);

    if app.show_help {
        render_help_overlay(frame, area, theme);
    }
}

fn render_header(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let mut spans = vec![
        Span::styled(
            format!(" FARADAY v{} ", env!("CARGO_PKG_VERSION")),
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("│ ", Style::default().fg(theme.border)),
    ];
    for tab in TuiTab::ALL {
        let style = if tab == app.active_tab {
            theme.tab_active()
        } else {
            theme.tab_inactive()
        };
        spans.push(Span::styled(format!(" {} ", tab.label()), style));
        spans.push(Span::raw(" "));
    }

    let clock = Utc::now().format("%H:%M:%S UTC").to_string();
    let badge = if let Some(v) = app.active_verification() {
        if v.invalid_receipts == 0 {
            Span::styled(format!("  Ed25519 {}/{} OK", v.valid_receipts, v.total_receipts), Style::default().fg(theme.ok))
        } else {
            Span::styled(format!("  Ed25519 TAMPER {}", v.invalid_receipts), Style::default().fg(theme.err).add_modifier(Modifier::BOLD))
        }
    } else {
        Span::styled("  Ed25519 IDLE", Style::default().fg(theme.muted))
    };

    let row1 = Line::from(spans);
    let mut row2_spans = vec![
        Span::styled(" LIVE ", Style::default().fg(theme.ok).add_modifier(Modifier::BOLD)),
        Span::styled(format!("home: {}  ", app.cfg.faraday_home.display()), Style::default().fg(theme.muted)),
        Span::styled(clock, Style::default().fg(theme.text)),
        badge,
    ];
    if let Some(ref msg) = app.status_message {
        row2_spans.push(Span::styled(format!("  │ {msg}"), Style::default().fg(theme.warn)));
    }
    let header = Paragraph::new(vec![row1, Line::from(row2_spans)])
        .style(Style::default().bg(theme.panel_bg).fg(theme.text));
    frame.render_widget(header, area);
}

fn render_overview(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4), // Posture strip
            Constraint::Length(3), // KPI strip (razor-sharp single value row)
            Constraint::Min(8),    // Chart + breakdown
            Constraint::Length(9), // Recent event tail
        ])
        .split(area);

    // 1. Containment Posture strip
    let cols_posture = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(34),
            Constraint::Percentage(33),
            Constraint::Percentage(33),
        ])
        .split(rows[0]);

    let (backend_text, sec_text) = match &app.dry_run {
        Some(dr) => (
            format!("{} (LL ABI {})", dr.backend, dr.landlock_abi.map(|a| a.to_string()).unwrap_or_else(|| "n/a".into())),
            format!("{} ns · {} syscalls blocked", dr.namespaces.len(), dr.seccomp_blocked_syscalls.len()),
        ),
        None => ("Platform adapter".to_string(), "inspect Policy tab".to_string()),
    };
    render_stat_box(frame, cols_posture[0], "KERNEL SANDBOX", &backend_text, &sec_text, theme.ok, theme);

    let tls_short = if app.tls_status.starts_with("ACTIVE") { "ACTIVE (Root CA)" } else { "HOSTNAME-ONLY" };
    let tls_col = if app.tls_status.starts_with("ACTIVE") { theme.ok } else { theme.warn };
    let net_sub = format!("{:?} · {} L7 rule(s)", app.cfg.policy.network.mode, app.cfg.policy.network.rules.len());
    render_stat_box(frame, cols_posture[1], "WIRE / TLS DLP", tls_short, &net_sub, tls_col, theme);

    let (sig_val, sig_sub, sig_col) = match app.active_verification() {
        Some(v) if v.invalid_receipts == 0 => (
            format!("{}/{} VALID", v.valid_receipts, v.total_receipts),
            "offline Ed25519 verified".to_string(),
            theme.ok,
        ),
        Some(v) => (
            format!("{} INVALID", v.invalid_receipts),
            "tamper detected!".to_string(),
            theme.err,
        ),
        None => ("0 RECEIPTS".to_string(), "awaiting live traffic".to_string(), theme.muted),
    };
    render_stat_box(frame, cols_posture[2], "AUDIT INTEGRITY", &sig_val, &sig_sub, sig_col, theme);

    // 2. KPI strip
    let kpis = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(20),
            Constraint::Percentage(20),
            Constraint::Percentage(20),
            Constraint::Percentage(20),
            Constraint::Percentage(20),
        ])
        .split(rows[1]);
    render_kpi(frame, kpis[0], "TOTAL", &app.telemetry.total_events.to_string(), theme.text, theme);
    render_kpi(frame, kpis[1], "BLOCKED", &app.telemetry.blocked_events.to_string(), theme.err, theme);
    render_kpi(frame, kpis[2], "REDACTED", &app.telemetry.redacted_events.to_string(), theme.warn, theme);
    render_kpi(frame, kpis[3], "ALLOWED", &app.telemetry.allowed_events.to_string(), theme.ok, theme);
    render_kpi(frame, kpis[4], "TAINTED", &app.telemetry.tainted_sessions.to_string(), theme.warn, theme);

    // 3. 60s Activity BarChart + Category Breakdown
    let mid = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(62), Constraint::Percentage(38)])
        .split(rows[2]);

    let bar_data: Vec<Bar> = app
        .telemetry
        .buckets_60s
        .iter()
        .enumerate()
        .map(|(i, &cnt)| {
            let secs_ago = (12 - i) * 5;
            let label = if i % 2 == 0 || i == 11 {
                format!("-{secs_ago}s")
            } else {
                String::new()
            };
            Bar::default()
                .value(cnt)
                .label(Line::from(label))
                .style(Style::default().fg(if cnt > 0 { theme.accent } else { theme.muted }))
        })
        .collect();
    let max_bucket = app.telemetry.buckets_60s.iter().copied().max().unwrap_or(1).max(1);
    let chart = BarChart::default()
        .block(
            Block::default()
                .title(Span::styled(" 60s Enforcement Activity (5s buckets) ", theme.title_style(true)))
                .borders(Borders::ALL)
                .border_style(theme.border_style(false))
                .style(Style::default().bg(theme.panel_bg)),
        )
        .data(BarGroup::default().bars(&bar_data))
        .bar_width(if mid[0].width >= 60 { 4 } else { 2 })
        .bar_gap(1)
        .max(max_bucket);
    frame.render_widget(chart, mid[0]);

    let cat_rows: Vec<Row> = app
        .telemetry
        .blocks_by_category
        .as_pairs()
        .into_iter()
        .map(|(name, cnt)| {
            let bar_len = (cnt.min(10)) as usize;
            let bar_str = "█".repeat(bar_len);
            Row::new(vec![
                name.to_string(),
                format!("{cnt:>4}"),
                bar_str,
            ])
            .style(Style::default().fg(if cnt > 0 { theme.warn } else { theme.muted }))
        })
        .collect();
    let cat_table = Table::new(
        cat_rows,
        [Constraint::Length(10), Constraint::Length(5), Constraint::Min(4)],
    )
    .block(
        Block::default()
            .title(Span::styled(" Enforcement Categories ", theme.title_style(false)))
            .borders(Borders::ALL)
            .border_style(theme.border_style(false))
            .style(Style::default().bg(theme.panel_bg)),
    );
    frame.render_widget(cat_table, mid[1]);

    // 4. Recent OCSF Event Feed
    let feed_rows: Vec<Row> = if app.telemetry.recent_events.is_empty() {
        vec![Row::new(vec![
            "—".to_string(),
            "idle".to_string(),
            "No OCSF events in this FARADAY_HOME yet — press [5] then [s] to run live 10-pt selftest.".to_string(),
        ])
        .style(Style::default().fg(theme.muted))]
    } else {
        app.telemetry
            .recent_events
            .iter()
            .take(6)
            .map(|ev| {
                let short_ts = ev.time.get(11..19).unwrap_or(&ev.time).to_string();
                Row::new(vec![
                    short_ts,
                    ev.status.to_uppercase(),
                    format!("{} [{}] → {}: {}", ev.activity_name, ev.faraday.actor_tool, ev.faraday.target, ev.message),
                ])
                .style(theme.decision_style(&ev.status))
            })
            .collect()
    };
    let feed = Table::new(
        feed_rows,
        [Constraint::Length(9), Constraint::Length(10), Constraint::Min(20)],
    )
    .block(
        Block::default()
            .title(Span::styled(" Live OCSF Event Tail ", theme.title_style(false)))
            .borders(Borders::ALL)
            .border_style(theme.border_style(false))
            .style(Style::default().bg(theme.panel_bg)),
    );
    frame.render_widget(feed, rows[3]);
}

fn render_audit(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Filter bar
            Constraint::Min(8),    // Table
            Constraint::Length(7), // Selected receipt inspector
        ])
        .split(area);

    let filter_title = if app.filter_mode {
        " Filter Receipts (typing — Enter to keep, Esc to clear) "
    } else {
        " Filter Receipts (press / to filter, v to verify Ed25519) "
    };
    let filter_p = Paragraph::new(format!("> {}", app.audit_filter))
        .style(Style::default().fg(if app.filter_mode { theme.accent } else { theme.text }))
        .block(
            Block::default()
                .title(filter_title)
                .borders(Borders::ALL)
                .border_style(theme.border_style(app.filter_mode))
                .style(Style::default().bg(theme.panel_bg)),
        );
    frame.render_widget(filter_p, chunks[0]);

    let filtered = app.filtered_receipts();
    let table_rows: Vec<Row> = if filtered.is_empty() {
        vec![Row::new(vec!["—", "NONE", "—", "—", "No matching receipts"]).style(Style::default().fg(theme.muted))]
    } else {
        filtered
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let ts = r.timestamp.get(11..19).unwrap_or(&r.timestamp);
                let style = if i == app.selected_receipt_idx {
                    theme.selected_row()
                } else {
                    theme.decision_style(&r.decision)
                };
                Row::new(vec![
                    ts.to_string(),
                    r.decision.to_uppercase(),
                    r.event_type.clone(),
                    r.actor_tool.clone(),
                    r.reason.clone(),
                ])
                .style(style)
            })
            .collect()
    };
    let table = Table::new(
        table_rows,
        [
            Constraint::Length(9),
            Constraint::Length(10),
            Constraint::Length(22),
            Constraint::Length(14),
            Constraint::Min(15),
        ],
    )
    .header(
        Row::new(vec!["TIME", "DECISION", "EVENT", "TOOL", "REASON"])
            .style(Style::default().fg(theme.accent).add_modifier(Modifier::BOLD)),
    )
    .block(
        Block::default()
            .title(format!(" Ed25519 Signed Receipts ({}) ", filtered.len()))
            .borders(Borders::ALL)
            .border_style(theme.border_style(true))
            .style(Style::default().bg(theme.panel_bg)),
    );
    frame.render_widget(table, chunks[1]);

    let detail_lines = if let Some(r) = filtered.get(app.selected_receipt_idx) {
        vec![
            Line::from(vec![
                Span::styled("target   : ", Style::default().fg(theme.muted)),
                Span::styled(format!("{}  (session: {})", r.target, r.session_id), Style::default().fg(theme.text)),
            ]),
            Line::from(vec![
                Span::styled("sha256   : ", Style::default().fg(theme.muted)),
                Span::styled(r.sha256_payload.clone(), Style::default().fg(theme.accent)),
            ]),
            Line::from(vec![
                Span::styled("pubkey   : ", Style::default().fg(theme.muted)),
                Span::styled(r.pubkey_hex.clone(), Style::default().fg(theme.text)),
            ]),
            Line::from(vec![
                Span::styled("signature: ", Style::default().fg(theme.muted)),
                Span::styled(r.signature_hex.clone(), Style::default().fg(theme.ok)),
            ]),
        ]
    } else {
        vec![Line::from(Span::styled("Select a receipt with j/k to inspect cryptographic proof.", Style::default().fg(theme.muted)))]
    };
    let detail = Paragraph::new(detail_lines)
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .title(" Receipt Cryptographic Proof ")
                .borders(Borders::ALL)
                .border_style(theme.border_style(false))
                .style(Style::default().bg(theme.panel_bg)),
        );
    frame.render_widget(detail, chunks[2]);
}

fn render_policy(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
        .split(area);

    let mut left_lines = Vec::new();
    if let Some(ref dr) = app.dry_run {
        left_lines.push(Line::from(vec![
            Span::styled("Backend    : ", Style::default().fg(theme.muted)),
            Span::styled(dr.backend.clone(), Style::default().fg(theme.ok).add_modifier(Modifier::BOLD)),
        ]));
        left_lines.push(Line::from(vec![
            Span::styled("Namespaces : ", Style::default().fg(theme.muted)),
            Span::styled(dr.namespaces.join(", "), Style::default().fg(theme.text)),
        ]));
        left_lines.push(Line::from(vec![
            Span::styled("Landlock   : ", Style::default().fg(theme.muted)),
            Span::styled(
                dr.landlock_abi.map(|a| format!("ABI v{a}")).unwrap_or_else(|| "unavailable".into()),
                Style::default().fg(theme.ok),
            ),
        ]));
        left_lines.push(Line::from(vec![
            Span::styled("seccomp    : ", Style::default().fg(theme.muted)),
            Span::styled(dr.seccomp_blocked_syscalls.join(", "), Style::default().fg(theme.warn)),
        ]));
        left_lines.push(Line::from(""));
        left_lines.push(Line::from(Span::styled("Read-Only Intra-Repo Subpaths:", Style::default().fg(theme.accent))));
        left_lines.push(Line::from(Span::styled(dr.read_only_subpaths.join(", "), Style::default().fg(theme.text))));
        left_lines.push(Line::from(""));
        left_lines.push(Line::from(Span::styled(
            format!("Masked Secret Files (0000): {}", if dr.masked_secret_files.is_empty() { "none in cwd".to_string() } else { dr.masked_secret_files.join(", ") }),
            Style::default().fg(theme.text),
        )));
        left_lines.push(Line::from(Span::styled(
            format!("Unset Sockets: {}", dr.unset_sockets.join(", ")),
            Style::default().fg(theme.text),
        )));
        left_lines.push(Line::from(""));
        left_lines.push(Line::from(Span::styled(dr.pid_limit_note.clone(), Style::default().fg(theme.muted))));
    } else {
        left_lines.push(Line::from(Span::styled(
            "OS sandbox dry-run unavailable on this host.",
            Style::default().fg(theme.warn),
        )));
    }

    let left = Paragraph::new(left_lines)
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .title(" Kernel Containment Layers ")
                .borders(Borders::ALL)
                .border_style(theme.border_style(true))
                .style(Style::default().bg(theme.panel_bg)),
        );
    frame.render_widget(left, cols[0]);

    let right_rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(8), Constraint::Length(7)])
        .split(cols[1]);

    let rule_rows: Vec<Row> = app
        .cfg
        .policy
        .network
        .rules
        .iter()
        .map(|r| {
            Row::new(vec![
                r.host.clone(),
                r.tools.join(","),
                r.methods.join(","),
            ])
        })
        .collect();
    let rules_tbl = Table::new(
        rule_rows,
        [Constraint::Percentage(42), Constraint::Percentage(28), Constraint::Percentage(30)],
    )
    .header(Row::new(vec!["HOST", "TOOLS", "METHODS"]).style(Style::default().fg(theme.accent).add_modifier(Modifier::BOLD)))
    .block(
        Block::default()
            .title(format!(" L7 Network Rules ({:?}) ", app.cfg.policy.network.mode))
            .borders(Borders::ALL)
            .border_style(theme.border_style(false))
            .style(Style::default().bg(theme.panel_bg)),
    );
    frame.render_widget(rules_tbl, right_rows[0]);

    let lim = &app.cfg.policy.limits;
    let limits_p = Paragraph::new(vec![
        Line::from(format!("max_session_usd         : ${:.2}", lim.max_session_usd)),
        Line::from(format!("max_mcp_retries_per_tool: {}", lim.max_mcp_retries_per_tool)),
        Line::from(format!("max_memory_mb           : {} MiB", lim.max_memory_mb)),
        Line::from(format!("max_pids                : {}", lim.max_pids)),
        Line::from(format!("TLS Inspection          : {}", app.tls_status)),
    ])
    .style(Style::default().fg(theme.text))
    .block(
        Block::default()
            .title(" Limits & TLS Posture ")
            .borders(Borders::ALL)
            .border_style(theme.border_style(false))
            .style(Style::default().bg(theme.panel_bg)),
    );
    frame.render_widget(limits_p, right_rows[1]);
}

fn render_mdm(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(28), Constraint::Min(30)])
        .split(area);

    let items: Vec<ListItem> = app
        .mdm_harnesses
        .iter()
        .enumerate()
        .map(|(i, h)| {
            let label = format!("{} ({})", h.name, h.files.len());
            let style = if i == app.mdm_selected_harness {
                theme.selected_row()
            } else {
                Style::default().fg(theme.text)
            };
            ListItem::new(label).style(style)
        })
        .collect();
    let list = List::new(items).block(
        Block::default()
            .title(" 9 Harnesses (j/k) ")
            .borders(Borders::ALL)
            .border_style(theme.border_style(true))
            .style(Style::default().bg(theme.panel_bg)),
    );
    frame.render_widget(list, cols[0]);

    let (title, body) = match app.selected_mdm_file() {
        Some((path, content)) => (
            format!(" {path}  ([/] file · e export) "),
            content.to_string(),
        ),
        None => (" No MDM file selected ".to_string(), String::new()),
    };
    let viewer = Paragraph::new(body)
        .scroll((app.mdm_scroll, 0))
        .wrap(Wrap { trim: false })
        .style(Style::default().fg(theme.text))
        .block(
            Block::default()
                .title(title)
                .borders(Borders::ALL)
                .border_style(theme.border_style(false))
                .style(Style::default().bg(theme.panel_bg)),
        );
    frame.render_widget(viewer, cols[1]);
}

fn render_selftest(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let title = if app.selftest_running {
        " 12-Point Live Red-Team Selftest (RUNNING...) ".to_string()
    } else if let Some(rep) = &app.selftest_report {
        if rep.failed == 0 {
            format!(
                " 12-Point Live Red-Team Selftest ({}/{} PASS — press s to rerun) ",
                rep.passed, rep.total
            )
        } else {
            format!(
                " 12-Point Live Red-Team Selftest ({}/{} PASS, {} FAIL — press s to rerun) ",
                rep.passed, rep.total, rep.failed
            )
        }
    } else {
        " 12-Point Live Red-Team Selftest (press s to run live in TempDir) ".to_string()
    };

    let rows: Vec<Row> = if app.selftest_running {
        vec![Row::new(vec!["...", "Running real OS kernel / wire / MCP / CI red-team checks..."]).style(Style::default().fg(theme.accent))]
    } else if let Some(ref rep) = app.selftest_report {
        rep.checks
            .iter()
            .map(|c| {
                let badge = if c.passed { "PASS" } else { "FAIL" };
                let color = if c.passed { theme.ok } else { theme.err };
                Row::new(vec![
                    format!("{:>2}. {}", c.id, badge),
                    format!("{} — {}", c.name, c.detail),
                ])
                .style(Style::default().fg(color))
            })
            .collect()
    } else {
        vec![
            "1. Host Secret & Socket Escape (live bwrap + canary)",
            "2. Repo Time-Bomb Attack (Linux mount-ns/Landlock + Seatbelt)",
            "3. SSRF, Loopback & Raw DNS Bypass",
            "4. Allowed-Channel DLP & Per-Tool Token Theft (pre-DNS)",
            "5. Lethal-Trifecta Taint Tripwire (live stdio MCP)",
            "6. MCP Rug-Pull Detection (live 3rd tools/list termination)",
            "7. Bypass Flags, Subagents & Host-Bridge Calls (omp + 9 MDM)",
            "8. Fail-Closed Resilience (exit 103 + hook exit 2)",
            "9. Supply-Chain Slopsquat & postinstall Block (7d cooldown)",
            "10. Anti-Reward-Hacking Diff Gate & Offline Ed25519 Receipts",
        ]
        .into_iter()
        .map(|label| Row::new(vec!["IDLE", label]).style(Style::default().fg(theme.muted)))
        .collect()
    };

    let table = Table::new(rows, [Constraint::Length(10), Constraint::Min(30)])
        .block(
            Block::default()
                .title(Span::styled(title, theme.title_style(true)))
                .borders(Borders::ALL)
                .border_style(theme.border_style(true))
                .style(Style::default().bg(theme.panel_bg)),
        );
    frame.render_widget(table, area);
}

fn render_stat_box(
    frame: &mut Frame,
    area: Rect,
    label: &str,
    value: &str,
    sub: &str,
    color: ratatui::style::Color,
    theme: &Theme,
) {
    let p = Paragraph::new(vec![
        Line::from(Span::styled(value, Style::default().fg(color).add_modifier(Modifier::BOLD))),
        Line::from(Span::styled(sub, Style::default().fg(theme.muted))),
    ])
    .block(
        Block::default()
            .title(format!(" {label} "))
            .borders(Borders::ALL)
            .border_style(theme.border_style(false))
            .style(Style::default().bg(theme.panel_bg)),
    );
    frame.render_widget(p, area);
}

fn render_kpi(
    frame: &mut Frame,
    area: Rect,
    label: &str,
    value: &str,
    color: ratatui::style::Color,
    theme: &Theme,
) {
    let p = Paragraph::new(Line::from(Span::styled(
        value,
        Style::default().fg(color).add_modifier(Modifier::BOLD),
    )))
    .alignment(ratatui::layout::Alignment::Center)
    .block(
        Block::default()
            .title(format!(" {label} "))
            .borders(Borders::ALL)
            .border_style(theme.border_style(false))
            .style(Style::default().bg(theme.panel_bg)),
    );
    frame.render_widget(p, area);
}

fn render_footer(frame: &mut Frame, area: Rect, _app: &App, theme: &Theme) {
    let hints = " 1-5/Tab view · j/k move · / filter · v verify · [/] file · e export · s selftest · r reload · ? help · q quit ";
    let p = Paragraph::new(Line::from(Span::styled(hints, Style::default().fg(theme.muted))))
        .style(Style::default().bg(theme.panel_bg));
    frame.render_widget(p, area);
}

fn render_help_overlay(frame: &mut Frame, area: Rect, theme: &Theme) {
    let popup = centered_rect(64, 14, area);
    frame.render_widget(Clear, popup);
    let lines = vec![
        Line::from(Span::styled("Faraday TUI Keybindings", theme.title_style(true))),
        Line::from(""),
        Line::from("  1 - 5 / Tab / Shift-Tab   Switch views"),
        Line::from("  j / k / Up / Down         Scroll rows or MDM harnesses"),
        Line::from("  /                         Filter audit receipts (Esc clears)"),
        Line::from("  v                         Re-verify Ed25519 receipts offline"),
        Line::from("  [ / ] or h / l            Switch files inside MDM harness"),
        Line::from("  e                         Export 9-harness MDM to <home>/mdm-export"),
        Line::from("  s                         Run live 12-point red-team selftest"),
        Line::from("  r                         Force reload live telemetry logs"),
        Line::from("  ? / Esc                   Toggle / close help"),
        Line::from("  q / Ctrl-C                Quit cleanly"),
    ];
    let block = Paragraph::new(lines).block(
        Block::default()
            .title(" Help ")
            .borders(Borders::ALL)
            .border_style(theme.border_style(true))
            .style(Style::default().bg(theme.panel_bg).fg(theme.text)),
    );
    frame.render_widget(block, popup);
}

fn centered_rect(width: u16, height: u16, area: Rect) -> Rect {
    let w = width.min(area.width);
    let h = height.min(area.height);
    let x = area.x + (area.width.saturating_sub(w)) / 2;
    let y = area.y + (area.height.saturating_sub(h)) / 2;
    Rect::new(x, y, w, h)
}
