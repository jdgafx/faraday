use ratatui::style::{Color, Modifier, Style};

/// Restrained dark-terminal palette with full `NO_COLOR` support.
#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub no_color: bool,
    pub bg: Color,
    pub panel_bg: Color,
    pub border: Color,
    pub border_active: Color,
    pub text: Color,
    pub muted: Color,
    pub accent: Color,
    pub ok: Color,
    pub warn: Color,
    pub err: Color,
}

impl Theme {
    pub fn detect() -> Self {
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        Self::new(no_color)
    }

    pub fn new(no_color: bool) -> Self {
        if no_color {
            Self {
                no_color: true,
                bg: Color::Reset,
                panel_bg: Color::Reset,
                border: Color::Reset,
                border_active: Color::Reset,
                text: Color::Reset,
                muted: Color::Reset,
                accent: Color::Reset,
                ok: Color::Reset,
                warn: Color::Reset,
                err: Color::Reset,
            }
        } else {
            Self {
                no_color: false,
                bg: Color::Rgb(11, 14, 18),
                panel_bg: Color::Rgb(17, 22, 29),
                border: Color::Rgb(42, 52, 65),
                border_active: Color::Rgb(56, 189, 248),
                text: Color::Rgb(226, 232, 240),
                muted: Color::Rgb(126, 140, 158),
                accent: Color::Rgb(56, 189, 248),
                ok: Color::Rgb(52, 211, 153),
                warn: Color::Rgb(251, 191, 36),
                err: Color::Rgb(248, 113, 113),
            }
        }
    }

    pub fn border_style(&self, active: bool) -> Style {
        let s = Style::default().fg(if active { self.border_active } else { self.border });
        if active && self.no_color {
            s.add_modifier(Modifier::BOLD)
        } else {
            s
        }
    }

    pub fn title_style(&self, active: bool) -> Style {
        let s = Style::default()
            .fg(if active { self.accent } else { self.text })
            .add_modifier(Modifier::BOLD);
        s
    }

    pub fn decision_style(&self, decision: &str) -> Style {
        match decision {
            "deny" | "block" | "terminate" => Style::default().fg(self.err).add_modifier(Modifier::BOLD),
            "redact" | "warn" => Style::default().fg(self.warn).add_modifier(Modifier::BOLD),
            "allow" => Style::default().fg(self.ok),
            _ => Style::default().fg(self.muted),
        }
    }

    pub fn tab_active(&self) -> Style {
        if self.no_color {
            Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else {
            Style::default()
                .fg(self.bg)
                .bg(self.accent)
                .add_modifier(Modifier::BOLD)
        }
    }

    pub fn tab_inactive(&self) -> Style {
        Style::default().fg(self.muted)
    }

    pub fn selected_row(&self) -> Style {
        if self.no_color {
            Style::default().add_modifier(Modifier::REVERSED)
        } else {
            Style::default()
                .bg(Color::Rgb(28, 39, 52))
                .fg(self.text)
                .add_modifier(Modifier::BOLD)
        }
    }
}
