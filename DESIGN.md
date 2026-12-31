# Faraday Web Console — Design System (`DESIGN.md`)

Surface Mode: **Operate** (precision security instrument for practitioners operating localhost agent containment).

## 1. Visual World & Signature Identity

Faraday is named after a **Faraday cage** — a copper RF-shielding enclosure that keeps hostile signals out and secrets inside.

- **Palette Architecture (Precision Carbon + Brushed Copper):**
  - **Dark Mode (Default — Obsidian Carbon):**
    - Ground: `#090A0C`
    - Navigation Rail / Shell: `#0D0F13`
    - Primary Surface: `#11141A`
    - Elevated / Hover Surface: `#171B23`
    - Hairline Border: `rgba(255, 255, 255, 0.08)` · Strong Border: `rgba(255, 255, 255, 0.14)`
    - Ink Primary: `#F2F4F7` · Secondary: `#9AA3B0` · Muted: `#646E7D`
    - **Brand Signal (Brushed Copper):** `#E09145` (hover `#EB9F57`, soft tint `rgba(224, 145, 69, 0.12)`, border `rgba(224, 145, 69, 0.32)`) — used strictly for active navigation, primary actions, selection, and live focus.
  - **Light Mode (Porcelain & Warm Stone):**
    - Ground: `#F6F5F1`
    - Navigation Rail / Shell: `#EEECE6`
    - Primary Surface: `#FFFFFF`
    - Elevated / Hover Surface: `#F3F1EC`
    - Hairline Border: `rgba(17, 20, 26, 0.09)` · Strong Border: `rgba(17, 20, 26, 0.16)`
    - Ink Primary: `#11141A` · Secondary: `#4E5663` · Muted: `#757E8D`
    - **Brand Signal (Burnished Copper):** `#B85D19` (hover `#9E4E13`, soft tint `rgba(184, 93, 25, 0.10)`, border `rgba(184, 93, 25, 0.28)`)
  - **Semantic Status Signals (Reserved Strictly for State):**
    - Pass / Verified / Allow: Emerald `#2EC486` (light `#0E8A58`)
    - Warn / Redact / Hostname-only: Amber `#E5A22E` (light `#B4730A`)
    - Deny / Block / Fail / Tampered: Crimson `#EF5350` (light `#C93232`)

## 2. Signature Move

**Unified Containment Barrier Rail:** Rather than 9 disconnected KPI tiles, Overview opens with a single hairline-divided 4-layer Containment Barrier Strip (Kernel Sandbox · Wire/L7 Proxy · TLS Body DLP · Ed25519 Receipt Chain) directly clickable into each enforcement subsystem, paired with a real-time 60-second Enforcement Activity Timeline carrying an inline Signal Ledger (Total · Blocked · Redacted · Allowed · Tainted).

## 3. Typography & Hierarchy

- **Offline / Zero-CDN System Instrument Stack:**
  - UI Sans: `"Inter", "SF Pro Text", -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif`
  - Telemetry / Code Mono: `"JetBrains Mono", "Berkeley Mono", "SF Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace`
- Fixed `rem`/`px` Operate scale (no fluid `clamp` headings): Page title `18px / 600 / -0.02em`, Panel title `13px / 600`, Body `13px / 1.45`, Mono telemetry `12px` with `font-variant-numeric: tabular-nums`.
- **Zero kickers/eyebrows** above headings. **Zero decorative monospace** on prose labels.

## 4. Interaction, Primitives & Motion Craft (`emil-design-eng` + `pick-ui-library`)

- **Primitives:** `@base-ui/react` (accessible dialogs, switches, tabs), `cmdk` (`⌘K` Command Palette), `sonner` (non-blocking action toasts), `lucide-react` (1.5px hairline inline SVG icons).
- **Motion Tokens:**
  - `--ease-out: cubic-bezier(0.23, 1, 0.32, 1)`
  - `--ease-drawer: cubic-bezier(0.32, 0.72, 0, 1)`
- **Frequency-Gated Motion:**
  - `⌘K` Command Palette & keyboard tab switching (`1`–`6`): **0ms (no animation)** — 100+/day power-user actions must feel instant.
  - Buttons: `transform: scale(0.98)` on `:active`, `140ms var(--ease-out)` on explicit properties (never `transition: all`).
  - Slide-over Receipt Inspector Drawer: `240ms var(--ease-drawer)` enter / `180ms var(--ease-out)` exit on `transform` + `opacity` only.
  - `@media (hover: hover) and (pointer: fine)` gates hover polish; `@media (prefers-reduced-motion: reduce)` switches drawer/popover transitions to opacity-only.

## 5. Hard Security & Build Invariants

- Built from `ui/` via Vite + Tailwind CSS v4 + `vite-plugin-singlefile` into one offline `crates/faraday-ui/assets/index.html` embedded via `include_str!`.
- **Zero external URLs, zero CDNs, zero cookies.** Strict CSP preserved untouched.
- Header-only `X-Faraday-Token` stored in origin-scoped `sessionStorage` (`/?token=` stripped via `history.replaceState`), `credentials: 'omit'` on all `fetch` and `ReadableStream` SSE requests.
