# Faraday by New Dawn AI

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Universal deterministic OS-kernel, localhost wire/MCP firewall, and enterprise MDM guardrails for AI coding agents — in one static Rust binary.**

Built-in sandboxes in Claude Code, Codex, Antigravity, Cursor, and Copilot only sandbox *child shell commands*. The main agent process, native file tools, and `stdio` MCP servers still run unsandboxed with full user privileges. **Faraday wraps the outer agent process** and fails closed (`exit 103`) everywhere.

```mermaid
flowchart LR
    A["AI Coding Agent<br/>(claude / codex / agy / omp / cursor / ...)"] --> S["faraday run<br/>bwrap mount+pid+net+ipc+uts<br/>RO/0000 masks + Landlock + seccomp-bpf"]
    S --> B["_net-bridge<br/>127.0.0.1 loopback + HMAC peer-PID"]
    B --> W["faraday-wire<br/>Pre-DNS 74-rule DLP + SSRF + Phantom Vault<br/>TLS Inspection + Budget Cap"]
    S --> M["faraday mcp-wrap<br/>SHA-256 Rug-Pull Lock<br/>6-Pass Sanitizer + Lethal-Trifecta Gate"]
    W --> L["Ed25519 Signed Receipts<br/>OCSF v1.3 + Honeycomb OTLP"]
    M --> L
    H["faraday hook / mdm<br/>Sub-ms Guard + 9-Harness MDM Export"] -.-> A
    C["faraday verify-diff / pkg / approve<br/>Anti-Reward-Hacking + 7d Cooldown + /dev/tty"] -.-> L
```

## One-Command Install (Auto-Installs Runtime Deps + Detects Agents)

**Linux / macOS / WSL2** (downloads static release binary, verifies `SHA256SUMS.txt`, installs `bubblewrap` on Linux — pass `--configure-apparmor` on Ubuntu 24.04+ to install root-owned `/usr/local/bin/faraday` + opt-in scoped `/etc/apparmor.d/faraday` without touching global sysctls — runs `faraday doctor` + 12-point `faraday selftest`, scans installed coding agents, and offers interactive `faraday setup`):

```bash
curl -fsSL https://raw.githubusercontent.com/jdgafx/faraday/main/install.sh | sh
```

**Windows (PowerShell)** (installs `faraday.exe` + auto-bootstraps inside WSL2 when available):

```powershell
irm https://raw.githubusercontent.com/jdgafx/faraday/main/install.ps1 | iex
```

## Quickstart

```bash
# 1. Guided interactive setup — auto-detects installed coding agents (claude, codex, gemini, agy,
#    cursor, copilot, opencode, omp, cline, goose, aider), generates a merged faraday.yaml, and
#    walks through optional OAuth login, project hooks, TLS body-DLP CA, shims, and 12-pt selftest
faraday setup

#    (Or non-interactive / read-only detection)
faraday setup --detect-only
faraday setup --yes

# 2. (Optional, for OAuth/subscription agents like Claude Max, ChatGPT Codex, or agy)
#    Authenticate once into an isolated $FARADAY_HOME/homes/<agent> overlay (never touches ~/.ssh or ~/.aws)
faraday login claude

# 3. Run any AI coding agent inside the Faraday cage (auto-detects preset, toolchains,
#    persistent $HOME overlay, phantom-vaulted API keys, and ephemeral RAM Root CA)
faraday run -- claude

# 5. Approve a tainted MCP write tool once from a separate human terminal (Ed25519 signed, one-shot)
faraday approve --mcp-tool github_post_comment

# 6. Run the automated 12-point live red-team & work-ready suite (ephemeral temp dirs; zero host writes)
faraday selftest
faraday selftest --json

# 7. Launch terminal-optimized management & real-time telemetry TUI (NO_COLOR supported)
faraday tui

# 8. Launch embedded localhost-only Web GUI & real-time SSE console (zero external CDN deps)
faraday ui --port 48110

# 9. Export fail-closed enterprise MDM bundles for all 9 harnesses + Agent Plugins 1.1.0
faraday mdm export --out ./dist/mdm
```

<details>
<summary>Build from source (requires Rust 1.80+)</summary>

```bash
git clone https://github.com/jdgafx/faraday.git
cd faraday && cargo build --release
./target/release/faraday doctor && ./target/release/faraday selftest
```

</details>

## Interfaces (Single Static Binary)

- **`faraday tui`** (`crates/faraday-tui`) — `ratatui` terminal console with 5 tabs (`1`–`5` / `Tab`), live 1s telemetry refresh, 60-second 5s-bucket bar chart, `/` receipt search, `v` offline Ed25519 re-verification, `[/]` 9-harness MDM browser (`e` export), `s` async 12-point red-team selftest, `?` help overlay, full `NO_COLOR` support, and `--render-once` headless output.
- **`faraday ui`** (`crates/faraday-ui`) — Embedded `hyper` localhost-only (`127.0.0.1`) Precision Carbon web console (built from `ui/` with React 19, Tailwind v4, Base UI, `cmdk`, Sonner, and Lucide into a single zero-CDN offline HTML asset; see [`DESIGN.md`](DESIGN.md)). Features strict DNS-rebinding `Host` check, CSRF `Origin` check, header-only `X-Faraday-Token` (`sessionStorage`, zero cookies), strict CSP/`X-Frame-Options: DENY`, 1s Server-Sent Events (`/api/stream`), `⌘K` command palette, dark/light theme toggle, 4-layer Containment Barrier rail, interactive 60s enforcement chart, slide-over Ed25519 cryptographic receipt inspector, **Setup & Manage** cockpit (11-agent auto-detection, 1-click preset apply, TLS Root CA init, workspace hooks & shims), line-numbered `faraday.yaml` schema studio, 9-harness MDM fleet explorer, live 12-point selftest runner, and interactive `PreToolUse`/`PostToolUse` hook guard tester with per-harness adapter tabs.

### Embedded Web Console (`faraday ui`)

![Faraday Security Console Overview](docs/screenshots/ui-overview.png)

| Red-Team Lab (12/12 Live Suite + Hook Tester) | 9-Harness MDM Fleet Viewer |
| --- | --- |
| ![Faraday Red-Team Lab](docs/screenshots/ui-redteam.png) | ![Faraday 9-Harness MDM Fleet](docs/screenshots/ui-mdm.png) |

### Terminal Console (`faraday tui --render-once`)

```text
 FARADAY v0.1.7 │  1 Overview   2 Audit   3 Policy   4 MDM (9)   5 Selftest
 LIVE home: /tmp/faraday-demo  00:01:41 UTC  Ed25519 3/3 OK
┌ KERNEL SANDBOX ─────────────────────┐┌ WIRE / TLS DLP ───────────────────┐┌ AUDIT INTEGRITY ───────────────────┐
│linux-bwrap-landlock-seccomp (LL ABI ││HOSTNAME-ONLY                      ││3/3 VALID                           │
│5 ns · 16 syscalls blocked           ││ProxyOnly · 1 L7 rule(s)           ││offline Ed25519 verified            │
└─────────────────────────────────────┘└───────────────────────────────────┘└────────────────────────────────────┘
┌ TOTAL ──────────────┐┌ BLOCKED ────────────┐┌ REDACTED ──────────┐┌ ALLOWED ────────────┐┌ TAINTED ────────────┐
│          3          ││          2          ││          1         ││          0          ││          1          │
└─────────────────────┘└─────────────────────┘└────────────────────┘└─────────────────────┘└─────────────────────┘
┌ 60s Enforcement Activity (5s buckets) ──────────────────────────────┐┌ Enforcement Categories ─────────────────┐
│                                                  ████               ││DLP           0                          │
│                                                  ████               ││SSRF          0                          │
│                                                  ████               ││Policy        0                          │
│                                                  ████               ││Rug-Pull      1  █                       │
│                                                  ████               ││Trifecta      2  ██                      │
│                                                  █3██               ││Hooks         0                          │
│-60s      -50s      -40s      -30s      -20s      -10s -5s           ││Budget        0                          │
└─────────────────────────────────────────────────────────────────────┘└─────────────────────────────────────────┘
┌ Live OCSF Event Tail ──────────────────────────────────────────────────────────────────────────────────────────┐
│00:01:34  TERMINATE  mcp_rug_pull [python3] → tools/list: MCP rug-pull detected: tool 'read_issue' schema/descri│
│00:01:34  DENY       lethal_trifecta_block [python3] → tools/call: Lethal Trifecta circuit breaker blocked outbo│
│00:01:34  REDACT     mcp_inbound_sanitized [python3] → tools/call: 6-pass sanitizer stripped prompt injection an│
└────────────────────────────────────────────────────────────────────────────────────────────────────────────────┘
 1-5/Tab view · j/k move · / filter · v verify · [/] file · e export · s selftest · r reload · ? help · q quit
```

## CI & Clean Container Verification

- **GitHub Actions (`.github/workflows/ci.yml`):** Builds release binaries, runs `cargo test --workspace`, executes the live 12-point `faraday selftest --json` on Linux with `bubblewrap` user namespaces, renders `faraday tui --render-once`, validates all 9 MDM bundles, runs `faraday verify-diff` on pull requests, and runs live macOS 15 Seatbelt enforcement on `macos-15` plus Windows CI verification.
- **Clean Multi-Stage Container (`Dockerfile`):** Compiles the static release binary inside `rust:1-bookworm`, executes the full workspace test suite + TUI render + 9-harness MDM export during build, and ships a minimal `debian:bookworm-slim` + `bubblewrap` runtime image.

## 4 Moving Parts

| Crate | Purpose |
| --- | --- |
| `faraday-core` | Strict `faraday.yaml` v1 schema (`deny_unknown_fields`), `EXIT_FAIL_CLOSED = 103`, Ed25519 receipts, OCSF v1.3 + Honeycomb OTLP JSON |
| `faraday-sandbox` | Outer-process containment: Linux `bwrap` + mount-ns RO/`0000` masks + Landlock + `seccomp-bpf` (arch + x32 check); macOS Seatbelt deny-last profile (`(deny lsopen)`); Windows WSL2 / OpenShell MXC / Hyper-V / Docker `sbx >= v0.55.0` CVE gate; root-optional 3-UID `nftables` generator; CoW `diff`/`undo` snapshots; zero-alias `PATH` shims (`omp --no-extensions`) |
| `faraday-wire` | Localhost HTTP/HTTPS proxy with HMAC peer-PID attribution, 74-pattern pre-DNS outbound DLP (raw, URL, Base64, hex, split-chunk), SSRF & DNS-rebinding defense (blocking loopback, RFC1918, `0.0.0.0/8`, NAT64/6to4/Teredo, `169.254.169.254`), phantom token vault, opt-in local Root CA TLS inspection, `stdio` MCP firewall (SHA-256 rug-pull lock, 6-pass sanitizer, Lethal-Trifecta taint-on-origin gate) |
| `faraday-hooks` | Sub-millisecond pre-exec destructive command & inline-script/heredoc guard, `PostToolUse` DLP redactor, harness adapters (Agent Plugins 1.1.0 / Antigravity, Claude / Cursor, Oh My Pi), duplicate-hook detector, and MDM exporter for all 9 coding agents |
| `faraday-ci` | `verify-diff` anti-reward-hacking CI gate, `pkg` `--ignore-scripts` + 7-day supply-chain cooldown wrapper, and `/dev/tty` human approval gate |

## 9-Harness MDM Bundle (`dist/mdm/`)

| Harness | Key Fail-Closed Controls |
| --- | --- |
| **Claude Code** | `disableBypassPermissionsMode: "disable"`, `disableAutoMode: "disable"`, `sandbox.failIfUnavailable: true`, `onFailure: "block"`, env scrub vars, Cowork VM warning |
| **OpenAI Codex CLI** | `/etc/codex/requirements.toml` (never `managed_config.toml`), `allow_managed_hooks_only = true`, `computer_use = false`, `browser_use = false`, `prefix_rule` forbidden |
| **Google Antigravity** | `enableTerminalSandbox: true`, fail-closed `PreToolUse` + `PostToolUse`, plus `container-override.json` (`false` inside microVMs) |
| **Cursor** | `failClosed: true` on `beforeShellExecution`, `beforeMCPExecution`, `afterFileEdit` + Windows WSL2 note |
| **GitHub Copilot CLI** | Non-disableable `policy.d/faraday.json`, `< 2s` local hook execution, MXC sandbox + `mcp-wrap` |
| **Gemini CLI** | `security.disableYoloMode: true`, strict `mcp.allowed`, TOML policy |
| **OpenCode** | `HKLM\SOFTWARE\Policies\opencode` (never `C:\ProgramData\opencode\`), `external_directory: deny`, OIDC SSO lock |
| **Oh My Pi, Cline & Goose** | `.omp/hooks/pre/faraday.ts` (throws `Error`), `omp --no-extensions`, Cline `yoloModeAllowed: false`, Goose `on_failure: block` |
| **Agent Plugins 1.1.0** | Portable `hooks.json` conforming to `agent-plugins.org` 1.1.0 |

## Honeycomb / OTLP Telemetry

`faraday-core` formats every security event as both **OCSF v1.3** (`class_uid: 2004`) JSONL and **OTLP/HTTP JSON** (`ExportLogsServiceRequest`) ready for Honeycomb, Datadog, Splunk, or Sentinel:

```bash
export OTEL_EXPORTER_OTLP_ENDPOINT="https://api.honeycomb.io/v1/logs"
export OTEL_EXPORTER_OTLP_HEADERS="x-honeycomb-team=<your-key>"
```

## License

Apache License 2.0 — Copyright 2026 New Dawn AI. See [LICENSE](LICENSE).
