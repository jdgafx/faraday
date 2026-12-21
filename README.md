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

## Quickstart

```bash
# Build static release binary (uses rustls; zero OpenSSL dependency)
cargo build --release

# Run the automated 10-point live red-team suite (100% ephemeral temp dirs; zero host writes)
./target/release/faraday selftest
./target/release/faraday selftest --json

# Preview effective kernel containment layers without running an agent
./target/release/faraday run --dry-run -v -- claude

# Export fail-closed enterprise MDM bundles for all 9 harnesses + Agent Plugins 1.1.0
./target/release/faraday mdm export --out ./dist/mdm

# Launch terminal-optimized management & real-time telemetry TUI (NO_COLOR supported)
./target/release/faraday tui
./target/release/faraday tui --render-once --tab overview --width 120 --height 36

# Launch embedded localhost-only Web GUI & real-time SSE console (zero external CDN deps)
./target/release/faraday ui --port 48110
```

## Interfaces (Single Static Binary)

- **`faraday tui`** (`crates/faraday-tui`) — `ratatui` terminal console with 5 tabs (`1`–`5` / `Tab`), live 1s telemetry refresh, 60-second 5s-bucket bar chart, `/` receipt search, `v` offline Ed25519 re-verification, `[/]` 9-harness MDM browser (`e` export), `s` async 10-point red-team selftest, `?` help overlay, full `NO_COLOR` support, and `--render-once` headless output.
- **`faraday ui`** (`crates/faraday-ui`) — Embedded `hyper` localhost-only (`127.0.0.1`) web console with strict DNS-rebinding `Host` check, CSRF `Origin` check, CSP/`X-Frame-Options: DENY` headers, 1s Server-Sent Events (`/api/stream`), live SVG 60s enforcement chart, cryptographic receipt inspector, dry-run `faraday.yaml` schema validator, in-memory 9-harness MDM fleet viewer (Copy/Download), live 10-point selftest trigger, and interactive microsecond `PreToolUse`/`PostToolUse` guard tester.

## 4 Moving Parts

| Crate | Purpose |
| --- | --- |
| `faraday-core` | Strict `faraday.yaml` v1 schema (`deny_unknown_fields`), `EXIT_FAIL_CLOSED = 103`, Ed25519 receipts, OCSF v1.3 + Honeycomb OTLP JSON |
| `faraday-sandbox` | Outer-process containment: Linux `bwrap` + mount-ns RO/`0000` masks + Landlock + `seccomp-bpf` (arch + x32 check); macOS Seatbelt deny-last profile (`(deny lsopen)`); Windows WSL2 / OpenShell MXC / Hyper-V / Docker `sbx >= v0.55.0` CVE gate; root-optional 3-UID `nftables` generator; CoW `diff`/`undo` snapshots; zero-alias `PATH` shims (`omp --no-extensions`) |
| `faraday-wire` | Localhost HTTP/HTTPS/WS proxy with HMAC peer-PID attribution, 74-pattern pre-DNS outbound DLP (raw, URL, Base64, hex, split-chunk), SSRF & DNS-rebinding defense (blocking loopback, RFC1918, `0.0.0.0/8`, NAT64/6to4/Teredo, `169.254.169.254`), phantom token vault, opt-in local Root CA TLS inspection, `stdio` MCP firewall (SHA-256 rug-pull lock, 6-pass sanitizer, Lethal-Trifecta taint-on-origin gate) |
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
