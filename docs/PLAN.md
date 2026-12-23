# Faraday Architecture Plan

`faraday` (by New Dawn AI) is a single static Rust binary enforcing deterministic, fail-closed security boundaries outside any AI coding agent's context window.

## Workspace Crates

| Crate | Responsibility |
| --- | --- |
| `faraday-core` | Strict `faraday.yaml` v1 schema (`deny_unknown_fields`), `EXIT_FAIL_CLOSED = 103`, Ed25519 receipt signing & offline verification, OCSF v1.3 + Honeycomb-compatible OTLP JSON telemetry |
| `faraday-sandbox` | Outer-process OS containment: Linux `bwrap` mount/PID/net/IPC/UTS namespaces + read-only/masked intra-repo overlays + Landlock + `seccomp-bpf` + `_net-bridge` UDS proxy tunnel; root-optional `contain` 3-UID/`nftables` generator; macOS Seatbelt deny-last profile generator & launcher; Windows WSL2/OpenShell/Hyper-V/`sbx >= 0.55.0` guard; CoW snapshots (`diff`/`undo`); `PATH` shims (`omp --no-extensions`) |
| `faraday-wire` | Localhost HTTP/HTTPS/WS proxy with HMAC-authenticated peer-PID tool attribution, 70+ pattern pre-DNS outbound DLP (raw + URL/Base64/hex/split-chunk), SSRF & DNS-rebinding defense (blocking loopback, RFC1918, link-local, `169.254.169.254`, raw UDP 53), phantom token vault, opt-in local Root CA TLS inspection, 6-pass inbound prompt-injection sanitizer, bidirectional `stdio`/HTTP MCP firewall with SHA-256 rug-pull detection & Lethal-Trifecta taint gate |
| `faraday-hooks` | Sub-ms deterministic pre-exec destructive command & inline-script/heredoc guard, `PostToolUse` secret redactor, harness adapters (Agent Plugins 1.1.0 / Antigravity, Claude Code / Cursor, Oh My Pi), duplicate-hook detector, and MDM policy bundle exporter for all 9 major coding agents |
| `faraday-ci` | `verify-diff` anti-reward-hacking CI gate, `pkg` `--ignore-scripts` + 7-day registry publish cooldown wrapper, and `/dev/tty`-verified human approval gate |
| `faraday-cli` | Unified `faraday` CLI binary and 12-point live red-team `selftest` suite |

## Syscall & Process Boundaries

- **Outer-process wrap:** Native agent sandboxes only confine child shells; `faraday run` wraps the agent binary itself.
- **Linux Landlock subtraction rule:** Landlock cannot carve denials out of an allowed parent directory. On Linux, `faraday` ALWAYS pairs `bwrap` mount-namespace `--ro-bind` overlays and `0000` mask files with Landlock and `seccomp-bpf` (`ptrace`, `io_uring_*`, `keyctl`, `add_key`, `request_key`, `mount`, `umount2`, `pivot_root`, `unshare`, `bpf`, `kexec_load`).
- **Fail-closed contract:** Any policy parse error, missing sandbox helper, Landlock/seccomp failure, proxy bind error, `sbx < 0.55.0`, or non-TTY `--UNSAFE-no-sandbox` aborts with exit code `103`.
- **Zero-host-pollution:** All stateful commands accept `--home <dir>` / `FARADAY_HOME` / `--out <dir>`. `faraday selftest` runs strictly inside ephemeral temp directories.

## Proxy State Machine

1. Child inside `--unshare-net` connects to local `_net-bridge` on `127.0.0.1:<ephemeral>`.
2. `_net-bridge` inspects `/proc/net/tcp` + `/proc/<pid>/fd` + `/proc/<pid>/exe`, signs peer identity with a per-session HMAC-SHA256 preamble, and forwards over `/run/faraday/wire.sock`.
3. Host `faraday-wire` verifies the HMAC preamble, runs pre-DNS DLP across URL/query/headers/body, checks SSRF/private/metadata IP rules against resolved addresses, enforces per-tool host/method/path rules and session budget/retry caps, injects phantom tokens only for authorized tool+host+method+path tuples, and logs an Ed25519-signed receipt + OCSF/OTLP event.

## Hand-Back / Failure Triggers

- Two consecutive failures on any OS sandbox, namespace, or proxy test.
- Any platform path that risks degrading silently (failing open) instead of exiting `103`.
- Any workspace rule file approaching 24 KB.
