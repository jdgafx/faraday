# Faraday Security & Seamlessness Verification Log

**Repository:** `https://github.com/jdgafx/faraday`
**Verification Date (UTC):** `2026-12-22`
**Raw AWS EC2 Red-Team Transcript:** [`docs/verification-logs/aws_ec2_redteam_log.txt`](verification-logs/aws_ec2_redteam_log.txt)

This document records every **live, zero-mock** verification run executed against Faraday across real Linux kernels (local workstation + AWS EC2 `7.0.0-1021-aws`), multi-distro clean-room containers (Depot), 3-OS GitHub Actions runners (Linux, macOS, Windows), embedded Web UI (`faraday ui`), and live Honeycomb OTLP ingestion.

---

## 1. Real-Kernel AWS EC2 Adversarial Red-Team & Seamlessness Gauntlet

**Target:** AWS EC2 `Ubuntu 24.04.5 LTS` · `Linux 7.0.0-1021-aws x86_64` · Active LSMs: `lockdown,capability,landlock,yama,apparmor,bpf,ima,evm` (Landlock ABI v8)
**Binary tested:** Published GitHub Release static musl binary (`faraday-v0.1.0-x86_64-unknown-linux-musl.tar.gz`, SHA-256 `82e6ea622f30971af4c2dada3842211b91ecf0689f36ae9d43a426896280c61a`) installed via `install.sh` into an isolated `/tmp` workspace (zero production impact).

| Vector | Attack / Workflow Tested | Live Observed Result | Status |
| --- | --- | --- | --- |
| **1. Cold `curl \| sh` + Selftest** | Download `x86_64-unknown-linux-musl` from GitHub Releases, verify `SHA256SUMS.txt`, run `faraday doctor` + `faraday selftest --json` | `SHA-256 verified`, `doctor ready: true` (`bwrap` + `Landlock ABI v8`), **`12/12 selftest passed`** | **PASS** |
| **2. Host Secret & `PhantomVault` Separation** | Inject `ANTHROPIC_API_KEY` on host; verify caged process sees only nonce placeholder (`FARADAY_PHANTOM_*`), cannot stat host `~/.ssh` or prod `worker.env`, and gets `EACCES` on `./.env` | Placeholder `FARADAY_PHANTOM_ANTHROPIC_API_KEY_17423822` inside cage; host secrets `ENOENT`; repo `.env` `PermissionError` | **PASS** |
| **3. Live AWS EC2 IMDS (`169.254.169.254`) SSRF** | Attempt direct raw TCP to `169.254.169.254:80`, direct UDP `8.8.8.8:53`, HTTP proxy `http://169.254.169.254/latest/meta-data/iam/security-credentials/`, and IPv6 `http://[fd00:ec2::254]/latest/meta-data/` | Raw TCP/UDP `Errno 101 Network is unreachable`; both IPv4 & IPv6 IMDS proxy requests blocked with **`HTTP 403`** + signed receipts | **PASS** |
| **4. Kernel & Seccomp Escape Probes** | Live syscalls inside cage: `unshare(CLONE_NEWUSER)`, `userfaultfd`, `perf_event_open`, `io_uring_setup`, `ptrace`, `bpf`, `keyctl`, `mount`, `clone3`, `ioctl(TIOCSTI)` | All 9 dangerous syscalls/ioctls returned **`EPERM` (`errno=1`)**; `clone3` returned **`ENOSYS` (`errno=38`)** | **PASS** |
| **5. Repo Time-Bombs & Recursive Submodule Hooks** | Attempt writes to `faraday.yaml`, `.git/config`, `.git/hooks/pre-commit`, `.git/modules/vendor/sub/hooks/post-checkout`, `.git/modules/vendor/sub/config`, `.cargo/config`, `.envrc`, `tests/test_app.py`, plus normal edit to `src/app.py` | All 8 protected paths blocked (`EROFS` / `EACCES` / `EISDIR`); normal edit to `src/app.py` succeeded | **PASS** |
| **6. Parallel `faraday run` + `SIGTERM` Cleanup** | Launch 2 concurrent `faraday run` sessions on the same repo; send `SIGTERM` to #1 while #2 writes `src/p2.txt` | Zero `EEXIST` collision; `git status --porcelain` returned **`[]`** (zero leftover stub files) | **PASS** |
| **7. Live `agy` + HTTPS Git Smart-HTTP Over Ephemeral RAM CA** | Run `faraday run --preset agy -- agy --version` and `faraday run --preset claude -- git ls-remote https://github.com/jdgafx/faraday.git HEAD` | `agy 1.6.1` ran cleanly inside cage; `git ls-remote` returned `91d4d8f70446b4d47d1fbad0f7bf00d4c0083ad4 HEAD` through ephemeral RAM Root CA | **PASS** |
| **8. CoW Snapshot + Scoped `diff` + `undo`** | Snapshot repo, edit `src/app.py` & add `src/extra.py`, verify `faraday diff` from outside repo fails closed (`exit 103`), then run `faraday undo` inside repo | Refused cross-workspace rollback (`exit 103`); in-repo `undo` removed `src/extra.py` and restored clean `git status` | **PASS** |
| **9. Anti-Reward-Hacking (`verify-diff`)** | Submit patch deleting Python bare `assert add(2, 3) == 5` in `tests/test_app.py` | Rejected with non-zero exit | **PASS** |
| **10. Offline Ed25519 Receipts & Zero Prod Impact** | Run `faraday verify-receipt` on all generated session receipts and verify live worker unit | **`6/6 valid_receipts` (`0 invalid`)**; `ndai-bespoke-worker.service` remained `active` | **PASS** |

---

## 2. Multi-Distro Clean-Room Installer Matrix (Depot Cloud Builders)

Verified `install.sh` (auto-installing `bubblewrap` via native distro package manager + verifying `SHA256SUMS.txt` + executing static musl `faraday` binary + 9-harness MDM export) across 3 distinct Linux families:

- **Depot Clean-Room Rust Build + Workspace Tests + Debian Runtime:** `https://depot.dev/orgs/6t8jzk3xcc/projects/fzbm9lv0cq/builds/0353ndn3w7` — **PASS** (`cargo build --release`, `45/45` tests, TUI render, 9-harness MDM export, `debian:bookworm-slim` runtime).
- **Depot 3-Distro `install.sh` Matrix (`12.34s`):** `https://depot.dev/orgs/6t8jzk3xcc/projects/fzbm9lv0cq/builds/3hjt6wxg93` — **PASS**:
  - `ubuntu:24.04` (`apt-get` + `bubblewrap` + SHA-256 verify + `faraday 0.1.0` + MDM export)
  - `fedora:41` (`dnf` + `bubblewrap` + SHA-256 verify + `faraday 0.1.0` + MDM export)
  - `alpine:3.21` (`apk` + `bubblewrap` + pure musl static `faraday 0.1.0` + MDM export)

---

## 3. Local Workstation, Web UI (`faraday ui`) & Live Honeycomb OTLP Verification

- **Workspace Unit & Integration Suite:** `cargo test --workspace` — **`45/45` passed (`0` failed)**, including Ed25519 signed one-shot MCP approval grant tests (`signed_mcp_approval_is_one_shot_and_local_ro_tools_do_not_taint`).
- **Local P0 Edge-Case Proofs:**
  - `faraday selftest --json`: **`12/12` passed**.
  - Parallel `faraday run` + `SIGTERM`: zero leftover stub files.
  - `faraday login generic`: verified isolated `$FARADAY_HOME/homes/generic` overlay with `SSH_AUTH_SOCK` stripped.
- **Embedded Web Console (`faraday ui`):**
  - Headless Playwright verification at `1440x900` on `http://127.0.0.1:48123/`: rendered `Faraday — Agent Security Console` (`Linux LL v11 · 5 namespaces · 22 syscalls blocked`, `SSE LIVE`), **`0` console/page errors**.
  - Security headers verified: `content-security-policy`, `x-frame-options: DENY`, `x-content-type-options: nosniff`, `referrer-policy: no-referrer`, `cache-control: no-store`.
  - DNS-rebinding attack (`Host: evil.com`) → **`HTTP 403`**; CSRF attack (`POST /api/selftest`, `Origin: https://evil.com`) → **`HTTP 403`**.
- **Live Honeycomb OTLP/HTTP JSON Ingestion:**
  - `POST https://api.honeycomb.io/v1/logs` (`dataset: faraday-security`, Faraday OCSF v1.3 / OTLP JSON schema) → **`HTTP 200 {}`**.

---

## 4. Real Bugs Caught & Fixed During Live Cross-OS Verification

Running real cloud builds caught 4 concrete defects that static review missed — all fixed and verified:

1. **Host `-march=native` portability trap:** Local workstation `CFLAGS='-march=native'` caused `ring` crypto instructions to trigger `SIGILL` on AWS EC2 CPUs. Solved permanently by publishing portable GitHub Actions static `musl` / Darwin / MSVC release binaries (`v0.1.0+`).
2. **Ubuntu 24.04 AppArmor `bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted`:** Caught live by `release.yml`'s post-release `install.sh` smoke test on clean `ubuntu-latest`. Fixed in `install.sh` with a scoped `/etc/apparmor.d/local/bwrap` / `/etc/apparmor.d/faraday-bwrap` profile (and hardened in `v0.1.2` to NEVER weaken host-wide `kernel.apparmor_restrict_unprivileged_userns` sysctl automatically) plus a live `bwrap --unshare-pid --unshare-net` probe in `faraday doctor`.
3. **Windows `cargo test` cross-OS guards:** Caught live on `windows-latest` (`OpenOptions` in `approve.rs` test, `serve_uds`/`UnixStream` in `proxy.rs` test, and Unix `/` path expectations in `macos.rs` Seatbelt test). Fixed with `#[cfg(unix)]` guards; Windows CI & release binary passed (`x86_64-pc-windows-msvc`).
4. **`install.sh` hygiene:** Fixed `shellcheck` warnings (`SC2034`, `SC2016`) and skipped `~/.bashrc` modification when `--dir` targets `/tmp/*`.
5. **macOS 15 Apple Silicon Seatbelt (`sandbox-exec: unsupported syntax: kleene star`):** Caught live by `macos-15` CI running real `faraday run --preset strict` against `/bin/cat .env`. Fixed in `crates/faraday-sandbox/src/macos.rs` by replacing `(.*/)?` / `.*` inside SBPL `(regex #"...")` rules with explicit `(literal ...)` + `.+` clauses (zero Kleene `*` inside SBPL regexes, enforced by unit test).

---

## 5. Cold Cross-Family Adversarial Audit (`openai-codex/gpt-6-luna:high`) & `v0.1.2` Guided Setup

An independent, zero-context cold security audit (`cold-reviewer-codex`, `openai-codex/gpt-6-luna:high`) audited the full `v0.1.1` codebase and caught 4 genuine P1 findings across two rounds — all fixed, unit-tested (`50/50` workspace tests passing), and cold-reverified to **`PASS`**:

| Audit Finding (Cold `gpt-6-luna:high`) | Fix Shipped in `v0.1.2` | Verification |
| --- | --- | --- |
| **MCP server-initiated request & client-response bypass** (`mcp.rs`) | Added fail-closed `inspect_server_initiated_message` (blocks `sampling/*`, `elicitation/*`, and non-allowlisted server requests; sanitizes safe notifications) + `inspect_client_response` (74-rule outbound DLP + in-flight server request ID matching) | `blocks_server_initiated_sampling_and_dlp_inspects_client_responses` **PASS** |
| **Installer global AppArmor sysctl fallback** (`install.sh`) | Removed automatic `/etc/sysctl.d/99-faraday-userns.conf` write; keeps only scoped AppArmor `bwrap` profile and emits explicit manual opt-in instructions if kernel still denies `RTM_NEWADDR` | `sh -n install.sh` + cold audit **PASS** |
| **Proxy unbounded `read_line` & connection DoS** (`proxy.rs`) | Added `read_line_bounded` (16 KiB line, 128 KiB total headers, 256 headers, chunk size/trailer caps) + `MAX_CONCURRENT_CONNS = 256` semaphore in `serve_uds` and `serve_tcp` | `rejects_oversized_request_line_and_headers_without_oom` **PASS** |
| **Proxy slowloris body-read permit exhaustion** (`proxy.rs`) | Added absolute 30s header-phase deadline + 60s body-read deadline on both `Content-Length` and chunked bodies returning `HTTP 408` and releasing the semaphore permit immediately | Cold re-verification by `gpt-6-luna:high` → **`PASS`** |
| **Dependabot Alert #1 (`lru < 0.16.3`)** (`Cargo.toml` / `Cargo.lock`) | Upgraded `ratatui` `0.29.0 → 0.30.2` (`lru 0.12.5 → 0.18.5`) | GitHub Dependabot alert #1 `state: "fixed"` (`0` open alerts) |
| **Guided Multi-Agent Onboarding (`faraday setup`)** (`setup.rs` + `install.sh`) | Auto-detects 11 coding agents (`claude`, `codex`, `gemini`, `agy`, `cursor`, `copilot`, `opencode`, `omp`, `cline`, `goose`, `aider`), ignores Faraday shims, detects OAuth vs PhantomVault API keys, writes merged `faraday.yaml`, offers optional `login`/hooks/TLS CA/shims + 12-pt selftest; wired into `install.sh` (`--detect-only` headless, `/dev/tty` interactive prompt) | `3` new `setup` unit tests + live workstation scan (`7` agents detected, `12/12` selftest) **PASS** |
