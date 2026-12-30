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

---

## 6. Multi-Family Cold Security Audit (`v0.1.8`) & Live AWS EC2 Verification (`2026-12-27`)

A 6-round adversarial cold security review across three independent model families (**`meta/muse-ember-1.1`**, **`openai-codex/gpt-6-luna:high`**, and **`prime-intellect/intellect-4:free`**) audited all 31.2k LOC of `v0.1.7` in full line-numbered slices, followed by live real-kernel verification on AWS EC2 (`Ubuntu 24.04.5 LTS`, `Linux 7.0.0-1021-aws`, Landlock ABI v8). All **29 confirmed findings** were fixed with regression tests, Clippy passed with 0 warnings (`-D warnings`), both primary audit families returned **`VERDICT: PASS`**, and the full live VPS gauntlet passed:

| Subsystem | Hardening Shipped in `v0.1.8` | Verification |
| --- | --- | --- |
| **Linux Sandbox (`linux.rs`)** | `0000` sentinel-dir bind-masking over denied directories (blocks reads & listings); fail-closed on any symlink under `.git/modules` or `.git/worktrees` with `(dev, ino)` cycle guard; unconditional post-run quarantine across overlay, RO subpaths, and secrets (no `?` short-circuit); exact `/proc/net/tcp` 4-tuple peer attribution + `exe_name` sanitization in `_net-bridge` | Live AWS EC2 VPS (`7.0.0-1021-aws`, Landlock ABI v8): `14/14` `faraday-sandbox` tests, `12/12` `selftest`, `secrets/` `0000` mask, `.git/modules/evil` fail-closed, live `_net-bridge` IMDS/`192.0.2.1` HTTP 403 & HTTPS `git ls-remote` **PASS** |
| **Wire Proxy, TLS, SSRF, DLP & MCP (`faraday-wire`)** | Blocked nested `CONNECT` inside decrypted MITM tunnels (`403`); fail-closed (`502`) if CA disappears before leaf mint; charged budget on decrypted MITM inner requests and metered hostname-only `u2c` relay chunks; constant-time SHA-256 `Proxy-Authorization` check; blocked `192.0.0.0/24`, TEST-NET-1/2/3, `fec0::/10`, `2001:db8::/32`, `100::/64`; atomic `0600` CA key (`0700` dir); full binary-media Base64 DLP scan + `.`/`-`/`_` separator reassembly; sanitizer Base64 budget taint; duplicate-key JSON-RPC rejection + canonical re-serialization + server-request sanitization in MCP | `28/28` `faraday-wire` tests **PASS** |
| **CI Diff Gate & Package Guard (`faraday-ci`)** | Blocked `--trusted-host` / `--cert` in Python CLI args & requirements, space-separated `-c`/`--constraint`, and all falsy `--ignore-scripts` / `.npmrc` spellings; stateful `CommentScanState` with postimage seeding, JS/TS multi-line backtick template `${ ... }` brace stack, JS regex-literal scanning (`[...]` classes & division `/` handling), unmatched `*/` rollback, and `.test()` method-call exclusion | `14/14` `faraday-ci` tests **PASS** |
| **Hook Guard, Snapshots, Shims, Windows, UI & CLI** | Blocked negated (`!`/`-not`), OR (`-o`/`-or`), comma (`,`), and pre-filter `find ... -delete`, grouped `git clean` flags (`--force`/`--dirs`/`-ff -dd`), aliased/from-imported Python `subprocess`, versioned interpreters, and octal ANSI-C escapes; strict `SHIM_AGENTS` allowlist; `0600` snapshots + canonical `meta.snapshot_dir`/`workspace_key` binding; SemVer prerelease rejection at `0.55.0-*`; `state.cfg.faraday_bin` in UI MDM; atomic `O_CREAT\|O_EXCL\|O_NOFOLLOW` policy YAML writer refusing symlinks | `76/76` workspace tests (**`62/62` local + `14/14` real-kernel AWS VPS**), dual-family cold review **`VERDICT: PASS`** |

---

## 7. Pre-Release Shippability Gauntlet, Parser Fuzzing & Dual-Family VPS Cold Review (`2026-12-29`)

Executed all three shippability verification tracks prior to `v0.1.9` / `v0.2.0`:

- **Post-`v0.1.8` E2E CLI, Live MCP Firewall & `faraday ui` Auth/CSRF Gauntlet:**
  - Verified live `faraday ui` 256-bit session token boot, `GET /api/overview` unauthenticated `401`, invalid `?token=` `403`, valid `?token=` `302` setting `HttpOnly; SameSite=Strict` cookie, authenticated `200` with full security headers (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`), DNS-rebinding (`Host: evil.com` + duplicate `Host`) `403`, CSRF (`Origin: https://evil.com`, missing `Origin`) `403`, non-JSON `Content-Type: text/plain` `415`, unauthenticated POST `401`, and authenticated `POST /api/hook/test` (`rm -rf /` blocked in `pre` mode).
  - Verified live `faraday mcp-wrap` stdio firewall (normal `tools/list` & `tools/call` allowed, server-initiated `sampling/createMessage` blocked, outbound AWS key in `tools/call` blocked by DLP), `faraday tls init` (`0600` CA key), `faraday hook pre` (negated `find ... -delete` exit `2`), `faraday tui --render-once` across all 4 tabs, and 9-harness `faraday mdm export`.
  - Fixed null `landlock_abi` display in `crates/faraday-ui/assets/index.html` (`Linux (no Landlock)` / `unavailable` instead of `Linux LL v?` / bare `v`).
- **Deterministic Adversarial Parser Fuzz & Stress Suites (5 parsers, `81/81` workspace tests):**
  - Added `fuzz_dlp_decoders_and_redactor_never_panic_or_leak` (`faraday-wire/src/dlp.rs` — 400 randomized escape/encoding payloads + 100 raw/Base64/hex/`\uXXXX` canary scans & redaction leak checks).
  - Added `fuzz_mcp_jsonrpc_parser_and_firewall_never_panic` (`faraday-wire/src/mcp.rs` — 400 randomized JSON-RPC fragments, 160-deep nesting, server-initiated method allowlist enforcement).
  - Added `fuzz_http_parser_and_chunked_smuggling_never_panic` (`faraday-wire/src/proxy.rs` — smuggling/SSRF/CONNECT corpus asserted `400`/`403` + 100 randomized byte streams asserting zero panics/hangs).
  - Added `fuzz_shell_guard_never_panics_and_stays_fast` (`faraday-hooks/src/guard.rs` — 500 randomized shell/escape/heredoc commands `< 2s`).
  - Added `fuzz_verify_diff_state_machine_never_panics` (`faraday-ci/src/verify_diff.rs` — 250 randomized malformed unified diffs with JS/TS template strings, regex literals, and Rust `#[cfg(test)] mod tests`).
- **Cross-OS Installer, Supply-Chain CI & Real-Kernel VPS Verification:**
  - Fixed 3 `shellcheck` `SC2015` warnings in `install.sh` (`sh -n` + `shellcheck` clean).
  - Hardened `install.ps1` (added `-SkipDoctor`, moved WSL2 bootstrap ahead of `doctor`), added PowerShell AST syntax validation to `ci.yml` (fixing `doctor || exit 0` step short-circuit), added native ARM64 Linux runtime smoke test on `ubuntu-24.04-arm`, published `install.ps1` + checksum in `release.yml`, added `verify-installer-windows` post-release smoke test, scoped `contents: write` strictly to `publish`, and set `persist-credentials: false` across checkouts.
  - Verified updated `install.sh --version v0.1.8` live on real-kernel AWS EC2 VPS (`Linux 7.0.0-1021-aws`, Landlock ABI v8): SHA-256 verified, `faraday doctor` `ready: true`, **`12/12` `faraday selftest --json` PASS**.
  - **Dual-family VPS cold review (`openai-codex/gpt-6-luna` + `openrouter/meta/muse-ember-1.1`):** 0 P0 findings; all actionable P1/P2 findings (`ci.yml` Windows step short-circuit, `proxy.rs` timeout/panic/status assertions, `dlp.rs` redaction leak assertion, `release.yml` least-privilege permissions & `persist-credentials: false`, `env:` hygiene) fixed and re-verified with `clippy -D warnings` + workspace tests.

---

## 8. 3-Family Full-Codebase Cold Audit & `v0.2.0` Defense-in-Depth Hardening (`2026-12-29`)

Executed an independent, full-codebase multi-family cold security audit of `v0.1.9` on the persistent AWS VPS (`omp-vps`) across three distinct model families:
- **`openai-codex/gpt-6-luna --thinking=max`** (all 4 repository slices: `sandbox+core`, `wire`, `hooks+ci`, `ui+cli+installers+workflows`)
- **`openrouter/meta/muse-ember-1.1`** (full repository review)
- **`openrouter/moonshotai/kimi-k3.2-flash`** (Slice B: `hooks`, `ci`, `ui`, `cli`, installers)

**Result:** **0 P0 findings** across all three families; every confirmed P1 finding was synthesized, fixed with regression tests, checked with `cargo clippy --workspace --all-targets -- -D warnings`, and verified live on real-kernel AWS EC2 (`Linux 7.0.0-1021-aws`, Landlock ABI v8):

| Subsystem | Confirmed Cold-Audit Findings Fixed in `v0.2.0` | Verification |
| --- | --- | --- |
| **Linux & Windows Sandboxes (`faraday-sandbox`)** | Pinned `.git` directory as a mountpoint (`--bind` in RW workspaces, `--ro-bind` for gitfiles/restricted workspaces) so `mv .git` / `rm -rf .git` fail with `EBUSY` while `git add`/`git commit` lockfiles still succeed, with `.git/config`, `.git/config.worktree`, `.git/hooks`, `.git/info`, `.git/modules`, and `.git/worktrees` RO-bound on top; failed closed (`103`) on any hardlinked (`nlink > 1`) protected RO file or masked secret file; threaded `Policy` into `run_windows_sandbox` and failed closed (`103`) on `OpenShellMxc`/`DockerSbx` when `faraday.yaml` specifies secret masks, RO subpaths, or network rules (requiring WSL2 for full policy enforcement) | Live AWS EC2 (`7.0.0-1021-aws`, Landlock ABI v8): **`12/12` `faraday selftest --json`**, `mv .git` & `mv .git/hooks` blocked (`EBUSY`), `.git/config` & `.git/config.worktree` blocked (`EROFS`), `git add && git commit` succeeded inside cage, hardlinked `.env` & `faraday.yaml` failed closed (`exit 103`) |
| **Core Policy, Receipts & CLI (`faraday-core`, `faraday-cli`)** | Made `verify_receipt` / `verify_receipt_file` fail closed when no pinned public key is provided; `faraday verify-receipt` loads pinned `<FARADAY_HOME>/keys/signing.pub` (or `--pubkey`) and exits `103` if absent; added per-rule `ports: Vec<u16>` on `NetworkRule` (defaulting strictly to `80`/`443`) + `.git/info` & `.gitignore` to `default_read_only_subpaths()`; hardened `faraday approve` against flag-masking (`--action` / `--mcp-tool` / `--test-delete-sha256` mutually exclusive, `--ttl-secs` bounded `1..=3600`, 64-hex SHA-256 validated pre-TTY); dropped `--exclude-standard` from `verify-diff` untracked scanning (skipping only build/vendor cache dirs) | `8/8` `faraday-core` tests + `4/4` `faraday-cli` tests + live CLI smoke checks (all exit `103`) **PASS** |
| **Wire Proxy, DLP, Sanitizer & MCP Firewall (`faraday-wire`)** | Added bounded recursive URL-decode (`<=3` rounds), recursive Base64 extraction (`<=3` depth), hex-decode on dechunked text, nested gzip decompression (`<=3`), and UTF-16 LE/BE/BOM-less body decoding before DLP; tightened `is_provider_bound_auth_header` so unrecognized tokens are never exempted from DLP; enforced `NetworkRule.ports` on both HTTP and CONNECT; default-denied unrecognized custom MCP client methods (`admin/exec`); stopped trusting server-controlled `read_*` names post-taint (requiring explicit `trusted_read_tools` or human approval); expanded MCP origin taint to `prompts/list`, `resources/list`, `resources/templates/list`, and server `error` responses; added recursive percent-decode in sanitizer Pass 0 | `33/33` `faraday-wire` tests (`blocks_double_encoded_url_and_base64_secrets`, `blocks_utf16_body_dlp_and_enforces_rule_ports`, MCP taint/method/masquerade tests) **PASS** |
| **Hooks & MDM (`faraday-hooks`)** | Blocked shell-variable command indirection (`x=rm; $x -rf ./src`, `${cmd} --recursive --force`); fixed Claude Code `PostToolUse` redaction to exit `0` + `hookSpecificOutput.updatedToolOutput`; brought Agent Plugins 1.1.0 `hooks.json` and adapter stdout/stderr into strict `hooks.schema.json` compliance; inverted `extract_command_from_stdin` to an explicit non-shell allowlist so unknown execution tools fail closed | `7/7` `faraday-hooks` tests + live CLI hook & MDM schema smoke checks **PASS** |
| **CI Diff Gate & Package Guard (`faraday-ci`)** | Protected `.gitignore` in `PROTECTED_CONFIG_PATHS`; blocked tracked symlinks (`mode 120000`) targeting absolute/`..`/protected paths and `GIT binary patch` on test files; parsed `uv.lock` registry packages for `uv sync` (failing closed without lockfile), failed closed on unparseable `pnpm-lock.yaml`/`yarn.lock` and unpinned `cargo update` | `16/16` `faraday-ci` tests (`blocks_tracked_symlink_git_binary_patch_and_gitignore`) **PASS** |
| **Web UI & GitHub Workflows (`faraday-ui`, `.github/workflows`)** | Removed port-unscoped localhost `faraday_ui_token` cookie entirely (origin-scoped `sessionStorage` + `X-Faraday-Token` header on all `fetch` calls + `ReadableStream` SSE); pinned all 5 GitHub Actions to 40-char commit SHAs; built PR `verify-diff` binary from detached `origin/${BASE_REF}` worktree; pinned `release.yml` `workflow_dispatch` checkout to exact `inputs.tag` with `Cargo.toml` version match and anti-overwrite release check | `1/1` `faraday-ui` test + live `faraday ui` header-auth smoke check (zero `Set-Cookie`, legacy cookie `401`, header token `200`) **PASS** |

- **Totals:** `cargo clippy --workspace --all-targets -- -D warnings` clean (`0` errors), **`83/83`** local workspace unit tests passing, **`12/12`** real-kernel AWS EC2 `selftest` passing, `install.sh` `sh -n` + `shellcheck` clean.

---

## 9. Tool-Enabled 3-Family Post-`v0.2.0` Cold Audit, Live Dogfooding & `v0.2.1` Hardening (`2026-12-30`)

Executed a **tool-enabled (`--tools read,grep,glob`) 4-slice, 3-family cold security & usability audit** on `vps-orch` across **`openai-codex/gpt-6-luna --thinking high`**, **`openrouter/meta/muse-ember-1.1`**, and **`openrouter/moonshotai/kimi-k3.2-flash`** (tracing callers across all 8 crates to eliminate cross-file blind spots), paired with a live `v0.2.0` / `v0.2.1` dogfooding gauntlet on AWS EC2 (`Linux 7.0.0-1021-aws`, Landlock ABI v8). Every confirmed P1 security and usability finding was patched with regression tests and cold-reverified (`0` P0/P1 security findings remaining):

| Subsystem | Confirmed Tool-Audit Findings Fixed in `v0.2.1` | Verification |
| --- | --- | --- |
| **Linux, macOS & Windows Sandboxes (`faraday-sandbox`, `faraday-cli`)** | Blocked `workspace == $HOME` (or ancestor such as `/home` or `/`) fail-closed (`exit 103`) inside both `linux.rs` and `main.rs` so `--bind workspace` can never shadow `$HOME` tmpfs/overlay isolation; pinned parent directories of protected RO and `$HOME` overlay subpaths (`.git`, `.cargo`, `.codex`, `.claude`, etc.) with `(deny file-write-unlink ...)` in **both** main and OAuth login macOS Seatbelt profiles to defeat `mv .git .git_bak` directory `rename(2)` bypasses; hardened `windows.rs` `policy_requires_full_enforcement` (covering `allow_write`, `DenyAll`, and `ProxyOnly` implicit deny-all) and forwarded the exact serialized outer `Policy` YAML into WSL2 via `wslpath -a` | Live AWS EC2 (`workspace == $HOME` → `exit 103`, `12/12` `selftest`, `omp`/`agy`/`codex` + `git commit` inside cage); live macOS 15 CI `mv .git .git_bak` Seatbelt proof; `windows.rs` + `macos.rs` unit tests **PASS** |
| **Wire Proxy, DLP, Sanitizer & MCP (`faraday-wire`)** | Failed closed (`400`) on `>3` nested gzip layers and malformed inner gzip streams in `proxy.rs`; tightened MCP client notification allowlist to the exact 4 standard MCP notifications (`notifications/initialized`, `cancelled`, `progress`, `roots/list_changed`) blocking custom `notifications/admin/exec`; hardened `dlp.rs` with compositional `base64(hex(secret))`, `hex(base64(secret))`, `hex(url(secret))`, `base64(url(base64(secret)))`, binary-prefixed hex (`0xff \|\| hex`), full invisible Unicode format-char stripping (`U+00AD`, `U+034F`, `U+061C`, `U+180B..=U+180F`, `U+200B..=U+206F`, `U+FE00..=U+FE0F`, `U+E0000..=U+E007F`, `U+E0100..=U+E01EF`), and fail-closed Base64 recursion frontier truncation (`MAX_B64_FRONTIER = 128`); added bounded fail-closed 2-level Base64 tool-poisoning detection in `sanitizer.rs` Pass 3 | `33/33` `faraday-wire` tests (incl. `ff\|\|hex`, `U+2060`/`U+00AD`/`U+061C`, 64-token frontier flood, `hex(base64)`, `notifications/admin/exec`, double-Base64 injection) **PASS** |
| **Hooks & MDM (`faraday-hooks`)** | Fixed breaking Omp hook regression (`generate_omp_hook_ts` now returns cleanly on exit `0` + empty stdout while remaining fail-closed on errors/denies); fixed `contains_faraday_hook` for Agent Plugins 1.1.0 JSON array format so `hook install --format agent-plugins` is idempotent and duplicate detection works; restored `PostToolUse` in Agent Plugins 1.1.0 and Antigravity `hooks.json`; fixed Cursor MDM `afterFileEdit` to `--format cursor` (exit `2` on `failClosed: true`); blocked quoted shell-variable indirection (`x=rm; "$x" -rf ./src`) and `$x -r`/`-R` without `-f` in `guard.rs` | `7/7` `faraday-hooks` tests + live EC2 hook install idempotency & MDM export verification **PASS** |
| **CI Diff Gate, Package Guard, CLI & Workflows (`faraday-ci`, `faraday-cli`, `.github/workflows`)** | Normalized `./` and `//` segments and parent-relative symlink targets in `verify_diff.rs`; failed closed (`exit 103`) on explicit empty `--pubkey ""` in `verify-receipt`; excluded nested build/cache dirs (`apps/web/node_modules/**`, `.venv`, `target`) at any path depth in untracked diff scanning; failed closed on `pnpm-lock.yaml`/`yarn.lock` across workspace ancestors even beside stale `package-lock.json`; honored `uv sync --project`/`--directory` (without misreading `-C` `--config-setting`), anchored `uv.lock` to nearest `pyproject.toml` with `[tool.uv.workspace]` member recognition, and rejected non-registry git/URL sources in `uv.lock`; isolated PR `verify-diff` into a dedicated CI job building strictly inside `/tmp/faraday-trusted-base` (zero PR code or `.cargo/config.toml` executed) and added a live macOS 15 `mv .git .git_bak` Seatbelt proof | `16/16` `faraday-ci` + `4/4` `faraday-cli` tests, `clippy -D warnings` clean (`0` errors), dual-family tool-enabled sign-off (`gpt-6-luna` `VERDICT: PASS`, `muse-ember-1.1` 0 security findings), 3-OS GitHub Actions CI & `v0.2.1` Release **PASS** |

