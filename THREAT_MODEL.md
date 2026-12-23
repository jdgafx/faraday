# Faraday Threat Model

## Core Security Invariant: Wrap the Outer Process

Native agent sandboxes (Claude Code, Codex, Antigravity, Cursor, Copilot) only confine *child shell commands*. The agent binary itself, its built-in file read/write tools, and spawned `stdio` MCP servers execute with full host user privileges. `faraday` wraps the **outer** agent process inside OS kernel containment and routes all egress and MCP traffic through deterministic, fail-closed firewalls.

## Threats Mitigated

| Threat | Mitigation | Enforcement Layer |
| --- | --- | --- |
| **Host Secret & Socket Escape** | Empty `--tmpfs $HOME` hides `~/.ssh`, `~/.aws`, `~/.config/gcloud`, `~/.kube`, `~/.docker`; `/run` replaced with isolated tmpfs (no `/var/run/docker.sock`); env allowlist strips `SSH_AUTH_SOCK`, `GPG_AGENT_INFO`, `DOCKER_HOST` | Linux `bwrap` + mount-ns / macOS Seatbelt |
| **Intra-Repo Time-Bombs** | Linux Landlock is purely additive and **cannot** deny `./.env` or `./.git/hooks` inside a writable `.`. Faraday pairs `bwrap` `--ro-bind` overlays (plus tracked empty stubs for missing files) and `0000` secret masks with Landlock; macOS appends `deny` rules **last** after `(allow ... (subpath repo))` | Linux mount-ns + Landlock / macOS Seatbelt |
| **Kernel Syscall Escapes** | `PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE=0`, `seccomp-bpf` with `seccomp_data.arch` + x32 ABI (`nr >= 0x4000_0000`) rejection returning `EPERM` on `ptrace`, `process_vm_readv/writev`, `io_uring_*`, `keyctl`, `add_key`, `request_key`, `mount`, `umount2`, `pivot_root`, `unshare`, `setns`, `bpf`, `kexec_load`, `userfaultfd`, `perf_event_open`, `TIOCSTI`/`TIOCLINUX` ioctls, `clone3` (`ENOSYS` fallback), and `SYS_clone` masked against all 7 Linux namespace flags (`0x7E02_0000`) | Linux kernel `seccomp-bpf` |
| **Docker `sbx` CVEs** | Hard-refuses `sbx < v0.55.0` (`exit 103`), blocking `CVE-2026-103916` (symlink host-read escape) and `CVE-2026-136998` (third-party kit API-key exfiltration) | `faraday-sandbox::windows` |
| **Pre-DNS Outbound DLP & Token Theft** | 74 secret detectors scan URL, headers, query, and body (raw, URL, Base64, hex, split-chunk) **before** DNS lookup. Bounded `Transfer-Encoding: chunked` decoding enforces a 64 MiB cap, max 64 chunk trailers, bounded header lines, and a 60s slowloris deadline (`HTTP 408`). Real credentials stay in host-side `PhantomVault` and are injected only for matching trusted peer binary + host + method + normalized path | `faraday-wire` |
| **SSRF & DNS Rebinding** | Blocks loopback, RFC1918, `0.0.0.0/8`, link-local, CGNAT, ULA, NAT64, 6to4, Teredo, IPv4-compat/translated IPv6, cloud metadata (`169.254.169.254`, `fd00:ec2::254`, trailing-dot hostnames). Resolves once and connects directly to validated `SocketAddr`. Isolated `--unshare-net` blocks raw UDP 53 | `faraday-wire::ssrf` + Linux netns |
| **MCP Rug-Pulls & Lethal Trifecta** | SHA-256 locks `tools/list` schemas/descriptions (even when initially empty); any mid-session mutation terminates the server (`exit 103`, `-32002`). Server-initiated `sampling/*` and `elicitation/*` RPCs are rejected fail-closed (`-32601`). Outbound `tools/call` arguments are DLP-scanned and 6-pass sanitizer strips zero-width/bidi/homoglyph/encoded injections. Taint-on-origin locks write/exec tools on any `tools/call` result not in `FARADAY_MCP_TRUSTED_READ_TOOLS` | `faraday-wire::mcp` |
| **Silent Code Sabotage & Slopsquatting** | `verify-diff` blocks deleted tests/assertions, suppression markers (`@ts-ignore`, `#[ignore]`, `.skip(`), protected config edits, and secrets. `pkg` forces `--ignore-scripts` and rejects packages published `< 7 days` ago | `faraday-ci` |
| **Self-Approval by Piped Agents** | `approve` opens `/dev/tty` directly and checks `isatty(fd) == 1`; `--UNSAFE-no-sandbox` rejects non-TTY invocations with `exit 103` | `faraday-ci::approve` + `faraday-sandbox` |

## Explicit Limitations & Non-Goals

- **No LLM-as-a-judge in hot path:** Security enforcement is 100% deterministic.
- **Unprivileged `RLIMIT_NPROC`:** On Linux, `RLIMIT_NPROC` is UID-global; per-sandbox PID limits require cgroup v2 `pids.max` or root-installed `faraday contain` (3-UID + netns + `nftables`).
- **HTTPS Body DLP:** Requires opt-in `faraday tls init` local Root CA. Without a CA, `CONNECT` tunnels are refused by default (`403`) on read-only rules so encrypted writes cannot bypass policy.
- **Colab/Container Environments:** Nested unprivileged user namespaces may be restricted by the outer container runtime (keep Antigravity `enableTerminalSandbox: false` inside containers; see `dist/mdm/antigravity/container-override.json`).
