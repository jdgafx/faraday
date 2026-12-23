#!/bin/sh
# Faraday one-command installer — https://github.com/jdgafx/faraday
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/jdgafx/faraday/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/jdgafx/faraday/main/install.sh | sh -s -- --yes --version v0.1.0
set -eu

REPO="${FARADAY_REPO:-jdgafx/faraday}"
VERSION="${FARADAY_VERSION:-latest}"
INSTALL_DIR="${FARADAY_INSTALL_DIR:-$HOME/.local/bin}"
AUTO_YES=0
SKIP_DEPS=0
SKIP_SELFTEST=0
FROM_SOURCE=0
NO_SETUP="${FARADAY_NO_SETUP:-0}"

usage() {
  cat <<'EOF'
Faraday Installer (Linux / macOS / WSL2)

Options:
  --version <tag>     Release tag to install (default: latest)
  --dir <path>        Binary destination directory (default: ~/.local/bin)
  --yes, -y           Non-interactive: install OS deps without prompting
  --skip-deps         Skip bubblewrap / AppArmor dependency installation
  --skip-selftest     Skip post-install `faraday doctor` + `faraday selftest`
  --no-setup          Skip interactive `faraday setup` prompt after install
  --from-source       Build from source with cargo if release binary unavailable
  -h, --help          Show this help
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      shift
      [ "$#" -gt 0 ] || { echo "[faraday] --version requires an argument" >&2; exit 2; }
      VERSION="$1"
      ;;
    --dir)
      shift
      [ "$#" -gt 0 ] || { echo "[faraday] --dir requires an argument" >&2; exit 2; }
      INSTALL_DIR="$1"
      ;;
    --yes|-y) AUTO_YES=1 ;;
    --skip-deps) SKIP_DEPS=1 ;;
    --skip-selftest) SKIP_SELFTEST=1 ;;
    --no-setup) NO_SETUP=1 ;;
    --from-source) FROM_SOURCE=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[faraday] Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

log() { printf '[faraday] %s\n' "$*"; }
warn() { printf '[faraday WARN] %s\n' "$*" >&2; }
die() { printf '[faraday ERROR] %s\n' "$*" >&2; exit 1; }

validate_inputs() {
  case "$REPO" in
    *[!A-Za-z0-9._/-]*|""|*..*|/*|*/)
      die "Invalid --repo '$REPO' (expected owner/repo)"
      ;;
    */*) ;;
    *) die "Invalid --repo '$REPO' (expected owner/repo)" ;;
  esac
  case "$VERSION" in
    latest) ;;
    *[!A-Za-z0-9._-]*|"")
      die "Invalid --version '$VERSION' (allowed: latest or [A-Za-z0-9._-]+)"
      ;;
  esac
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1
}

run_root() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  elif need_cmd sudo; then
    sudo "$@"
  else
    die "Root privileges required to run: $*"
  fi
}

detect_target() {
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Linux)
      case "$arch" in
        x86_64|amd64) echo "x86_64-unknown-linux-musl" ;;
        aarch64|arm64) echo "aarch64-unknown-linux-musl" ;;
        *) die "Unsupported Linux architecture: $arch" ;;
      esac
      ;;
    Darwin)
      case "$arch" in
        arm64|aarch64) echo "aarch64-apple-darwin" ;;
        x86_64) echo "x86_64-apple-darwin" ;;
        *) die "Unsupported macOS architecture: $arch" ;;
      esac
      ;;
    *)
      die "Unsupported OS: $os (on Windows use install.ps1)"
      ;;
  esac
}

install_linux_deps() {
  if [ "$SKIP_DEPS" -eq 1 ]; then
    return 0
  fi
  need_bwrap=0
  need_py=0
  need_cmd bwrap || need_bwrap=1
  need_cmd python3 || need_py=1

  if [ "$need_bwrap" -eq 1 ] || [ "$need_py" -eq 1 ]; then
    log "Installing Linux runtime dependencies (bubblewrap, python3)..."
    if need_cmd apt-get; then
      export DEBIAN_FRONTEND=noninteractive
      run_root apt-get update -qq
      run_root apt-get install -y -qq bubblewrap python3 ca-certificates
    elif need_cmd dnf; then
      run_root dnf install -y -q bubblewrap python3 ca-certificates
    elif need_cmd yum; then
      run_root yum install -y -q bubblewrap python3 ca-certificates
    elif need_cmd pacman; then
      run_root pacman -Sy --noconfirm --needed bubblewrap python ca-certificates
    elif need_cmd zypper; then
      run_root zypper --non-interactive install -y bubblewrap python3 ca-certificates
    elif need_cmd apk; then
      run_root apk add --no-cache bubblewrap python3 ca-certificates
    else
      warn "Unknown package manager — please install 'bubblewrap' manually so Faraday can enforce Linux namespaces."
    fi
  fi

  # Verify live bwrap unprivileged pid+net namespace support; on Ubuntu 24.04+ AppArmor
  # can block unprivileged userns or loopback RTM_NEWADDR inside bwrap --unshare-net.
  if need_cmd bwrap; then
    if ! bwrap --ro-bind / / --dev /dev --proc /proc --unshare-pid --unshare-net -- /bin/true >/dev/null 2>&1; then
      if [ -r /proc/sys/kernel/apparmor_restrict_unprivileged_userns ]; then
        val="$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)"
        if [ "$val" = "1" ]; then
          bwrap_bin="$(command -v bwrap 2>/dev/null || echo /usr/bin/bwrap)"
          if [ "$(id -u)" -eq 0 ] || need_cmd sudo; then
            if [ -f /etc/apparmor.d/bwrap ]; then
              log "Detected Ubuntu AppArmor userns restriction — merging scoped capability/userns rules into /etc/apparmor.d/local/bwrap..."
              tmp_local="$(mktemp)"
              if [ -f /etc/apparmor.d/local/bwrap ]; then
                run_root cat /etc/apparmor.d/local/bwrap >"$tmp_local" 2>/dev/null || true
              fi
              for rule in 'userns,' 'capability net_admin,' 'network,'; do
                if ! grep -Fqx "$rule" "$tmp_local" 2>/dev/null; then
                  printf '%s\n' "$rule" >>"$tmp_local"
                fi
              done
              run_root mkdir -p /etc/apparmor.d/local
              run_root install -m 0644 "$tmp_local" /etc/apparmor.d/local/bwrap
              rm -f "$tmp_local"
              if need_cmd apparmor_parser; then
                run_root apparmor_parser -r /etc/apparmor.d/bwrap || true
              fi
            else
              profile_path="/etc/apparmor.d/faraday-bwrap"
              log "Detected Ubuntu AppArmor userns restriction — installing scoped profile at $profile_path..."
              tmp_prof="$(mktemp)"
              cat >"$tmp_prof" <<EOF
abi <abi/4.0>,
include <tunables/global>

profile faraday-bwrap ${bwrap_bin} flags=(unconfined) {
  userns,
  capability net_admin,
  network,
  include if exists <local/faraday-bwrap>
}
EOF
              run_root install -m 0644 "$tmp_prof" "$profile_path"
              rm -f "$tmp_prof"
              if need_cmd apparmor_parser; then
                run_root apparmor_parser -r "$profile_path" || true
              fi
            fi

            # Re-verify live bwrap --unshare-net; NEVER disable host-wide AppArmor userns sysctl automatically.
            if ! bwrap --ro-bind / / --dev /dev --proc /proc --unshare-pid --unshare-net -- /bin/true >/dev/null 2>&1; then
              warn "Scoped AppArmor profile did not unblock 'bwrap --unshare-net' on this kernel (Ubuntu LP#2069526)."
              warn "Faraday will NOT weaken host-wide sysctl settings automatically."
              warn "Inspect '/etc/apparmor.d/bwrap' or '/etc/apparmor.d/faraday-bwrap' and reload via 'sudo apparmor_parser -r <profile>',"
              warn "or explicitly opt in on a dedicated dev box with: sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0"
            fi
          else
            warn "bwrap --unshare-net blocked by AppArmor and sudo unavailable; run with sudo or configure AppArmor for bwrap"
          fi
        fi
      fi
    fi
  fi
}

verify_sha256() {
  file="$1"
  sums="$2"
  base="$(basename "$file")"
  expected="$(awk -v f="$base" '$2 == f || $2 == "*"f { print $1; exit }' "$sums")"
  [ -n "$expected" ] || die "Checksum for '$base' not found in SHA256SUMS.txt"
  if need_cmd sha256sum; then
    actual="$(sha256sum "$file" | awk '{print $1}')"
  elif need_cmd shasum; then
    actual="$(shasum -a 256 "$file" | awk '{print $1}')"
  else
    die "Neither sha256sum nor shasum found — refusing unverified download (fail-closed)"
  fi
  [ "$actual" = "$expected" ] || die "SHA-256 mismatch for $base (expected $expected, got $actual)"
  log "SHA-256 verified: $actual"
}

resolve_version() {
  if [ "$VERSION" != "latest" ]; then
    echo "$VERSION"
    return 0
  fi
  api_url="https://api.github.com/repos/${REPO}/releases/latest"
  tag="$(curl -fsSL "$api_url" 2>/dev/null | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 || true)"
  if [ -n "$tag" ]; then
    case "$tag" in
      *[!A-Za-z0-9._-]*)
        die "Invalid release tag '$tag' returned by GitHub API"
        ;;
    esac
  fi
  echo "$tag"
}

install_binary() {
  target="$(detect_target)"
  mkdir -p "$INSTALL_DIR"

  if [ "$FROM_SOURCE" -eq 0 ]; then
    need_cmd curl || die "curl is required to download Faraday"
    tag="$(resolve_version)"
    if [ -n "$tag" ]; then
      base_url="https://github.com/${REPO}/releases/download/${tag}"
      archive="faraday-${tag}-${target}.tar.gz"
      tmpdir="$(mktemp -d)"
      trap 'rm -rf "$tmpdir"' EXIT

      log "Downloading Faraday ${tag} (${target})..."
      if curl -fsSL "${base_url}/${archive}" -o "${tmpdir}/${archive}" \
         && curl -fsSL "${base_url}/SHA256SUMS.txt" -o "${tmpdir}/SHA256SUMS.txt"; then
        verify_sha256 "${tmpdir}/${archive}" "${tmpdir}/SHA256SUMS.txt"
        tar -xzf "${tmpdir}/${archive}" -C "$tmpdir"
        bin_found="$(find "$tmpdir" -maxdepth 3 -type f -name faraday | head -n 1)"
        [ -n "$bin_found" ] || die "Release archive did not contain 'faraday' binary"
        install -m 0755 "$bin_found" "${INSTALL_DIR}/faraday"
        if [ "$(uname -s)" = "Darwin" ] && need_cmd xattr; then
          xattr -d com.apple.quarantine "${INSTALL_DIR}/faraday" 2>/dev/null || true
        fi
        log "Installed Faraday to ${INSTALL_DIR}/faraday"
        return 0
      fi
      warn "Prebuilt release '${archive}' not found; checking cargo source fallback..."
    else
      warn "No published GitHub release found yet for ${REPO}; checking cargo source fallback..."
    fi
  fi

  if need_cmd cargo; then
    log "Building Faraday from source via cargo..."
    cargo install --git "https://github.com/${REPO}.git" --bin faraday --locked --root "${INSTALL_DIR%/bin}" \
      || die "cargo install failed"
    log "Built and installed Faraday to ${INSTALL_DIR}/faraday"
    return 0
  fi

  die "No release binary available for ${target} and 'cargo' is not installed. See https://github.com/${REPO}/releases"
}

ensure_path_hint() {
  case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) return 0 ;;
  esac
  export PATH="${INSTALL_DIR}:${PATH}"
  case "$INSTALL_DIR" in
    /tmp/*|/var/tmp/*) return 0 ;;
  esac
  for rc in "$HOME/.bashrc" "$HOME/.zshrc" "$HOME/.profile"; do
    if [ -f "$rc" ]; then
      if ! grep -Fq "$INSTALL_DIR" "$rc" 2>/dev/null; then
        # shellcheck disable=SC2016
        printf '\nexport PATH="%s:$PATH"\n' "$INSTALL_DIR" >>"$rc"
        log "Added ${INSTALL_DIR} to PATH in ${rc}"
      fi
      return 0
    fi
  done
  log "Add to PATH: export PATH=\"${INSTALL_DIR}:\$PATH\""
}

main() {
  validate_inputs
  os="$(uname -s)"
  log "Installing Faraday (${os}/$(uname -m))..."
  if [ "$os" = "Linux" ]; then
    install_linux_deps
  elif [ "$os" = "Darwin" ]; then
    [ -x /usr/bin/sandbox-exec ] || warn "/usr/bin/sandbox-exec not found on macOS"
  fi
  install_binary
  ensure_path_hint

  faraday_bin="${INSTALL_DIR}/faraday"
  "$faraday_bin" --version

  if [ "$SKIP_SELFTEST" -eq 0 ]; then
    log "Running host readiness check (faraday doctor)..."
    "$faraday_bin" doctor || true
    if [ "$os" = "Linux" ]; then
      log "Running 12-point live red-team selftest (ephemeral temp dirs; zero host writes)..."
      "$faraday_bin" selftest || warn "Selftest reported a failure — inspect output above or run 'faraday doctor'"
    fi
  fi

  log "Scanning for installed AI coding agents..."
  "$faraday_bin" setup --detect-only || true

  if [ "$NO_SETUP" -eq 0 ] && [ "$AUTO_YES" -eq 0 ] && [ -r /dev/tty ] && [ -w /dev/tty ]; then
    printf '\n[faraday] Run interactive guided setup (faraday setup) in %s now? [Y/n] ' "$(pwd)" >/dev/tty
    ans=""
    if IFS= read -r ans </dev/tty; then
      case "$ans" in
        ""|y|Y|yes|YES)
          "$faraday_bin" setup --skip-selftest </dev/tty || true
          ;;
        *)
          log "Skipped interactive setup. Run 'faraday setup' inside any project directory whenever ready."
          ;;
      esac
    fi
  else
    log "Done! Run 'faraday setup' (CLI wizard) or 'faraday ui' (local web management console) inside your project directory."
  fi
}

main
