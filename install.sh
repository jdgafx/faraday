#!/bin/sh
# Faraday one-command installer — https://github.com/jdgafx/faraday
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/jdgafx/faraday/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/jdgafx/faraday/main/install.sh | sh -s -- --yes --version v0.1.0
set -eu

REPO="${FARADAY_REPO:-jdgafx/faraday}"
VERSION="${FARADAY_VERSION:-latest}"
if [ -n "${FARADAY_INSTALL_DIR:-}" ]; then
  INSTALL_DIR="$FARADAY_INSTALL_DIR"
  INSTALL_DIR_EXPLICIT=1
else
  INSTALL_DIR="$HOME/.local/bin"
  INSTALL_DIR_EXPLICIT=0
fi
AUTO_YES=0
SKIP_DEPS=0
SKIP_SELFTEST=0
FROM_SOURCE=0
CONFIGURE_APPARMOR=0
NO_SETUP="${FARADAY_NO_SETUP:-0}"

usage() {
  cat <<'EOF'
Faraday Installer (Linux / macOS / WSL2)

Options:
  --version <tag>       Release tag to install (default: latest)
  --dir <path>          Binary destination directory (default: ~/.local/bin)
  --yes, -y             Non-interactive: install OS deps without prompting
  --skip-deps           Skip bubblewrap dependency installation
  --configure-apparmor  Opt-in: install a scoped AppArmor profile for faraday -> bwrap on Ubuntu 24.04+
  --skip-selftest       Skip post-install `faraday doctor` + `faraday selftest`
  --no-setup            Skip interactive `faraday setup` prompt after install
  --from-source         Explicitly build from source via cargo (requires rust/cargo)
  -h, --help            Show this help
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
      INSTALL_DIR_EXPLICIT=1
      ;;
    --yes|-y) AUTO_YES=1 ;;
    --skip-deps) SKIP_DEPS=1 ;;
    --configure-apparmor) CONFIGURE_APPARMOR=1 ;;
    --skip-selftest) SKIP_SELFTEST=1 ;;
    --no-setup) NO_SETUP=1 ;;
    --from-source) FROM_SOURCE=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[faraday] Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

if [ "$CONFIGURE_APPARMOR" -eq 1 ] && [ "$INSTALL_DIR_EXPLICIT" -eq 0 ]; then
  INSTALL_DIR="/usr/local/bin"
fi

log() { printf '[faraday] %s\n' "$*"; }
warn() { printf '[faraday WARN] %s\n' "$*" >&2; }
die() { printf '[faraday ERROR] %s\n' "$*" >&2; exit 1; }

validate_inputs() {
  case "$REPO" in
    *[!A-Za-z0-9._/-]*|""|-*|*-/*|*/-*|*..*|/*|*/|*/*/*)
      die "Invalid --repo '$REPO' (expected owner/repo)"
      ;;
    */*) ;;
    *) die "Invalid --repo '$REPO' (expected owner/repo)" ;;
  esac
  case "$VERSION" in
    latest) ;;
    -*|*[!A-Za-z0-9._-]*|"")
      die "Invalid --version '$VERSION' (allowed: latest or [A-Za-z0-9][A-Za-z0-9._-]*)"
      ;;
  esac
  nl='
'
  case "$INSTALL_DIR" in
    ""|*"$nl"*|*[\"\'\`\$\\\;\|\&\<\>\(\)\{\}\!\*\?\[\]]*)
      die "Invalid --dir '$INSTALL_DIR' (contains unsafe shell metacharacters)"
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

}

configure_apparmor_if_requested() {
  faraday_bin="$1"
  need_cmd bwrap || return 0
  if bwrap --ro-bind / / --dev /dev --proc /proc --unshare-pid --unshare-net -- /bin/true >/dev/null 2>&1; then
    return 0
  fi
  [ -r /proc/sys/kernel/apparmor_restrict_unprivileged_userns ] || return 0
  val="$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)"
  [ "$val" = "1" ] || return 0

  if [ "$CONFIGURE_APPARMOR" -ne 1 ]; then
    warn "Ubuntu AppArmor userns restriction is active and blocks 'bwrap --unshare-net'."
    warn "Faraday refuses to weaken global /usr/bin/bwrap or host-wide sysctl settings automatically."
    warn "Re-run with '--configure-apparmor' to install Faraday root-owned at '/usr/local/bin/faraday' with an opt-in AppArmor profile at /etc/apparmor.d/faraday -> child faraday_bwrap subprofile."
    return 0
  fi

  bwrap_bin="$(command -v bwrap 2>/dev/null || echo /usr/bin/bwrap)"
  if [ "$(id -u)" -ne 0 ] && ! need_cmd sudo; then
    die "--configure-apparmor requested but sudo/root is unavailable"
  fi
  # Refuse to attach a privileged AppArmor profile to a non-root-owned, symlinked, or
  # group/world-writable binary or any group/world-writable/non-root ancestor directory
  # for BOTH faraday_bin and bwrap_bin (otherwise an unprivileged user can replace either binary
  # and inherit userns/net_admin/sys_admin via the child faraday_bwrap subprofile).
  need_cmd readlink || die "--configure-apparmor requires 'readlink' to canonicalize binary path"
  verify_root_binary() {
    target_label="$1"
    target_bin="$2"
    if [ ! -f "$target_bin" ] || [ -L "$target_bin" ]; then
      die "--configure-apparmor refused: ${target_label} '${target_bin}' must be a regular root-owned file"
    fi
    resolved_bin="$(readlink -f "$target_bin" 2>/dev/null || true)"
    if [ -z "$resolved_bin" ] || [ ! -f "$resolved_bin" ] || [ -L "$resolved_bin" ]; then
      die "--configure-apparmor refused: failed to resolve canonical regular file path for ${target_label}"
    fi
    case "$resolved_bin" in
      *[[:space:]\"\{\}\\]*)
        die "--configure-apparmor refused: ${target_label} path '${resolved_bin}' contains unsafe AppArmor characters"
        ;;
    esac
    t_uid="$(stat -c '%u' "$resolved_bin" 2>/dev/null || true)"
    [ "$t_uid" = "0" ] \
      || die "--configure-apparmor refused: ${target_label} '${resolved_bin}' is owned by uid '${t_uid:-unknown}' (must be owned by root / uid 0)"
    t_perm="$(stat -c '%A' "$resolved_bin" 2>/dev/null || true)"
    case "$t_perm" in
      -????-??-?) ;;
      *)
        die "--configure-apparmor refused: ${target_label} '${resolved_bin}' has unsafe permissions '${t_perm:-unknown}' (must not be group- or world-writable)"
        ;;
    esac
    anc="$(dirname "$resolved_bin")"
    while :; do
      if [ ! -d "$anc" ] || [ -L "$anc" ]; then
        die "--configure-apparmor refused: ancestor '${anc}' is not a real directory"
      fi
      anc_uid="$(stat -c '%u' "$anc" 2>/dev/null || true)"
      [ "$anc_uid" = "0" ] \
        || die "--configure-apparmor refused: ancestor directory '${anc}' is owned by uid '${anc_uid:-unknown}' (must be owned by root / uid 0)"
      anc_perm="$(stat -c '%A' "$anc" 2>/dev/null || true)"
      case "$anc_perm" in
        d????-??-?) ;;
        *)
          die "--configure-apparmor refused: ancestor directory '${anc}' has unsafe permissions '${anc_perm:-unknown}' (must not be group- or world-writable)"
          ;;
      esac
      [ "$anc" = "/" ] && break
      anc="$(dirname "$anc")"
    done
    printf '%s\n' "$resolved_bin"
  }
  faraday_bin="$(verify_root_binary "faraday" "$faraday_bin")"
  bwrap_bin="$(verify_root_binary "bwrap" "$bwrap_bin")"
  # Scope userns/net_admin strictly to bwrap invoked as a child of `${faraday_bin}` (never unconfined global /usr/bin/bwrap).
  profile_path="/etc/apparmor.d/faraday"
  log "Installing opt-in AppArmor profile scoped to ${faraday_bin} -> ${bwrap_bin} at ${profile_path}..."
  tmp_prof="$(mktemp)"
  cat >"$tmp_prof" <<EOF
abi <abi/4.0>,
include <tunables/global>

profile faraday ${faraday_bin} {
  include <abstractions/base>
  file,
  network,
  signal,
  ptrace (trace) peer=faraday//faraday_bwrap,
  ${bwrap_bin} cx -> faraday_bwrap,

  profile faraday_bwrap {
    include <abstractions/base>
    userns,
    capability net_admin,
    capability sys_admin,
    capability setuid,
    capability setgid,
    capability dac_override,
    network,
    mount,
    umount,
    pivot_root,
    file,
    signal,
    /** Ux,
  }
}
EOF
  run_root install -m 0644 "$tmp_prof" "$profile_path"
  rm -f "$tmp_prof"
  if ! need_cmd apparmor_parser; then
    die "--configure-apparmor requires apparmor_parser to load ${profile_path} (fail-closed)"
  fi
  run_root apparmor_parser -r "$profile_path" || die "apparmor_parser failed to load ${profile_path} (fail-closed)"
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
      -*|*[!A-Za-z0-9._-]*)
        die "Invalid release tag '$tag' returned by GitHub API"
        ;;
    esac
  fi
  echo "$tag"
}

place_faraday_binary() {
  src_bin="$1"
  if [ "$CONFIGURE_APPARMOR" -eq 1 ]; then
    run_root mkdir -p "$INSTALL_DIR"
    run_root install -m 0755 -o 0 -g 0 "$src_bin" "${INSTALL_DIR}/faraday"
  elif [ -d "$INSTALL_DIR" ] && [ ! -w "$INSTALL_DIR" ]; then
    run_root install -m 0755 -o 0 -g 0 "$src_bin" "${INSTALL_DIR}/faraday"
  else
    mkdir -p "$INSTALL_DIR"
    install -m 0755 "$src_bin" "${INSTALL_DIR}/faraday"
  fi
}

install_binary() {
  target="$(detect_target)"

  if [ "$FROM_SOURCE" -eq 0 ]; then
    need_cmd curl || die "curl is required to download Faraday"
    tag="$(resolve_version)"
    [ -n "$tag" ] || die "Unable to resolve a published GitHub release for ${REPO} (refusing silent unverified source fallback; pass --from-source explicitly to build from source)"
    base_url="https://github.com/${REPO}/releases/download/${tag}"
    archive="faraday-${tag}-${target}.tar.gz"
    tmpdir="$(mktemp -d)"
    trap 'rm -rf "$tmpdir"' EXIT

    log "Downloading Faraday ${tag} (${target})..."
    curl -fsSL "${base_url}/${archive}" -o "${tmpdir}/${archive}" \
      || die "Failed to download release archive ${base_url}/${archive} (refusing silent unverified source fallback; pass --from-source explicitly)"
    curl -fsSL "${base_url}/SHA256SUMS.txt" -o "${tmpdir}/SHA256SUMS.txt" \
      || die "Failed to download ${base_url}/SHA256SUMS.txt (fail-closed: refusing unverified binary)"
    verify_sha256 "${tmpdir}/${archive}" "${tmpdir}/SHA256SUMS.txt"
    tar -xzf "${tmpdir}/${archive}" -C "$tmpdir"
    bin_found="$(find "$tmpdir" -maxdepth 3 -type f -name faraday | head -n 1)"
    [ -n "$bin_found" ] || die "Release archive did not contain 'faraday' binary"
    place_faraday_binary "$bin_found"
    if [ "$(uname -s)" = "Darwin" ] && need_cmd xattr; then
      xattr -d com.apple.quarantine "${INSTALL_DIR}/faraday" 2>/dev/null || true
    fi
    log "Installed Faraday to ${INSTALL_DIR}/faraday"
    return 0
  fi

  need_cmd cargo || die "--from-source requested but 'cargo' is not installed"
  src_root="$(mktemp -d)"
  trap 'rm -rf "$src_root"' EXIT
  if [ "$VERSION" != "latest" ]; then
    log "Building Faraday ${VERSION} from source via cargo..."
    cargo install --git "https://github.com/${REPO}.git" --tag "$VERSION" --bin faraday --locked --root "$src_root" \
      || die "cargo install --tag ${VERSION} failed"
  else
    log "Building Faraday from source (default branch) via cargo..."
    cargo install --git "https://github.com/${REPO}.git" --bin faraday --locked --root "$src_root" \
      || die "cargo install failed"
  fi
  [ -x "${src_root}/bin/faraday" ] || die "cargo install did not produce ${src_root}/bin/faraday"
  place_faraday_binary "${src_root}/bin/faraday"
  log "Built and installed Faraday to ${INSTALL_DIR}/faraday"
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
  if [ "$os" = "Linux" ]; then
    configure_apparmor_if_requested "$faraday_bin"
  fi
  "$faraday_bin" --version

  if [ "$SKIP_SELFTEST" -eq 0 ]; then
    log "Running host readiness check (faraday doctor)..."
    "$faraday_bin" doctor || die "faraday doctor reported host readiness failure (re-run with --skip-selftest only if you accept degraded checks)"
    if [ "$os" = "Linux" ]; then
      log "Running 12-point live red-team selftest (ephemeral temp dirs; zero host writes)..."
      "$faraday_bin" selftest || die "faraday selftest failed — containment is NOT verified on this host"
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
