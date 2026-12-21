#!/bin/sh
# teploy-dash installer. Run the install.sh of a release, after checking it
# against that release's signed manifest: see "Install script" in README.md.
# Do not pipe it from a branch; nothing checks that copy.
#
# Flags (set as env vars):
#   TEPLOY_DASH_VERSION=v0.1.0       pin a release tag (default: latest)
#   TEPLOY_DASH_PREFIX=/usr/local/bin install location for the binary
#   TEPLOY_DASH_NO_SERVICE=1         skip creating the systemd unit
#   TEPLOY_DASH_OPENSSL=/path/openssl an OpenSSL 3.5+ to check signatures with
#   TEPLOY_DASH_VERIFIER=/path/teploy-dash-verify
#                                    check signatures with a verifier you built
#                                    from source instead of OpenSSL
#
# Every release is dual-signed: CI signs its manifest.json with an Ed25519
# key and the maintainer co-signs it offline with an ML-DSA-65 key. Before
# anything is extracted, this script checks both signatures against the keys
# pinned below, then checks checksums.txt and the archive against the signed
# manifest. A release that fails any check is refused; nothing is installed.
#
# The script is intentionally a POSIX shell (not bash) so it runs on minimal
# Alpine/Debian/macOS installs.

set -eu

TEPLOY_DASH_VERSION="${TEPLOY_DASH_VERSION:-latest}"
TEPLOY_DASH_PREFIX="${TEPLOY_DASH_PREFIX:-/usr/local/bin}"
TEPLOY_DASH_NO_SERVICE="${TEPLOY_DASH_NO_SERVICE:-}"
TEPLOY_DASH_OPENSSL="${TEPLOY_DASH_OPENSSL:-}"
TEPLOY_DASH_VERIFIER="${TEPLOY_DASH_VERIFIER:-}"
REPO="useteploy/teploy-dash"

# Pinned release root: the same keys as internal/releasesign/roots/stable.json
# (a test keeps them equal). Key IDs are the SHA-256 of the DER public key.
RELEASE_ROOT_EPOCH=1
RELEASE_ED25519_ID=878779b8a8ca31b9a74fed836f48430e91e45afacaf0005d099041172df3093e
RELEASE_ED25519_SPKI=MCowBQYDK2VwAyEAEos+/3xU5FBeRI+5rrcda4p0ML0GHL1wL89RBs2hqqw=
RELEASE_MLDSA65_ID=5c1fdca028b6c28a824c3ce3ad81c886023a2cc7872a614a30bfe46c22613403
RELEASE_MLDSA65_SPKI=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
RELEASE_SCHEMA=teploy-dash-manifest/v1
RELEASE_CONTEXT=teploy-dash-manifest-v1

#
# ─── helpers ────────────────────────────────────────────────────────────
#

log() { printf '\033[1;34m==\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!!\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31m!!\033[0m %s\n' "$*" >&2; exit 1; }

require() {
  command -v "$1" >/dev/null 2>&1 || die "missing required tool: $1"
}

# A62: the prefix becomes part of the systemd unit's ExecStart, so it must be
# an absolute path of boring characters — a relative or crafted prefix
# produced a unit that started the wrong binary or none.
validate_prefix() {
  case "$TEPLOY_DASH_PREFIX" in
    /*) ;;
    *) die "TEPLOY_DASH_PREFIX must be an absolute path" ;;
  esac
  case "$TEPLOY_DASH_PREFIX" in
    *[!A-Za-z0-9_./-]*) die "TEPLOY_DASH_PREFIX contains unsupported characters" ;;
  esac
}

need_sudo() {
  if [ "$(id -u)" -ne 0 ]; then
    if command -v sudo >/dev/null 2>&1; then
      SUDO=sudo
    else
      die "run as root or install sudo"
    fi
  else
    SUDO=
  fi
}

#
# ─── detect platform ────────────────────────────────────────────────────
#

detect() {
  UNAME_OS=$(uname -s | tr '[:upper:]' '[:lower:]')
  UNAME_ARCH=$(uname -m)
  case "$UNAME_OS" in
    linux)  OS=linux ;;
    darwin) OS=darwin ;;
    *) die "unsupported OS: $UNAME_OS" ;;
  esac
  case "$UNAME_ARCH" in
    x86_64|amd64) ARCH=amd64; ARCHIVE_ARCH=x86_64 ;;
    aarch64|arm64) ARCH=arm64; ARCHIVE_ARCH=arm64 ;;
    *) die "unsupported arch: $UNAME_ARCH" ;;
  esac
  log "Detected platform: $OS/$ARCH"
}

#
# ─── fetch release ──────────────────────────────────────────────────────
#

fetch_url() {
  if [ "$TEPLOY_DASH_VERSION" = latest ]; then
    # F068: discovery gets the same fail/timeout discipline as asset
    # downloads, and the redirect must land on a release tag of THIS repo —
    # anything else (error page, off-repo redirect) must not become a tag
    # string that is later interpolated into download URLs.
    effective=$(curl -fsSL --proto '=https' --proto-redir '=https' \
      --connect-timeout 10 --max-time 30 --retry 2 \
      -o /dev/null -w '%{url_effective}' \
      "https://github.com/$REPO/releases/latest") \
      || die "could not resolve latest release"
    case "$effective" in
      "https://github.com/$REPO/releases/tag/"*) TAG=${effective##*/} ;;
      *) die "latest release did not resolve to a release tag" ;;
    esac
    [ -n "$TAG" ] || die "could not determine latest release"
  else
    TAG="$TEPLOY_DASH_VERSION"
  fi
  case "$TAG" in
    v[0-9]*) ;;
    *) die "expected a version release tag (vX.Y.Z)" ;;
  esac
  case "$TAG" in
    *[!A-Za-z0-9._+-]*) die "invalid release tag" ;;
  esac
  STRIPPED_TAG="${TAG#v}"
  URL="https://github.com/$REPO/releases/download/$TAG/teploy-dash_${STRIPPED_TAG}_${OS}_${ARCHIVE_ARCH}.tar.gz"
  log "Downloading $URL"
}

#
# ─── verify release signatures ──────────────────────────────────────────
#

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

size_of() {
  wc -c < "$1" | tr -d ' '
}

# write_pem SPKI-BASE64 FILE
write_pem() {
  {
    echo '-----BEGIN PUBLIC KEY-----'
    printf '%s\n' "$1" | fold -w 64
    echo '-----END PUBLIC KEY-----'
  } > "$2"
}

# write_root FILE: the pinned root, byte-identical to roots/stable.json.
write_root() {
  printf '{"root_epoch":%s,"product":"teploy-dash","channel":"stable","keys":[{"algorithm":"ed25519","id":"%s","active":true,"spki":"%s"},{"algorithm":"mldsa65","id":"%s","active":true,"spki":"%s"}]}' \
    "$RELEASE_ROOT_EPOCH" "$RELEASE_ED25519_ID" "$RELEASE_ED25519_SPKI" \
    "$RELEASE_MLDSA65_ID" "$RELEASE_MLDSA65_SPKI" > "$1"
}

# openssl_with_mldsa DIR: print an openssl that can load the pinned
# ML-DSA-65 key (OpenSSL 3.5+). Homebrew's keg is tried on macOS, where
# the system openssl is LibreSSL.
openssl_with_mldsa() {
  write_pem "$RELEASE_MLDSA65_SPKI" "$1/mldsa65.pem"
  if [ -n "$TEPLOY_DASH_OPENSSL" ]; then
    set -- "$1" "$TEPLOY_DASH_OPENSSL"
  else
    set -- "$1" openssl /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl
  fi
  dir=$1
  shift
  for candidate in "$@"; do
    if command -v "$candidate" >/dev/null 2>&1 &&
      "$candidate" pkey -pubin -in "$dir/mldsa65.pem" -noout >/dev/null 2>&1; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

# manifest_target MANIFEST FILENAME: print "SIZE SHA256" of the signed
# target named FILENAME (exactly one). Only call after the signatures have
# been verified: manifest.json is then the compact JSON our release tool
# wrote, one target object per "{".
manifest_target() {
  tr '{' '\n' < "$1" | awk -v f="\"filename\":\"$2\"," '
    index($0, f) == 1 {
      if (match($0, /"size":[0-9]+,/) == 0) exit 1
      size = substr($0, RSTART + 7, RLENGTH - 8)
      if (match($0, /"sha256":"[0-9a-f]+"/) == 0 || RLENGTH != 75) exit 1
      sha = substr($0, RSTART + 10, 64)
      n++
    }
    END { if (n != 1) exit 1; print size, sha }'
}

# check_target MANIFEST FILE: FILE's size and SHA-256 equal the signed ones.
check_target() {
  signed=$(manifest_target "$1" "$(basename "$2")") || return 1
  [ "$signed" = "$(size_of "$2") $(sha256_of "$2")" ]
}

# verify_release DIR TAG ARCHIVE: DIR holds ARCHIVE, checksums.txt,
# manifest.json, manifest.ed25519.sig and manifest.mldsa65.sig as downloaded.
# Returns non-zero, after explaining why, unless every check passes.
verify_release() {
  vdir=$1 vtag=$2 varchive=$3
  for f in manifest.json manifest.ed25519.sig manifest.mldsa65.sig checksums.txt "$varchive"; do
    [ -f "$vdir/$f" ] && [ ! -L "$vdir/$f" ] || { warn "release is missing $f"; return 1; }
  done

  # 1. Both signatures over manifest.json, against the pinned keys.
  if [ -n "$TEPLOY_DASH_VERIFIER" ]; then
    write_root "$vdir/root.json"
    "$TEPLOY_DASH_VERIFIER" --root "$vdir/root.json" --tag "$vtag" --allow-expired \
      --manifest "$vdir/manifest.json" --ed25519-sig "$vdir/manifest.ed25519.sig" \
      --mldsa65-sig "$vdir/manifest.mldsa65.sig" --checksums "$vdir/checksums.txt" \
      --archive "$vdir/$varchive" || { warn "teploy-dash-verify rejected the release"; return 1; }
  else
    ossl=$(openssl_with_mldsa "$vdir") || {
      warn "Cannot check the release's ML-DSA-65 (post-quantum) signature: no OpenSSL 3.5 or newer found."
      warn "Nothing was installed. Either:"
      warn "  - install OpenSSL 3.5+ (Debian 13, Ubuntu 25.10, Alpine 3.22, Homebrew openssl@3),"
      warn "    and set TEPLOY_DASH_OPENSSL=/path/to/openssl if it is not first on PATH; or"
      warn "  - build the verifier from source and set TEPLOY_DASH_VERIFIER=/path/to/teploy-dash-verify:"
      warn "      go install github.com/useteploy/teploy-dash/cmd/teploy-dash-verify@latest"
      return 1
    }
    write_pem "$RELEASE_ED25519_SPKI" "$vdir/ed25519.pem"
    [ "$(size_of "$vdir/manifest.ed25519.sig")" = 64 ] &&
      "$ossl" pkeyutl -verify -pubin -inkey "$vdir/ed25519.pem" -rawin \
        -in "$vdir/manifest.json" -sigfile "$vdir/manifest.ed25519.sig" >/dev/null 2>&1 ||
      { warn "release manifest has no valid Ed25519 signature from the teploy-dash publisher key"; return 1; }
    [ "$(size_of "$vdir/manifest.mldsa65.sig")" = 3309 ] &&
      "$ossl" pkeyutl -verify -pubin -inkey "$vdir/mldsa65.pem" -rawin \
        -pkeyopt "context-string:$RELEASE_CONTEXT" \
        -in "$vdir/manifest.json" -sigfile "$vdir/manifest.mldsa65.sig" >/dev/null 2>&1 ||
      { warn "release manifest has no valid ML-DSA-65 co-signature from the offline key"; return 1; }
  fi

  # 2. The signed manifest is for this product, channel, tag and keys.
  manifest=$(cat "$vdir/manifest.json")
  case "$manifest" in
    "{\"schema\":\"$RELEASE_SCHEMA\",\"product\":\"teploy-dash\",\"channel\":\"stable\",\"version\":\"${vtag#v}\",\"source_revision\":\""*) ;;
    *) warn "signed manifest is not the teploy-dash $vtag stable release"; return 1 ;;
  esac
  case "$manifest" in
    *"\"signers\":{\"ed25519\":\"$RELEASE_ED25519_ID\",\"mldsa65\":\"$RELEASE_MLDSA65_ID\"}"*) ;;
    *) warn "signed manifest names other signing keys"; return 1 ;;
  esac

  # 3. checksums.txt and the archive are the signed bytes, and checksums.txt
  # lists the archive with the signed digest.
  check_target "$vdir/manifest.json" "$vdir/checksums.txt" ||
    { warn "checksums.txt does not match the signed manifest"; return 1; }
  check_target "$vdir/manifest.json" "$vdir/$varchive" ||
    { warn "$varchive does not match the signed manifest"; return 1; }
  signed_sha=$(manifest_target "$vdir/manifest.json" "$varchive" | cut -d' ' -f2)
  listed=$(awk -v f="$varchive" '$2 == f {print $1; n++} END {if (n != 1) exit 1}' "$vdir/checksums.txt") &&
    [ "$listed" = "$signed_sha" ] ||
    { warn "checksums.txt does not list $varchive with its signed digest"; return 1; }
  return 0
}

install_binary() {
  # A62: the destination directory is created before the install, and the
  # unit below references this same prefix.
  need_sudo
  $SUDO install -d -m 0755 "$TEPLOY_DASH_PREFIX"

  TMP=$(mktemp -d)
  trap 'rm -rf "$TMP"' EXIT

  # A61: every asset comes from the SAME resolved tag, and nothing is
  # extracted until verify_release has checked both manifest signatures,
  # checksums.txt and the archive. F001: the archive keeps its release
  # filename, which is what the signed manifest and checksums.txt name.
  saved_umask=$(umask)
  umask 077
  archive_file="$(basename "$URL")"
  base="https://github.com/$REPO/releases/download/$TAG"
  curl -fL --proto '=https' --proto-redir '=https' \
    --connect-timeout 10 --max-time 180 --retry 2 \
    -o "$TMP/$archive_file" "$URL" || die "archive download failed"
  for asset in checksums.txt manifest.json manifest.ed25519.sig manifest.mldsa65.sig; do
    curl -fsSL --proto '=https' --proto-redir '=https' \
      --connect-timeout 10 --max-time 60 --retry 2 --max-filesize 65536 \
      -o "$TMP/$asset" "$base/$asset" ||
      die "could not download $asset for $TAG. Releases before signing began (v0.1.38 and older) have no signed manifest; install a newer release."
  done
  verify_release "$TMP" "$TAG" "$archive_file" ||
    die "refusing to install $TAG: the release did not verify (see above). Nothing was installed."
  log "Verified $archive_file: Ed25519 and ML-DSA-65 signatures, checksums.txt and archive digest"
  tar -xzf "$TMP/$archive_file" -C "$TMP" teploy-dash
  [ -f "$TMP/teploy-dash" ] && [ ! -L "$TMP/teploy-dash" ] || die "archive missing teploy-dash binary"
  umask "$saved_umask"

  $SUDO install -m 0755 "$TMP/teploy-dash" "$TEPLOY_DASH_PREFIX/teploy-dash"
  log "Installed $TEPLOY_DASH_PREFIX/teploy-dash"
}

#
# ─── optional: systemd unit ─────────────────────────────────────────────
#

install_service() {
  if [ "$OS" != "linux" ]; then return 0; fi
  if [ -n "$TEPLOY_DASH_NO_SERVICE" ]; then return 0; fi
  if ! command -v systemctl >/dev/null 2>&1; then
    warn "systemctl not found — skipping service install"
    return 0
  fi

  need_sudo
  log "Creating teploy-dash service account and directories"
  if ! id -u teploy-dash >/dev/null 2>&1; then
    $SUDO useradd --system --home /var/lib/teploy-dash --shell /usr/sbin/nologin teploy-dash
  fi
  $SUDO mkdir -p /var/lib/teploy-dash /etc/teploy-dash
  $SUDO chown teploy-dash:teploy-dash /var/lib/teploy-dash

  if [ ! -f /etc/teploy-dash/teploy-dash.env ]; then
    # F068: the temp credential file is created only in the branch that
    # uses it — an existing service environment previously left an empty
    # mktemp file behind on every installer run.
    TMP_SERVICE_ENV=$(mktemp)
    PASS=$(head -c 12 /dev/urandom | base64 | tr -d '/+=' | cut -c1-16)
    # A62: credentials are created privately from the outset (umask 077 in
    # the installer's temp dir, installed 0600) — tee-then-chmod left a
    # world-readable window.
    umask 077
    printf 'TEPLOY_DASH_USER=admin\nTEPLOY_DASH_PASSWORD=%s\n' "$PASS" > "$TMP_SERVICE_ENV"
    $SUDO install -m 0600 -o root -g root "$TMP_SERVICE_ENV" /etc/teploy-dash/teploy-dash.env
    rm -f "$TMP_SERVICE_ENV"
    GENERATED_PASSWORD="$PASS"
  fi

  $SUDO tee /etc/systemd/system/teploy-dash.service >/dev/null <<UNIT
[Unit]
Description=Teploy Dash — self-hosted deployment dashboard with uptime monitoring
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=teploy-dash
Group=teploy-dash
WorkingDirectory=/var/lib/teploy-dash
EnvironmentFile=-/etc/teploy-dash/teploy-dash.env
ExecStart=${TEPLOY_DASH_PREFIX}/teploy-dash --port 3456 --host 127.0.0.1 --data /var/lib/teploy-dash
Restart=always
RestartSec=5s
# F023: the application's own shutdown sequence (HTTP drain 15s + a shared
# 120s worker/join budget + slack) can legitimately exceed 30s when a
# deploy or restore verification is in flight; SIGKILL mid-drain is exactly
# the data-loss path the graceful sequence exists to avoid. Keep the
# supervisor budget above the application budget.
TimeoutStopSec=180s
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/teploy-dash
LimitNOFILE=65536
StandardOutput=journal
StandardError=journal
SyslogIdentifier=teploy-dash

[Install]
WantedBy=multi-user.target
UNIT

  $SUDO systemctl daemon-reload
  $SUDO systemctl enable teploy-dash.service >/dev/null 2>&1 || true
  log "Installed systemd unit: teploy-dash.service"
}

#
# ─── go ─────────────────────────────────────────────────────────────────
#

# Tests source this file with TEPLOY_DASH_INSTALL_LIB=1 to exercise
# verify_release; it then stops here without installing anything.
if [ "${TEPLOY_DASH_INSTALL_LIB:-}" = 1 ]; then
  return 0 2>/dev/null || exit 0
fi

require curl
require tar
detect
validate_prefix
fetch_url
install_binary
install_service

echo
log "teploy-dash installed successfully."
echo
echo "  Binary:  $TEPLOY_DASH_PREFIX/teploy-dash"
if [ "$OS" = "linux" ] && [ -z "$TEPLOY_DASH_NO_SERVICE" ] && command -v systemctl >/dev/null 2>&1; then
  echo "  Service: systemctl start teploy-dash"
  echo "  Logs:    journalctl -u teploy-dash -f"
  if [ -n "${GENERATED_PASSWORD:-}" ]; then
    echo
    echo "  Initial admin password: $GENERATED_PASSWORD"
    echo "  (stored in /etc/teploy-dash/teploy-dash.env; it becomes the first stored"
    echo "   admin account on first start — rotate it from Settings > Security,"
    echo "   not by editing the env file)"
  fi
  echo
  echo "  By default the dashboard reads CLI deployment state from /deployments/."
  echo "  Override with --deployments /path or set up the teploy CLI on this host."
  echo
  # F068: the generated unit binds loopback only — printing the hostname URL
  # invited operators to an address nothing listens on.
  echo "  UI:      http://127.0.0.1:3456 (loopback only)"
  echo "  Remote access: SSH tunnel (ssh -L 3456:127.0.0.1:3456 <host>) or a"
  echo "  reverse proxy with explicit auth; do not remove the loopback bind"
  echo "  without one."
else
  echo "  Run:     teploy-dash"
  echo "  UI:      http://127.0.0.1:3456/setup (enter the one-time bootstrap token"
  echo "           teploy-dash prints on first start, then choose your password)"
fi
echo
