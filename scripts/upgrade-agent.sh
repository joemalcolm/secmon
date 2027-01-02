#!/bin/sh
# Idempotent, checksum-verified installer/upgrader for secmon-agent.
# Works on Linux, FreeBSD, and illumos/SmartOS (POSIX sh, no bash/jq required).
# Never touches private_dir (mTLS keys, seq files) or state_dir (identity pins).
set -eu

REPO="joemalcolm/secmon"
VERSION="latest"
BIN_DIR="/usr/local/bin"
COLLECTORS_DIR="/usr/local/lib/secmon/collectors"
BASE_URL=""
VERIFY_ATTESTATION=0
DRY_RUN=0
FORCE=0
OS_OVERRIDE=""
ARCH_OVERRIDE=""

usage() {
	cat <<'EOF'
Usage: upgrade-agent.sh [options]

Options:
  --version <vX.Y.Z|latest>   Target release tag (default: latest)
  --repo <owner/repo>         GitHub repository (default: joemalcolm/secmon)
  --bin-dir <dir>             Destination directory for secmon-agent (default: /usr/local/bin)
  --collectors-dir <dir>      Destination parent dir for collectors/<os> (default: /usr/local/lib/secmon/collectors)
  --base-url <url>            Override download base URL (for mirrors/testing)
  --os <linux|freebsd|illumos> Override OS detection
  --arch <amd64|arm64>        Override architecture detection
  --verify-attestation        Also run `gh attestation verify` on the tarball
  --dry-run                   Show what would happen without installing
  --force                     Reinstall even if installed version matches target
  -h, --help                  Show this help
EOF
}

while [ $# -gt 0 ]; do
	case "$1" in
		--version)            VERSION=$2; shift 2 ;;
		--repo)               REPO=$2; shift 2 ;;
		--bin-dir)            BIN_DIR=$2; shift 2 ;;
		--collectors-dir)     COLLECTORS_DIR=$2; shift 2 ;;
		--base-url)           BASE_URL=$2; shift 2 ;;
		--os)                 OS_OVERRIDE=$2; shift 2 ;;
		--arch)               ARCH_OVERRIDE=$2; shift 2 ;;
		--verify-attestation) VERIFY_ATTESTATION=1; shift ;;
		--dry-run)            DRY_RUN=1; shift ;;
		--force)              FORCE=1; shift ;;
		-h|--help)            usage; exit 0 ;;
		*) printf 'unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
	esac
done

die() { printf 'upgrade-agent: %s\n' "$*" >&2; exit 1; }

detect_os() {
	if [ -n "$OS_OVERRIDE" ]; then printf '%s' "$OS_OVERRIDE"; return; fi
	case "$(uname -s)" in
		Linux)   printf 'linux' ;;
		FreeBSD) printf 'freebsd' ;;
		SunOS)   printf 'illumos' ;;
		*)       die "unsupported OS: $(uname -s)" ;;
	esac
}

detect_arch() {
	if [ -n "$ARCH_OVERRIDE" ]; then printf '%s' "$ARCH_OVERRIDE"; return; fi
	raw=$(isainfo -k 2>/dev/null || uname -m)
	case "$raw" in
		x86_64|amd64|i86pc) printf 'amd64' ;;
		aarch64|arm64)      printf 'arm64' ;;
		*)                  die "unsupported architecture: $raw" ;;
	esac
}

fetch_file() {
	url=$1
	dest=$2
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL --proto '=https,http' --max-time 120 -o "$dest" "$url"
	elif command -v fetch >/dev/null 2>&1; then
		fetch -q -T 120 -o "$dest" "$url"
	elif command -v wget >/dev/null 2>&1; then
		wget -q -T 120 -O "$dest" "$url"
	else
		die "need curl, fetch, or wget to download releases"
	fi
}

resolve_latest_tag() {
	latest_url="https://github.com/${REPO}/releases/latest"
	if command -v curl >/dev/null 2>&1; then
		final=$(curl -fsSLI -o /dev/null -w '%{url_effective}' --max-time 30 "$latest_url") ||
			die "failed to resolve latest release from $latest_url"
	elif command -v wget >/dev/null 2>&1; then
		final=$(wget --spider -S --max-redirect=5 "$latest_url" 2>&1 | sed -n 's/^[[:space:]]*Location:[[:space:]]*//p' | tail -n 1 | tr -d '\r')
	else
		die "pass --version vX.Y.Z explicitly (curl or wget required to resolve 'latest')"
	fi
	tag=$(printf '%s' "$final" | sed -n 's|.*/tag/\([^/?#]*\).*|\1|p')
	[ -n "$tag" ] || die "could not extract release tag from $final"
	printf '%s' "$tag"
}

calc_sha384() {
	f=$1
	if command -v sha384sum >/dev/null 2>&1; then
		sha384sum "$f" | awk '{print $1}'
	elif command -v sha384 >/dev/null 2>&1; then
		sha384 -q "$f"
	elif command -v digest >/dev/null 2>&1; then
		digest -a sha384 "$f"
	elif command -v openssl >/dev/null 2>&1; then
		openssl dgst -sha384 "$f" | awk '{print $NF}'
	else
		die "no SHA-384 tool found (need sha384sum, sha384, digest, or openssl)"
	fi
}

OS=$(detect_os)
ARCH=$(detect_arch)

if [ "$VERSION" = "latest" ]; then
	[ -z "$BASE_URL" ] || die "--version must be explicit when using --base-url"
	TAG=$(resolve_latest_tag)
else
	case "$VERSION" in
		v*) TAG=$VERSION ;;
		*)  TAG="v$VERSION" ;;
	esac
fi
VER=${TAG#v}

INSTALLED=""
if [ -x "$BIN_DIR/secmon-agent" ]; then
	INSTALLED=$("$BIN_DIR/secmon-agent" version 2>/dev/null | tr -d '\r\n' || true)
fi

if [ "$FORCE" -ne 1 ] && [ "$INSTALLED" = "$VER" ]; then
	printf 'secmon-agent is already at %s (%s/%s)\n' "$VER" "$OS" "$ARCH"
	exit 0
fi

ARCHIVE="secmon_${VER}_${OS}_${ARCH}.tar.gz"
if [ -n "$BASE_URL" ]; then
	DL_BASE=${BASE_URL%/}
else
	DL_BASE="https://github.com/${REPO}/releases/download/${TAG}"
fi

if [ "$DRY_RUN" -eq 1 ]; then
	printf 'dry-run: would upgrade secmon-agent %s -> %s (%s/%s)\n' "${INSTALLED:-none}" "$VER" "$OS" "$ARCH"
	printf 'dry-run: archive=%s/%s\n' "$DL_BASE" "$ARCHIVE"
	printf 'dry-run: bin=%s/secmon-agent collectors=%s/%s\n' "$BIN_DIR" "$COLLECTORS_DIR" "$OS"
	exit 0
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

printf 'Downloading %s and SHA384SUMS...\n' "$ARCHIVE"
fetch_file "${DL_BASE}/SHA384SUMS" "$TMP/SHA384SUMS"
fetch_file "${DL_BASE}/${ARCHIVE}" "$TMP/${ARCHIVE}"

EXPECTED=$(awk -v f="$ARCHIVE" '$2 == f || $2 == ("*" f) { print $1; exit }' "$TMP/SHA384SUMS")
[ -n "$EXPECTED" ] || die "checksum entry for $ARCHIVE not found in SHA384SUMS"

ACTUAL=$(calc_sha384 "$TMP/${ARCHIVE}")
if [ "$ACTUAL" != "$EXPECTED" ]; then
	die "SHA-384 mismatch for $ARCHIVE (expected $EXPECTED, got $ACTUAL)"
fi
printf 'Verified SHA-384: %s\n' "$ACTUAL"

if [ "$VERIFY_ATTESTATION" -eq 1 ]; then
	command -v gh >/dev/null 2>&1 || die "--verify-attestation requires GitHub CLI (gh)"
	gh attestation verify "$TMP/${ARCHIVE}" --repo "$REPO"
fi

mkdir -p "$TMP/unpack"
tar -C "$TMP/unpack" -xzf "$TMP/${ARCHIVE}"

SRC_ROOT="$TMP/unpack/secmon_${VER}_${OS}_${ARCH}"
[ -f "$SRC_ROOT/bin/secmon-agent" ] || die "archive missing bin/secmon-agent"
[ -d "$SRC_ROOT/collectors/$OS" ]   || die "archive missing collectors/$OS"

# Atomic binary swap (leaves private_dir and state_dir completely untouched).
mkdir -p "$BIN_DIR"
TMP_BIN="$BIN_DIR/.secmon-agent.new.$$"
cp "$SRC_ROOT/bin/secmon-agent" "$TMP_BIN"
chmod 0755 "$TMP_BIN"
mv -f "$TMP_BIN" "$BIN_DIR/secmon-agent"

# Atomic collectors directory swap.
mkdir -p "$COLLECTORS_DIR"
TMP_COL="$COLLECTORS_DIR/.${OS}.new.$$"
OLD_COL="$COLLECTORS_DIR/.${OS}.old.$$"
rm -rf "$TMP_COL" "$OLD_COL"
cp -R "$SRC_ROOT/collectors/$OS" "$TMP_COL"
chmod 0755 "$TMP_COL"/* 2>/dev/null || true
if [ -d "$COLLECTORS_DIR/$OS" ]; then
	mv "$COLLECTORS_DIR/$OS" "$OLD_COL"
fi
mv "$TMP_COL" "$COLLECTORS_DIR/$OS"
rm -rf "$OLD_COL"

printf 'Upgraded secmon-agent: %s -> %s (%s/%s)\n' "${INSTALLED:-none}" "$VER" "$OS" "$ARCH"
printf 'Binary:     %s/secmon-agent\n' "$BIN_DIR"
printf 'Collectors: %s/%s\n' "$COLLECTORS_DIR" "$OS"
printf 'Note: restart secmon-agent if running in daemon mode (-interval > 0); cron/timer runs pick up the new binary automatically.\n'
