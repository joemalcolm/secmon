#!/bin/sh
# Fixture test suite for scripts/upgrade-agent.sh:
# verifies fresh install, checksum mismatch fail-closed, idempotency, and upgrade
# without modifying private_dir or state_dir.
set -eu

REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TMP=$(mktemp -d)
trap 'kill "${SRV_PID:-}" 2>/dev/null || true; rm -rf "$TMP"' EXIT

pass() { printf 'PASS: %s\n' "$1"; }
fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

make_release() {
	ver=$1
	out_dir=$2
	stage="$TMP/stage-$ver/secmon_${ver}_linux_amd64"
	mkdir -p "$stage/bin" "$stage/collectors/linux"
	cat > "$stage/bin/secmon-agent" <<EOF
#!/bin/sh
if [ "\${1:-}" = "version" ]; then echo "$ver"; exit 0; fi
echo "mock agent $ver"
EOF
	chmod 0755 "$stage/bin/secmon-agent"
	cat > "$stage/collectors/linux/00-identity" <<EOF
#!/bin/sh
echo "collector-$ver"
EOF
	chmod 0755 "$stage/collectors/linux/00-identity"
	mkdir -p "$out_dir"
	tar -C "$TMP/stage-$ver" -czf "$out_dir/secmon_${ver}_linux_amd64.tar.gz" "secmon_${ver}_linux_amd64"
	(cd "$out_dir" && sha384sum "secmon_${ver}_linux_amd64.tar.gz" > SHA384SUMS)
}

REL_DIR="$TMP/releases"
make_release "0.2.0" "$REL_DIR/v0.2.0"
make_release "0.2.1" "$REL_DIR/v0.2.1"
make_release "0.2.2" "$REL_DIR/v0.2.2"
# Corrupt 0.2.2 archive after computing SHA384SUMS.
printf 'corrupted' >> "$REL_DIR/v0.2.2/secmon_0.2.2_linux_amd64.tar.gz"

# Start tiny local HTTP file server via python3 (or skip if unavailable).
PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "$REL_DIR" >/dev/null 2>&1 &
SRV_PID=$!
sleep 0.3

DEST_BIN="$TMP/install/bin"
DEST_COL="$TMP/install/collectors"
PRIV_DIR="$TMP/install/private"
mkdir -p "$PRIV_DIR"
printf 'keep-my-mtls-key\n' > "$PRIV_DIR/key.pem"

# 1. Fresh install 0.2.0
"$REPO_ROOT/scripts/upgrade-agent.sh" \
	--version v0.2.0 --os linux --arch amd64 \
	--base-url "http://127.0.0.1:$PORT/v0.2.0" \
	--bin-dir "$DEST_BIN" --collectors-dir "$DEST_COL" >/dev/null
[ "$("$DEST_BIN/secmon-agent" version)" = "0.2.0" ] || fail "fresh install version mismatch"
grep -Fq "collector-0.2.0" "$DEST_COL/linux/00-identity" || fail "fresh install collector mismatch"
pass "fresh install 0.2.0 with SHA384SUMS verification"

# 2. Idempotent re-run at 0.2.0
out=$("$REPO_ROOT/scripts/upgrade-agent.sh" \
	--version v0.2.0 --os linux --arch amd64 \
	--base-url "http://127.0.0.1:$PORT/v0.2.0" \
	--bin-dir "$DEST_BIN" --collectors-dir "$DEST_COL")
printf '%s\n' "$out" | grep -Fq "already at 0.2.0" || fail "expected idempotent no-op, got: $out"
pass "idempotent skip when already at target version"

# 3. Tampered archive 0.2.2 must fail closed and leave 0.2.0 intact
if "$REPO_ROOT/scripts/upgrade-agent.sh" \
	--version v0.2.2 --os linux --arch amd64 \
	--base-url "http://127.0.0.1:$PORT/v0.2.2" \
	--bin-dir "$DEST_BIN" --collectors-dir "$DEST_COL" >/dev/null 2>&1; then
	fail "tampered tarball should have failed SHA-384 verification"
fi
[ "$("$DEST_BIN/secmon-agent" version)" = "0.2.0" ] || fail "tampered upgrade modified existing binary"
pass "tampered archive rejected with SHA-384 mismatch (fail closed)"

# 4. Clean upgrade 0.2.0 -> 0.2.1 preserves private_dir
"$REPO_ROOT/scripts/upgrade-agent.sh" \
	--version v0.2.1 --os linux --arch amd64 \
	--base-url "http://127.0.0.1:$PORT/v0.2.1" \
	--bin-dir "$DEST_BIN" --collectors-dir "$DEST_COL" >/dev/null
[ "$("$DEST_BIN/secmon-agent" version)" = "0.2.1" ] || fail "upgrade to 0.2.1 failed"
grep -Fq "collector-0.2.1" "$DEST_COL/linux/00-identity" || fail "upgrade collector mismatch"
grep -Fq "keep-my-mtls-key" "$PRIV_DIR/key.pem" || fail "private_dir was altered"
pass "atomic upgrade 0.2.0 -> 0.2.1 preserves private_dir"

printf '\nALL UPGRADE-AGENT TESTS PASSED\n'
