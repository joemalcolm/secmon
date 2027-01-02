#!/bin/sh
# Test Milestone T8 — POSIX sh fixture test suite for collectors/illumos/*.
# Runs every illumos/SmartOS collector through `secmon-agent run-collector` so
# every emitted record passes strict proto + registry + PURL validation.
set -eu

REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

AGENT="$TMP/secmon-agent"
(cd "$REPO_ROOT" && go build -o "$AGENT" ./cmd/secmon-agent)

pass() { printf 'PASS: %s\n' "$1"; }
fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

assert_contains() {
	printf '%s\n' "$1" | grep -Fq -- "$2" || fail "$3 (missing: $2)\noutput:\n$1"
}

run_col() {
	_st=$1
	_col=$2
	_err="$TMP/stderr.txt"
	_out=$("$AGENT" run-collector --pretty --state-dir "$_st" "$_col" 2>"$_err") || {
		printf 'collector failed: %s\nstderr:\n' "$_col" >&2
		cat "$_err" >&2
		exit 1
	}
	if [ -s "$_err" ]; then
		printf 'unexpected warnings/stderr from %s:\n' "$_col" >&2
		cat "$_err" >&2
		exit 1
	fi
	printf '%s\n' "$_out"
}

mk_bin() {
	_d=$1
	mkdir -p "$_d"
	for t in awk sort sed tr grep cat head basename od sha384sum cksum mv mkdir rm printf; do
		p=$(command -v "$t" || true)
		[ -n "$p" ] && ln -sf "$p" "$_d/$t"
	done
}

# =====================================================================
# 1. 00-identity: SmartOS zone, SmartOS global zone (sysinfo), generic illumos hostid
# =====================================================================
BZ="$TMP/bin-zone"
mk_bin "$BZ"
cat > "$BZ/zonename" <<'EOF'
#!/bin/sh
echo "7c5b2a00-1111-2222-3333-444444444444"
EOF
cat > "$BZ/hostid" <<'EOF'
#!/bin/sh
echo "00c0ffee"
EOF
cat > "$BZ/isainfo" <<'EOF'
#!/bin/sh
echo "amd64"
EOF
cat > "$BZ/uname" <<'EOF'
#!/bin/sh
case "$1" in
	-n) echo "appzone01" ;;
	-m) echo "i86pc" ;;
	-s) echo "SunOS" ;;
	-r) echo "5.11" ;;
	-v) echo "joyent_20250403T000000Z" ;;
esac
EOF
chmod +x "$BZ/zonename" "$BZ/hostid" "$BZ/isainfo" "$BZ/uname"

out=$(unset SECMON_ASSET_ID; PATH="$BZ" run_col "$TMP/st-zone" "$REPO_ROOT/collectors/illumos/00-identity")
assert_contains "$out" "asset.id = smartos:zone:7c5b2a00-1111-2222-3333-444444444444" "smartos zone id"
assert_contains "$out" "asset.id_source = zonename" "smartos zone source"
assert_contains "$out" "asset.kind = zone" "smartos zone kind"
assert_contains "$out" "id.zonename = 7c5b2a00-1111-2222-3333-444444444444" "smartos zonename hint"
pass "illumos 00-identity: SmartOS non-global zone"

# SmartOS global zone with sysinfo UUID
BG="$TMP/bin-gz"
cp -a "$BZ" "$BG"
cat > "$BG/zonename" <<'EOF'
#!/bin/sh
echo "global"
EOF
cat > "$BG/sysinfo" <<'EOF'
#!/bin/sh
printf '{"UUID": "564D1234-AAAA-BBBB-CCCC-112233445566", "Hostname": "cn01"}\n'
EOF
chmod +x "$BG/zonename" "$BG/sysinfo"
out=$(unset SECMON_ASSET_ID; PATH="$BG" run_col "$TMP/st-gz" "$REPO_ROOT/collectors/illumos/00-identity")
assert_contains "$out" "asset.id = smartos:node:564d1234-aaaa-bbbb-cccc-112233445566" "smartos gz sysinfo uuid"
assert_contains "$out" "asset.id_source = sysinfo-uuid" "smartos gz source"
assert_contains "$out" "asset.kind = host" "smartos gz host kind"
pass "illumos 00-identity: SmartOS global zone sysinfo UUID"

# Generic illumos global zone (no sysinfo) falls back to hostid
BI="$TMP/bin-illumos"
cp -a "$BG" "$BI"
rm -f "$BI/sysinfo"
out=$(unset SECMON_ASSET_ID; PATH="$BI" run_col "$TMP/st-il" "$REPO_ROOT/collectors/illumos/00-identity")
assert_contains "$out" "asset.id = illumos:hostid:00c0ffee" "illumos hostid fallback"
assert_contains "$out" "asset.id_source = hostid" "illumos hostid source"
pass "illumos 00-identity: generic illumos hostid fallback"

# =====================================================================
# 2. 10-boot: kstat boot_time + derived boot.id
# =====================================================================
BB="$TMP/bin-boot"
cp -a "$BZ" "$BB"
cat > "$BB/kstat" <<'EOF'
#!/bin/sh
echo "unix:0:system_misc:boot_time	1710000000"
EOF
chmod +x "$BB/kstat"
out1=$(PATH="$BB" run_col "$TMP/st-b1" "$REPO_ROOT/collectors/illumos/10-boot")
assert_contains "$out1" "boot.time = 1710000000" "illumos 10-boot boot.time"
bid1=$(printf '%s\n' "$out1" | sed -n 's/^boot\.id = //p')
[ -n "$bid1" ] || fail "illumos 10-boot missing boot.id"

cat > "$BB/kstat" <<'EOF'
#!/bin/sh
echo "unix:0:system_misc:boot_time	1710005555"
EOF
chmod +x "$BB/kstat"
out2=$(PATH="$BB" run_col "$TMP/st-b2" "$REPO_ROOT/collectors/illumos/10-boot")
bid2=$(printf '%s\n' "$out2" | sed -n 's/^boot\.id = //p')
[ "$bid1" != "$bid2" ] || fail "illumos 10-boot: boot.id must change on reboot"
pass "illumos 10-boot: kstat boot_time + derived boot.id"

# =====================================================================
# 3. 20-os: SmartOS platform image detection
# =====================================================================
ROOT_OS="$TMP/root-os"
mkdir -p "$ROOT_OS/etc"
printf 'SmartOS x86_64\n' > "$ROOT_OS/etc/release"
out=$(PATH="$BZ" SECMON_ROOT="$ROOT_OS" run_col "$TMP/st-os" "$REPO_ROOT/collectors/illumos/20-os")
assert_contains "$out" "os.type = solaris" "illumos 20-os os.type"
assert_contains "$out" "os.id = smartos" "illumos 20-os os.id"
assert_contains "$out" "os.version = joyent_20250403T000000Z" "illumos 20-os platform image"
pass "illumos 20-os: SmartOS platform image detection"

# =====================================================================
# 4. 30-packages: pkgsrc pkg_info purls, pkg_admin audit, vmadm
# =====================================================================
BPKG="$TMP/bin-pkg"
cp -a "$BG" "$BPKG"
cat > "$BPKG/pkg_info" <<'EOF'
#!/bin/sh
printf 'openssl-3.0.15nb1   Secure Socket Layer and cryptographic library\n'
printf 'ca-certificates-20240203 Root CA certificates\n'
EOF
cat > "$BPKG/pkg_admin" <<'EOF'
#!/bin/sh
printf 'Package openssl-3.0.15nb1 has a denial-of-service vulnerability, see https://nvd.nist.gov/vuln/detail/CVE-2024-5535\n'
exit 1
EOF
cat > "$BPKG/vmadm" <<'EOF'
#!/bin/sh
printf '7c5b2a00-1111-2222-3333-444444444444 OS running web01\n'
EOF
chmod +x "$BPKG/pkg_info" "$BPKG/pkg_admin" "$BPKG/vmadm"
out=$(PATH="$BPKG" run_col "$TMP/st-pkg" "$REPO_ROOT/collectors/illumos/30-packages")
assert_contains "$out" "pkg.manager = pkgsrc" "illumos 30-packages manager"
assert_contains "$out" "pkg.inventory.count = 2" "illumos 30-packages count"
assert_contains "$out" "pkg:pkgsrc/openssl@3.0.15nb1?arch=amd64" "illumos 30-packages openssl purl"
assert_contains "$out" "pkg:pkgsrc/ca-certificates@20240203?arch=amd64" "illumos 30-packages hyphenated name purl"
assert_contains "$out" "pkg.audit.count = 1" "illumos 30-packages pkg_admin audit count"
assert_contains "$out" "CVE-2024-5535" "illumos 30-packages CVE from pkg_admin audit"
assert_contains "$out" "7c5b2a00-1111-2222-3333-444444444444:OS:running:web01" "illumos 30-packages vmadm guest"
pass "illumos 30-packages: pkgsrc purls + pkg_admin audit + vmadm"

# =====================================================================
# 5. 40-logging
# =====================================================================
BLOG="$TMP/bin-log"
mk_bin "$BLOG"
MOCK_LOG="$TMP/messages"
: > "$MOCK_LOG"
cat > "$BLOG/ps" <<'EOF'
#!/bin/sh
printf '/usr/sbin/syslogd\n/usr/sbin/auditd\nfluent-bit\n'
EOF
cat > "$BLOG/logger" <<EOF
#!/bin/sh
printf '%s\n' "\$*" >> "$MOCK_LOG"
EOF
chmod +x "$BLOG/ps" "$BLOG/logger"
STLOG="$TMP/st-log"
out1=$(PATH="$BLOG" SECMON_LOCAL_LOG="$MOCK_LOG" run_col "$STLOG" "$REPO_ROOT/collectors/illumos/40-logging")
assert_contains "$out1" "log.syslog = syslogd" "illumos 40-logging syslog"
assert_contains "$out1" "log.auditd = running" "illumos 40-logging auditd"
assert_contains "$out1" "log.forwarder = fluent-bit" "illumos 40-logging forwarder"
assert_contains "$out1" "log.canary.submitted = yes" "illumos 40-logging submitted"
out2=$(PATH="$BLOG" SECMON_LOCAL_LOG="$MOCK_LOG" run_col "$STLOG" "$REPO_ROOT/collectors/illumos/40-logging")
assert_contains "$out2" "log.canary.local = found" "illumos 40-logging local found"
pass "illumos 40-logging: posture + canary local verification"

printf '\nALL T8 ILLUMOS/SMARTOS COLLECTOR FIXTURE TESTS PASSED\n'
