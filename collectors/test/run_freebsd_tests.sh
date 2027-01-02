#!/bin/sh
# Test Milestone T8 — POSIX sh fixture test suite for collectors/freebsd/*.
# Runs every FreeBSD collector through `secmon-agent run-collector` so every
# emitted record passes strict proto + registry + PURL validation.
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

assert_not_contains() {
	if printf '%s\n' "$1" | grep -Fq -- "$2"; then
		fail "$3 (unexpectedly found: $2)\noutput:\n$1"
	fi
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
	for t in awk sort sed tr grep cat head od sha384sum cksum mv mkdir rm printf; do
		p=$(command -v "$t" || true)
		[ -n "$p" ] && ln -sf "$p" "$_d/$t"
	done
}

# =====================================================================
# 1. 00-identity: smbios.system.uuid > kern.hostuuid, placeholder fallback, jail
# =====================================================================
B1="$TMP/bin-id1"
mk_bin "$B1"
cat > "$B1/kenv" <<'EOF'
#!/bin/sh
echo "4C4C4544-0042-3510-8051-B4C04F4E3732"
EOF
cat > "$B1/sysctl" <<'EOF'
#!/bin/sh
case "$2" in
	kern.hostuuid) echo "11111111-2222-3333-4444-555555555555" ;;
	security.jail.jailed) echo "0" ;;
	kern.vm_guest) echo "bhyve" ;;
esac
EOF
cat > "$B1/uname" <<'EOF'
#!/bin/sh
case "$1" in
	-n) echo "fbsd01.example" ;;
	-m) echo "amd64" ;;
	-s) echo "FreeBSD" ;;
	-r) echo "14.3-RELEASE-p1" ;;
	-v) echo "FreeBSD 14.3-RELEASE-p1 releng/14.3" ;;
esac
EOF
chmod +x "$B1/kenv" "$B1/sysctl" "$B1/uname"

ST1="$TMP/st-id1"
out=$(unset SECMON_ASSET_ID; PATH="$B1" run_col "$ST1" "$REPO_ROOT/collectors/freebsd/00-identity")
assert_contains "$out" "asset.id = freebsd:dmi:4c4c4544-0042-3510-8051-b4c04f4e3732" "freebsd 00-identity smbios precedence"
assert_contains "$out" "asset.id_source = dmi-uuid" "freebsd 00-identity source"
assert_contains "$out" "asset.kind = vm" "freebsd 00-identity vm kind"
assert_contains "$out" "virt.type = bhyve" "freebsd 00-identity bhyve"
assert_contains "$out" "id.hostuuid = 11111111-2222-3333-4444-555555555555" "freebsd 00-identity hostuuid hint"
pass "freebsd 00-identity: smbios.system.uuid > kern.hostuuid + bhyve VM"

# Placeholder SMBIOS falls back to kern.hostuuid
B2="$TMP/bin-id2"
cp -a "$B1" "$B2"
cat > "$B2/kenv" <<'EOF'
#!/bin/sh
echo "00000000-0000-0000-0000-000000000000"
EOF
chmod +x "$B2/kenv"
out=$(unset SECMON_ASSET_ID; PATH="$B2" run_col "$TMP/st-id2" "$REPO_ROOT/collectors/freebsd/00-identity")
assert_contains "$out" "asset.id = freebsd:hostuuid:11111111-2222-3333-4444-555555555555" "freebsd placeholder fallback to hostuuid"
assert_contains "$out" "id.dmi_uuid_invalid = 00000000-0000-0000-0000-000000000000" "freebsd placeholder hint"
pass "freebsd 00-identity: placeholder SMBIOS fallback to kern.hostuuid"

# Jail uses hostuuid (not host SMBIOS) and asset.kind = jail
B3="$TMP/bin-jail"
cp -a "$B1" "$B3"
cat > "$B3/sysctl" <<'EOF'
#!/bin/sh
case "$2" in
	kern.hostuuid) echo "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" ;;
	security.jail.jailed) echo "1" ;;
	kern.vm_guest) echo "none" ;;
esac
EOF
chmod +x "$B3/sysctl"
out=$(unset SECMON_ASSET_ID; PATH="$B3" run_col "$TMP/st-jail" "$REPO_ROOT/collectors/freebsd/00-identity")
assert_contains "$out" "asset.id = freebsd:hostuuid:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" "freebsd jail uses hostuuid"
assert_contains "$out" "asset.kind = jail" "freebsd jail kind"
pass "freebsd 00-identity: jail kind & hostuuid"

# =====================================================================
# 2. 10-boot: kern.boottime parsing + deterministic derived boot.id
# =====================================================================
BB="$TMP/bin-boot"
mk_bin "$BB"
cat > "$BB/sysctl" <<'EOF'
#!/bin/sh
case "$2" in
	kern.boottime) echo "{ sec = 1700000000, usec = 123456 } Tue Nov 14 22:13:20 2023" ;;
	kern.hostuuid) echo "11111111-2222-3333-4444-555555555555" ;;
esac
EOF
chmod +x "$BB/sysctl"
out1=$(PATH="$BB" SECMON_ASSET_ID="freebsd:dmi:4c4c4544-0042-3510-8051-b4c04f4e3732" run_col "$TMP/st-b1" "$REPO_ROOT/collectors/freebsd/10-boot")
assert_contains "$out1" "boot.time = 1700000000" "freebsd 10-boot boot.time"
assert_contains "$out1" "boot.id = " "freebsd 10-boot boot.id"
bid1=$(printf '%s\n' "$out1" | sed -n 's/^boot\.id = //p')

cat > "$BB/sysctl" <<'EOF'
#!/bin/sh
case "$2" in
	kern.boottime) echo "{ sec = 1700000999, usec = 0 } Tue Nov 14 22:29:59 2023" ;;
	kern.hostuuid) echo "11111111-2222-3333-4444-555555555555" ;;
esac
EOF
chmod +x "$BB/sysctl"
out2=$(PATH="$BB" SECMON_ASSET_ID="freebsd:dmi:4c4c4544-0042-3510-8051-b4c04f4e3732" run_col "$TMP/st-b2" "$REPO_ROOT/collectors/freebsd/10-boot")
bid2=$(printf '%s\n' "$out2" | sed -n 's/^boot\.id = //p')
[ "$bid1" != "$bid2" ] || fail "freebsd 10-boot: boot.id must change on reboot"
pass "freebsd 10-boot: derived boot.id changes on kern.boottime change"

# =====================================================================
# 3. 20-os: freebsd-version -u / -k
# =====================================================================
BOS="$TMP/bin-os"
cp -a "$B1" "$BOS"
cat > "$BOS/freebsd-version" <<'EOF'
#!/bin/sh
case "$1" in
	-u) echo "14.3-RELEASE-p2" ;;
	-k) echo "14.3-RELEASE-p1" ;;
esac
EOF
chmod +x "$BOS/freebsd-version"
out=$(PATH="$BOS" run_col "$TMP/st-os" "$REPO_ROOT/collectors/freebsd/20-os")
assert_contains "$out" "os.type = freebsd" "freebsd 20-os os.type"
assert_contains "$out" "os.id = freebsd" "freebsd 20-os os.id"
assert_contains "$out" "os.version = 14.3-RELEASE-p2" "freebsd 20-os userland version"
assert_contains "$out" "kernel.release = 14.3-RELEASE-p1" "freebsd 20-os kernel release"
pass "freebsd 20-os: freebsd-version -u / -k"

# =====================================================================
# 4. 30-packages: pkg query purls, pkg audit -F, jls
# =====================================================================
BPKG="$TMP/bin-pkg"
cp -a "$B1" "$BPKG"
cat > "$BPKG/pkg" <<'EOF'
#!/bin/sh
case "$1" in
	query)
		printf 'openssl\t3.0.15_1,1\tFreeBSD:14:amd64\n'
		printf 'curl\t8.9.1\tFreeBSD:14:amd64\n'
		;;
	audit)
		printf 'openssl-3.0.15_1,1 is vulnerable:\n  CVE: CVE-2024-5535\n'
		exit 1
		;;
esac
EOF
cat > "$BPKG/jls" <<'EOF'
#!/bin/sh
printf 'JID NAME HOSTNAME\n'
printf '1 web01 web01.internal\n'
EOF
chmod +x "$BPKG/pkg" "$BPKG/jls"
out=$(PATH="$BPKG" run_col "$TMP/st-pkg" "$REPO_ROOT/collectors/freebsd/30-packages")
assert_contains "$out" "pkg.manager = pkg" "freebsd 30-packages manager"
assert_contains "$out" "pkg.inventory.count = 2" "freebsd 30-packages count"
assert_contains "$out" "pkg:freebsd/openssl@3.0.15_1%2C1?arch=FreeBSD%3A14%3Aamd64" "freebsd 30-packages openssl purl"
assert_contains "$out" "pkg.audit.count = 1" "freebsd 30-packages pkg.audit count"
assert_contains "$out" "CVE-2024-5535" "freebsd 30-packages CVE from pkg audit"
assert_contains "$out" "1:web01:web01.internal" "freebsd 30-packages jls guest"
pass "freebsd 30-packages: pkg purls + pkg audit -F + jls"

# =====================================================================
# 5. 40-logging
# =====================================================================
BLOG="$TMP/bin-log"
mk_bin "$BLOG"
MOCK_LOG="$TMP/messages"
: > "$MOCK_LOG"
cat > "$BLOG/ps" <<'EOF'
#!/bin/sh
printf 'syslogd\nauditd\nvector\n'
EOF
cat > "$BLOG/logger" <<EOF
#!/bin/sh
printf '%s\n' "\$*" >> "$MOCK_LOG"
EOF
chmod +x "$BLOG/ps" "$BLOG/logger"
STLOG="$TMP/st-log"
out1=$(PATH="$BLOG" SECMON_LOCAL_LOG="$MOCK_LOG" run_col "$STLOG" "$REPO_ROOT/collectors/freebsd/40-logging")
assert_contains "$out1" "log.syslog = syslogd" "freebsd 40-logging syslog"
assert_contains "$out1" "log.auditd = running" "freebsd 40-logging auditd"
assert_contains "$out1" "log.forwarder = vector" "freebsd 40-logging forwarder"
assert_contains "$out1" "log.canary.submitted = yes" "freebsd 40-logging submitted"
out2=$(PATH="$BLOG" SECMON_LOCAL_LOG="$MOCK_LOG" run_col "$STLOG" "$REPO_ROOT/collectors/freebsd/40-logging")
assert_contains "$out2" "log.canary.local = found" "freebsd 40-logging local found"
pass "freebsd 40-logging: posture + canary local verification"

printf '\nALL T8 FREEBSD COLLECTOR FIXTURE TESTS PASSED\n'
