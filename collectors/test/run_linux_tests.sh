#!/bin/sh
# Test Milestone T1 — POSIX sh fixture test suite for collectors/linux/*.
# Runs every Linux collector through `secmon-agent run-collector` so every
# emitted record is validated by strict proto.ParseCollectorOutput AND
# internal/registry type/purl validation with zero warnings.
set -eu

REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

AGENT="$TMP/secmon-agent"
(cd "$REPO_ROOT" && go build -o "$AGENT" ./cmd/secmon-agent)

pass() { printf 'PASS: %s\n' "$1"; }
fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

assert_contains() {
	haystack=$1
	needle=$2
	label=$3
	printf '%s\n' "$haystack" | grep -Fq -- "$needle" || fail "$label (missing: $needle)\noutput:\n$haystack"
}

assert_not_contains() {
	haystack=$1
	needle=$2
	label=$3
	if printf '%s\n' "$haystack" | grep -Fq -- "$needle"; then
		fail "$label (unexpectedly found: $needle)\noutput:\n$haystack"
	fi
}

run_col() {
	# Usage: run_col <state_dir> <collector_path>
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

# =====================================================================
# 1. 00-identity: DMI precedence, placeholder filtering, pinning, clone, container/K8s
# =====================================================================
ROOT1="$TMP/root-host"
ST1="$TMP/state-host"
mkdir -p "$ROOT1/etc" "$ROOT1/sys/class/dmi/id" "$ROOT1/proc" "$ST1"
printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n' > "$ROOT1/etc/machine-id"
printf '4C4C4544-0042-3510-8051-B4C04F4E3732\n' > "$ROOT1/sys/class/dmi/id/product_uuid"
printf 'QEMU\n' > "$ROOT1/sys/class/dmi/id/sys_vendor"
printf 'Standard PC\n' > "$ROOT1/sys/class/dmi/id/product_name"

out=$(unset SECMON_ASSET_ID container KUBERNETES_SERVICE_HOST; SECMON_ROOT="$ROOT1" run_col "$ST1" "$REPO_ROOT/collectors/linux/00-identity")
assert_contains "$out" "asset.id = linux:dmi:4c4c4544-0042-3510-8051-b4c04f4e3732" "00-identity DMI precedence"
assert_contains "$out" "asset.id_source = dmi-uuid" "00-identity source"
assert_contains "$out" "asset.kind = vm" "00-identity vm kind"
assert_contains "$out" "asset.profile = system" "00-identity profile"
assert_contains "$out" "virt.type = kvm" "00-identity virt.type"
assert_contains "$out" "id.dmi_uuid = 4c4c4544-0042-3510-8051-b4c04f4e3732" "00-identity id.dmi_uuid"
assert_contains "$out" "id.machine_id = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" "00-identity id.machine_id"
pass "00-identity: host/VM DMI precedence + pin write"

# Unprivileged re-run: remove DMI readability, verify pinned DMI ID is preserved!
rm -f "$ROOT1/sys/class/dmi/id/product_uuid"
out=$(unset SECMON_ASSET_ID container KUBERNETES_SERVICE_HOST; SECMON_ROOT="$ROOT1" run_col "$ST1" "$REPO_ROOT/collectors/linux/00-identity")
assert_contains "$out" "asset.id = linux:dmi:4c4c4544-0042-3510-8051-b4c04f4e3732" "00-identity keeps pinned DMI when unreadable"
assert_not_contains "$out" "asset.previous_id" "00-identity no previous_id when unreadable"
pass "00-identity: unprivileged run keeps pre-pinned DMI ID"

# Cloned VM: readable DMI changes -> resolves fresh ID & emits asset.previous_id!
printf '99999999-8888-7777-6666-555555555555\n' > "$ROOT1/sys/class/dmi/id/product_uuid"
out=$(unset SECMON_ASSET_ID container KUBERNETES_SERVICE_HOST; SECMON_ROOT="$ROOT1" run_col "$ST1" "$REPO_ROOT/collectors/linux/00-identity")
assert_contains "$out" "asset.id = linux:dmi:99999999-8888-7777-6666-555555555555" "00-identity cloned VM new ID"
assert_contains "$out" "asset.previous_id = linux:dmi:4c4c4544-0042-3510-8051-b4c04f4e3732" "00-identity cloned VM previous_id"
pass "00-identity: cloned VM detects hint change and emits asset.previous_id"

# Placeholder DMI UUID skipped -> id.dmi_uuid_invalid + fallback to machine-id!
ROOT_PH="$TMP/root-placeholder"
ST_PH="$TMP/state-placeholder"
mkdir -p "$ROOT_PH/etc" "$ROOT_PH/sys/class/dmi/id" "$ST_PH"
printf 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n' > "$ROOT_PH/etc/machine-id"
printf '03000200-0400-0500-0006-000700080009\n' > "$ROOT_PH/sys/class/dmi/id/product_uuid"
out=$(unset SECMON_ASSET_ID container KUBERNETES_SERVICE_HOST; SECMON_ROOT="$ROOT_PH" run_col "$ST_PH" "$REPO_ROOT/collectors/linux/00-identity")
assert_contains "$out" "asset.id = linux:machine-id:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" "00-identity placeholder fallback"
assert_contains "$out" "id.dmi_uuid_invalid = 03000200-0400-0500-0006-000700080009" "00-identity placeholder hint"
assert_not_contains "$out" "id.dmi_uuid =" "00-identity placeholder not emitted as valid dmi"
pass "00-identity: placeholder DMI skipped and reported as id.dmi_uuid_invalid"

# Docker + Kubernetes container isolation (host DMI -> id.host_dmi_uuid, image machine-id -> id.image_machine_id)
ROOT_CTR="$TMP/root-ctr"
ST_CTR="$TMP/state-ctr"
mkdir -p "$ROOT_CTR/etc" "$ROOT_CTR/sys/class/dmi/id" "$ROOT_CTR/proc/self" "$ROOT_CTR/var/run/secrets/kubernetes.io/serviceaccount" "$ST_CTR"
touch "$ROOT_CTR/.dockerenv"
printf 'cccccccccccccccccccccccccccccccc\n' > "$ROOT_CTR/etc/machine-id"
printf '11111111-2222-3333-4444-555555555555\n' > "$ROOT_CTR/sys/class/dmi/id/product_uuid"
printf '0::/docker/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n' > "$ROOT_CTR/proc/self/cgroup"
printf 'prod\n' > "$ROOT_CTR/var/run/secrets/kubernetes.io/serviceaccount/namespace"
out=$(unset SECMON_ASSET_ID container; KUBERNETES_SERVICE_HOST=10.0.0.1 POD_NAME=web-0 SECMON_ROOT="$ROOT_CTR" run_col "$ST_CTR" "$REPO_ROOT/collectors/linux/00-identity")
assert_contains "$out" "asset.id = container:docker:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" "00-identity container id"
assert_contains "$out" "asset.kind = container" "00-identity container kind"
assert_contains "$out" "asset.lifecycle = ephemeral" "00-identity container lifecycle"
assert_contains "$out" "id.host_dmi_uuid = 11111111-2222-3333-4444-555555555555" "00-identity host_dmi_uuid"
assert_contains "$out" "id.image_machine_id = cccccccccccccccccccccccccccccccc" "00-identity image_machine_id"
assert_contains "$out" "k8s.namespace.name = prod" "00-identity k8s namespace"
assert_contains "$out" "k8s.pod.name = web-0" "00-identity k8s pod"
assert_not_contains "$out" "id.dmi_uuid =" "00-identity container must not emit id.dmi_uuid"
assert_not_contains "$out" "id.machine_id =" "00-identity container must not emit id.machine_id"
pass "00-identity: container + K8s hint separation"

# =====================================================================
# 2. 10-boot
# =====================================================================
ROOT_BOOT="$TMP/root-boot"
mkdir -p "$ROOT_BOOT/proc/sys/kernel/random" "$ROOT_BOOT/proc/1"
printf '8a45c3c0-1111-2222-3333-444444444444\n' > "$ROOT_BOOT/proc/sys/kernel/random/boot_id"
printf 'cpu 0 0 0\nbtime 1700000000\n' > "$ROOT_BOOT/proc/stat"
printf '1 (init (weird)) S 0 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 500 0\n' > "$ROOT_BOOT/proc/1/stat"
out=$(SECMON_ROOT="$ROOT_BOOT" run_col "$TMP/st-boot" "$REPO_ROOT/collectors/linux/10-boot")
assert_contains "$out" "boot.id = 8a45c3c0-1111-2222-3333-444444444444" "10-boot boot.id"
assert_contains "$out" "boot.time = 1700000000" "10-boot boot.time"
assert_contains "$out" "proc1.started = 1700000005" "10-boot proc1.started"
pass "10-boot: boot_id, btime, and proc1.started with parens in comm"

# =====================================================================
# 3. 20-os: Ubuntu (with SUPPORT_END), Debian, Alpine, RHEL, hostile os-release
# =====================================================================
ROOT_OS="$TMP/root-os"
mkdir -p "$ROOT_OS/etc"
cat > "$ROOT_OS/etc/os-release" <<'EOF'
ID=ubuntu
NAME="Ubuntu"
VERSION_ID="24.04"
PRETTY_NAME="Ubuntu 24.04.1 LTS"
SUPPORT_END=2029-05-31
EOF
out=$(SECMON_ROOT="$ROOT_OS" run_col "$TMP/st-os1" "$REPO_ROOT/collectors/linux/20-os")
assert_contains "$out" "os.type = linux" "20-os os.type"
assert_contains "$out" "os.id = ubuntu" "20-os os.id"
assert_contains "$out" "os.version = 24.04" "20-os os.version"
assert_contains "$out" "os.support_end = 2029-05-31" "20-os os.support_end"
pass "20-os: Ubuntu with SUPPORT_END"

# Hostile /etc/os-release with quotes, injection tokens, invalid SUPPORT_END
cat > "$ROOT_OS/etc/os-release" <<'EOF'
ID=debian
NAME="Debian GNU/Linux"
VERSION_ID="12"
PRETTY_NAME="Debian 12 __SECMON_EOF__ srv.liveness=alive <script>&\"test\""
SUPPORT_END=not-a-date
EOF
out=$(SECMON_ROOT="$ROOT_OS" run_col "$TMP/st-os2" "$REPO_ROOT/collectors/linux/20-os")
assert_contains "$out" "os.id = debian" "20-os hostile os.id"
assert_not_contains "$out" "srv.liveness =" "20-os no injected srv.liveness key"
assert_not_contains "$out" "os.support_end =" "20-os invalid SUPPORT_END skipped"
pass "20-os: hostile /etc/os-release safely escaped with zero injected keys"

# =====================================================================
# 4. 30-packages: dpkg, rpm (multi-version kernels), apk, none
# =====================================================================
# 4a. dpkg (Debian 12)
BIN_DPKG="$TMP/bin-dpkg"
ROOT_DPKG="$TMP/root-dpkg"
mkdir -p "$BIN_DPKG" "$ROOT_DPKG/etc" "$ROOT_DPKG/var/run"
printf 'ID=debian\nVERSION_ID="12"\n' > "$ROOT_DPKG/etc/os-release"
touch "$ROOT_DPKG/var/run/reboot-required"
cat > "$BIN_DPKG/dpkg-query" <<'EOF'
#!/bin/sh
printf 'ii \tlibssl3\t3.0.15-1~deb12u1\tamd64\topenssl\n'
printf 'ii \tbash\t5.2.15-2+b7\tamd64\tbash\n'
printf 'rc \tremoved-pkg\t1.0\tamd64\tremoved-pkg\n'
EOF
chmod +x "$BIN_DPKG/dpkg-query"
out=$(PATH="$BIN_DPKG:/usr/bin:/bin" SECMON_ROOT="$ROOT_DPKG" run_col "$TMP/st-dpkg" "$REPO_ROOT/collectors/linux/30-packages")
assert_contains "$out" "pkg.manager = dpkg" "30-packages dpkg manager"
assert_contains "$out" "pkg.inventory.count = 2" "30-packages dpkg count (excludes rc)"
assert_contains "$out" "pkg:deb/debian/libssl3@3.0.15-1~deb12u1?arch=amd64&distro=debian-12&upstream=openssl" "30-packages dpkg upstream"
assert_contains "$out" "pkg:deb/debian/bash@5.2.15-2%2Bb7?arch=amd64&distro=debian-12" "30-packages dpkg binary==source omits upstream"
assert_contains "$out" "pkg.reboot_required = yes" "30-packages reboot_required"
pass "30-packages: dpkg purls + upstream + reboot_required"

# 4b. rpm (RHEL 9, multi-version kernels + epoch + gpg-pubkey skipped)
BIN_RPM="$TMP/bin-rpm"
ROOT_RPM="$TMP/root-rpm"
mkdir -p "$BIN_RPM" "$ROOT_RPM/etc"
printf 'ID=rhel\nVERSION_ID="9.4"\n' > "$ROOT_RPM/etc/os-release"
# Symlink essential POSIX tools except dpkg-query so rpm branch triggers.
for t in awk sort sed tr grep cat uname od; do
	p=$(command -v "$t" || true)
	[ -n "$p" ] && ln -sf "$p" "$BIN_RPM/$t"
done
cat > "$BIN_RPM/rpm" <<'EOF'
#!/bin/sh
printf 'kernel\t0\t5.14.0-427.el9\tx86_64\n'
printf 'kernel\t0\t5.14.0-428.el9\tx86_64\n'
printf 'openssl\t1\t3.0.7-27.el9\tx86_64\n'
printf 'gpg-pubkey\t(none)\tfd431d51-4ae0493b\t(none)\n'
EOF
chmod +x "$BIN_RPM/rpm"
out=$(PATH="$BIN_RPM" SECMON_ROOT="$ROOT_RPM" run_col "$TMP/st-rpm" "$REPO_ROOT/collectors/linux/30-packages")
assert_contains "$out" "pkg.manager = rpm" "30-packages rpm manager"
assert_contains "$out" "pkg.inventory.count = 3" "30-packages rpm count (multi-version kernel, excludes gpg-pubkey)"
assert_contains "$out" "pkg:rpm/rhel/openssl@3.0.7-27.el9?arch=x86_64&epoch=1&distro=rhel-9.4" "30-packages rpm epoch"
pass "30-packages: rpm multi-version kernels + epoch + gpg-pubkey filtering"

# 4c. apk (Alpine 3.20, hyphenated version + origin)
BIN_APK="$TMP/bin-apk"
ROOT_APK="$TMP/root-apk"
mkdir -p "$BIN_APK" "$ROOT_APK/etc"
printf 'ID=alpine\nVERSION_ID=3.20\n' > "$ROOT_APK/etc/os-release"
for t in awk sort sed tr grep cat uname od; do
	p=$(command -v "$t" || true)
	[ -n "$p" ] && ln -sf "$p" "$BIN_APK/$t"
done
cat > "$BIN_APK/apk" <<'EOF'
#!/bin/sh
printf 'libcrypto3-3.3.1-r3 x86_64 {openssl} (Apache-2.0) [installed]\n'
printf 'ca-certificates-bundle-20240705-r0 x86_64 {ca-certificates} (MPL-2.0) [installed]\n'
EOF
chmod +x "$BIN_APK/apk"
out=$(PATH="$BIN_APK" SECMON_ROOT="$ROOT_APK" run_col "$TMP/st-apk" "$REPO_ROOT/collectors/linux/30-packages")
assert_contains "$out" "pkg.manager = apk" "30-packages apk manager"
assert_contains "$out" "pkg.inventory.count = 2" "30-packages apk count"
assert_contains "$out" "pkg:apk/alpine/libcrypto3@3.3.1-r3?arch=x86_64&distro=alpine-3.20&upstream=openssl" "30-packages apk purl"
pass "30-packages: apk hyphenated names + origin upstream"

# 4d. none
BIN_NONE="$TMP/bin-none"
mkdir -p "$BIN_NONE"
for t in awk sort sed tr grep cat uname od; do
	p=$(command -v "$t" || true)
	[ -n "$p" ] && ln -sf "$p" "$BIN_NONE/$t"
done
out=$(PATH="$BIN_NONE" SECMON_ROOT="$ROOT_APK" run_col "$TMP/st-none" "$REPO_ROOT/collectors/linux/30-packages")
assert_contains "$out" "pkg.manager = none" "30-packages none"
pass "30-packages: pkg.manager=none fallback"

# =====================================================================
# 5. 40-logging: posture + canary emission + local check across runs
# =====================================================================
ROOT_LOG="$TMP/root-log"
ST_LOG="$TMP/state-log"
BIN_LOG="$TMP/bin-log"
MOCK_SYSLOG="$TMP/mock-syslog.log"
mkdir -p "$ROOT_LOG/proc/100" "$ROOT_LOG/proc/200" "$ROOT_LOG/proc/300" "$ST_LOG" "$BIN_LOG"
printf 'rsyslogd\n' > "$ROOT_LOG/proc/100/comm"
printf 'auditd\n' > "$ROOT_LOG/proc/200/comm"
printf 'vector\n' > "$ROOT_LOG/proc/300/comm"
cat > "$BIN_LOG/logger" <<EOF
#!/bin/sh
printf '%s\n' "\$*" >> "$MOCK_SYSLOG"
EOF
chmod +x "$BIN_LOG/logger"

# Run 1: submits canary and writes last-canary.
out1=$(PATH="$BIN_LOG:/usr/bin:/bin" SECMON_ROOT="$ROOT_LOG" SECMON_LOCAL_LOG="$MOCK_SYSLOG" run_col "$ST_LOG" "$REPO_ROOT/collectors/linux/40-logging")
assert_contains "$out1" "log.syslog = rsyslogd" "40-logging syslog"
assert_contains "$out1" "log.auditd = running" "40-logging auditd"
assert_contains "$out1" "log.forwarder = vector" "40-logging forwarder"
assert_contains "$out1" "log.canary.submitted = yes" "40-logging submitted"
assert_not_contains "$out1" "log.canary.local" "40-logging run 1 has no previous canary"

# Run 2: finds previous canary in MOCK_SYSLOG -> log.canary.local = found.
out2=$(PATH="$BIN_LOG:/usr/bin:/bin" SECMON_ROOT="$ROOT_LOG" SECMON_LOCAL_LOG="$MOCK_SYSLOG" run_col "$ST_LOG" "$REPO_ROOT/collectors/linux/40-logging")
assert_contains "$out2" "log.canary.local = found" "40-logging run 2 local found"

# Run 3: clear MOCK_SYSLOG -> log.canary.local = absent.
: > "$MOCK_SYSLOG"
out3=$(PATH="$BIN_LOG:/usr/bin:/bin" SECMON_ROOT="$ROOT_LOG" SECMON_LOCAL_LOG="$MOCK_SYSLOG" run_col "$ST_LOG" "$REPO_ROOT/collectors/linux/40-logging")
assert_contains "$out3" "log.canary.local = absent" "40-logging run 3 local absent"
pass "40-logging: single-pass /proc scan + canary submit + local found/absent"

printf '\nALL T1 LINUX COLLECTOR FIXTURE TESTS PASSED\n'
