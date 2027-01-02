package registry

import (
	"strings"
	"testing"
	"time"
)

func TestValidateValue_Types(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	valid := [][2]string{
		{"asset.id", "linux:dmi:4c4c4544-0042-3510-8051-b4c04f4e3732"},
		{"asset.kind", "vm"},
		{"asset.profile", "system"},
		{"asset.lifecycle", "long"},
		{"asset.support_tier", "esm"},
		{"host.arch", "amd64"},
		{"os.type", "freebsd"},
		{"os.support_end", "2028-06-30"},
		{"os.support_end", "2028-02-29"}, // leap year
		{"pkg.manager", "dpkg"},
		{"pkg.reboot_required", "no"},
		{"log.auditd", "running"},
		{"log.canary.submitted", "yes"},
		{"log.canary.local", "found"},
		{"agent.interval", "300"},
		{"agent.collector.00-identity", "ok"},
		{"agent.collector.30-packages", "error"},
		{"sync.cisa-kev.status", "ok"},
		{"sync.cisa-kev.records", "1234"},
		{"sync.nvd.last_success", "1798459499"}, // now + 4m59s
		{"boot.time", "1798459200"},             // exact now
		{"tls.cert.not_after", "1900000000"},    // future allowed for cert expiry
		{"tls.cert.sha384", strings.Repeat("a", 96)},
		{"pkg.inventory.sha384", strings.Repeat("0", 96)},
		{"pkg.inventory.count", "412"},
		{"ext.probe-eu1.tls.cert.not_after", "1900000000"},
		{"http.status", "200"},
		{"http.hsts", "yes"},
		{"x.custom", "anything"},
	}
	for _, tc := range valid {
		if err := ValidateValue(tc[0], tc[1], now, DefaultMaxClockSkew); err != nil {
			t.Errorf("ValidateValue(%q, %q) unexpected error: %v", tc[0], tc[1], err)
		}
	}

	invalid := [][2]string{
		{"asset.id", "BAD:id"},
		{"asset.kind", "fridge"},
		{"asset.support_tier", "forever"},
		{"host.arch", "x86_64"}, // raw uname -m belongs in kernel.machine
		{"os.support_end", "2026-02-29"}, // non-leap year
		{"os.support_end", "2026-13-01"},
		{"os.support_end", "26-12-01"},
		{"os.support_end", "2026/12/01"},
		{"agent.interval", "300abc"},
		{"agent.interval", "1234567890123456789"}, // 19 digits
		{"agent.interval", ""},
		{"agent.collector.00-identity", "unknown"},
		{"boot.time", "1798459501"}, // now + 5m01s
		{"sync.nvd.last_attempt", "1798459501"},
		{"tls.cert.sha384", strings.Repeat("A", 96)}, // uppercase
		{"tls.cert.sha384", strings.Repeat("a", 64)}, // too short (SHA-256)
		{"tls.cert.sha384", "short"},
		{"pkg.inventory", "not-a-scalar"},
		{"pkg.inventory.sha384", "badhash"},
		{"pkg.inventory.count", "two"},
		{"sync.bad.name.status", "ok"}, // Wait: unregistered key passes; test valid sync source bad enum:
		{"sync.nvd.status", "failing"},
	}
	for _, tc := range invalid {
		if tc[0] == "sync.bad.name.status" {
			continue
		}
		if err := ValidateValue(tc[0], tc[1], now, DefaultMaxClockSkew); err == nil {
			t.Errorf("ValidateValue(%q, %q) = nil, want error", tc[0], tc[1])
		}
	}
}

func TestValidatePURL(t *testing.T) {
	valid := []string{
		"pkg:deb/debian/openssl@3.0.15-1~deb12u1?arch=amd64&distro=debian-12&upstream=openssl",
		"pkg:deb/ubuntu/adduser@3.152?arch=all&distro=ubuntu-26.04",
		"pkg:npm/%40babel/core@7.24.0",
		"pkg:golang/github.com/BurntSushi/toml@v1.4.0#internal/sub",
		"pkg:generic/freebsd/curl@8.10.1?arch=amd64",
		"pkg:generic/smartos/openssl@3.3.2nb1",
		"pkg:rpm/redhat/kernel@5.14.0-427.el9?arch=x86_64&epoch=0&distro=rhel-9",
	}
	for _, p := range valid {
		if err := ValidatePURL(p); err != nil {
			t.Errorf("ValidatePURL(%q) unexpected error: %v", p, err)
		}
	}

	invalid := []string{
		"",
		"deb/debian/bash@5.2",
		"PKG:deb/debian/bash@5.2",
		"pkg:/debian/bash@5.2",
		"pkg:1bad/debian/bash@5.2",
		"pkg:deb_bad/debian/bash@5.2",
		"pkg:deb",
		"pkg:deb/",
		"pkg:deb/debian/@1.0",
		"pkg:deb/debian/bash@",
		"pkg:deb/debian//bash@1.0",
		"pkg:deb/debian%ZZ/bash@1.0",
		"pkg:deb/debian/bash@1.0%ZZ",
		"pkg:deb/debian/bash@1.0?",
		"pkg:deb/debian/bash@1.0?arch=amd64&arch=arm64",
		"pkg:deb/debian/bash@1.0?BadKey=1",
		"pkg:deb/debian/bash@1.0?a!b=1",
		"pkg:deb/debian/bash@1.0?arch=x%ZZ",
		"pkg:deb/debian/bash@1.0?arch=",
		"pkg:deb/debian/bash@1.0#../etc/passwd",
		"pkg:deb/debian/bash@1.0#a//b",
		"pkg:deb/debian/bash@1.0#a%ZZ",
		"pkg:deb/debian/bash@1.0#",
		"pkg:deb/debian/bash%ZZ@1.0",
		"pkg:deb/debian/bash 1@1.0",
		string([]byte{'p', 'k', 'g', ':', 0xff}),
		"pkg:deb/debian/" + strings.Repeat("a", MaxPURLBytes),
	}
	for _, p := range invalid {
		if err := ValidatePURL(p); err == nil {
			t.Errorf("ValidatePURL(%q) = nil, want error", p)
		}
	}
}

func TestValidateList(t *testing.T) {
	if err := ValidateList("pkg.inventory", []string{"pkg:deb/debian/bash@5.2"}); err != nil {
		t.Fatalf("valid purl list: %v", err)
	}
	if err := ValidateList("pkg.inventory", []string{"not-a-purl"}); err == nil {
		t.Fatal("expected error for non-purl in pkg.inventory")
	}
	if err := ValidateList("dns.a", []string{"192.0.2.1"}); err != nil {
		t.Fatalf("valid dns.a list: %v", err)
	}
	if err := ValidateList("os.version", []string{"12"}); err == nil {
		t.Fatal("expected error for scalar key passed to ValidateList")
	}
}

func TestHelpersAndRequiredKeys(t *testing.T) {
	if !IsVolatile("log.canary.nonce") || !IsVolatile("sync.nvd.last_success") || !IsVolatile("sync.cisa-kev.last_attempt") {
		t.Fatal("expected volatile keys to be detected")
	}
	if IsVolatile("os.version") {
		t.Fatal("os.version should not be volatile")
	}
	if !IsReservedServerKey("srv.") || !IsReservedServerKey("srv.liveness") {
		t.Fatal("srv.* prefix check failed")
	}
	if !IsObserverKey("ext.eu1.http.status") || !IsExperimentalKey("x.foo") {
		t.Fatal("ext./x. prefix check failed")
	}
	alias, bare, ok := StripObserverPrefix("ext.probe-eu1.tls.cert.not_after")
	if !ok || alias != "probe-eu1" || bare != "tls.cert.not_after" {
		t.Fatalf("StripObserverPrefix = (%q, %q, %v)", alias, bare, ok)
	}

	// Required keys: system with pkg.manager=dpkg requires pkg.inventory.{sha384,count};
	// pkg.manager=none exempts them.
	sysMissing := MissingRequiredKeys(ProfileSystem, map[string]string{"pkg.manager": "dpkg"})
	hasInv := false
	for _, k := range sysMissing {
		if k == "pkg.inventory.sha384" {
			hasInv = true
		}
	}
	if !hasInv {
		t.Fatalf("expected pkg.inventory.sha384 in missing keys: %v", sysMissing)
	}
	noneMissing := MissingRequiredKeys(ProfileSystem, map[string]string{"pkg.manager": "none"})
	for _, k := range noneMissing {
		if strings.HasPrefix(k, "pkg.inventory.") {
			t.Fatalf("pkg.manager=none should not require %s", k)
		}
	}
	svcMissing := MissingRequiredKeys(ProfileService, map[string]string{})
	if len(svcMissing) != 7 {
		t.Fatalf("expected 7 required keys for service, got %d: %v", len(svcMissing), svcMissing)
	}

	// Edge cases for StripObserverPrefix, validSourceSegment, and ValidateValue scalar/date/int checks.
	for _, bad := range []string{"ext.", "ext.alias.", "ext..key", "notext.a.b"} {
		if _, _, ok := StripObserverPrefix(bad); ok {
			t.Errorf("StripObserverPrefix(%q) = ok, want false", bad)
		}
	}
	if _, ok := Lookup("sync..status"); ok {
		t.Error("expected empty sync source to fail Lookup")
	}
	if _, ok := Lookup("sync.bad$src.status"); ok {
		t.Error("expected illegal char sync source to fail Lookup")
	}
	if err := ValidateValue("os.id", "has\x00nul", time.Now(), DefaultMaxClockSkew); err == nil {
		t.Error("expected error for NUL scalar")
	}
	if err := ValidateValue("os.support_end", "2026-ab-01", time.Now(), DefaultMaxClockSkew); err == nil {
		t.Error("expected error for non-digit ISO date")
	}
	if err := ValidateValue("boot.time", "notanint", time.Now(), DefaultMaxClockSkew); err == nil {
		t.Error("expected error for non-int boot.time")
	}
	if err := ValidateList("unregistered.list", []string{"anything"}); err != nil {
		t.Errorf("unregistered list should pass: %v", err)
	}
}

func FuzzValidatePURL(f *testing.F) {
	f.Add("pkg:deb/debian/openssl@3.0.15-1~deb12u1?arch=amd64&distro=debian-12&upstream=openssl")
	f.Add("pkg:npm/%40babel/core@7.24.0")
	f.Add("pkg:golang/github.com/joemalcolm/secmon@v0.2.0#internal/proto")
	f.Add("pkg:deb/debian/bash@5.2?a=1&a=2")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		err := ValidatePURL(s)
		if err != nil {
			return
		}
		if len(s) > MaxPURLBytes || !strings.HasPrefix(s, "pkg:") {
			t.Fatalf("accepted invalid purl %q", s)
		}
	})
}
