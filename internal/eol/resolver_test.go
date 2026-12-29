package eol

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/proto"
	"github.com/joemalcolm/secmon/internal/store"
)

func makeOSSnap(id string, seq uint64, now time.Time, osID, osVer, supportEnd, tier string) *proto.Snapshot {
	osKV := map[string]string{
		"os.type":        "linux",
		"os.id":          osID,
		"os.version":     osVer,
		"kernel.name":    "Linux",
		"kernel.release": "6.1.0",
	}
	if osID == "freebsd" {
		osKV["os.type"] = "freebsd"
		osKV["kernel.name"] = "FreeBSD"
	}
	if osID == "smartos" {
		osKV["os.type"] = "solaris"
		osKV["kernel.name"] = "SunOS"
	}
	if supportEnd != "" {
		osKV["os.support_end"] = supportEnd
	}
	idKV := map[string]string{
		"asset.id":        id,
		"asset.id_source": "dmi-uuid",
		"asset.kind":      "vm",
		"asset.profile":   "system",
		"asset.lifecycle": "long",
		"host.name":       "node-1",
		"host.arch":       "amd64",
	}
	if tier != "" {
		idKV["asset.support_tier"] = tier
	}
	return &proto.Snapshot{
		Proto:       2,
		AssetID:     id,
		Seq:         seq,
		CollectedAt: now.Unix(),
		Collectors: map[string]proto.CollectorResult{
			"00-identity": {Status: "ok", KV: idKV},
			"10-boot":     {Status: "ok", KV: map[string]string{"boot.id": "b1", "boot.time": "1700000000"}},
			"20-os":       {Status: "ok", KV: osKV},
			"30-packages": {Status: "ok", KV: map[string]string{"pkg.manager": "none"}},
			"40-logging":  {Status: "ok", KV: map[string]string{"log.syslog": "rsyslogd", "log.forwarder": "vector", "log.canary.nonce": "0123456789abcdef0123456789abcdef", "log.canary.submitted": "yes"}},
			"agent":       {Status: "ok", KV: map[string]string{"agent.version": "0.2.0", "agent.interval": "300"}},
		},
		Lists: nil,
	}
}

func TestResolver_GoldenDistroMatrixTiersFallbackAndClockTransitions(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "secmon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	srv := serveFixtures(t, nil)
	defer srv.Close()

	t0 := time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC)
	clk := clock.NewFake(t0)
	syncer := NewSyncer(st, clk)
	syncer.BaseURL = srv.URL
	syncer.Products = map[string]string{
		"ubuntu":  "ubuntu",
		"debian":  "debian",
		"rhel":    "rhel",
		"alpine":  "alpine",
		"freebsd": "freebsd",
	}
	if _, err := syncer.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	pol := policy.DefaultPolicy()

	check := func(assetID, osID, osVer, adminTier, hint, wantDate, wantStatus string) {
		t.Helper()
		s := makeOSSnap(assetID, 1, t0, osID, osVer, hint, "")
		if _, err := st.IngestSnapshot(s, assetID, "10.0.0.1", pol, t0); err != nil {
			t.Fatalf("%s ingest: %v", assetID, err)
		}
		if adminTier != "" && adminTier != "standard" {
			if err := st.ReclassifySubject(assetID, store.ClassificationAttrs{SupportTier: adminTier}, t0.Unix()); err != nil {
				t.Fatalf("%s reclassify: %v", assetID, err)
			}
			if err := st.Sweep(pol, t0); err != nil {
				t.Fatalf("%s sweep: %v", assetID, err)
			}
		}
		var gotDate, gotStatus string
		_ = st.DB().QueryRow(`SELECT value FROM state WHERE subject=? AND key='srv.os.eol_date' AND valid_to IS NULL`, assetID).Scan(&gotDate)
		_ = st.DB().QueryRow(`SELECT value FROM state WHERE subject=? AND key='srv.os.support_status' AND valid_to IS NULL`, assetID).Scan(&gotStatus)
		if gotDate != wantDate || gotStatus != wantStatus {
			t.Errorf("%s (%s %s tier=%s): got (%q, %q), want (%q, %q)",
				assetID, osID, osVer, adminTier, gotDate, gotStatus, wantDate, wantStatus)
		}
	}

	// Golden distro matrix evaluated at 2026-01-15 (default warnDays=90):
	check("linux:dmi:u24-std", "ubuntu", "24.04.1", "standard", "2020-01-01", "2029-05-31", "supported") // feed overrides stale hint
	check("linux:dmi:u24-esm", "ubuntu", "24.04", "esm", "", "2034-04-25", "supported")
	check("linux:dmi:u22-std", "ubuntu", "22.04", "standard", "", "2027-04-01", "supported")
	check("linux:dmi:u22-esm", "ubuntu", "22.04", "esm", "", "2032-04-01", "supported")
	check("linux:dmi:d12-std", "debian", "12.7", "standard", "", "2026-06-10", "supported")
	check("linux:dmi:d12-lts", "debian", "12", "lts", "", "2028-06-30", "supported")
	check("linux:dmi:d12-elts", "debian", "12", "elts", "", "2033-06-30", "supported")
	check("linux:dmi:d11-std", "debian", "11", "standard", "", "2024-08-14", "eol")
	check("linux:dmi:d11-lts", "debian", "11", "lts", "", "2026-08-31", "supported")
	check("linux:dmi:rhel9-std", "rhel", "9.4", "standard", "", "2032-05-31", "supported")
	check("linux:dmi:rhel9-eus", "rhel", "9.4", "eus", "", "2035-05-31", "supported")
	check("linux:dmi:rhel8-std", "rhel", "8.9", "standard", "", "2029-05-31", "supported")
	check("linux:dmi:alp320", "alpine", "3.20.3", "standard", "", "2026-04-01", "eol_soon") // 76 days left <= 90
	check("linux:dmi:alp319", "alpine", "3.19", "standard", "", "2025-11-01", "eol")
	check("freebsd:dmi:f143", "freebsd", "14.3-RELEASE-p2", "standard", "", "2026-06-30", "supported")
	// Rolling releases & SmartOS -> unknown.
	check("linux:dmi:arch", "arch", "rolling", "standard", "", "unknown", "unknown")
	check("linux:dmi:sid", "debian", "sid", "standard", "", "unknown", "unknown")
	check("smartos:zone:z1", "smartos", "20261201T000000Z", "standard", "", "unknown", "unknown")
	// Fallback to /etc/os-release SUPPORT_END when distro not in feed.
	check("linux:dmi:custom", "customos", "1.0", "standard", "2026-03-01", "2026-03-01", "eol_soon")

	// Anti-evasion: compromised reporter claiming asset.support_tier=esm MUST be blocked!
	evade := makeOSSnap("linux:dmi:u22-std", 2, t0, "ubuntu", "22.04", "", "esm")
	if _, err := st.IngestSnapshot(evade, "linux:dmi:u22-std", "10.0.0.1", pol, t0); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.CountEventsByType("linux:dmi:u22-std", "classification_drift"); n != 1 {
		t.Fatalf("expected 1 classification_drift when reporter claims support_tier=esm, got %d", n)
	}
	var lockedDate string
	_ = st.DB().QueryRow(`SELECT value FROM state WHERE subject='linux:dmi:u22-std' AND key='srv.os.eol_date' AND valid_to IS NULL`).Scan(&lockedDate)
	if lockedDate != "2027-04-01" {
		t.Fatalf("reporter spoofed eol_date to %q, want standard 2027-04-01", lockedDate)
	}

	// Time-driven condition transitions on u22-std (EOL 2027-04-01, warnDays=90):
	// 1. eol_date - 91d (2026-12-31) -> still supported, 0 os_eol_soon events.
	tMinus91 := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	if err := st.Sweep(pol, tMinus91); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.CountEventsByType("linux:dmi:u22-std", "os_eol_soon"); n != 0 {
		t.Fatalf("at eol-91d expected 0 os_eol_soon, got %d", n)
	}

	// 2. eol_date - 90d (2027-01-01) -> eol_soon (os_eol_soon, warn, firing os_eol).
	tMinus90 := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	if err := st.Sweep(pol, tMinus90); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.CountEventsByType("linux:dmi:u22-std", "os_eol_soon"); n != 1 {
		t.Fatalf("at eol-90d expected 1 os_eol_soon, got %d", n)
	}

	// 3. eol_date + 1d (2027-04-02) -> eol (os_eol, crit, firing os_eol).
	tPlus1 := time.Date(2027, 4, 2, 0, 0, 0, 0, time.UTC)
	if err := st.Sweep(pol, tPlus1); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.CountEventsByType("linux:dmi:u22-std", "os_eol"); n != 1 {
		t.Fatalf("at eol+1d expected 1 os_eol, got %d", n)
	}

	// 4. OS upgrade snapshot to Ubuntu 24.04 (2029-05-31) -> supported (os_supported, info, resolved os_eol).
	tUpg := tPlus1.Add(time.Hour)
	upgSnap := makeOSSnap("linux:dmi:u22-std", 3, tUpg, "ubuntu", "24.04", "", "")
	if _, err := st.IngestSnapshot(upgSnap, "linux:dmi:u22-std", "10.0.0.1", pol, tUpg); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.CountEventsByType("linux:dmi:u22-std", "os_supported"); n != 1 {
		t.Fatalf("after OS upgrade expected 1 os_supported event, got %d", n)
	}
	var condState string
	_ = st.DB().QueryRow(`SELECT state FROM conditions WHERE subject='linux:dmi:u22-std' AND cond_id='linux:dmi:u22-std/os_eol'`).Scan(&condState)
	if condState != "resolved" {
		t.Fatalf("os_eol condition state = %q, want resolved", condState)
	}
}
