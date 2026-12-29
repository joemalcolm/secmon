package store

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/joemalcolm/secmon/internal/jcs"
	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/proto"
)

func TestSweep_LivenessTLSAndSyncFreshness(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "secmon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	pol, err := policy.Parse([]byte(`
[[thresholds]]
match          = { profile = "service" }
tls_warn_days  = 21
sync_max_age   = "6h"
expected_syncs = ["nvd", "cisa-kev"]

[[grants]]
reporter = "linux:dmi:host1"
subjects = ["svc:vulntools.net"]
role     = "primary"
`))
	if err != nil {
		t.Fatal(err)
	}

	t0 := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
	purls := []string{"pkg:deb/debian/bash@5.2"}
	h, _ := jcs.HashStringSlice(purls)

	// 1. Long-lived host with inflated agent.interval=99999 (clamped to default 5m -> silent after 15m).
	longSnap := makeValidSystemSnap("linux:dmi:host1", 1, t0, h, purls)
	longSnap.Collectors["agent"].KV["agent.interval"] = "99999"
	if _, err := st.IngestSnapshot(longSnap, "linux:dmi:host1", "10.0.0.1", pol, t0); err != nil {
		t.Fatal(err)
	}

	// 2. Ephemeral container -> becomes "gone" after 15m.
	ephSnap := makeValidSystemSnap("container:docker:abc", 1, t0, h, purls)
	ephSnap.Collectors["00-identity"].KV["asset.kind"] = "container"
	ephSnap.Collectors["00-identity"].KV["asset.lifecycle"] = "ephemeral"
	if _, err := st.IngestSnapshot(ephSnap, "container:docker:abc", "10.0.0.2", pol, t0); err != nil {
		t.Fatal(err)
	}

	// 3. Service with TLS cert expiring in 25 days and one fresh sync (nvd) + one missing expected sync (cisa-kev).
	certExp := t0.Add(25 * 24 * time.Hour)
	svcSnap := &proto.Snapshot{
		Proto:       proto.Version,
		AssetID:     "svc:vulntools.net",
		Seq:         1,
		CollectedAt: t0.Unix(),
		Collectors: map[string]proto.CollectorResult{
			"svc": {Status: "ok", KV: map[string]string{
				"asset.id":              "svc:vulntools.net",
				"asset.id_source":       "operator",
				"asset.kind":            "service",
				"asset.profile":         "service",
				"asset.lifecycle":       "long",
				"tls.cert.not_after":    fmt.Sprintf("%d", certExp.Unix()),
				"sync.nvd.status":       "ok",
				"sync.nvd.last_success": fmt.Sprintf("%d", t0.Unix()),
			}},
			"agent": {Status: "ok", KV: map[string]string{
				"agent.version":       "0.2.0",
				"agent.interval":      "300",
				"agent.collector.svc": "ok",
			}},
		},
	}
	if _, err := st.IngestSnapshot(svcSnap, "linux:dmi:host1", "10.0.0.1", pol, t0); err != nil {
		t.Fatal(err)
	}

	// Sweep at t0 + 16m: long host -> asset_silent (despite inflated interval!), ephemeral -> asset_gone,
	// missing expected sync cisa-kev -> sync_stale!
	t1 := t0.Add(16 * time.Minute)
	if err := st.Sweep(pol, t1); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.CountEventsByType("linux:dmi:host1", "asset_silent"); n != 1 {
		t.Fatalf("expected 1 asset_silent (clamped interval), got %d", n)
	}
	if n, _ := st.CountEventsByType("container:docker:abc", "asset_gone"); n != 1 {
		t.Fatalf("expected 1 asset_gone, got %d", n)
	}

	// Bring host1 back -> asset_returned.
	longSnap2 := makeValidSystemSnap("linux:dmi:host1", 2, t1, h, nil)
	if _, err := st.IngestSnapshot(longSnap2, "linux:dmi:host1", "10.0.0.1", pol, t1); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.CountEventsByType("linux:dmi:host1", "asset_returned"); n != 1 {
		t.Fatalf("expected 1 asset_returned, got %d", n)
	}

	// Keep service alive at t0 + 7h: nvd sync (max_age 6h) goes stale, cisa-kev missing goes stale.
	t7h := t0.Add(7 * time.Hour)
	svcSnap.Seq = 2
	svcSnap.CollectedAt = t7h.Unix()
	if _, err := st.IngestSnapshot(svcSnap, "linux:dmi:host1", "10.0.0.1", pol, t7h); err != nil {
		t.Fatal(err)
	}
	if err := st.Sweep(pol, t7h); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.CountEventsByType("svc:vulntools.net", "sync_stale"); n != 2 {
		t.Fatalf("expected 2 sync_stale events (nvd + missing cisa-kev), got %d", n)
	}

	// Advance to 10 days before cert expiry -> tls_cert_expiring; past expiry -> tls_cert_expired.
	tSoon := certExp.Add(-10 * 24 * time.Hour)
	if err := st.Sweep(pol, tSoon); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.CountEventsByType("svc:vulntools.net", "tls_cert_expiring"); n != 1 {
		t.Fatalf("expected 1 tls_cert_expiring, got %d", n)
	}

	tExpired := certExp.Add(time.Minute)
	if err := st.Sweep(pol, tExpired); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.CountEventsByType("svc:vulntools.net", "tls_cert_expired"); n != 1 {
		t.Fatalf("expected 1 tls_cert_expired, got %d", n)
	}

	// Renew TLS cert & refresh nvd sync -> tls expiry resolved and sync_fresh fired!
	tRenew := tExpired.Add(time.Minute)
	svcSnap.Seq = 3
	svcSnap.CollectedAt = tRenew.Unix()
	svcSnap.Collectors["svc"].KV["tls.cert.not_after"] = fmt.Sprintf("%d", tRenew.Add(90*24*time.Hour).Unix())
	svcSnap.Collectors["svc"].KV["sync.nvd.last_success"] = fmt.Sprintf("%d", tRenew.Unix())
	if _, err := st.IngestSnapshot(svcSnap, "linux:dmi:host1", "10.0.0.1", pol, tRenew); err != nil {
		t.Fatal(err)
	}
	if err := st.Sweep(pol, tRenew); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.CountEventsByType("svc:vulntools.net", "sync_fresh"); n != 1 {
		t.Fatalf("expected 1 sync_fresh recovery event, got %d", n)
	}

	// Observer-only service liveness derivation (§9.1).
	obsPol, err := policy.Parse([]byte(`
[[grants]]
reporter = "linux:dmi:probe1"
subjects = ["svc:static.example"]
role     = "observer"
alias    = "eu1"
`))
	if err != nil {
		t.Fatal(err)
	}
	obsSnap := &proto.Snapshot{
		Proto:       2,
		AssetID:     "svc:static.example",
		Seq:         1,
		CollectedAt: t0.Unix(),
		Collectors: map[string]proto.CollectorResult{
			"probe": {Status: "ok", KV: map[string]string{
				"asset.id":        "svc:static.example",
				"asset.kind":      "service",
				"asset.profile":   "service",
				"asset.lifecycle": "long",
			}},
		},
	}
	if _, err := st.IngestSnapshot(obsSnap, "linux:dmi:probe1", "10.0.0.9", obsPol, t0); err != nil {
		t.Fatal(err)
	}
	if err := st.Sweep(obsPol, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	var live string
	_ = st.DB().QueryRow(`SELECT value FROM state WHERE subject='svc:static.example' AND key='srv.liveness' AND valid_to IS NULL`).Scan(&live)
	if live != "alive" {
		t.Fatalf("observer-only service srv.liveness = %q, want alive", live)
	}
	if err := st.Sweep(obsPol, t0.Add(20*time.Minute)); err != nil {
		t.Fatal(err)
	}
	_ = st.DB().QueryRow(`SELECT value FROM state WHERE subject='svc:static.example' AND key='srv.liveness' AND valid_to IS NULL`).Scan(&live)
	if live != "silent" {
		t.Fatalf("observer-only service after timeout srv.liveness = %q, want silent", live)
	}
}
