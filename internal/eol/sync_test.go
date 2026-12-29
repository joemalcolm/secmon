package eol

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/store"
)

func serveFixtures(t *testing.T, failFlag *atomic.Bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failFlag != nil && failFlag.Load() {
			http.Error(w, "upstream down", http.StatusServiceUnavailable)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/api/")
		data, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	}))
}

func TestSyncer_FixturesOverridesAndStaleSyncAlert(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "secmon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var fail atomic.Bool
	srv := serveFixtures(t, &fail)
	defer srv.Close()

	t0 := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	clk := clock.NewFake(t0)

	// Pre-install an operator override that feed syncs MUST NOT clobber.
	if err := st.UpsertOSLifecycle([]store.OSLifecycleEntry{
		{OSID: "ubuntu", OSVersion: "24.04", Tier: "standard", EOLDate: "2030-01-01", Source: "override"},
	}, t0.Unix()); err != nil {
		t.Fatal(err)
	}

	syncer := NewSyncer(st, clk)
	syncer.BaseURL = srv.URL
	syncer.Products = map[string]string{
		"ubuntu":  "ubuntu",
		"debian":  "debian",
		"rhel":    "rhel",
		"alpine":  "alpine",
		"freebsd": "freebsd",
	}

	n, err := syncer.SyncOnce(context.Background())
	if err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}
	if n < 15 {
		t.Fatalf("expected >= 15 lifecycle entries across 5 distros, got %d", n)
	}

	// Verify override was preserved while other rows came from endoflife.date.
	var date, src string
	if err := st.DB().QueryRow(`SELECT eol_date, source FROM os_lifecycle WHERE os_id='ubuntu' AND os_version='24.04' AND tier='standard'`).Scan(&date, &src); err != nil {
		t.Fatal(err)
	}
	if date != "2030-01-01" || src != "override" {
		t.Fatalf("override clobbered: date=%q src=%q", date, src)
	}

	// Verify server subject sync.endoflife.status = ok.
	var syncStatus string
	_ = st.DB().QueryRow(`SELECT value FROM state WHERE subject='app:secmon-server' AND key='sync.endoflife.status' AND valid_to IS NULL`).Scan(&syncStatus)
	if syncStatus != "ok" {
		t.Fatalf("sync.endoflife.status = %q, want ok", syncStatus)
	}

	// Simulate upstream outage -> status=error, error=http_503, and past sync_max_age (25h) -> sync_stale!
	fail.Store(true)
	clk.Advance(26 * time.Hour)
	if _, err := syncer.SyncOnce(context.Background()); err == nil {
		t.Fatal("expected SyncOnce error on HTTP 503")
	}
	var errClass string
	_ = st.DB().QueryRow(`SELECT value FROM state WHERE subject='app:secmon-server' AND key='sync.endoflife.error' AND valid_to IS NULL`).Scan(&errClass)
	if errClass != "http_503" {
		t.Fatalf("sync.endoflife.error = %q, want http_503", errClass)
	}
	if err := st.Sweep(policy.DefaultPolicy(), clk.Now()); err != nil {
		t.Fatal(err)
	}
	if cnt, _ := st.CountEventsByType("app:secmon-server", "sync_stale"); cnt != 1 {
		t.Fatalf("expected 1 sync_stale event on app:secmon-server when endoflife sync is stale, got %d", cnt)
	}
}
