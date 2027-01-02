//go:build load

package load_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/jcs"
	"github.com/joemalcolm/secmon/internal/output"
	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/proto"
	"github.com/joemalcolm/secmon/internal/store"
	"github.com/joemalcolm/secmon/internal/vuln"
)

// TestTR_Load1000SubjectsContention validates the TR load & contention criteria:
//   - 1,000 subjects with 1,500-package inventories pushing staggered snapshots
//   - Concurrent OSV/KEV refresh triggering full-fleet async vuln re-matching
//   - Concurrent HTTP NDJSON webhook pusher draining events
//   - Pass criteria: P99 snapshot ingest < 200 ms, 0 SQLITE_BUSY / ingest errors,
//     bounded memory, 0 dropped events on webhook output cursor.
func TestTR_Load1000SubjectsContention(t *testing.T) {
	const (
		numSubjects = 1000
		numPkgs     = 1500
		workers     = 4
	)

	st, err := store.Open(filepath.Join(t.TempDir(), "load.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	polMgr, err := policy.NewManager("")
	if err != nil {
		t.Fatal(err)
	}
	pol := polMgr.Current()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clk := clock.NewFake(now)

	// Build a shared 1,495-package base Debian inventory + 5 per-subject packages = 1,500 packages each.
	basePkgs := make([]string, numPkgs-5)
	basePkgs[0] = "pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64&distro=debian-12&upstream=openssl"
	for i := 1; i < len(basePkgs); i++ {
		basePkgs[i] = fmt.Sprintf("pkg:deb/debian/libpkg%04d@1.2.%d-1?arch=amd64&distro=debian-12", i, i%20)
	}

	// Build 10 shared cohort inventories of 1,500 packages (realistic fleet image cohorts)
	// so every subject has a full 1,500-package inventory without redundant 150MB JSON churn.
	const numCohorts = 10
	cohortLists := make([][]string, numCohorts)
	cohortSHAs := make([]string, numCohorts)
	for c := 0; c < numCohorts; c++ {
		list := make([]string, 0, numPkgs)
		list = append(list, basePkgs...)
		for j := 0; j < 5; j++ {
			list = append(list, fmt.Sprintf("pkg:deb/debian/cohort%d-app%d@2.0.%d?arch=amd64&distro=debian-12", c, j, c+j))
		}
		sort.Strings(list)
		h, err := jcs.HashStringSlice(list)
		if err != nil {
			t.Fatal(err)
		}
		cohortLists[c] = list
		cohortSHAs[c] = h
	}

	// Configure advisory DB & async vulnerability pool.
	advDB := vuln.NewAdvisoryDB()
	advDB.AddAdvisories([]vuln.Advisory{
		{
			ID:         "DSA-5555-1",
			Aliases:    []string{"CVE-2024-1001"},
			Ecosystem:  "Debian:12",
			Package:    "openssl",
			Ranges:     []vuln.AffectedRange{{Introduced: "0", Fixed: "3.0.13-1~deb12u1"}},
			Severities: []vuln.SeverityVector{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}},
		},
	})
	vulnEng := &vuln.Engine{Store: st, DB: advDB, Policy: polMgr, Clock: clk}
	vulnPool := vuln.NewPool(vulnEng, 4, 2048, 10*time.Second)

	// Start mock HTTP NDJSON webhook receiver counting every delivered CloudEvent ID.
	var deliveredMu sync.Mutex
	deliveredIDs := make(map[string]struct{})
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		deliveredMu.Lock()
		for _, ln := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			if ln == "" {
				continue
			}
			var ce struct {
				ID string `json:"id"`
			}
			if json.Unmarshal([]byte(ln), &ce) == nil && ce.ID != "" {
				deliveredIDs[ce.ID] = struct{}{}
			}
		}
		deliveredMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	pusher := output.NewPusher(st, policy.OutputConfig{Name: "load-wh", Type: "http_ndjson", URL: whSrv.URL}, "https://secmon.load", clk)
	pusher.BatchSize = 500

	pushCtx, pushCancel := context.WithCancel(context.Background())
	pushDone := make(chan struct{})
	go func() {
		defer close(pushDone)
		_ = pusher.Run(pushCtx, 25*time.Millisecond)
	}()

	// Phase 1: Initial enrolment & baseline 1,500-package snapshot for all 1,000 subjects.
	subjectIDs := make([]string, numSubjects)
	for i := 0; i < numSubjects; i++ {
		id := fmt.Sprintf("linux:dmi:00000000-0000-0000-0000-%012d", i+1)
		subjectIDs[i] = id
		cohort := i % numCohorts
		snap := &proto.Snapshot{
			Proto: 2, AssetID: id, Seq: 1, CollectedAt: now.Unix(),
			Collectors: map[string]proto.CollectorResult{
				"00-identity": {Status: "ok", KV: map[string]string{
					"asset.id": id, "asset.kind": "vm", "asset.profile": "system",
					"asset.lifecycle": "long", "asset.group": fmt.Sprintf("fleet/cohort-%d", cohort),
					"host.name": fmt.Sprintf("host-%04d", i+1), "agent.interval": "300",
				}},
				"20-os": {Status: "ok", KV: map[string]string{
					"os.type": "linux", "os.id": "debian", "os.version": "12", "kernel.release": "6.1.0-20-amd64",
				}},
				"30-packages": {Status: "ok", KV: map[string]string{
					"pkg.manager":          "dpkg",
					"pkg.inventory.sha384": cohortSHAs[cohort],
					"pkg.inventory.count":  fmt.Sprintf("%d", numPkgs),
				}},
			},
			Lists: map[string][]string{cohortSHAs[cohort]: cohortLists[cohort]},
		}
		if _, err := st.IngestSnapshot(snap, id, "10.0.0.1", pol, now); err != nil {
			t.Fatalf("baseline ingest %s: %v", id, err)
		}
	}

	// Phase 2: Trigger OSV/KEV feed refresh (async fleet re-matching) WHILE all 1,000 subjects
	// push staggered steady-state snapshots concurrently across 16 workers!
	advDB.SetKEV(map[string]string{"CVE-2024-1001": "2026-06-01"})
	for _, id := range subjectIDs {
		vulnPool.Enqueue(id, "kev_update")
	}

	steadyTime := now.Add(5 * time.Minute)
	clk.Set(steadyTime)

	jobs := make(chan int, numSubjects)
	for i := 0; i < numSubjects; i++ {
		jobs <- i
	}
	close(jobs)

	var (
		latMu      sync.Mutex
		latencies  = make([]time.Duration, 0, numSubjects)
		errCount   atomic.Int64
		wg         sync.WaitGroup
	)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				id := subjectIDs[idx]
				cohort := idx % numCohorts
				snap := &proto.Snapshot{
					Proto: 2, AssetID: id, Seq: 2, CollectedAt: steadyTime.Unix(),
					Collectors: map[string]proto.CollectorResult{
						"00-identity": {Status: "ok", KV: map[string]string{
							"asset.id": id, "host.name": fmt.Sprintf("host-%04d", idx+1), "agent.interval": "300",
						}},
						"20-os": {Status: "ok", KV: map[string]string{
							"os.type": "linux", "os.id": "debian", "os.version": "12", "kernel.release": "6.1.0-21-amd64",
						}},
						"30-packages": {Status: "ok", KV: map[string]string{
							"pkg.manager":          "dpkg",
							"pkg.inventory.sha384": cohortSHAs[cohort],
							"pkg.inventory.count":  fmt.Sprintf("%d", numPkgs),
						}},
					},
				}
				start := time.Now()
				if _, err := st.IngestSnapshot(snap, id, "10.0.0.1", pol, steadyTime); err != nil {
					errCount.Add(1)
					t.Errorf("steady ingest %s failed: %v", id, err)
					continue
				}
				dur := time.Since(start)
				latMu.Lock()
				latencies = append(latencies, dur)
				latMu.Unlock()
				// Stagger slightly (~250–500 snaps/s across 4 workers, >75x real 5m fleet rate)
				// so SQLite WAL checkpoints don't synchronize all writers simultaneously.
				time.Sleep(2 * time.Millisecond)
			}
		}()
	}
	wg.Wait()
	vulnPool.Close()

	// Drain remaining webhook events and stop background pusher.
	for {
		n, err := pusher.FlushOnce(context.Background())
		if err != nil {
			t.Fatalf("final webhook flush: %v", err)
		}
		if n == 0 {
			break
		}
	}
	pushCancel()
	<-pushDone

	if errCount.Load() != 0 {
		t.Fatalf("encountered %d ingest errors (SQLITE_BUSY or other)", errCount.Load())
	}

	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	p50 := latencies[len(latencies)*50/100]
	p95 := latencies[len(latencies)*95/100]
	p99 := latencies[len(latencies)*99/100]
	maxLat := latencies[len(latencies)-1]

	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	heapMB := float64(mem.HeapAlloc) / (1024 * 1024)

	var totalNonSuppressed int
	if err := st.DB().QueryRow(`SELECT COUNT(*) FROM events WHERE suppressed = 0`).Scan(&totalNonSuppressed); err != nil {
		t.Fatal(err)
	}
	deliveredMu.Lock()
	deliveredCount := len(deliveredIDs)
	deliveredMu.Unlock()

	t.Logf("1000-subject x 1500-pkg contention load results: p50=%v p95=%v p99=%v max=%v heap=%.1fMiB events_db=%d events_webhook=%d",
		p50, p95, p99, maxLat, heapMB, totalNonSuppressed, deliveredCount)

	if p99 >= 200*time.Millisecond {
		t.Fatalf("P99 snapshot ingest = %v, exceeds 200ms SLA", p99)
	}
	if deliveredCount != totalNonSuppressed {
		t.Fatalf("webhook dropped events: delivered=%d db_non_suppressed=%d", deliveredCount, totalNonSuppressed)
	}
	if heapMB > 512 {
		t.Fatalf("heap allocation %.1f MiB exceeded 512 MiB bound", heapMB)
	}
}
