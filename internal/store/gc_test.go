package store

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/joemalcolm/secmon/internal/jcs"
	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/proto"
)

func enrolTestSubject(t *testing.T, st *Store, id, spki, lifecycle string, now int64) {
	t.Helper()
	tokHash := "tok-" + id
	if err := st.CreateEnrolToken(EnrolTokenRecord{
		TokenHash:    tokHash,
		ScopePattern: id,
		Attrs:        ClassificationAttrs{Kind: "vm", Profile: "system", Lifecycle: lifecycle, Group: "web/prod", SupportTier: "standard"},
		MaxUses:      1,
		ExpiresAt:    now + 3600,
		CreatedAt:    now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.EnrolReporter(tokHash, id, spki, "10.0.0.1", now); err != nil {
		t.Fatal(err)
	}
}

func makePkgSnap(id string, seq uint64, now time.Time, pkgs []string) (*proto.Snapshot, string) {
	h, _ := jcs.HashStringSlice(pkgs)
	return &proto.Snapshot{
		Proto:       proto.Version,
		AssetID:     id,
		Seq:         seq,
		CollectedAt: now.Unix(),
		Collectors: map[string]proto.CollectorResult{
			"00-identity": {Status: "ok", KV: map[string]string{
				"asset.id":       id,
				"host.name":      "host-" + id,
				"agent.interval": "300",
			}},
			"20-os": {Status: "ok", KV: map[string]string{
				"os.id":          "debian",
				"os.version":     "12",
				"kernel.release": "6.1.0",
			}},
			"30-packages": {Status: "ok", KV: map[string]string{
				"pkg.manager":          "dpkg",
				"pkg.inventory.sha384": h,
				"pkg.inventory.count":  fmt.Sprintf("%d", len(pkgs)),
			}},
		},
		Lists: map[string][]string{h: pkgs},
	}, h
}

func listExists(t *testing.T, st *Store, sha string) bool {
	t.Helper()
	var cnt int
	if err := st.DB().QueryRow(`SELECT COUNT(*) FROM lists WHERE sha384 = ?`, sha).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	return cnt > 0
}

func TestGC_ListRingSharedListsAndEventsPreserved(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "gc.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	pol := policy.DefaultPolicy()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	enrolTestSubject(t, st, "linux:dmi:subA", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "long", now.Unix())
	enrolTestSubject(t, st, "linux:dmi:subB", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "long", now.Unix())

	// Subject A uploads 15 distinct package lists (1..15).
	hashes := make([]string, 15)
	var list1 []string
	for i := 0; i < 15; i++ {
		pkgs := []string{fmt.Sprintf("pkg:deb/debian/app@1.0.%d?arch=amd64&distro=debian-12", i+1)}
		if i == 0 {
			list1 = pkgs
		}
		ts := now.Add(time.Duration(i) * time.Minute)
		snap, h := makePkgSnap("linux:dmi:subA", uint64(i+1), ts, pkgs)
		hashes[i] = h
		if _, err := st.IngestSnapshot(snap, "linux:dmi:subA", "10.0.0.1", pol, ts); err != nil {
			t.Fatalf("ingest A #%d: %v", i+1, err)
		}
	}

	// Subject B references list #1 (which is the oldest list for Subject A and WILL be evicted from A's ring!).
	snapB, hB := makePkgSnap("linux:dmi:subB", 1, now.Add(20*time.Minute), list1)
	if hB != hashes[0] {
		t.Fatalf("expected shared hash %s, got %s", hashes[0], hB)
	}
	if _, err := st.IngestSnapshot(snapB, "linux:dmi:subB", "10.0.0.2", pol, now.Add(20*time.Minute)); err != nil {
		t.Fatalf("ingest B: %v", err)
	}

	// Run GC with default ring (current + last 10 historical = 11 retained for A).
	stats, err := st.GC(DefaultGCConfig(), now.Add(25*time.Minute))
	if err != nil {
		t.Fatalf("GC: %v", err)
	}
	// A uploaded 15 lists -> 4 oldest evicted from A's ring (hashes[0..3]).
	if stats.RingEvicted != 4 {
		t.Fatalf("RingEvicted = %d, want 4", stats.RingEvicted)
	}
	// hashes[0] is STILL referenced by Subject B, so only hashes[1..3] (3 lists) should be deleted!
	if stats.ListsDeleted != 3 {
		t.Fatalf("ListsDeleted = %d, want 3 (shared list[0] must survive)", stats.ListsDeleted)
	}
	if !listExists(t, st, hashes[0]) {
		t.Fatalf("shared list hashes[0] was deleted even though Subject B still references it!")
	}
	for i := 1; i <= 3; i++ {
		if listExists(t, st, hashes[i]) {
			t.Errorf("evicted unreferenced list hashes[%d] still exists", i)
		}
	}
	for i := 4; i < 15; i++ {
		if !listExists(t, st, hashes[i]) {
			t.Errorf("retained list hashes[%d] was unexpectedly deleted", i)
		}
	}

	// All 14 historical packages_changed events for Subject A must remain intact!
	var pkgEvents int
	if err := st.DB().QueryRow(`SELECT COUNT(*) FROM events WHERE subject = 'linux:dmi:subA' AND type = 'packages_changed'`).Scan(&pkgEvents); err != nil {
		t.Fatal(err)
	}
	if pkgEvents != 14 {
		t.Fatalf("packages_changed events = %d, want 14 (events must outlive GC'd list bodies)", pkgEvents)
	}

	// Test byte-cap eviction: construct a tiny byte budget that fits current + 2 historical lists.
	var oneSize int64
	if err := st.DB().QueryRow(`SELECT byte_size FROM lists WHERE sha384 = ?`, hashes[14]).Scan(&oneSize); err != nil {
		t.Fatal(err)
	}
	cfgTight := DefaultGCConfig()
	cfgTight.MaxRingBytesPerSubject = oneSize * 3 // current + 2 historical
	statsTight, err := st.GC(cfgTight, now.Add(26*time.Minute))
	if err != nil {
		t.Fatalf("tight GC: %v", err)
	}
	if statsTight.RingEvicted != 8 || statsTight.ListsDeleted != 8 {
		t.Fatalf("tight byte-cap GC stats = %+v, want 8 evicted & 8 deleted", statsTight)
	}
	if !listExists(t, st, hashes[14]) || !listExists(t, st, hashes[13]) || !listExists(t, st, hashes[12]) {
		t.Fatalf("expected current + newest 2 historical lists to survive tight byte cap")
	}
	if listExists(t, st, hashes[11]) {
		t.Fatalf("expected hashes[11] to be evicted under tight byte cap")
	}
}

func TestGC_400DayRetentionArchiveAndPinDeletion(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "gc-ret.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	pol := policy.DefaultPolicy()
	day0 := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

	enrolTestSubject(t, st, "linux:dmi:ephem01", "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", "ephemeral", day0.Unix())
	enrolTestSubject(t, st, "linux:dmi:alive01", "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", "long", day0.Unix())

	pkgs := []string{"pkg:deb/debian/openssl@3.0.11?arch=amd64&distro=debian-12"}
	snapE, _ := makePkgSnap("linux:dmi:ephem01", 1, day0, pkgs)
	snapA1, _ := makePkgSnap("linux:dmi:alive01", 1, day0, pkgs)
	snapA1.Collectors["40-logging"] = proto.CollectorResult{Status: "ok", KV: map[string]string{
		"log.canary.nonce":     strings.Repeat("a", 32),
		"log.canary.submitted": "yes",
	}}
	if _, err := st.IngestSnapshot(snapE, "linux:dmi:ephem01", "10.0.0.1", pol, day0); err != nil {
		t.Fatal(err)
	}
	if _, err := st.IngestSnapshot(snapA1, "linux:dmi:alive01", "10.0.0.2", pol, day0); err != nil {
		t.Fatal(err)
	}

	// Day 0 + 1h: ephem01 goes silent -> `gone` (ephemeral lifecycle).
	if err := st.Sweep(pol, day0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	// Day 405: alive01 reports fresh state (changing kernel.release so there's an old closed state row from day0),
	// while ephem01 has been `gone` for >400 days.
	day405 := day0.Add(405 * 24 * time.Hour)
	snapA2, _ := makePkgSnap("linux:dmi:alive01", 2, day405, pkgs)
	snapA2.Collectors["20-os"].KV["kernel.release"] = "6.12.0"
	if _, err := st.IngestSnapshot(snapA2, "linux:dmi:alive01", "10.0.0.2", pol, day405); err != nil {
		t.Fatal(err)
	}
	// Mark an old closed state row on alive01 from day0+10m so state pruning is verified too.
	if _, err := st.DB().Exec(`INSERT INTO state(subject, key, value, valid_from, valid_to, reporter, collector)
		VALUES('linux:dmi:alive01', 'host.name', 'old-name', ?, ?, 'linux:dmi:alive01', '00-identity')`,
		day0.Unix(), day0.Add(10*time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}

	stats, err := st.GC(DefaultGCConfig(), day405)
	if err != nil {
		t.Fatalf("GC day405: %v", err)
	}
	if stats.SubjectsArchived != 1 || stats.PinsDeleted != 1 {
		t.Fatalf("expected 1 archived subject & 1 deleted pin, got %+v", stats)
	}
	if stats.StateRowsPruned == 0 || stats.EventsPruned == 0 || stats.CanariesPruned == 0 {
		t.Fatalf("expected old state/events/canaries pruned, got %+v", stats)
	}

	// Verify ephem01 is archived and its SPKI pin is gone, while alive01 is untouched.
	var ephemArch *int64
	if err := st.DB().QueryRow(`SELECT archived_at FROM subjects WHERE id = 'linux:dmi:ephem01'`).Scan(&ephemArch); err != nil || ephemArch == nil {
		t.Fatalf("expected ephem01 archived_at != NULL, got %v err=%v", ephemArch, err)
	}
	if _, err := st.AuthenticateSPKI("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", day405.Unix()); err == nil {
		t.Fatalf("expected archived ephem01 SPKI pin to be deleted")
	}
	if rep, err := st.AuthenticateSPKI("dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", day405.Unix()); err != nil || rep != "linux:dmi:alive01" {
		t.Fatalf("expected active alive01 SPKI pin to remain valid: rep=%q err=%v", rep, err)
	}
}
