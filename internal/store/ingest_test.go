package store

import (
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/joemalcolm/secmon/internal/jcs"
	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/proto"
)

func makeValidSystemSnap(id string, seq uint64, now time.Time, pkgHash string, pkgList []string) *proto.Snapshot {
	snap := &proto.Snapshot{
		Proto:       proto.Version,
		AssetID:     id,
		Seq:         seq,
		CollectedAt: now.Unix(),
		Collectors: map[string]proto.CollectorResult{
			"00-identity": {Status: "ok", KV: map[string]string{
				"asset.id":        id,
				"asset.id_source": "dmi-uuid",
				"asset.kind":      "vm",
				"asset.profile":   "system",
				"asset.lifecycle": "long",
				"asset.group":     "web/prod",
				"host.name":       "web-01",
				"host.arch":       "amd64",
			}},
			"10-boot": {Status: "ok", KV: map[string]string{
				"boot.id":   "boot-1",
				"boot.time": fmt.Sprintf("%d", now.Add(-time.Hour).Unix()),
			}},
			"20-os": {Status: "ok", KV: map[string]string{
				"os.type":        "linux",
				"os.id":          "debian",
				"os.version":     "12",
				"kernel.name":    "Linux",
				"kernel.release": "6.1.0-25-amd64",
			}},
			"30-packages": {Status: "ok", KV: map[string]string{
				"pkg.manager":          "dpkg",
				"pkg.inventory.sha384": pkgHash,
				"pkg.inventory.count":  fmt.Sprintf("%d", len(pkgList)),
			}},
			"40-logging": {Status: "ok", KV: map[string]string{
				"log.syslog":           "rsyslogd",
				"log.forwarder":        "vector",
				"log.canary.nonce":     "0123456789abcdef0123456789abcdef",
				"log.canary.submitted": "yes",
			}},
			"agent": {Status: "ok", KV: map[string]string{
				"agent.version":               "0.2.0",
				"agent.interval":              "300",
				"agent.collector.00-identity": "ok",
				"agent.collector.10-boot":     "ok",
				"agent.collector.20-os":       "ok",
				"agent.collector.30-packages": "ok",
				"agent.collector.40-logging":  "ok",
			}},
		},
	}
	if pkgList != nil {
		snap.Lists = map[string][]string{pkgHash: pkgList}
	}
	return snap
}

func TestIngest_DedupOracleAntiEvasionCollectorsAndDampening(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "secmon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
	pol, err := policy.Parse([]byte(`
[[quotas]]
match               = { group = "web/*" }
max_interval        = "10m"
max_events_per_hour = 10
allow_experimental_x = false

[[grants]]
reporter = "linux:dmi:probe1"
subjects = ["svc:vulntools.net"]
role     = "observer"
alias    = "probe-eu1"
`))
	if err != nil {
		t.Fatal(err)
	}

	purls := []string{"pkg:deb/debian/bash@5.2?arch=amd64&distro=debian-12"}
	pkgHash, err := jcs.HashStringSlice(purls)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Reporter A uploads list H -> accepted; subsequent push omitting H -> accepted!
	snapA := makeValidSystemSnap("linux:dmi:hostA", 1, now, pkgHash, purls)
	if _, err := st.IngestSnapshot(snapA, "linux:dmi:hostA", "10.0.0.1", pol, now); err != nil {
		t.Fatalf("IngestSnapshot A1: %v", err)
	}
	snapA2 := makeValidSystemSnap("linux:dmi:hostA", 2, now, pkgHash, nil)
	if _, err := st.IngestSnapshot(snapA2, "linux:dmi:hostA", "10.0.0.1", pol, now); err != nil {
		t.Fatalf("IngestSnapshot A2 (dedup): %v", err)
	}

	// 2. Per-reporter dedup: Reporter B references H without uploading -> MUST return 409 MissingListsError (§6.3).
	snapBNoList := makeValidSystemSnap("linux:dmi:hostB", 1, now, pkgHash, nil)
	_, err = st.IngestSnapshot(snapBNoList, "linux:dmi:hostB", "10.0.0.2", pol, now)
	var missErr *MissingListsError
	if !errors.As(err, &missErr) || len(missErr.Missing) != 1 || missErr.Missing[0] != pkgHash {
		t.Fatalf("expected MissingListsError([%s]) for Reporter B, got %v", pkgHash, err)
	}

	// 3. Anti-evasion checks on Reporter A:
	// - clock skew >5m -> 400
	badSkew := makeValidSystemSnap("linux:dmi:hostA", 3, now.Add(6*time.Minute), pkgHash, nil)
	if _, err := st.IngestSnapshot(badSkew, "linux:dmi:hostA", "10.0.0.1", pol, now); !errors.Is(err, ErrBadSnapshot) {
		t.Fatalf("expected ErrBadSnapshot for clock skew, got %v", err)
	}
	// - srv.* / ext.* / disallowed x.* -> 400
	for _, badKey := range []string{"srv.liveness", "ext.foo.bar", "x.secret"} {
		s := makeValidSystemSnap("linux:dmi:hostA", 3, now, pkgHash, nil)
		s.Collectors["00-identity"].KV[badKey] = "bad"
		if _, err := st.IngestSnapshot(s, "linux:dmi:hostA", "10.0.0.1", pol, now); !errors.Is(err, ErrBadSnapshot) {
			t.Fatalf("expected ErrBadSnapshot for %s, got %v", badKey, err)
		}
	}

	// - Attempt to flip locked lifecycle (long->ephemeral), support_tier (standard->esm),
	//   inflate agent.interval (99999 > 600), and send future boot.time -> classification_drift + value_invalid!
	evade := makeValidSystemSnap("linux:dmi:hostA", 50, now, pkgHash, nil)
	evade.Collectors["00-identity"].KV["asset.lifecycle"] = "ephemeral"
	evade.Collectors["00-identity"].KV["asset.support_tier"] = "esm"
	evade.Collectors["agent"].KV["agent.interval"] = "99999"
	evade.Collectors["10-boot"].KV["boot.time"] = fmt.Sprintf("%d", now.Add(10*time.Minute).Unix())
	if _, err := st.IngestSnapshot(evade, "linux:dmi:hostA", "10.0.0.1", pol, now); err != nil {
		t.Fatalf("evade ingest: %v", err)
	}
	if n, _ := st.CountEventsByType("linux:dmi:hostA", "classification_drift"); n != 3 {
		t.Fatalf("expected 3 classification_drift events (lifecycle, support_tier, interval), got %d", n)
	}
	if n, _ := st.CountEventsByType("linux:dmi:hostA", "value_invalid"); n != 1 {
		t.Fatalf("expected 1 value_invalid event (future boot.time), got %d", n)
	}
	// Verify locked DB lifecycle is still "long" and support_tier is still "standard".
	var dbLife, dbTier string
	_ = st.DB().QueryRow(`SELECT lifecycle, support_tier FROM subjects WHERE id = 'linux:dmi:hostA'`).Scan(&dbLife, &dbTier)
	if dbLife != "long" || dbTier != "standard" {
		t.Fatalf("locked classification was mutated: lifecycle=%q support_tier=%q", dbLife, dbTier)
	}

	// 4. Repeated seq replays (1, 2, 3 after max_seq=50) MUST ALL fire seq_regressed (§6.4).
	for _, replaySeq := range []uint64{1, 2, 3} {
		repSnap := makeValidSystemSnap("linux:dmi:hostA", replaySeq, now, pkgHash, nil)
		if _, err := st.IngestSnapshot(repSnap, "linux:dmi:hostA", "10.0.0.1", pol, now); err != nil {
			t.Fatalf("replay seq=%d: %v", replaySeq, err)
		}
	}
	if n, _ := st.CountEventsByType("linux:dmi:hostA", "seq_regressed"); n != 3 {
		t.Fatalf("expected 3 seq_regressed events across replays 1,2,3, got %d", n)
	}

	// 5. Collector failure carry-forward & collector_removed & required_key_missing (§5.3, §6.5).
	failSnap := makeValidSystemSnap("linux:dmi:hostB", 1, now, pkgHash, purls)
	if _, err := st.IngestSnapshot(failSnap, "linux:dmi:hostB", "10.0.0.2", pol, now); err != nil {
		t.Fatal(err)
	}
	// Mark 20-os failed (status=error, kv={}): os.version MUST stay carried forward!
	failSnap2 := makeValidSystemSnap("linux:dmi:hostB", 2, now, pkgHash, nil)
	failSnap2.Collectors["20-os"] = proto.CollectorResult{Status: "error", Error: "timeout", KV: map[string]string{}}
	failSnap2.Collectors["agent"].KV["agent.collector.20-os"] = "error"
	if _, err := st.IngestSnapshot(failSnap2, "linux:dmi:hostB", "10.0.0.2", pol, now); err != nil {
		t.Fatal(err)
	}
	var curOSVer string
	if err := st.DB().QueryRow(`SELECT value FROM state WHERE subject = 'linux:dmi:hostB' AND key = 'os.version' AND valid_to IS NULL`).Scan(&curOSVer); err != nil || curOSVer != "12" {
		t.Fatalf("failed collector 20-os keys were not carried forward: os.version=%q err=%v", curOSVer, err)
	}
	if n, _ := st.CountEventsByType("linux:dmi:hostB", "collector_failed"); n != 1 {
		t.Fatalf("expected 1 collector_failed, got %d", n)
	}
	// Omit 20-os completely -> collector_removed + required_key_missing!
	omitSnap := makeValidSystemSnap("linux:dmi:hostB", 3, now, pkgHash, nil)
	delete(omitSnap.Collectors, "20-os")
	delete(omitSnap.Collectors["agent"].KV, "agent.collector.20-os")
	if _, err := st.IngestSnapshot(omitSnap, "linux:dmi:hostB", "10.0.0.2", pol, now); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.CountEventsByType("linux:dmi:hostB", "collector_removed"); n != 1 {
		t.Fatalf("expected 1 collector_removed, got %d", n)
	}
	if n, _ := st.CountEventsByType("linux:dmi:hostB", "required_key_missing"); n == 0 {
		t.Fatal("expected required_key_missing when 20-os removed")
	}

	// 6. Observer grant & prefixing + ungranted 403 (§6.2).
	obsSnap := &proto.Snapshot{
		Proto:       proto.Version,
		AssetID:     "svc:vulntools.net",
		Seq:         1,
		CollectedAt: now.Unix(),
		Collectors: map[string]proto.CollectorResult{
			"probe": {Status: "ok", KV: map[string]string{
				"asset.id":        "svc:vulntools.net",
				"asset.kind":      "service",
				"asset.profile":   "service",
				"asset.lifecycle": "long",
				"tls.cert.sha384": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			}},
		},
	}
	if _, err := st.IngestSnapshot(obsSnap, "linux:dmi:hostA", "10.0.0.1", pol, now); !errors.Is(err, ErrForbidden) {
		t.Fatalf("ungranted reporter should get ErrForbidden, got %v", err)
	}
	if _, err := st.IngestSnapshot(obsSnap, "linux:dmi:probe1", "10.0.0.9", pol, now); err != nil {
		t.Fatalf("observer ingest 1: %v", err)
	}
	obsSnap.Seq = 2
	obsSnap.Collectors["probe"].KV["tls.cert.sha384"] = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if _, err := st.IngestSnapshot(obsSnap, "linux:dmi:probe1", "10.0.0.9", pol, now); err != nil {
		t.Fatalf("observer ingest 2: %v", err)
	}
	if n, _ := st.CountEventsByType("svc:vulntools.net", "tls_cert_changed"); n != 1 {
		t.Fatalf("expected 1 observer tls_cert_changed event, got %d", n)
	}

	// 7. Per-subject event dampening: web/* quota is 10 events/hour -> flood hostA -> 1 subject_throttled!
	for i := uint64(51); i <= 70; i++ {
		s := makeValidSystemSnap("linux:dmi:hostA", i, now, pkgHash, nil)
		s.Collectors["20-os"].KV["kernel.release"] = fmt.Sprintf("6.1.0-%d-amd64", i)
		if _, err := st.IngestSnapshot(s, "linux:dmi:hostA", "10.0.0.1", pol, now); err != nil {
			t.Fatalf("flood %d: %v", i, err)
		}
	}
	if n, _ := st.CountEventsByType("linux:dmi:hostA", "subject_throttled"); n != 1 {
		t.Fatalf("expected exactly 1 subject_throttled event in window, got %d", n)
	}
}

func TestIngest_RebootPackagesDiffKeyConflictRecoveryAndBadPURL(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "secmon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	pol, err := policy.Parse([]byte(`
[[grants]]
reporter = "linux:dmi:rep2"
subjects = ["svc:shared"]
role     = "primary"

[[grants]]
reporter = "linux:dmi:rep1"
subjects = ["svc:shared"]
role     = "primary"
`))
	if err != nil {
		t.Fatal(err)
	}

	t0 := time.Date(2026, 12, 29, 1, 0, 0, 0, time.UTC)
	p1 := []string{"pkg:deb/debian/bash@5.1?arch=amd64&distro=debian-12"}
	h1, _ := jcs.HashStringSlice(p1)
	p2 := []string{"pkg:deb/debian/bash@5.2?arch=amd64&distro=debian-12"}
	h2, _ := jcs.HashStringSlice(p2)

	// 1. Container reboot + boot_time_regressed + packages_changed (exercises txLookup.RecentValues, ListBody, SubjectKind).
	s1 := makeValidSystemSnap("container:docker:c1", 1, t0, h1, p1)
	s1.Collectors["00-identity"].KV["asset.kind"] = "container"
	s1.Collectors["00-identity"].KV["asset.lifecycle"] = "ephemeral"
	s1.Collectors["10-boot"].KV["proc1.started"] = fmt.Sprintf("%d", t0.Add(-20*time.Minute).Unix())
	if _, err := st.IngestSnapshot(s1, "container:docker:c1", "10.0.0.1", pol, t0); err != nil {
		t.Fatal(err)
	}

	t1 := t0.Add(time.Minute)
	s2 := makeValidSystemSnap("container:docker:c1", 2, t1, h2, p2)
	s2.Collectors["00-identity"].KV["asset.kind"] = "container"
	s2.Collectors["00-identity"].KV["asset.lifecycle"] = "ephemeral"
	s2.Collectors["10-boot"].KV["boot.id"] = "boot-2"
	// Make new boot.time older than previous boot.time -> boot_time_regressed!
	s2.Collectors["10-boot"].KV["boot.time"] = fmt.Sprintf("%d", t0.Add(-2*time.Hour).Unix())
	s2.Collectors["10-boot"].KV["proc1.started"] = fmt.Sprintf("%d", t0.Add(-10*time.Minute).Unix())
	res, err := st.IngestSnapshot(s2, "container:docker:c1", "10.0.0.1", pol, t1)
	if err != nil || !res.InventoryChanged {
		t.Fatalf("IngestSnapshot s2: res=%+v err=%v", res, err)
	}
	for _, want := range []string{"host_reboot", "boot_time_regressed", "container_restarted", "packages_changed"} {
		if n, _ := st.CountEventsByType("container:docker:c1", want); n != 1 {
			t.Errorf("expected 1 %s event, got %d", want, n)
		}
	}

	// 2. Invalid purl list rejected with value_invalid while keeping previous valid inventory hash.
	badPurls := []string{"not-a-valid-purl"}
	badHash, _ := jcs.HashStringSlice(badPurls)
	sBad := makeValidSystemSnap("container:docker:c1", 3, t1, badHash, badPurls)
	sBad.Collectors["00-identity"].KV["asset.kind"] = "container"
	sBad.Collectors["00-identity"].KV["asset.lifecycle"] = "ephemeral"
	if _, err := st.IngestSnapshot(sBad, "container:docker:c1", "10.0.0.1", pol, t1); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.CountEventsByType("container:docker:c1", "value_invalid"); n != 1 {
		t.Fatalf("expected 1 value_invalid for bad purl list, got %d", n)
	}

	// 3. Collector omitted -> collector_removed, then returns -> collector_recovered & required keys resolved.
	sOmit := makeValidSystemSnap("container:docker:c1", 4, t1, h2, nil)
	sOmit.Collectors["00-identity"].KV["asset.kind"] = "container"
	sOmit.Collectors["00-identity"].KV["asset.lifecycle"] = "ephemeral"
	delete(sOmit.Collectors, "20-os")
	delete(sOmit.Collectors["agent"].KV, "agent.collector.20-os")
	if _, err := st.IngestSnapshot(sOmit, "container:docker:c1", "10.0.0.1", pol, t1); err != nil {
		t.Fatal(err)
	}
	sBack := makeValidSystemSnap("container:docker:c1", 5, t1, h2, nil)
	sBack.Collectors["00-identity"].KV["asset.kind"] = "container"
	sBack.Collectors["00-identity"].KV["asset.lifecycle"] = "ephemeral"
	if _, err := st.IngestSnapshot(sBack, "container:docker:c1", "10.0.0.1", pol, t1); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.CountEventsByType("container:docker:c1", "collector_recovered"); n != 1 {
		t.Fatalf("expected 1 collector_recovered after removed collector returned, got %d", n)
	}

	// 4. Key conflict between two reporters attempting to own the same key (§5.6).
	mkSvc := func(seq uint64, ver string) *proto.Snapshot {
		return &proto.Snapshot{
			Proto:       2,
			AssetID:     "svc:shared",
			Seq:         seq,
			CollectedAt: t1.Unix(),
			Collectors: map[string]proto.CollectorResult{
				"svc": {Status: "ok", KV: map[string]string{
					"asset.id":        "svc:shared",
					"asset.id_source": "operator",
					"asset.kind":      "service",
					"asset.profile":   "service",
					"asset.lifecycle": "long",
					"service.version": ver,
				}},
			},
		}
	}
	if _, err := st.IngestSnapshot(mkSvc(1, "1.0"), "linux:dmi:rep1", "10.0.0.1", pol, t1); err != nil {
		t.Fatal(err)
	}
	if _, err := st.IngestSnapshot(mkSvc(1, "2.0"), "linux:dmi:rep2", "10.0.0.2", pol, t1); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.CountEventsByType("svc:shared", "key_conflict"); n == 0 {
		t.Fatal("expected key_conflict when rep2 attempts to overwrite keys owned by rep1")
	}
}
