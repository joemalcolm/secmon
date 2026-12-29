package vuln

import (
	"context"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/jcs"
	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/proto"
	"github.com/joemalcolm/secmon/internal/store"
)

func seedPriorityAdvisories(t *testing.T) *AdvisoryDB {
	t.Helper()
	db := NewAdvisoryDB()

	// 1. Debian 12 OSV (source package "openssl", binary "libssl3").
	osvDeb := `{
		"id": "DSA-5750-1",
		"aliases": ["CVE-2024-5535"],
		"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
		"affected": [{
			"package": {"ecosystem": "Debian:12", "name": "openssl"},
			"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.15-1~deb12u2"}]}],
			"ecosystem_specific": {"urgency": "high"}
		}]
	}`
	// 2. Node npm OSV (express).
	osvNPM := `{
		"id": "GHSA-rv95-896h-c2vc",
		"aliases": ["CVE-2024-29041"],
		"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"}],
		"affected": [{
			"package": {"ecosystem": "npm", "name": "express"},
			"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.19.2"}]}]
		}]
	}`
	// 3. Go OSV (golang.org/x/net).
	osvGo := `{
		"id": "GO-2024-2687",
		"aliases": ["CVE-2023-45288"],
		"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}],
		"affected": [{
			"package": {"ecosystem": "Go", "name": "golang.org/x/net"},
			"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.23.0"}]}]
		}]
	}`
	for _, raw := range []string{osvDeb, osvNPM, osvGo} {
		advs, err := ParseOSVJSON([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		db.AddAdvisories(advs)
	}

	// 4. FreeBSD VuXML (curl).
	vuxml := `<vuxml>
		<vuln vid="11111111-2222-3333-4444-555555555555">
			<affects><package><name>curl</name><range><lt>8.10.0</lt></range></package></affects>
			<references><cvename>CVE-2024-7264</cvename></references>
		</vuln>
	</vuxml>`
	fbAdvs, err := ParseVuXML(strings.NewReader(vuxml))
	if err != nil {
		t.Fatal(err)
	}
	db.AddAdvisories(fbAdvs)
	db.SetNVDScore("CVE-2024-7264", 7.5, "")

	// 5. SmartOS pkgsrc pkg-vulnerabilities (openssl).
	pkgsrc := `
# comment
openssl<3.3.2nb1   remote-code-execution   https://nvd.nist.gov/vuln/detail/CVE-2024-5535
`
	psAdvs, err := ParsePkgsrcVulns(strings.NewReader(pkgsrc))
	if err != nil {
		t.Fatal(err)
	}
	db.AddAdvisories(psAdvs)

	return db
}

func makeInvSnap(id string, seq uint64, now time.Time, pkgPURLs, depPURLs, auditItems []string) *proto.Snapshot {
	cols := map[string]proto.CollectorResult{
		"00-identity": {Status: "ok", KV: map[string]string{
			"asset.id":        id,
			"asset.id_source": "dmi-uuid",
			"asset.kind":      "vm",
			"asset.profile":   "system",
			"asset.lifecycle": "long",
			"host.name":       "node1",
			"host.arch":       "amd64",
		}},
		"10-boot": {Status: "ok", KV: map[string]string{"boot.id": "b1", "boot.time": "1700000000"}},
		"20-os":   {Status: "ok", KV: map[string]string{"os.type": "linux", "os.id": "debian", "os.version": "12", "kernel.name": "Linux", "kernel.release": "6.1.0"}},
		"40-logging": {Status: "ok", KV: map[string]string{
			"log.syslog": "rsyslogd", "log.forwarder": "vector",
			"log.canary.nonce": "0123456789abcdef0123456789abcdef", "log.canary.submitted": "yes",
		}},
		"agent": {Status: "ok", KV: map[string]string{"agent.version": "0.2.0", "agent.interval": "300"}},
	}
	lists := map[string][]string{}
	if pkgPURLs != nil {
		h, _ := jcs.HashStringSlice(pkgPURLs)
		kv := map[string]string{
			"pkg.manager":          "dpkg",
			"pkg.inventory.sha256": h,
			"pkg.inventory.count":  fmt.Sprintf("%d", len(pkgPURLs)),
		}
		lists[h] = pkgPURLs
		if auditItems != nil {
			ah, _ := jcs.HashStringSlice(auditItems)
			kv["pkg.audit.sha256"] = ah
			kv["pkg.audit.count"] = fmt.Sprintf("%d", len(auditItems))
			lists[ah] = auditItems
		}
		cols["30-packages"] = proto.CollectorResult{Status: "ok", KV: kv}
	}
	if depPURLs != nil {
		dh, _ := jcs.HashStringSlice(depPURLs)
		cols["50-deps"] = proto.CollectorResult{Status: "ok", KV: map[string]string{
			"app.deps.sha256": dh,
			"app.deps.count":  fmt.Sprintf("%d", len(depPURLs)),
		}}
		lists[dh] = depPURLs
	}
	if len(lists) == 0 {
		lists = nil
	}
	return &proto.Snapshot{
		Proto:       2,
		AssetID:     id,
		Seq:         seq,
		CollectedAt: now.Unix(),
		Collectors:  cols,
		Lists:       lists,
	}
}

func TestMatcher_AllPriorityEcosystemsLifecycleMissingInvAndTimeout(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "secmon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	db := seedPriorityAdvisories(t)
	polMgr, _ := policy.NewManager("")
	t0 := time.Date(2026, 12, 29, 15, 0, 0, 0, time.UTC)
	clk := clock.NewFake(t0)
	eng := &Engine{Store: st, DB: db, Policy: polMgr, Clock: clk}

	// 1. Debian + Node + Go on one managed asset (binary libssl3 != upstream openssl).
	pkgPURLs := []string{
		"pkg:deb/debian/libssl3@3.0.15-1~deb12u1?arch=amd64&distro=debian-12&upstream=openssl",
		"pkg:deb/debian/bash@5.2.15-2%2Bb7?arch=amd64&distro=debian-12",
	}
	depPURLs := []string{
		"pkg:npm/express@4.19.0",
		"pkg:golang/golang.org/x/net@v0.22.0",
	}
	// pkg.audit reports an extra CVE to exercise vuln_mismatch cross-check.
	audit := []string{"CVE-2024-5535", "CVE-2099-9999"}
	s1 := makeInvSnap("linux:dmi:deb1", 1, t0, pkgPURLs, depPURLs, audit)
	if _, err := st.IngestSnapshot(s1, "linux:dmi:deb1", "10.0.0.1", polMgr.Current(), t0); err != nil {
		t.Fatal(err)
	}
	if err := eng.EvaluateSubject(context.Background(), "linux:dmi:deb1", "package_change"); err != nil {
		t.Fatal(err)
	}

	cves, err := st.SubjectCVEs("linux:dmi:deb1", false, t0.Unix())
	if err != nil {
		t.Fatal(err)
	}
	wantCVEs := []string{"CVE-2023-45288", "CVE-2024-29041", "CVE-2024-5535"}
	if !reflect.DeepEqual(cves, wantCVEs) {
		t.Fatalf("SubjectCVEs = %v, want %v", cves, wantCVEs)
	}
	var cveCnt, warnCnt, infoCnt string
	_ = st.DB().QueryRow(`SELECT value FROM state WHERE subject='linux:dmi:deb1' AND key='srv.vuln.cve_count' AND valid_to IS NULL`).Scan(&cveCnt)
	_ = st.DB().QueryRow(`SELECT value FROM state WHERE subject='linux:dmi:deb1' AND key='srv.vuln.count.warn' AND valid_to IS NULL`).Scan(&warnCnt)
	_ = st.DB().QueryRow(`SELECT value FROM state WHERE subject='linux:dmi:deb1' AND key='srv.vuln.count.info' AND valid_to IS NULL`).Scan(&infoCnt)
	if cveCnt != "3" || warnCnt != "2" || infoCnt != "1" {
		t.Fatalf("counts: cve=%s warn=%s info=%s (want 3, 2, 1)", cveCnt, warnCnt, infoCnt)
	}
	if n, _ := st.CountEventsByType("linux:dmi:deb1", "vuln_new"); n != 3 {
		t.Fatalf("expected 3 vuln_new events, got %d", n)
	}
	if n, _ := st.CountEventsByType("linux:dmi:deb1", "vuln_mismatch"); n != 1 {
		t.Fatalf("expected 1 vuln_mismatch event, got %d", n)
	}

	// 2. Anti-evasion (§6.5, §11): omitting 30-packages MUST NOT close open OS findings!
	sOmit := makeInvSnap("linux:dmi:deb1", 2, t0, nil, depPURLs, nil)
	if _, err := st.IngestSnapshot(sOmit, "linux:dmi:deb1", "10.0.0.1", polMgr.Current(), t0); err != nil {
		t.Fatal(err)
	}
	if err := eng.EvaluateSubject(context.Background(), "linux:dmi:deb1", "package_change"); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.CountEventsByType("linux:dmi:deb1", "vuln_fixed"); n != 0 {
		t.Fatalf("missing pkg.inventory MUST NOT fire vuln_fixed, got %d", n)
	}
	cvesStill, _ := st.SubjectCVEs("linux:dmi:deb1", false, t0.Unix())
	if !reflect.DeepEqual(cvesStill, wantCVEs) {
		t.Fatalf("missing pkg.inventory dropped open CVEs: %v", cvesStill)
	}

	// 3. Patching libssl3 to fixed version 3.0.15-1~deb12u2 fires vuln_fixed!
	patched := []string{"pkg:deb/debian/libssl3@3.0.15-1~deb12u2?arch=amd64&distro=debian-12&upstream=openssl"}
	sPatch := makeInvSnap("linux:dmi:deb1", 3, t0, patched, depPURLs, nil)
	if _, err := st.IngestSnapshot(sPatch, "linux:dmi:deb1", "10.0.0.1", polMgr.Current(), t0); err != nil {
		t.Fatal(err)
	}
	if err := eng.EvaluateSubject(context.Background(), "linux:dmi:deb1", "package_change"); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.CountEventsByType("linux:dmi:deb1", "vuln_fixed"); n != 1 {
		t.Fatalf("expected 1 vuln_fixed after patching libssl3, got %d", n)
	}

	// 4. FreeBSD VuXML + SmartOS pkgsrc matching.
	fbFindings, err := db.MatchPURLs(context.Background(), []string{"pkg:generic/freebsd/curl@8.9.0_1"}, 7.0)
	if err != nil || len(fbFindings) != 1 || fbFindings[0].Severity != "warn" || fbFindings[0].Aliases[0] != "CVE-2024-7264" {
		t.Fatalf("FreeBSD VuXML match = (%+v, %v)", fbFindings, err)
	}
	psFindings, err := db.MatchPURLs(context.Background(), []string{"pkg:generic/smartos/openssl@3.3.1nb1"}, 7.0)
	if err != nil || len(psFindings) != 1 || psFindings[0].ID != "CVE-2024-5535" {
		t.Fatalf("SmartOS pkgsrc match = (%+v, %v)", psFindings, err)
	}

	// 5. Async worker pool & 25,000-purl cancellation test (§11).
	huge := make([]string, 25000)
	for i := range huge {
		huge[i] = fmt.Sprintf("pkg:deb/debian/pkg%d@1.0?arch=amd64&distro=debian-12", i)
	}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := db.MatchPURLs(canceledCtx, huge, 7.0); err == nil {
		t.Fatal("expected context cancellation error on 25,000-purl inventory")
	}

	pool := NewPool(eng, 2, 16, 5*time.Second)
	if !pool.Enqueue("linux:dmi:deb1", "package_change") {
		t.Fatal("expected pool Enqueue to succeed")
	}
	pool.Close()
}
