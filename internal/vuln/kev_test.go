package vuln

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/store"
)

func TestKEVEscalationAndOpenVEXTriage(t *testing.T) {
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

	// Express CVE-2024-29041 starts at CVSS 6.1 (info, not KEV).
	s := makeInvSnap("linux:dmi:app1", 1, t0, []string{}, []string{"pkg:npm/express@4.19.0"}, nil)
	if _, err := st.IngestSnapshot(s, "linux:dmi:app1", "10.0.0.1", polMgr.Current(), t0); err != nil {
		t.Fatal(err)
	}
	if err := eng.EvaluateSubject(context.Background(), "linux:dmi:app1", "package_change"); err != nil {
		t.Fatal(err)
	}
	cves, _ := st.SubjectCVEs("linux:dmi:app1", false, t0.Unix())
	if len(cves) != 1 || cves[0] != "CVE-2024-29041" {
		t.Fatalf("initial CVEs = %v", cves)
	}

	// 1. OpenVEX triage with 30-day expiry hides it from active counts while keeping it queryable with includeTriaged=true.
	exp := t0.Add(30 * 24 * time.Hour).Unix()
	if err := st.SetVulnTriage("linux:dmi:app1", "CVE-2024-29041", "not_affected", "route unused", &exp, t0.Unix()); err != nil {
		t.Fatal(err)
	}
	if err := eng.EvaluateSubject(context.Background(), "linux:dmi:app1", "triage_update"); err != nil {
		t.Fatal(err)
	}
	openCVEs, _ := st.SubjectCVEs("linux:dmi:app1", false, t0.Unix())
	allCVEs, _ := st.SubjectCVEs("linux:dmi:app1", true, t0.Unix())
	if len(openCVEs) != 0 || len(allCVEs) != 1 {
		t.Fatalf("triaged CVEs: open=%v all=%v (want 0 open, 1 total)", openCVEs, allCVEs)
	}

	// 2. Advancing clock past 30-day expiry automatically re-opens triage!
	clk.Advance(31 * 24 * time.Hour)
	if err := eng.EvaluateSubject(context.Background(), "linux:dmi:app1", "sweep"); err != nil {
		t.Fatal(err)
	}
	openAfterExp, _ := st.SubjectCVEs("linux:dmi:app1", false, clk.Now().Unix())
	if len(openAfterExp) != 1 {
		t.Fatalf("expired triage must re-open CVE, got %v", openAfterExp)
	}

	// 3. Re-triage with future expiry, then add CVE-2024-29041 to CISA KEV ->
	//    KEV escalation overrides triage, upgrades severity to crit, and fires vuln_exploited!
	futureExp := clk.Now().Add(60 * 24 * time.Hour).Unix()
	if err := st.SetVulnTriage("linux:dmi:app1", "CVE-2024-29041", "accepted", "mitigated by WAF", &futureExp, clk.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	kevJSON := `{"vulnerabilities":[{"cveID":"CVE-2024-29041","dateAdded":"2027-01-30"}]}`
	kevMap, err := ParseCISAKEV([]byte(kevJSON))
	if err != nil {
		t.Fatal(err)
	}
	db.SetKEV(kevMap)

	if err := eng.EvaluateFleet(context.Background(), "advisory_update"); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.CountEventsByType("linux:dmi:app1", "vuln_exploited"); n != 1 {
		t.Fatalf("expected 1 vuln_exploited event on KEV addition, got %d", n)
	}
	openKEV, _ := st.SubjectCVEs("linux:dmi:app1", false, clk.Now().Unix())
	if len(openKEV) != 1 {
		t.Fatalf("KEV escalation must override triage and keep CVE open, got %v", openKEV)
	}
	var critCnt string
	_ = st.DB().QueryRow(`SELECT value FROM state WHERE subject='linux:dmi:app1' AND key='srv.vuln.count.crit' AND valid_to IS NULL`).Scan(&critCnt)
	if critCnt != "1" {
		t.Fatalf("expected srv.vuln.count.crit=1 after KEV escalation, got %q", critCnt)
	}
}
