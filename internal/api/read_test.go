package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/joemalcolm/secmon/internal/auth"
	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/jcs"
	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/proto"
	"github.com/joemalcolm/secmon/internal/rules"
	"github.com/joemalcolm/secmon/internal/store"
	"github.com/joemalcolm/secmon/internal/vuln"
)

type seededFleet struct {
	st          *store.Store
	polMgr      *policy.Manager
	clk         *clock.Fake
	srv         *httptest.Server
	allToken    string
	webToken    string
	webListSHA  string
	dbListSHA   string
	canaryNonce string
}

func seedReadTestFleet(t *testing.T) *seededFleet {
	t.Helper()
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "secmon.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	polMgr, err := policy.NewManager("")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clk := clock.NewFake(now)

	// Seed OS lifecycle entries: debian 12 EOL in 60 days (eol_soon), ubuntu 20.04 already EOL.
	if err := st.UpsertOSLifecycle([]store.OSLifecycleEntry{
		{OSID: "debian", OSVersion: "12", Tier: "standard", EOLDate: "2026-07-31", Source: "endoflife.date"},
		{OSID: "ubuntu", OSVersion: "20.04", Tier: "standard", EOLDate: "2025-05-31", Source: "endoflife.date"},
	}, now.Unix()); err != nil {
		t.Fatal(err)
	}

	// Enrol two system assets in different groups: web/prod and db/prod.
	enrolAsset := func(id, spki, grp string) {
		rawTok, err := auth.GenerateToken()
		if err != nil {
			t.Fatal(err)
		}
		tokHash := auth.HashToken(rawTok)
		if err := st.CreateEnrolToken(store.EnrolTokenRecord{
			TokenHash:    tokHash,
			ScopePattern: id,
			Attrs:        store.ClassificationAttrs{Kind: "vm", Profile: "system", Lifecycle: "long", Group: grp, SupportTier: "standard"},
			MaxUses:      1,
			ExpiresAt:    now.Unix() + 3600,
			CreatedAt:    now.Unix(),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.EnrolReporter(tokHash, id, spki, "10.0.0.1", now.Unix()); err != nil {
			t.Fatal(err)
		}
	}
	enrolAsset("linux:dmi:web01", "spki-web01", "web/prod")
	enrolAsset("linux:dmi:db01", "spki-db01", "db/prod")

	webPkgs := []string{
		"pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64&distro=debian-12&upstream=openssl",
		"pkg:deb/debian/curl@7.88.1-10+deb12u5?arch=amd64&distro=debian-12&upstream=curl",
	}
	webSHA, err := jcs.HashStringSlice(webPkgs)
	if err != nil {
		t.Fatal(err)
	}
	dbPkgs := []string{
		"pkg:deb/ubuntu/openssl@3.0.11-1~deb12u2?arch=amd64&distro=debian-12&upstream=openssl",
		"pkg:deb/ubuntu/postgresql@14.10-0ubuntu0.22.04.1?arch=amd64&distro=ubuntu-20.04&upstream=postgresql-14",
	}
	dbSHA, err := jcs.HashStringSlice(dbPkgs)
	if err != nil {
		t.Fatal(err)
	}

	canaryNonce := "0123456789abcdef0123456789abcdef"

	// Push initial snapshots for web01 (including log.canary.nonce!) and db01.
	snapWeb1 := &proto.Snapshot{
		Proto:       proto.Version,
		Seq:         1,
		CollectedAt: now.Unix() - 100,
		AssetID:     "linux:dmi:web01",
		Collectors: map[string]proto.CollectorResult{
			"00-identity": {Status: "ok", KV: map[string]string{
				"asset.id":       "linux:dmi:web01",
				"host.name":      "web01.example",
				"agent.interval": "300",
			}},
			"20-os": {Status: "ok", KV: map[string]string{
				"os.id":          "debian",
				"os.version":     "12",
				"kernel.release": "6.1.0-20-amd64",
			}},
			"30-packages": {Status: "ok", KV: map[string]string{
				"pkg.manager":          "dpkg",
				"pkg.inventory.sha256": webSHA,
				"pkg.inventory.count":  "2",
			}},
			"40-logging": {Status: "ok", KV: map[string]string{
				"log.canary.nonce": canaryNonce,
				"log.canary.local": "ok",
			}},
		},
		Lists: map[string][]string{webSHA: webPkgs},
	}
	if _, err := st.IngestSnapshot(snapWeb1, "linux:dmi:web01", "10.0.0.1", polMgr.Current(), now.Add(-100*time.Second)); err != nil {
		t.Fatalf("ingest web1: %v", err)
	}

	// Second snapshot for web01 changes kernel.release so /v2/diff and ?history=true have history.
	snapWeb2 := &proto.Snapshot{
		Proto:       proto.Version,
		Seq:         2,
		CollectedAt: now.Unix(),
		AssetID:     "linux:dmi:web01",
		Collectors: map[string]proto.CollectorResult{
			"00-identity": snapWeb1.Collectors["00-identity"],
			"20-os": {Status: "ok", KV: map[string]string{
				"os.id":          "debian",
				"os.version":     "12",
				"kernel.release": "6.1.0-21-amd64",
			}},
			"30-packages": snapWeb1.Collectors["30-packages"],
			"40-logging":  snapWeb1.Collectors["40-logging"],
		},
	}
	if _, err := st.IngestSnapshot(snapWeb2, "linux:dmi:web01", "10.0.0.1", polMgr.Current(), now); err != nil {
		t.Fatalf("ingest web2: %v", err)
	}

	snapDB := &proto.Snapshot{
		Proto:       proto.Version,
		Seq:         1,
		CollectedAt: now.Unix(),
		AssetID:     "linux:dmi:db01",
		Collectors: map[string]proto.CollectorResult{
			"00-identity": {Status: "ok", KV: map[string]string{
				"asset.id":       "linux:dmi:db01",
				"host.name":      "db01.example",
				"agent.interval": "300",
			}},
			"20-os": {Status: "ok", KV: map[string]string{
				"os.id":          "ubuntu",
				"os.version":     "20.04",
				"kernel.release": "5.15.0-100-generic",
			}},
			"30-packages": {Status: "ok", KV: map[string]string{
				"pkg.manager":          "dpkg",
				"pkg.inventory.sha256": dbSHA,
				"pkg.inventory.count":  "2",
			}},
		},
		Lists: map[string][]string{dbSHA: dbPkgs},
	}
	if _, err := st.IngestSnapshot(snapDB, "linux:dmi:db01", "10.0.0.2", polMgr.Current(), now); err != nil {
		t.Fatalf("ingest db: %v", err)
	}

	// Run sweep to compute OS EOL derived keys and conditions.
	if err := st.Sweep(polMgr.Current(), now); err != nil {
		t.Fatalf("sweep: %v", err)
	}

	// Run vulnerability matcher with shared CVE-2024-1001 (KEV) on openssl and CVE-2024-2002 on curl.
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
		{
			ID:         "DSA-5556-1",
			Aliases:    []string{"CVE-2024-2002"},
			Ecosystem:  "Debian:12",
			Package:    "curl",
			Ranges:     []vuln.AffectedRange{{Introduced: "0", Fixed: "7.88.1-10+deb12u6"}},
			Severities: []vuln.SeverityVector{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"}},
		},
	})
	advDB.SetKEV(map[string]string{"CVE-2024-1001": "2026-05-01"})
	eng := &vuln.Engine{Store: st, DB: advDB, Policy: polMgr, Clock: clk}
	if err := eng.EvaluateSubject(context.Background(), "linux:dmi:web01", "package_change"); err != nil {
		t.Fatalf("match web01: %v", err)
	}
	if err := eng.EvaluateSubject(context.Background(), "linux:dmi:db01", "package_change"); err != nil {
		t.Fatalf("match db01: %v", err)
	}

	// Mint two read tokens: all (*) and web-scoped (web/*).
	allTok, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateReadToken(auth.HashToken(allTok), "all", "*", now.Unix()); err != nil {
		t.Fatal(err)
	}
	webTok, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateReadToken(auth.HashToken(webTok), "web", "web/*", now.Unix()); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(NewReadMux(st, polMgr, WithReadClock(clk), WithEventSourceURL("https://secmon.test")))
	t.Cleanup(srv.Close)

	return &seededFleet{
		st:          st,
		polMgr:      polMgr,
		clk:         clk,
		srv:         srv,
		allToken:    allTok,
		webToken:    webTok,
		webListSHA:  webSHA,
		dbListSHA:   dbSHA,
		canaryNonce: canaryNonce,
	}
}

func doGet(t *testing.T, url, token string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	return resp, body
}

func TestReadAPI_OpenAPIContractAndEndpoints(t *testing.T) {
	f := seedReadTestFleet(t)

	// 1. Validate /v2/openapi.json is valid OpenAPI 3.1 covering all read routes.
	resp, body := doGet(t, f.srv.URL+"/v2/openapi.json", f.allToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("openapi status = %d", resp.StatusCode)
	}
	var oas struct {
		OpenAPI string         `json:"openapi"`
		Paths   map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(body, &oas); err != nil {
		t.Fatalf("invalid openapi json: %v", err)
	}
	if oas.OpenAPI != "3.1.0" {
		t.Fatalf("openapi version = %q, want 3.1.0", oas.OpenAPI)
	}
	wantPaths := []string{
		"/v2/summary", "/v2/conditions", "/v2/assets", "/v2/assets/{id}",
		"/v2/assets/{id}/sbom", "/v2/events", "/v2/vulns", "/v2/diff",
		"/v2/lists/{sha256}", "/v2/openapi.json",
	}
	for _, p := range wantPaths {
		if _, ok := oas.Paths[p]; !ok {
			t.Errorf("openapi.json missing path %q", p)
		}
	}

	// 2. GET /v2/summary (all scope)
	resp, body = doGet(t, f.srv.URL+"/v2/summary", f.allToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("summary status = %d", resp.StatusCode)
	}
	var sum store.FleetSummary
	if err := json.Unmarshal(body, &sum); err != nil {
		t.Fatal(err)
	}
	if sum.TotalAssets != 2 || sum.OSSupportStatus["eol_soon"] != 1 || sum.OSSupportStatus["eol"] != 1 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
	if sum.DistinctOpenCVEs != 2 || sum.OpenKEVFindings != 2 {
		t.Fatalf("unexpected vuln summary: %+v", sum)
	}

	// 3. GET /v2/assets?os_support_status=eol_soon
	resp, body = doGet(t, f.srv.URL+"/v2/assets?os_support_status=eol_soon", f.allToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("assets status = %d", resp.StatusCode)
	}
	var assets []store.AssetView
	if err := json.Unmarshal(body, &assets); err != nil {
		t.Fatal(err)
	}
	if len(assets) != 1 || assets[0].ID != "linux:dmi:web01" || assets[0].State["srv.os.eol_date"] != "2026-07-31" {
		t.Fatalf("unexpected eol_soon assets: %+v", assets)
	}

	// 4. GET /v2/vulns?asset=linux:dmi:web01&group_by=asset -> deduplicated CVE set
	resp, body = doGet(t, f.srv.URL+"/v2/vulns?asset=linux:dmi:web01&group_by=asset", f.allToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("vulns by asset status = %d", resp.StatusCode)
	}
	var vqAsset store.VulnQueryResult
	if err := json.Unmarshal(body, &vqAsset); err != nil {
		t.Fatal(err)
	}
	if len(vqAsset.ByAsset) != 1 || len(vqAsset.ByAsset[0].CVEs) != 2 ||
		vqAsset.ByAsset[0].CVEs[0] != "CVE-2024-1001" || vqAsset.ByAsset[0].CVEs[1] != "CVE-2024-2002" {
		t.Fatalf("unexpected by_asset vulns: %+v", vqAsset)
	}

	// 5. GET /v2/vulns?cve=CVE-2024-1001&group_by=cve -> both assets
	resp, body = doGet(t, f.srv.URL+"/v2/vulns?cve=CVE-2024-1001&group_by=cve", f.allToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("vulns by cve status = %d", resp.StatusCode)
	}
	var vqCVE store.VulnQueryResult
	if err := json.Unmarshal(body, &vqCVE); err != nil {
		t.Fatal(err)
	}
	if len(vqCVE.ByCVE) != 1 || !vqCVE.ByCVE[0].KEV || len(vqCVE.ByCVE[0].Assets) != 2 {
		t.Fatalf("unexpected by_cve vulns: %+v", vqCVE)
	}

	// 6. GET /v2/events returns CloudEvents 1.0 batch
	resp, body = doGet(t, f.srv.URL+"/v2/events", f.allToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("events status = %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/cloudevents-batch+json" {
		t.Fatalf("events Content-Type = %q", ct)
	}
	var evBatch []rules.CloudEvent
	if err := json.Unmarshal(body, &evBatch); err != nil || len(evBatch) == 0 {
		t.Fatalf("events decode failed: len=%d err=%v", len(evBatch), err)
	}
	if evBatch[0].SpecVersion != "1.0" || evBatch[0].Source != "https://secmon.test" {
		t.Fatalf("unexpected CloudEvent envelope: %+v", evBatch[0])
	}

	// 7. GET /v2/diff (temporal on web01 and cross-asset web01 vs db01)
	now := f.clk.Now().Unix()
	resp, body = doGet(t, f.srv.URL+"/v2/diff?asset=linux:dmi:web01&from="+itoa64(now-50)+"&to="+itoa64(now), f.allToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("temporal diff status = %d", resp.StatusCode)
	}
	var diffRes store.DiffResult
	if err := json.Unmarshal(body, &diffRes); err != nil {
		t.Fatal(err)
	}
	foundKernelDiff := false
	for _, ch := range diffRes.Changes {
		if ch.Key == "kernel.release" && ch.Before == "6.1.0-20-amd64" && ch.After == "6.1.0-21-amd64" {
			foundKernelDiff = true
		}
	}
	if !foundKernelDiff {
		t.Fatalf("expected kernel.release change in temporal diff, got %+v", diffRes.Changes)
	}

	// 8. GET /v2/conditions
	resp, body = doGet(t, f.srv.URL+"/v2/conditions", f.allToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("conditions status = %d", resp.StatusCode)
	}
	var conds []store.ConditionView
	if err := json.Unmarshal(body, &conds); err != nil || len(conds) == 0 {
		t.Fatalf("conditions decode: len=%d err=%v", len(conds), err)
	}
}

func TestReadAPI_GroupScopeAndCanaryConfidentiality(t *testing.T) {
	f := seedReadTestFleet(t)

	// Group-scoped web/* token MUST NOT see db/prod anywhere!
	resp, body := doGet(t, f.srv.URL+"/v2/assets", f.webToken)
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), "linux:dmi:db01") {
		t.Fatalf("web/* leaked db01 on /v2/assets: status=%d body=%s", resp.StatusCode, body)
	}

	resp, _ = doGet(t, f.srv.URL+"/v2/assets/linux:dmi:db01", f.webToken)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("web/* GET db01 detail = %d, want 404", resp.StatusCode)
	}

	resp, body = doGet(t, f.srv.URL+"/v2/vulns?cve=CVE-2024-1001&group_by=cve", f.webToken)
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), "linux:dmi:db01") {
		t.Fatalf("web/* leaked db01 on /v2/vulns: %s", body)
	}

	resp, body = doGet(t, f.srv.URL+"/v2/events", f.webToken)
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), "linux:dmi:db01") {
		t.Fatalf("web/* leaked db01 on /v2/events: %s", body)
	}

	resp, _ = doGet(t, f.srv.URL+"/v2/lists/"+f.dbListSHA, f.webToken)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("web/* GET db list = %d, want 404", resp.StatusCode)
	}
	resp, _ = doGet(t, f.srv.URL+"/v2/lists/"+f.webListSHA, f.webToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("web/* GET web list = %d, want 200", resp.StatusCode)
	}

	resp, _ = doGet(t, f.srv.URL+"/v2/diff?a=linux:dmi:web01&b=linux:dmi:db01", f.webToken)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("web/* diff against db01 = %d, want 404", resp.StatusCode)
	}

	// log.canary.nonce MUST NEVER appear in any endpoint output (§10, §14.2)!
	endpoints := []string{
		"/v2/summary",
		"/v2/conditions",
		"/v2/assets",
		"/v2/assets?format=csv",
		"/v2/assets/linux:dmi:web01?history=true",
		"/v2/assets/linux:dmi:web01/sbom?format=cyclonedx",
		"/v2/events",
		"/v2/vulns",
		"/v2/vulns?format=csv",
		"/",
		"/asset?id=linux:dmi:web01",
	}
	for _, ep := range endpoints {
		r, b := doGet(t, f.srv.URL+ep, f.allToken)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("%s returned %d", ep, r.StatusCode)
		}
		if strings.Contains(string(b), f.canaryNonce) {
			t.Fatalf("SECURITY VIOLATION: canary nonce value leaked in %s", ep)
		}
		if strings.HasPrefix(ep, "/v2/assets") || ep == "/asset?id=linux:dmi:web01" {
			if strings.Contains(string(b), "log.canary.nonce") {
				t.Fatalf("SECURITY VIOLATION: log.canary.nonce key leaked in %s", ep)
			}
		}
	}
}

func itoa64(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}
