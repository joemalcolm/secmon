package e2e_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/joemalcolm/secmon/internal/api"
	"github.com/joemalcolm/secmon/internal/auth"
	"github.com/joemalcolm/secmon/internal/canary"
	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/eol"
	"github.com/joemalcolm/secmon/internal/jcs"
	"github.com/joemalcolm/secmon/internal/output"
	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/proto"
	"github.com/joemalcolm/secmon/internal/store"
	"github.com/joemalcolm/secmon/internal/vuln"
)

func genSelfSignedCert(t *testing.T, isServer bool) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "secmon-e2e"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	if isServer {
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, pool
}

func mtlsClient(srvPool *x509.CertPool, clientCert tls.Certificate) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS12,
				RootCAs:      srvPool,
				Certificates: []tls.Certificate{clientCert},
			},
		},
	}
}

// TestTR_FullStackEndToEnd exercises every secmon v2 subsystem end-to-end:
// Admin Unix socket -> mTLS Enrol -> 409/204 Snapshot -> Key Rotation ->
// Syslog + Axiom Canary -> CVE & KEV Escalation -> Signed Webhook ->
// OS EOL Transitions -> Read API, SBOM Exports & Read-Only MCP.
func TestTR_FullStackEndToEnd(t *testing.T) {
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "e2e.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	polMgr, err := policy.NewManager("")
	if err != nil {
		t.Fatal(err)
	}

	// Start clock 95 days before Debian 12 EOL (2026-06-10) so initial state is "supported".
	baseTime := time.Date(2026, 3, 7, 12, 0, 0, 0, time.UTC)
	clk := clock.NewFake(baseTime)

	// 1. Mock endoflife.date feed & sync into SQLite.
	eolFeed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/debian.json") {
			_, _ = w.Write([]byte(`[{"cycle":"12","eol":"2026-06-10","extendedSupport":"2028-06-30"}]`))
			return
		}
		_, _ = w.Write([]byte(`[]`))
	}))
	defer eolFeed.Close()
	eolSyncer := eol.NewSyncer(st, clk)
	eolSyncer.BaseURL = eolFeed.URL
	eolSyncer.Products = map[string]string{"debian": "debian"}
	if _, err := eolSyncer.SyncOnce(context.Background()); err != nil {
		t.Fatalf("eol sync: %v", err)
	}

	// 2. Start all 3 server planes + UDP syslog canary listener.
	earlyRing := canary.NewEarlyRing(clk, 1024, 5*time.Minute)
	st.SetEarlyCanaryLookup(earlyRing)
	canaryRec := canary.NewReceiver(st, earlyRing, clk)
	syslogSrv := canary.NewSyslogServer(canaryRec, clk)

	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	go func() { _ = syslogSrv.ServeUDP(udpConn) }()

	au := auth.NewAuthenticator(st, clk, nil)
	gate := api.NewReporterGate(clk, 10*time.Millisecond, 20)

	advDB := vuln.NewAdvisoryDB()
	advDB.AddAdvisories([]vuln.Advisory{
		{
			ID:         "DSA-5555-1",
			Aliases:    []string{"CVE-2024-9001"},
			Ecosystem:  "Debian:12",
			Package:    "openssl",
			Ranges:     []vuln.AffectedRange{{Introduced: "0", Fixed: "3.0.13-1~deb12u1"}},
			Severities: []vuln.SeverityVector{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}},
		},
	})
	vulnEng := &vuln.Engine{Store: st, DB: advDB, Policy: polMgr, Clock: clk}

	srvCert, srvPool := genSelfSignedCert(t, true)
	ingressSrv := httptest.NewUnstartedServer(api.NewIngressMux(au, api.NewSnapshotIngestHandler(st, polMgr, clk, gate, nil), canaryRec))
	ingressSrv.TLS = auth.IngressTLSConfig(srvCert)
	ingressSrv.StartTLS()
	defer ingressSrv.Close()

	readSrv := httptest.NewServer(api.NewReadMux(st, polMgr, api.WithReadClock(clk), api.WithEventSourceURL("https://secmon.e2e")))
	defer readSrv.Close()

	sockPath := filepath.Join(tmp, "admin.sock")
	adminLn, err := api.ListenAdminSocket(sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer adminLn.Close()
	adminSrv := api.NewHTTPServer("", api.NewAdminMux(st, polMgr, clk), nil)
	go func() { _ = adminSrv.Serve(adminLn) }()
	defer adminSrv.Close()

	// 3. Mock Standard Webhooks NDJSON receiver.
	webhookSecret := []byte("e2e-webhook-signing-secret-12345")
	var whMu sync.Mutex
	var whEvents []map[string]any
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		wid := r.Header.Get("webhook-id")
		wts, _ := strconv.ParseInt(r.Header.Get("webhook-timestamp"), 10, 64)
		wsig := r.Header.Get("webhook-signature")
		if !output.VerifyStandardWebhook(webhookSecret, wid, wts, body, wsig) {
			t.Errorf("invalid Standard Webhooks signature on E2E push")
		}
		whMu.Lock()
		defer whMu.Unlock()
		for _, ln := range strings.Split(strings.TrimSpace(string(body)), "\n") {
			if ln == "" {
				continue
			}
			var obj map[string]any
			if err := json.Unmarshal([]byte(ln), &obj); err == nil {
				whEvents = append(whEvents, obj)
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()
	pusher := output.NewPusher(st, policy.OutputConfig{
		Name: "e2e-axiom", Type: "http_ndjson", URL: whSrv.URL, TimestampField: "_time",
	}, "https://secmon.e2e", clk)
	pusher.Secret = webhookSecret

	// 4. Admin mints one-time enrolment token & read token over 0600 Unix socket.
	const assetID = "linux:dmi:4c4c4544-0042-3510-8051-b4c04f4e3732"
	var enrolResp, readResp api.AdminTokenResp
	if err := api.AdminCall(context.Background(), sockPath, "/admin/enrol-token", api.AdminEnrolTokenReq{
		ScopePattern: assetID,
		Attrs:        store.ClassificationAttrs{Kind: "vm", Profile: "system", Lifecycle: "long", Group: "web/prod", SupportTier: "standard"},
		MaxUses:      1,
		TTLSeconds:   3600,
	}, &enrolResp); err != nil {
		t.Fatalf("admin enrol-token: %v", err)
	}
	if err := api.AdminCall(context.Background(), sockPath, "/admin/read-token", api.AdminReadTokenReq{
		Name: "e2e-read", GroupGlob: "web/*",
	}, &readResp); err != nil {
		t.Fatalf("admin read-token: %v", err)
	}

	// 5. Enrol reporter with Key 1; verify one-time token cannot be reused!
	key1, _ := genSelfSignedCert(t, false)
	cli1 := mtlsClient(srvPool, key1)
	enrolBody, _ := json.Marshal(map[string]string{"token": enrolResp.Token, "asset_id": assetID})
	resp, err := cli1.Post(ingressSrv.URL+"/v2/enrol", "application/json", bytes.NewReader(enrolBody))
	if err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("enrol key1: resp=%v err=%v", resp, err)
	}
	resp.Body.Close()

	keyOther, _ := genSelfSignedCert(t, false)
	respReuse, err := mtlsClient(srvPool, keyOther).Post(ingressSrv.URL+"/v2/enrol", "application/json", bytes.NewReader(enrolBody))
	if err != nil || respReuse.StatusCode != http.StatusForbidden {
		t.Fatalf("reusing one-time token = %v (err=%v), want 403", respReuse, err)
	}
	respReuse.Body.Close()

	// 6. Push snapshot without list body -> 409 {"missing_lists":[H]} -> resend with list body -> 204!
	pkgs := []string{
		"pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64&distro=debian-12&upstream=openssl",
		"pkg:deb/debian/bash@5.2.15-2+b7?arch=amd64&distro=debian-12",
	}
	pkgSHA, _ := jcs.HashStringSlice(pkgs)
	nonce1 := "11111111222222223333333344444444"

	snap1 := &proto.Snapshot{
		Proto: 2, AssetID: assetID, Seq: 1, CollectedAt: clk.Now().Unix(),
		Collectors: map[string]proto.CollectorResult{
			"00-identity": {Status: "ok", KV: map[string]string{"asset.id": assetID, "host.name": "web01", "agent.interval": "300"}},
			"10-boot":     {Status: "ok", KV: map[string]string{"boot.id": "boot-1", "boot.time": fmt.Sprintf("%d", clk.Now().Unix()-600)}},
			"20-os":       {Status: "ok", KV: map[string]string{"os.type": "linux", "os.id": "debian", "os.version": "12", "kernel.release": "6.1.0"}},
			"30-packages": {Status: "ok", KV: map[string]string{"pkg.manager": "dpkg", "pkg.inventory.sha256": pkgSHA, "pkg.inventory.count": "2"}},
			"40-logging":  {Status: "ok", KV: map[string]string{"log.syslog": "rsyslogd", "log.canary.nonce": nonce1, "log.canary.submitted": "yes"}},
		},
	}
	b1, _ := json.Marshal(snap1)
	r409, err := cli1.Post(ingressSrv.URL+"/v2/snapshot", "application/json", bytes.NewReader(b1))
	if err != nil || r409.StatusCode != http.StatusConflict {
		t.Fatalf("first snapshot without list = %v err=%v, want 409", r409, err)
	}
	r409.Body.Close()

	snap1.Lists = map[string][]string{pkgSHA: pkgs}
	b1Full, _ := json.Marshal(snap1)
	r204, err := cli1.Post(ingressSrv.URL+"/v2/snapshot", "application/json", bytes.NewReader(b1Full))
	if err != nil || r204.StatusCode != http.StatusNoContent {
		t.Fatalf("resend snapshot with list = %v err=%v, want 204", r204, err)
	}
	r204.Body.Close()

	// 7. Key Rotation: POST /v2/rotate with key1 -> reconnect with key2 -> key1 now rejected (401)!
	key2, _ := genSelfSignedCert(t, false)
	newSPKI := auth.CertSPKI(key2.Leaf)
	rotBody, _ := json.Marshal(map[string]string{"new_spki": newSPKI})
	rRot, err := cli1.Post(ingressSrv.URL+"/v2/rotate", "application/json", bytes.NewReader(rotBody))
	if err != nil || rRot.StatusCode != http.StatusNoContent {
		t.Fatalf("POST /v2/rotate = %v err=%v, want 204", rRot, err)
	}
	rRot.Body.Close()

	cli2 := mtlsClient(srvPool, key2)
	clk.Advance(time.Minute)
	nonce2 := "55555555666666667777777788888888"
	snap2 := *snap1
	snap2.Seq = 2
	snap2.CollectedAt = clk.Now().Unix()
	snap2.Lists = nil // already acked!
	snap2.Collectors = map[string]proto.CollectorResult{
		"00-identity": snap1.Collectors["00-identity"],
		"10-boot":     snap1.Collectors["10-boot"],
		"20-os":       snap1.Collectors["20-os"],
		"30-packages": snap1.Collectors["30-packages"],
		"40-logging":  {Status: "ok", KV: map[string]string{"log.syslog": "rsyslogd", "log.canary.nonce": nonce2, "log.canary.submitted": "yes"}},
	}
	b2, _ := json.Marshal(snap2)
	rKey2, err := cli2.Post(ingressSrv.URL+"/v2/snapshot", "application/json", bytes.NewReader(b2))
	if err != nil || rKey2.StatusCode != http.StatusNoContent {
		t.Fatalf("snapshot with rotated key2 = %v err=%v, want 204", rKey2, err)
	}
	rKey2.Body.Close()

	// Old key1 must now be rejected with 401!
	rOld, err := cli1.Post(ingressSrv.URL+"/v2/snapshot", "application/json", bytes.NewReader(b2))
	if err != nil || rOld.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old key1 after rotation commit = %v err=%v, want 401", rOld, err)
	}
	rOld.Body.Close()

	// 8. Deliver canary nonce1 via UDP syslog AND nonce2 via mock Axiom query-out -> srv.canary=ok!
	udpDial, err := net.Dial("udp", udpConn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(udpDial, "<134>1 2026-03-07T12:01:00Z web01 secmon-canary - - - secmon-canary asset=%s nonce=%s\n", assetID, nonce1)
	udpDial.Close()

	axiomSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"matches":[{"data":{"message":"secmon-canary nonce=%s"}}]}`, nonce2)
	}))
	defer axiomSrv.Close()
	axAdapter, err := canary.NewAxiomAdapter(axiomSrv.URL, "secmon-logs", "test-tok")
	if err != nil {
		t.Fatal(err)
	}
	poller := &canary.Poller{Adapter: axAdapter, Receiver: canaryRec, Clock: clk, Lookback: 10 * time.Minute}
	if n, err := poller.PollOnce(context.Background()); err != nil || n == 0 {
		t.Fatalf("axiom poll: n=%d err=%v", n, err)
	}
	if err := st.Sweep(polMgr.Current(), clk.Now()); err != nil {
		t.Fatal(err)
	}
	det, _ := st.GetAsset("*", assetID, false, 0, 0)
	if det.Asset.State["srv.canary"] != "ok" {
		t.Fatalf("expected srv.canary=ok after syslog+Axiom delivery, got %q", det.Asset.State["srv.canary"])
	}

	// 9. Vulnerability matching -> GET /v2/vulns -> KEV escalation -> vuln_exploited delivered on signed webhook!
	if err := vulnEng.EvaluateSubject(context.Background(), assetID, "package_change"); err != nil {
		t.Fatal(err)
	}
	readGet := func(path string) []byte {
		req, _ := http.NewRequest(http.MethodGet, readSrv.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+readResp.Token)
		r, err := http.DefaultClient.Do(req)
		if err != nil || r.StatusCode != http.StatusOK {
			t.Fatalf("GET %s failed: resp=%v err=%v", path, r, err)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		return b
	}
	var vq store.VulnQueryResult
	if err := json.Unmarshal(readGet("/v2/vulns?asset="+assetID+"&group_by=asset"), &vq); err != nil {
		t.Fatal(err)
	}
	if len(vq.ByAsset) != 1 || len(vq.ByAsset[0].CVEs) != 1 || vq.ByAsset[0].CVEs[0] != "CVE-2024-9001" {
		t.Fatalf("unexpected /v2/vulns result: %+v", vq)
	}

	// Escalate CVE-2024-9001 into CISA KEV -> vuln_exploited (crit) pushed to signed webhook!
	advDB.SetKEV(map[string]string{"CVE-2024-9001": "2026-03-07"})
	if err := vulnEng.EvaluateSubject(context.Background(), assetID, "kev_update"); err != nil {
		t.Fatal(err)
	}
	if _, err := pusher.FlushOnce(context.Background()); err != nil {
		t.Fatalf("webhook flush: %v", err)
	}
	whMu.Lock()
	foundExploited := false
	for _, ev := range whEvents {
		if ev["type"] == "com.uraeus.secmon.vuln_exploited" && ev["_time"] == ev["time"] {
			if data, ok := ev["data"].(map[string]any); ok && data["severity"] == "crit" {
				foundExploited = true
			}
		}
	}
	whMu.Unlock()
	if !foundExploited {
		t.Fatalf("expected signed vuln_exploited (crit) CloudEvent on webhook")
	}

	// 10. Advance clock into os_eol_warn_days (<=90d) AND past canary_max_age, then past EOL -> check /v2/conditions & MCP list_os_eol!
	eolSoonTime := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC) // 70 days before 2026-06-10
	clk.Set(eolSoonTime)
	// Push snapshot without 40-logging so asset stays alive while canary ages out & OS enters eol_soon.
	snap3 := snap2
	snap3.Seq = 3
	snap3.CollectedAt = clk.Now().Unix()
	delete(snap3.Collectors, "40-logging")
	b3, _ := json.Marshal(snap3)
	r3, err := cli2.Post(ingressSrv.URL+"/v2/snapshot", "application/json", bytes.NewReader(b3))
	if err != nil || r3.StatusCode != http.StatusNoContent {
		t.Fatalf("snap3 = %v err=%v", r3, err)
	}
	r3.Body.Close()
	if err := st.Sweep(polMgr.Current(), clk.Now()); err != nil {
		t.Fatal(err)
	}

	condBody := string(readGet("/v2/conditions"))
	if !strings.Contains(condBody, "canary") || !strings.Contains(condBody, "os_eol") {
		t.Fatalf("expected canary & os_eol firing conditions at eol_soon, got: %s", condBody)
	}

	// Advance past EOL date (2026-06-15) -> status becomes "eol" (crit) and visible in MCP list_os_eol!
	clk.Set(time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC))
	if err := st.Sweep(polMgr.Current(), clk.Now()); err != nil {
		t.Fatal(err)
	}
	mcpReq, _ := http.NewRequest(http.MethodPost, readSrv.URL+"/v2/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_os_eol","arguments":{}}}`))
	mcpReq.Header.Set("Authorization", "Bearer "+readResp.Token)
	mcpResp, err := http.DefaultClient.Do(mcpReq)
	if err != nil || mcpResp.StatusCode != http.StatusOK {
		t.Fatalf("MCP list_os_eol failed: resp=%v err=%v", mcpResp, err)
	}
	mcpBytes, _ := io.ReadAll(mcpResp.Body)
	mcpResp.Body.Close()
	if !strings.Contains(string(mcpBytes), `"support_status":"eol"`) || !strings.Contains(string(mcpBytes), `"eol_date":"2026-06-10"`) {
		t.Fatalf("unexpected MCP list_os_eol response: %s", mcpBytes)
	}

	// 11. Export CycloneDX and SPDX SBOM via Read API.
	cdxBytes := readGet("/v2/assets/" + assetID + "/sbom?format=cyclonedx")
	if !strings.Contains(string(cdxBytes), `"bomFormat":"CycloneDX"`) || !strings.Contains(string(cdxBytes), `pkg:deb/debian/openssl@3.0.11`) {
		t.Fatalf("unexpected CycloneDX SBOM: %s", cdxBytes)
	}
	spdxBytes := readGet("/v2/assets/" + assetID + "/sbom?format=spdx")
	if !strings.Contains(string(spdxBytes), `"spdxVersion":"SPDX-2.3"`) || !strings.Contains(string(spdxBytes), `pkg:deb/debian/bash@5.2.15`) {
		t.Fatalf("unexpected SPDX SBOM: %s", spdxBytes)
	}
}
