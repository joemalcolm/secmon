package canary_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/joemalcolm/secmon/internal/api"
	"github.com/joemalcolm/secmon/internal/auth"
	"github.com/joemalcolm/secmon/internal/canary"
	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/jcs"
	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/proto"
	"github.com/joemalcolm/secmon/internal/store"
)

func makeSnapWithCanary(id string, seq uint64, now time.Time, pkgHash string, purls []string, nonce, local string) *proto.Snapshot {
	cols := map[string]proto.CollectorResult{
		"00-identity": {Status: "ok", KV: map[string]string{
			"asset.id":        id,
			"asset.id_source": "dmi-uuid",
			"asset.kind":      "vm",
			"asset.profile":   "system",
			"asset.lifecycle": "long",
			"host.name":       "web-01",
			"host.arch":       "amd64",
		}},
		"10-boot": {Status: "ok", KV: map[string]string{
			"boot.id":   "b1",
			"boot.time": "1700000000",
		}},
		"20-os": {Status: "ok", KV: map[string]string{
			"os.type":        "linux",
			"os.id":          "debian",
			"os.version":     "12",
			"kernel.name":    "Linux",
			"kernel.release": "6.1.0",
		}},
		"30-packages": {Status: "ok", KV: map[string]string{
			"pkg.manager":          "dpkg",
			"pkg.inventory.sha256": pkgHash,
			"pkg.inventory.count":  "1",
		}},
		"agent": {Status: "ok", KV: map[string]string{
			"agent.version":  "0.2.0",
			"agent.interval": "300",
		}},
	}
	if nonce != "" {
		logKV := map[string]string{
			"log.syslog":           "rsyslogd",
			"log.forwarder":        "vector",
			"log.canary.nonce":     nonce,
			"log.canary.submitted": "yes",
		}
		if local != "" {
			logKV["log.canary.local"] = local
		}
		cols["40-logging"] = proto.CollectorResult{Status: "ok", KV: logKV}
	}
	s := &proto.Snapshot{
		Proto:       2,
		AssetID:     id,
		Seq:         seq,
		CollectedAt: now.Unix(),
		Collectors:  cols,
	}
	if purls != nil {
		s.Lists = map[string][]string{pkgHash: purls}
	}
	return s
}

func TestCanaryEval_EarlyArrivalMaxAgeAntiEvasionAndHTTPCanary(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "secmon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	t0 := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	clk := clock.NewFake(t0)
	ring := canary.NewEarlyRing(clk, 128, 5*time.Minute)
	st.SetEarlyCanaryLookup(ring)
	rec := canary.NewReceiver(st, ring, clk)
	pol := policy.DefaultPolicy()

	purls := []string{"pkg:deb/debian/bash@5.2"}
	pkgHash, _ := jcs.HashStringSlice(purls)

	// 1. Canary arrives 10s BEFORE its snapshot -> held in EarlyRing, reconciled on ingest -> srv.canary=ok!
	nEarly := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if err := rec.Observe(nEarly, "syslog-udp:10.0.0.5"); err != nil {
		t.Fatal(err)
	}
	tSnap := t0.Add(10 * time.Second)
	clk.Set(tSnap)
	s1 := makeSnapWithCanary("linux:dmi:h1", 1, tSnap, pkgHash, purls, nEarly, "found")
	if _, err := st.IngestSnapshot(s1, "linux:dmi:h1", "10.0.0.5", pol, tSnap); err != nil {
		t.Fatal(err)
	}
	if err := st.Sweep(pol, tSnap); err != nil {
		t.Fatal(err)
	}
	var cStatus string
	_ = st.DB().QueryRow(`SELECT value FROM state WHERE subject='linux:dmi:h1' AND key='srv.canary' AND valid_to IS NULL`).Scan(&cStatus)
	if cStatus != "ok" {
		t.Fatalf("after early-arrival reconciliation srv.canary = %q, want ok", cStatus)
	}

	// 2. Anti-evasion (§10 item 3): compromised host stops running 40-logging while
	//    keeping liveness alive via snapshots every 5m. Past canary_max_age (3*5m + 2m = 17m),
	//    srv.canary MUST flip ok -> missing with local diagnostic!
	for step := 1; step <= 4; step++ {
		ts := tSnap.Add(time.Duration(step) * 5 * time.Minute)
		clk.Set(ts)
		sNoLog := makeSnapWithCanary("linux:dmi:h1", uint64(step+1), ts, pkgHash, nil, "", "")
		if _, err := st.IngestSnapshot(sNoLog, "linux:dmi:h1", "10.0.0.5", pol, ts); err != nil {
			t.Fatal(err)
		}
		if err := st.Sweep(pol, ts); err != nil {
			t.Fatal(err)
		}
	}
	_ = st.DB().QueryRow(`SELECT value FROM state WHERE subject='linux:dmi:h1' AND key='srv.canary' AND valid_to IS NULL`).Scan(&cStatus)
	if cStatus != "missing" {
		t.Fatalf("after omitting 40-logging past canary_max_age, srv.canary = %q, want missing", cStatus)
	}
	var detail string
	if err := st.DB().QueryRow(`SELECT detail FROM events WHERE subject='linux:dmi:h1' AND type='canary_missing' ORDER BY id DESC LIMIT 1`).Scan(&detail); err != nil {
		t.Fatalf("expected canary_missing event: %v", err)
	}
	if !strings.Contains(detail, "last seen: none") {
		t.Fatalf("expected 'last seen: none' after 40-logging removed, got %q", detail)
	}

	// 3. Recovery via authenticated POST /v2/canary over mTLS!
	tRec := tSnap.Add(25 * time.Minute)
	clk.Set(tRec)
	nRec := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	sRec := makeSnapWithCanary("linux:dmi:h1", 6, tRec, pkgHash, nil, nRec, "found")
	if _, err := st.IngestSnapshot(sRec, "linux:dmi:h1", "10.0.0.5", pol, tRec); err != nil {
		t.Fatal(err)
	}

	// Spin up mTLS ingress mux with POST /v2/canary.
	srvCert, srvPool := makeSelfCert(t, true)
	cliCert, _ := makeSelfCert(t, false)
	tokHash := auth.HashToken("tok-canary")
	_ = st.CreateEnrolToken(store.EnrolTokenRecord{
		TokenHash: tokHash, ScopePattern: "linux:dmi:*", MaxUses: 1, ExpiresAt: tRec.Add(time.Hour).Unix(), CreatedAt: tRec.Unix(),
	})
	if _, err := st.EnrolReporter(tokHash, "linux:dmi:h1", auth.CertSPKI(cliCert.Leaf), "127.0.0.1", tRec.Unix()); err != nil {
		t.Fatal(err)
	}
	au := auth.NewAuthenticator(st, clk, nil)
	ingSrv := httptest.NewUnstartedServer(api.NewIngressMux(au, nil, rec))
	ingSrv.TLS = auth.IngressTLSConfig(srvCert)
	ingSrv.StartTLS()
	defer ingSrv.Close()

	hc := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: srvPool, Certificates: []tls.Certificate{cliCert}},
		},
	}
	payload, _ := json.Marshal(map[string]string{"nonce": nRec, "via": "http:axiom-monitor"})
	resp, err := hc.Post(ingSrv.URL+"/v2/canary", "application/json", bytes.NewReader(payload))
	if err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST /v2/canary = %v err=%v, want 204", resp, err)
	}
	resp.Body.Close()

	if err := st.Sweep(pol, tRec.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	_ = st.DB().QueryRow(`SELECT value FROM state WHERE subject='linux:dmi:h1' AND key='srv.canary' AND valid_to IS NULL`).Scan(&cStatus)
	if cStatus != "ok" {
		t.Fatalf("after POST /v2/canary recovery srv.canary = %q, want ok", cStatus)
	}
	if n, _ := st.CountEventsByType("linux:dmi:h1", "canary_recovered"); n != 1 {
		t.Fatalf("expected 1 canary_recovered event, got %d", n)
	}
}

func makeSelfCert(t *testing.T, isServer bool) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test"},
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
