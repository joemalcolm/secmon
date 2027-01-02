package api

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/joemalcolm/secmon/internal/auth"
	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/jcs"
	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/proto"
	"github.com/joemalcolm/secmon/internal/store"
)

func TestReporterGate_RateAndConcurrencyLimits(t *testing.T) {
	clk := clock.NewFake(time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC))
	gate := NewReporterGate(clk, 30*time.Second, 3)

	// Concurrency cap: max 1 in-flight per reporter while another reporter succeeds.
	rel1, ok := gate.Acquire("rep-a")
	if !ok {
		t.Fatal("first Acquire(rep-a) should succeed")
	}
	if _, ok := gate.Acquire("rep-a"); ok {
		t.Fatal("concurrent second Acquire(rep-a) MUST be rejected")
	}
	relB, ok := gate.Acquire("rep-b")
	if !ok {
		t.Fatal("Acquire(rep-b) should succeed independently while rep-a is in flight")
	}
	rel1()
	relB()

	// Burst of 3 (already used 1 token on rep-a -> 2 remaining -> 4th rejected).
	for i := 0; i < 2; i++ {
		rel, ok := gate.Acquire("rep-a")
		if !ok {
			t.Fatalf("burst token %d should succeed", i+2)
		}
		rel()
	}
	if _, ok := gate.Acquire("rep-a"); ok {
		t.Fatal("4th snapshot within burst window MUST be rejected (429)")
	}

	// Advance clock 30s -> 1 token refills.
	clk.Advance(30 * time.Second)
	rel, ok := gate.Acquire("rep-a")
	if !ok {
		t.Fatal("expected token refill after 30s")
	}
	rel()
}

func TestIngressHandler_409Dedup403And429OverMTLS(t *testing.T) {
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "secmon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	polMgr, err := policy.NewManager("")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	clk := clock.NewFake(now)
	au := auth.NewAuthenticator(st, clk, nil)
	gate := NewReporterGate(clk, 30*time.Second, 3)

	srvCert, srvPool := makeTestCert(t, true)
	handler := NewSnapshotIngestHandler(st, polMgr, clk, gate, nil)
	srv := httptest.NewUnstartedServer(NewIngressMux(au, handler))
	srv.TLS = auth.IngressTLSConfig(srvCert)
	srv.StartTLS()
	defer srv.Close()

	repCert, _ := makeTestCert(t, false)
	spki := auth.CertSPKI(repCert.Leaf)
	tokHash := auth.HashToken("tok")
	if err := st.CreateEnrolToken(store.EnrolTokenRecord{
		TokenHash: tokHash, ScopePattern: "linux:dmi:*", MaxUses: 1, ExpiresAt: now.Add(time.Hour).Unix(), CreatedAt: now.Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.EnrolReporter(tokHash, "linux:dmi:h1", spki, "127.0.0.1", now.Unix()); err != nil {
		t.Fatal(err)
	}

	hc := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: srvPool, Certificates: []tls.Certificate{repCert}},
		},
	}

	purls := []string{"pkg:deb/debian/bash@5.2"}
	h, _ := jcs.HashStringSlice(purls)
	postSnap := func(snap proto.Snapshot) (int, []byte) {
		b, _ := json.Marshal(snap)
		resp, err := hc.Post(srv.URL+"/v2/snapshot", "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return resp.StatusCode, buf.Bytes()
	}

	// 1. Missing list -> 409 {"missing_lists":[h]}.
	s1 := proto.Snapshot{
		Proto:       2,
		AssetID:     "linux:dmi:h1",
		Seq:         1,
		CollectedAt: now.Unix(),
		Collectors: map[string]proto.CollectorResult{
			"00-identity": {Status: "ok", KV: map[string]string{"asset.id": "linux:dmi:h1", "pkg.inventory.sha384": h, "pkg.inventory.count": "1"}},
		},
	}
	code, body := postSnap(s1)
	if code != http.StatusConflict || !bytes.Contains(body, []byte(h)) {
		t.Fatalf("missing list: code=%d body=%s, want 409 with %s", code, string(body), h)
	}

	// 2. Resend with list -> 204.
	s1.Lists = map[string][]string{h: purls}
	if code, body := postSnap(s1); code != http.StatusNoContent {
		t.Fatalf("resend with list: code=%d body=%s, want 204", code, string(body))
	}

	// 3. Ungranted subject -> 403.
	sOther := proto.Snapshot{
		Proto:       2,
		AssetID:     "linux:dmi:other",
		Seq:         1,
		CollectedAt: now.Unix(),
		Collectors: map[string]proto.CollectorResult{
			"00-identity": {Status: "ok", KV: map[string]string{"asset.id": "linux:dmi:other"}},
		},
	}
	if code, _ := postSnap(sOther); code != http.StatusForbidden {
		t.Fatalf("ungranted subject: code=%d, want 403", code)
	}

	// 4. 4th request inside 30s burst window -> 429!
	if code, _ := postSnap(s1); code != http.StatusTooManyRequests {
		t.Fatalf("4th burst request: code=%d, want 429", code)
	}
}
