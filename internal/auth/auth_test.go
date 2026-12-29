package auth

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
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/store"
)

func makeSelfSignedClient(t *testing.T, now time.Time) (tls.Certificate, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "client"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, CertSPKI(leaf)
}

func makeCAAndLeaf(t *testing.T, now time.Time, uris ...string) (*x509.CertPool, tls.Certificate) {
	t.Helper()
	caPub, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPub, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	leafPub, leafPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var parsedURIs []*url.URL
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		parsedURIs = append(parsedURIs, u)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "mode2-client"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         parsedURIs,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafPub, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(leafDER)
	return pool, tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafPriv, Leaf: leaf}
}

func makeServerCert(t *testing.T, now time.Time) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: c}, pool
}

func TestMode1_EnrolReenrolGroupCapAndRotation(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "secmon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Now().UTC()
	clk := clock.NewFake(now)
	au := NewAuthenticator(st, clk, nil)

	srvCert, srvPool := makeServerCert(t, now)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v2/enrol", au.EnrolHandler)
	mux.HandleFunc("POST /v2/rotate", au.RotateHandler)
	mux.HandleFunc("GET /whoami", func(w http.ResponseWriter, r *http.Request) {
		rep, _, err := au.AuthenticateReporter(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(rep))
	})

	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = IngressTLSConfig(srvCert)
	srv.StartTLS()
	defer srv.Close()

	httpFor := func(c tls.Certificate) *http.Client {
		return &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion:   tls.VersionTLS12,
					RootCAs:      srvPool,
					Certificates: []tls.Certificate{c},
				},
			},
		}
	}

	postJSON := func(hc *http.Client, path string, v any) int {
		b, _ := json.Marshal(v)
		resp, err := hc.Post(srv.URL+path, "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}

	// Mint reusable group token with max_active_subjects = 1.
	groupTok, _ := GenerateToken()
	if err := st.CreateEnrolToken(store.EnrolTokenRecord{
		TokenHash:         HashToken(groupTok),
		ScopePattern:      "container:docker:*",
		Attrs:             store.ClassificationAttrs{Kind: "container", Profile: "system", Lifecycle: "ephemeral", Group: "web/frontend"},
		MaxUses:           10,
		MaxActiveSubjects: 1,
		ExpiresAt:         now.Add(time.Hour).Unix(),
		CreatedAt:         now.Unix(),
	}); err != nil {
		t.Fatal(err)
	}

	c1, _ := makeSelfSignedClient(t, now)
	c2, spki2 := makeSelfSignedClient(t, now)
	c3, spki3 := makeSelfSignedClient(t, now)

	// Enrol c1 -> 204.
	if code := postJSON(httpFor(c1), "/v2/enrol", map[string]string{"token": groupTok, "asset_id": "container:docker:aaa"}); code != http.StatusNoContent {
		t.Fatalf("enrol c1 = %d, want 204", code)
	}
	// Second subject with same reusable token exceeds max_active_subjects=1 -> 403.
	if code := postJSON(httpFor(c2), "/v2/enrol", map[string]string{"token": groupTok, "asset_id": "container:docker:bbb"}); code != http.StatusForbidden {
		t.Fatalf("enrol c2 past max_active_subjects = %d, want 403", code)
	}
	// Re-enrolling c1's existing ID with normal (non-reenrol) token -> 403 (§7.1 item 4).
	if code := postJSON(httpFor(c2), "/v2/enrol", map[string]string{"token": groupTok, "asset_id": "container:docker:aaa"}); code != http.StatusForbidden {
		t.Fatalf("re-enrol without re-enrol token = %d, want 403", code)
	}

	// Mint explicit re-enrol token -> c2 takes over container:docker:aaa cleanly.
	reenrolTok, _ := GenerateToken()
	if err := st.CreateEnrolToken(store.EnrolTokenRecord{
		TokenHash:    HashToken(reenrolTok),
		ScopePattern: "container:docker:aaa",
		IsReenrol:    true,
		MaxUses:      1,
		ExpiresAt:    now.Add(time.Hour).Unix(),
		CreatedAt:    now.Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	if code := postJSON(httpFor(c2), "/v2/enrol", map[string]string{"token": reenrolTok, "asset_id": "container:docker:aaa"}); code != http.StatusNoContent {
		t.Fatalf("re-enrol c2 = %d, want 204", code)
	}
	if n, _ := st.CountEventsByType("container:docker:aaa", "reporter_reenrolled"); n != 1 {
		t.Fatalf("expected 1 reporter_reenrolled event, got %d", n)
	}

	// Rotate c2 -> c3, reject concurrent second rotate (409), promote on first use of c3.
	if code := postJSON(httpFor(c2), "/v2/rotate", map[string]string{"new_spki": spki3}); code != http.StatusNoContent {
		t.Fatalf("rotate c2->c3 = %d, want 204", code)
	}
	if code := postJSON(httpFor(c2), "/v2/rotate", map[string]string{"new_spki": spki2}); code != http.StatusConflict {
		t.Fatalf("concurrent rotate = %d, want 409", code)
	}
	// First request with c3 promotes spki3 and invalidates spki2.
	resp, err := httpFor(c3).Get(srv.URL + "/whoami")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("c3 whoami failed: resp=%v err=%v", resp, err)
	}
	resp.Body.Close()
	respOld, err := httpFor(c2).Get(srv.URL + "/whoami")
	if err != nil || respOld.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old key c2 should be unauthorized after rotation, got %v err=%v", respOld, err)
	}
	respOld.Body.Close()

	// Rotate c3 -> c1, advance fake clock past 24h TTL -> unused pending key expires.
	_, spki1 := makeSelfSignedClient(t, now)
	if code := postJSON(httpFor(c3), "/v2/rotate", map[string]string{"new_spki": spki1}); code != http.StatusNoContent {
		t.Fatalf("rotate c3->c1 = %d, want 204", code)
	}
	clk.Advance(24*time.Hour + time.Second)
	if _, err := st.AuthenticateSPKI(spki1, clk.Now().Unix()); err == nil {
		t.Fatal("expected pending rotation key to expire after 24h")
	}

	// Handler validation & rate-limit paths:
	// - oversized enrol body -> 413
	bigReq := bytes.NewReader(bytes.Repeat([]byte("a"), 5000))
	rBig, err := httpFor(c3).Post(srv.URL+"/v2/enrol", "application/json", bigReq)
	if err != nil || rBig.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized enrol = %v err=%v, want 413", rBig, err)
	}
	rBig.Body.Close()

	// - bad JSON / unknown field / bad asset_id on enrol -> 400
	if code := postJSON(httpFor(c3), "/v2/enrol", map[string]string{"token": "x", "asset_id": "BAD", "extra": "1"}); code != http.StatusBadRequest {
		t.Fatalf("bad enrol payload = %d, want 400", code)
	}
	// - unknown token -> 401
	if code := postJSON(httpFor(c3), "/v2/enrol", map[string]string{"token": "no-such-token", "asset_id": "linux:dmi:x"}); code != http.StatusUnauthorized {
		t.Fatalf("unknown enrol token = %d, want 401", code)
	}
	// - oversized rotate body -> 413; bad new_spki -> 400
	rBigRot, err := httpFor(c3).Post(srv.URL+"/v2/rotate", "application/json", bytes.NewReader(bytes.Repeat([]byte("a"), 5000)))
	if err != nil || rBigRot.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized rotate = %v err=%v, want 413", rBigRot, err)
	}
	rBigRot.Body.Close()
	if code := postJSON(httpFor(c3), "/v2/rotate", map[string]string{"new_spki": "short"}); code != http.StatusBadRequest {
		t.Fatalf("bad new_spki = %d, want 400", code)
	}

	// - Per-IP enrol rate limit (10/min) -> 429 once exceeded.
	got429 := false
	for i := 0; i < 15; i++ {
		if code := postJSON(httpFor(c3), "/v2/enrol", map[string]string{"token": "x", "asset_id": "linux:dmi:rl"}); code == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected 429 from per-IP enrol rate limiter")
	}

	// Direct AuthenticateReadToken & FormatSPKIShort coverage.
	rawRT, _ := GenerateToken()
	_ = st.CreateReadToken(HashToken(rawRT), "mcp", "web/*", clk.Now().Unix())
	reqNoHdr := httptest.NewRequest(http.MethodGet, "/", nil)
	if _, err := AuthenticateReadToken(st, reqNoHdr); err == nil {
		t.Fatal("expected error for missing Authorization header")
	}
	reqGood := httptest.NewRequest(http.MethodGet, "/", nil)
	reqGood.Header.Set("Authorization", "Bearer "+rawRT)
	if rec, err := AuthenticateReadToken(st, reqGood); err != nil || rec.GroupGlob != "web/*" {
		t.Fatalf("AuthenticateReadToken = (%+v, %v)", rec, err)
	}
	if FormatSPKIShort("0123456789abcdef") != "0123456789ab" || FormatSPKIShort("abc") != "abc" {
		t.Fatal("FormatSPKIShort failed")
	}
}
