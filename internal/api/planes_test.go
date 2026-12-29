package api

import (
	"bytes"
	"context"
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
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/joemalcolm/secmon/internal/auth"
	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/proto"
	"github.com/joemalcolm/secmon/internal/store"
)

func makeTestCert(t *testing.T, isServer bool) (tls.Certificate, *x509.CertPool) {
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

func TestPlanes_StrictSeparationAndBodyLimits(t *testing.T) {
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "secmon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	polPath := filepath.Join(tmp, "policy.toml")
	if err := os.WriteFile(polPath, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	polMgr, err := policy.NewManager(polPath)
	if err != nil {
		t.Fatal(err)
	}
	clk := clock.NewFake(time.Now().UTC())
	au := auth.NewAuthenticator(st, clk, nil)

	// Start Plane 3: Admin Unix socket (verify 0600 mode).
	sockPath := filepath.Join(tmp, "admin.sock")
	adminLn, err := ListenAdminSocket(sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer adminLn.Close()
	fi, err := os.Stat(sockPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("admin socket perms = %o, want 0600", fi.Mode().Perm())
	}
	adminSrv := NewHTTPServer("", NewAdminMux(st, polMgr, clk), nil)
	go func() { _ = adminSrv.Serve(adminLn) }()
	defer adminSrv.Close()

	// Verify explicit HTTP server timeouts are non-zero.
	if adminSrv.ReadHeaderTimeout == 0 || adminSrv.ReadTimeout == 0 || adminSrv.WriteTimeout == 0 || adminSrv.IdleTimeout == 0 {
		t.Fatalf("expected non-zero HTTP server timeouts: %+v", adminSrv)
	}

	// Mint an enrolment token and a group-scoped read token via Admin Unix socket.
	var enrolResp, readResp AdminTokenResp
	if err := AdminCall(context.Background(), sockPath, "/admin/enrol-token", AdminEnrolTokenReq{
		ScopePattern: "linux:dmi:*",
		Attrs:        store.ClassificationAttrs{Kind: "vm", Profile: "system", Lifecycle: "long", Group: "web/prod"},
		MaxUses:      1,
		TTLSeconds:   3600,
	}, &enrolResp); err != nil {
		t.Fatalf("admin enrol-token: %v", err)
	}
	if err := AdminCall(context.Background(), sockPath, "/admin/read-token", AdminReadTokenReq{
		Name:      "readonly-ui",
		GroupGlob: "web/*",
	}, &readResp); err != nil {
		t.Fatalf("admin read-token: %v", err)
	}

	// Start Plane 1: Reporter Ingress (mTLS write-only).
	srvCert, srvPool := makeTestCert(t, true)
	ingressSrv := httptest.NewUnstartedServer(NewIngressMux(au, nil))
	ingressSrv.TLS = auth.IngressTLSConfig(srvCert)
	ingressSrv.StartTLS()
	defer ingressSrv.Close()

	// Start Plane 2: Read & LLM plane (read-only tokens).
	readSrv := httptest.NewServer(NewReadMux(st, polMgr))
	defer readSrv.Close()

	// Enrol a reporter with a self-signed Ed25519 cert on Plane 1.
	repCert, _ := makeTestCert(t, false)
	repHTTP := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS12,
				RootCAs:      srvPool,
				Certificates: []tls.Certificate{repCert},
			},
		},
	}
	enrolBody, _ := json.Marshal(map[string]string{"token": enrolResp.Token, "asset_id": "linux:dmi:web01"})
	resp, err := repHTTP.Post(ingressSrv.URL+"/v2/enrol", "application/json", bytes.NewReader(enrolBody))
	if err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("enrol failed: resp=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// 1. Reporter cert CANNOT access Read/MCP routes on Plane 1 (404) or Plane 2 (401).
	for _, p := range []string{"/v2/assets", "/v2/events", "/v2/vulns", "/v2/summary", "/v2/conditions"} {
		r1, err := repHTTP.Get(ingressSrv.URL + p)
		if err != nil || r1.StatusCode != http.StatusNotFound {
			t.Errorf("ingress %s: got %v err=%v, want 404", p, r1, err)
		}
		if r1 != nil {
			r1.Body.Close()
		}
		r2, err := repHTTP.Get(readSrv.URL + p)
		if err != nil || r2.StatusCode != http.StatusUnauthorized {
			t.Errorf("read plane %s without read token: got %v err=%v, want 401", p, r2, err)
		}
		if r2 != nil {
			r2.Body.Close()
		}
	}

	// 2. Read-only token works on Plane 2 (with CSP & nosniff headers), CANNOT mutate or use Plane 1.
	reqRead, _ := http.NewRequest(http.MethodGet, readSrv.URL+"/v2/vulns", nil)
	reqRead.Header.Set("Authorization", "Bearer "+readResp.Token)
	rRead, err := http.DefaultClient.Do(reqRead)
	if err != nil || rRead.StatusCode != http.StatusOK {
		t.Fatalf("read token on /v2/vulns failed: resp=%v err=%v", rRead, err)
	}
	if rRead.Header.Get("X-Content-Type-Options") != "nosniff" || rRead.Header.Get("Content-Security-Policy") == "" {
		t.Fatalf("missing security headers on read plane: %v", rRead.Header)
	}
	rRead.Body.Close()

	reqMut, _ := http.NewRequest(http.MethodPost, readSrv.URL+"/v2/assets", bytes.NewReader([]byte("{}")))
	reqMut.Header.Set("Authorization", "Bearer "+readResp.Token)
	rMut, err := http.DefaultClient.Do(reqMut)
	if err != nil || rMut.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /v2/assets on read plane = %v (err=%v), want 405", rMut, err)
	}
	rMut.Body.Close()

	// Read token without client cert rejected on Plane 1.
	unauthClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: srvPool}}}
	reqIng, _ := http.NewRequest(http.MethodPost, ingressSrv.URL+"/v2/snapshot", bytes.NewReader([]byte("{}")))
	reqIng.Header.Set("Authorization", "Bearer "+readResp.Token)
	if _, err := unauthClient.Do(reqIng); err == nil {
		t.Fatal("expected mTLS handshake failure when read token connects to ingress without client cert")
	}

	// 3. >16 MiB snapshot body returns 413 Request Entity Too Large (§6.5).
	oversized := bytes.NewReader(make([]byte, proto.MaxSnapshotBytes+1024))
	rBig, err := repHTTP.Post(ingressSrv.URL+"/v2/snapshot", "application/json", oversized)
	if err != nil || rBig.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized snapshot = %v (err=%v), want 413", rBig, err)
	}
	rBig.Body.Close()

	// 4. Admin reclassification, policy reload, and pin revocation work live over Unix socket.
	if err := AdminCall(context.Background(), sockPath, "/admin/reclassify", AdminReclassifyReq{
		Subject: "linux:dmi:web01",
		Attrs:   store.ClassificationAttrs{Group: "db/prod", SupportTier: "esm"},
	}, nil); err != nil {
		t.Fatalf("admin reclassify: %v", err)
	}
	if err := AdminCall(context.Background(), sockPath, "/admin/reload-policy", nil, nil); err != nil {
		t.Fatalf("admin reload-policy: %v", err)
	}
	if err := AdminCall(context.Background(), sockPath, "/admin/revoke-pin", AdminRevokePinReq{Reporter: "linux:dmi:web01"}, nil); err != nil {
		t.Fatalf("admin revoke-pin: %v", err)
	}
	// Revoked reporter is now 401 on Plane 1.
	rRev, err := repHTTP.Post(ingressSrv.URL+"/v2/snapshot", "application/json", bytes.NewReader([]byte("{}")))
	if err != nil || rRev.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked reporter on /v2/snapshot = %v (err=%v), want 401", rRev, err)
	}
	rRev.Body.Close()
}
