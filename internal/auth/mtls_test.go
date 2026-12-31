package auth

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/store"
)

func TestMTLS_TLSVersionAndMode2URISAN(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "secmon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Now().UTC()
	caPool, leafGood := makeCAAndLeaf(t, now, TagURIPrefix+"linux:dmi:abc123")
	_, leafSPIFFE := makeCAAndLeaf(t, now, "spiffe://uraeus.com/ns/prod/sa/web")
	// Re-sign SPIFFE leaf under same CA? Let's test SPIFFE mapper with its own CA pool too:
	spiffePool, leafSpiffeSigned := makeCAAndLeaf(t, now, "spiffe://uraeus.com/ns/prod/sa/web")
	_ = leafSPIFFE
	_, leafUntrusted := makeCAAndLeaf(t, now, TagURIPrefix+"linux:dmi:evil")
	// Add both CAs to mode2 pool? Better: keep caPool separate from untrusted!
	_ = spiffePool

	au := NewAuthenticator(st, clock.NewFake(now), &Mode2Config{
		ClientCAs: caPool,
	})

	var negotiatedVersion uint16
	var negotiatedCurve tls.CurveID
	srvCert, srvPool := makeServerCert(t, now)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			negotiatedVersion = r.TLS.Version
			negotiatedCurve = r.TLS.CurveID
		}
		rep, _, err := au.AuthenticateReporter(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(rep))
	}))
	srv.TLS = IngressTLSConfig(srvCert)
	srv.StartTLS()
	defer srv.Close()

	// 1. Reject TLS 1.2 client handshake (D35: TLS 1.3 + hybrid PQC required).
	oldTLS := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS12,
				MaxVersion:   tls.VersionTLS12,
				RootCAs:      srvPool,
				Certificates: []tls.Certificate{leafGood},
			},
		},
	}
	if _, err := oldTLS.Get(srv.URL); err == nil {
		t.Fatal("expected TLS 1.2 handshake to be rejected")
	}

	// 2. Reject classical-only TLS 1.3 key exchange (no ML-KEM downgrade allowed, D35).
	classicalOnly := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
				RootCAs:          srvPool,
				Certificates:     []tls.Certificate{leafGood},
			},
		},
	}
	if _, err := classicalOnly.Get(srv.URL); err == nil {
		t.Fatal("expected classical-only TLS 1.3 handshake to be rejected")
	}

	// 3. Valid Mode 2 cert negotiates TLS 1.3 + SecP384r1MLKEM1024 hybrid PQC key exchange.
	goodClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: IngressCurvePreferences,
				RootCAs:          srvPool,
				Certificates:     []tls.Certificate{leafGood},
			},
		},
	}
	resp, err := goodClient.Get(srv.URL)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("Mode 2 valid cert failed: resp=%v err=%v", resp, err)
	}
	resp.Body.Close()
	if negotiatedVersion != tls.VersionTLS13 {
		t.Fatalf("negotiated TLS version = %#x, want TLS 1.3 (%#x)", negotiatedVersion, tls.VersionTLS13)
	}
	if negotiatedCurve != tls.SecP384r1MLKEM1024 {
		t.Fatalf("negotiated CurveID = %v, want SecP384r1MLKEM1024", negotiatedCurve)
	}

	// 4. Untrusted CA cert rejected with 401.
	badClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: IngressCurvePreferences,
				RootCAs:          srvPool,
				Certificates:     []tls.Certificate{leafUntrusted},
			},
		},
	}
	resp2, err := badClient.Get(srv.URL)
	if err != nil || resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("untrusted Mode 2 CA should be 401, got %v err=%v", resp2, err)
	}
	resp2.Body.Close()

	// 5. SPIFFE URI SAN mapping.
	auSpiffe := NewAuthenticator(st, clock.NewFake(now), &Mode2Config{
		ClientCAs: spiffePool,
		SPIFFEMapper: func(u string) (string, bool) {
			if rest, ok := strings.CutPrefix(u, "spiffe://uraeus.com/ns/"); ok {
				return "k8s:" + rest, true
			}
			return "", false
		},
	})
	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leafSpiffeSigned.Leaf}}
	rep, _, err := auSpiffe.AuthenticateReporter(req2)
	if err != nil || rep != "k8s:prod/sa/web" {
		t.Fatalf("SPIFFE auth = (%q, %v), want k8s:prod/sa/web", rep, err)
	}
}
