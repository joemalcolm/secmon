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

	srvCert, srvPool := makeServerCert(t, now)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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

	// 1. Reject TLS 1.1 client handshake (§7.1).
	oldTLS := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MaxVersion:   tls.VersionTLS11,
				RootCAs:      srvPool,
				Certificates: []tls.Certificate{leafGood},
			},
		},
	}
	if _, err := oldTLS.Get(srv.URL); err == nil {
		t.Fatal("expected TLS 1.1 handshake to be rejected")
	}

	// 2. Reject TLS 1.2 with non-AEAD cipher suite.
	nonAEAD := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS12,
				MaxVersion:   tls.VersionTLS12,
				CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA},
				RootCAs:      srvPool,
				Certificates: []tls.Certificate{leafGood},
			},
		},
	}
	if _, err := nonAEAD.Get(srv.URL); err == nil {
		t.Fatal("expected non-AEAD TLS 1.2 cipher to be rejected")
	}

	// 3. Valid Mode 2 cert with RFC 4151 tag URI SAN succeeds.
	goodClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS12,
				RootCAs:      srvPool,
				Certificates: []tls.Certificate{leafGood},
			},
		},
	}
	resp, err := goodClient.Get(srv.URL)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("Mode 2 valid cert failed: resp=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// 4. Untrusted CA cert rejected with 401.
	badClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS12,
				RootCAs:      srvPool,
				Certificates: []tls.Certificate{leafUntrusted},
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
