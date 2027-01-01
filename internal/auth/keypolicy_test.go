package auth

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/store"
)

func makeTypedClientCert(t *testing.T, pub crypto.PublicKey, priv crypto.Signer, now time.Time) tls.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "secmon-client"},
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
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}
}

func makeP384ClientCert(t *testing.T, now time.Time) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return makeTypedClientCert(t, &priv.PublicKey, priv, now)
}

func makeEd25519ClientCert(t *testing.T, now time.Time) tls.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return makeTypedClientCert(t, pub, priv, now)
}

func makeP256ClientCert(t *testing.T, now time.Time) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return makeTypedClientCert(t, &priv.PublicKey, priv, now)
}

func TestValidateClientPublicKey_Algorithms(t *testing.T) {
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	rsa2048, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsa3072, _ := rsa.GenerateKey(rand.Reader, 3072)

	for name, pub := range map[string]crypto.PublicKey{
		"ecdsa-p384": &p384.PublicKey,
		"ecdsa-p521": &p521.PublicKey,
		"rsa-3072":   &rsa3072.PublicKey,
	} {
		if err := ValidateClientPublicKey(pub); err != nil {
			t.Errorf("%s should be accepted, got error: %v", name, err)
		}
	}
	for name, pub := range map[string]crypto.PublicKey{
		"ecdsa-p256": &p256.PublicKey,
		"ed25519":    edPub,
		"rsa-2048":   &rsa2048.PublicKey,
	} {
		if err := ValidateClientPublicKey(pub); err == nil {
			t.Errorf("%s should be rejected under strong-key policy", name)
		}
	}
}

func TestRejectWeakKeys_EnrolMode2AndLegacyUpgrade(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "kp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Now().UTC()
	clk := clock.NewFake(now)

	// Build Mode 2 CA with one P-256 leaf (rejected) and one P-384 leaf (accepted).
	caPriv, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caPriv.PublicKey, caPriv)
	caCert, _ := x509.ParseCertificate(caDER)
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	signLeaf := func(pub crypto.PublicKey, uri string) *x509.Certificate {
		u, _ := url.Parse(uri)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf"},
			URIs: []*url.URL{u}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caPriv)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}

	p256Key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384Key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	mode2Weak := signLeaf(&p256Key.PublicKey, TagURIPrefix+"linux:dmi:m2weak")
	mode2Strong := signLeaf(&p384Key.PublicKey, TagURIPrefix+"linux:dmi:m2strong")

	au := NewAuthenticator(st, clk, &Mode2Config{ClientCAs: caPool})
	au.RejectWeakKeys = true

	// 1. Mode 2 rejects P-256 leaf and accepts P-384 leaf.
	reqW := httptest.NewRequest(http.MethodPost, "/v2/snapshot", nil)
	reqW.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{mode2Weak}}
	if _, _, err := au.AuthenticateReporter(reqW); err == nil {
		t.Fatalf("Mode 2 should reject P-256 client cert under RejectWeakKeys")
	}
	reqS := httptest.NewRequest(http.MethodPost, "/v2/snapshot", nil)
	reqS.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{mode2Strong}}
	if rep, _, err := au.AuthenticateReporter(reqS); err != nil || rep != "linux:dmi:m2strong" {
		t.Fatalf("Mode 2 P-384 auth = (%q, %v), want linux:dmi:m2strong", rep, err)
	}

	// 2. EnrolHandler rejects new P-256 & Ed25519 keys (400), accepts P-384 (204).
	rawTok, _ := GenerateToken()
	if err := st.CreateEnrolToken(store.EnrolTokenRecord{
		TokenHash: HashToken(rawTok), ScopePattern: "linux:dmi:*",
		Attrs:     store.ClassificationAttrs{Kind: "vm", Profile: "system", Lifecycle: "long", Group: "web/prod"},
		MaxUses:   5, ExpiresAt: now.Unix() + 3600, CreatedAt: now.Unix(),
	}); err != nil {
		t.Fatal(err)
	}

	enrolReq := func(cert tls.Certificate, id string) int {
		body, _ := json.Marshal(map[string]string{"token": rawTok, "asset_id": id})
		r := httptest.NewRequest(http.MethodPost, "/v2/enrol", bytes.NewReader(body))
		r.RemoteAddr = "127.0.0.1:1234"
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert.Leaf}}
		rec := httptest.NewRecorder()
		au.EnrolHandler(rec, r)
		return rec.Code
	}
	if code := enrolReq(makeP256ClientCert(t, now), "linux:dmi:weak1"); code != http.StatusBadRequest {
		t.Fatalf("enrol P-256 = %d, want 400", code)
	}
	edCert := makeEd25519ClientCert(t, now)
	if code := enrolReq(edCert, "linux:dmi:weak2"); code != http.StatusBadRequest {
		t.Fatalf("enrol Ed25519 = %d, want 400", code)
	}
	p384Cert := makeP384ClientCert(t, now)
	if code := enrolReq(p384Cert, "linux:dmi:strong1"); code != http.StatusNoContent {
		t.Fatalf("enrol P-384 = %d, want 204", code)
	}

	// 3. Already-pinned legacy Ed25519 reporter can still authenticate and rotate UP to P-384,
	//    but rotating to another weak Ed25519 key is refused promotion!
	legacyCert := makeEd25519ClientCert(t, now)
	legacySPKI := CertSPKI(legacyCert.Leaf)
	if _, err := st.EnrolReporter(HashToken(rawTok), "linux:dmi:legacy1", legacySPKI, "127.0.0.1", now.Unix()); err != nil {
		t.Fatal(err)
	}

	// Legacy active pin can still authenticate to request rotation.
	reqLeg := httptest.NewRequest(http.MethodPost, "/v2/rotate", nil)
	reqLeg.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{legacyCert.Leaf}}
	if rep, _, err := au.AuthenticateReporter(reqLeg); err != nil || rep != "linux:dmi:legacy1" {
		t.Fatalf("legacy active pin auth failed: rep=%q err=%v", rep, err)
	}

	// Attempt to promote a weak pending key -> refused!
	weakNext := makeP256ClientCert(t, now)
	if err := st.RequestKeyRotation("linux:dmi:legacy1", CertSPKI(weakNext.Leaf), now.Unix(), 3600); err != nil {
		t.Fatal(err)
	}
	reqWeakNext := httptest.NewRequest(http.MethodPost, "/v2/snapshot", nil)
	reqWeakNext.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{weakNext.Leaf}}
	if _, _, err := au.AuthenticateReporter(reqWeakNext); err == nil {
		t.Fatalf("expected weak pending P-256 rotation key promotion to be rejected")
	}

	// Clear weak pending key (simulate expiry) and rotate to strong P-384 -> promoted cleanly!
	clk.Advance(2 * time.Hour)
	_, _ = st.AuthenticateSPKI(CertSPKI(weakNext.Leaf), clk.Now().Unix()) // clears expired pending
	strongNext := makeP384ClientCert(t, clk.Now())
	if err := st.RequestKeyRotation("linux:dmi:legacy1", CertSPKI(strongNext.Leaf), clk.Now().Unix(), 3600); err != nil {
		t.Fatal(err)
	}
	reqStrongNext := httptest.NewRequest(http.MethodPost, "/v2/snapshot", nil)
	reqStrongNext.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{strongNext.Leaf}}
	if rep, _, err := au.AuthenticateReporter(reqStrongNext); err != nil || rep != "linux:dmi:legacy1" {
		t.Fatalf("strong P-384 promotion failed: rep=%q err=%v", rep, err)
	}
}
