package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/joemalcolm/secmon/internal/api"
	"github.com/joemalcolm/secmon/internal/auth"
	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/proto"
	"github.com/joemalcolm/secmon/internal/store"
)

func makeP384ServerCert(t *testing.T, now time.Time) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "secmon-test-srv"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}
}

func TestAgent_RotateIdentityAndAutoRotation(t *testing.T) {
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "secmon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	polMgr, _ := policy.NewManager("")
	now := time.Now().UTC()
	clk := clock.NewFake(now)

	au := auth.NewAuthenticator(st, clk, nil)
	au.RejectWeakKeys = true

	srvCert := makeP384ServerCert(t, now)
	gate := api.NewReporterGate(clk, 10*time.Millisecond, 10)
	ingSrv := httptest.NewUnstartedServer(api.NewIngressMux(au, api.NewSnapshotIngestHandler(st, polMgr, clk, gate, nil)))
	ingSrv.TLS = auth.IngressTLSConfig(srvCert)
	ingSrv.StartTLS()
	defer ingSrv.Close()

	caPath := filepath.Join(tmp, "server-ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvCert.Certificate[0]}), 0o600); err != nil {
		t.Fatal(err)
	}

	rawTok, _ := auth.GenerateToken()
	if err := st.CreateEnrolToken(store.EnrolTokenRecord{
		TokenHash:    auth.HashToken(rawTok),
		ScopePattern: "linux:dmi:rot01",
		Attrs:        store.ClassificationAttrs{Kind: "vm", Profile: "system", Lifecycle: "long", Group: "web/prod"},
		MaxUses:      1,
		ExpiresAt:    now.Unix() + 3600,
		CreatedAt:    now.Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	tokPath := filepath.Join(tmp, "enrol.tok")
	if err := os.WriteFile(tokPath, []byte(rawTok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Verify TOML parsing of rotate_every = "90d".
	privDir := filepath.Join(tmp, "private")
	stateDir := filepath.Join(tmp, "state")
	cfgPath := filepath.Join(tmp, "agent.toml")
	cfgTOML := "server = \"" + ingSrv.URL + "\"\n" +
		"server_ca = \"" + caPath + "\"\n" +
		"private_dir = \"" + privDir + "\"\n" +
		"state_dir = \"" + stateDir + "\"\n" +
		"enrol_token_file = \"" + tokPath + "\"\n" +
		"rotate_every = \"90d\"\n"
	if err := os.WriteFile(cfgPath, []byte(cfgTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.RotateEvery.Duration != 90*24*time.Hour {
		t.Fatalf("RotateEvery = %v, want 90d", cfg.RotateEvery.Duration)
	}

	// 1. Create initial P-384 identity and enrol over TLS 1.3 + SecP384r1MLKEM1024.
	id1, err := LoadOrCreateIdentity(privDir, now)
	if err != nil {
		t.Fatal(err)
	}
	cli1, err := NewClient(cfg, id1)
	if err != nil {
		t.Fatal(err)
	}
	if err := cli1.EnrolIfNeeded(context.Background(), cfg, "linux:dmi:rot01"); err != nil {
		t.Fatalf("enrol: %v", err)
	}

	// Verify NeedsRotation schedule.
	if NeedsRotation(id1, cfg.RotateEvery.Duration, now.Add(30*24*time.Hour)) {
		t.Fatalf("should not need rotation after 30d with rotate_every=90d")
	}
	if !NeedsRotation(id1, cfg.RotateEvery.Duration, now.Add(91*24*time.Hour)) {
		t.Fatalf("should need rotation after 91d with rotate_every=90d")
	}

	// 2. Crash-safety: if server rejects /v2/rotate, active key.pem remains untouched.
	badCfg := cfg
	badCfg.Server = "https://127.0.0.1:1"
	badCli, _ := NewClient(badCfg, id1)
	if _, _, err := RotateIdentity(context.Background(), badCfg, badCli, now.Add(time.Minute)); err == nil {
		t.Fatalf("expected rotate against unreachable server to fail")
	}
	stillID1, err := LoadOrCreateIdentity(privDir, now)
	if err != nil || stillID1.SPKI != id1.SPKI {
		t.Fatalf("failed rotation mutated active key! got %q want %q", stillID1.SPKI, id1.SPKI)
	}

	// 3. Perform live 2-phase rotation against real server; pending key is reused & committed.
	id2, cli2, err := RotateIdentity(context.Background(), cfg, cli1, now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("RotateIdentity: %v", err)
	}
	if id2.SPKI == id1.SPKI {
		t.Fatalf("expected new SPKI after rotation")
	}
	if _, err := os.Stat(filepath.Join(privDir, "key.pending.pem")); !os.IsNotExist(err) {
		t.Fatalf("pending key file should be committed and removed")
	}

	// 4. Push snapshot with new key2 -> promotes key2 on server & retires key1!
	snap := &proto.Snapshot{
		Proto: 2, AssetID: "linux:dmi:rot01", Seq: 1, CollectedAt: now.Unix(),
		Collectors: map[string]proto.CollectorResult{
			"00-identity": {Status: "ok", KV: map[string]string{"asset.id": "linux:dmi:rot01", "host.name": "rot01"}},
		},
	}
	if err := cli2.PushSnapshot(context.Background(), snap, time.Second); err != nil {
		t.Fatalf("push with rotated key2 failed: %v", err)
	}

	// 5. Old key1 must now be rejected (401) by server!
	snap.Seq = 2
	status, _, err := cli1.postSnapshotOnce(context.Background(), snap)
	if err != nil || status != http.StatusUnauthorized {
		t.Fatalf("old key1 after rotation commit = %d (err=%v), want 401", status, err)
	}
}
