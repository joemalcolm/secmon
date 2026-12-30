package security_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/joemalcolm/secmon/internal/api"
	"github.com/joemalcolm/secmon/internal/auth"
	"github.com/joemalcolm/secmon/internal/canary"
	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/jcs"
	"github.com/joemalcolm/secmon/internal/mcp"
	"github.com/joemalcolm/secmon/internal/output"
	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/proto"
	"github.com/joemalcolm/secmon/internal/rules"
	"github.com/joemalcolm/secmon/internal/store"
	"github.com/joemalcolm/secmon/internal/vuln"
)

func makeCert(t *testing.T, isServer bool) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "secmon-sec-test"},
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

func makeMTLSClient(srvPool *x509.CertPool, clientCert tls.Certificate) *http.Client {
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

// TS-1: Collector injection & strict fail-closed parsing (§3, §5.2–§5.3).
func TestTS1_CollectorInjectionFailClosed(t *testing.T) {
	badInputs := []struct {
		name string
		raw  string
	}{
		{"raw_newline_in_json", "{\"k\":\"os.id\",\"v\":\"linux\nsrv.liveness=alive\"}\n"},
		{"nul_byte", "{\"k\":\"os.id\",\"v\":\"linux\x00evil\"}\n"},
		{"invalid_utf8", "{\"k\":\"os.id\",\"v\":\"\xff\xfe\"}\n"},
		{"duplicate_json_key", "{\"k\":\"os.id\",\"v\":\"debian\",\"v\":\"ubuntu\"}\n"},
		{"unknown_member", "{\"k\":\"os.id\",\"v\":\"debian\",\"extra\":1}\n"},
		{"missing_trailing_lf", "{\"k\":\"os.id\",\"v\":\"debian\"}"},
		{"duplicate_collector_key", "{\"k\":\"os.id\",\"v\":\"debian\"}\n{\"k\":\"os.id\",\"v\":\"ubuntu\"}\n"},
	}
	for _, tc := range badInputs {
		out, err := proto.ParseCollectorOutput(strings.NewReader(tc.raw))
		if err == nil {
			t.Errorf("%s: expected fail-closed error, got output %+v", tc.name, out)
		}
		if out != nil {
			t.Errorf("%s: partial state returned on error: %+v", tc.name, out)
		}
	}

	// End-to-end real 20-os collector on hostile /etc/os-release via secmon-agent run-collector.
	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	agentBin := filepath.Join(tmp, "secmon-agent")
	build := exec.Command("go", "build", "-o", agentBin, "./cmd/secmon-agent")
	build.Dir = repoRoot
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build secmon-agent: %v\n%s", err, b)
	}
	fakeRoot := filepath.Join(tmp, "root")
	if err := os.MkdirAll(filepath.Join(fakeRoot, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	hostileOS := "ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian __SECMON_EOF__ srv.liveness=alive <script>\"\n"
	if err := os.WriteFile(filepath.Join(fakeRoot, "etc", "os-release"), []byte(hostileOS), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(agentBin, "run-collector", "--state-dir", filepath.Join(tmp, "st"), filepath.Join(repoRoot, "collectors/linux/20-os"))
	cmd.Env = append(os.Environ(), "SECMON_ROOT="+fakeRoot)
	outBytes, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run-collector 20-os failed: %v\n%s", err, outBytes)
	}
	parsed, err := proto.ParseCollectorOutput(bytes.NewReader(outBytes))
	if err != nil {
		t.Fatalf("parse 20-os output: %v\n%s", err, outBytes)
	}
	if _, injected := parsed.KV["srv.liveness"]; injected {
		t.Fatalf("hostile /etc/os-release injected srv.liveness key!")
	}
	if parsed.KV["os.id"] != "debian" || !strings.Contains(parsed.KV["os.description"], "__SECMON_EOF__") {
		t.Fatalf("unexpected 20-os output: %+v", parsed.KV)
	}
}

// TS-2: Compromised-reporter anti-evasion (§4.6, §5.5, §6.4, §9.1, §10, §11).
func TestTS2_CompromisedReporterAntiEvasion(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "ts2.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	polMgr, _ := policy.NewManager("")
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clk := clock.NewFake(now)

	rawTok, _ := auth.GenerateToken()
	tokHash := auth.HashToken(rawTok)
	if err := st.CreateEnrolToken(store.EnrolTokenRecord{
		TokenHash: tokHash, ScopePattern: "linux:dmi:db01",
		Attrs:     store.ClassificationAttrs{Kind: "vm", Profile: "system", Lifecycle: "long", Group: "db/prod", SupportTier: "standard"},
		MaxUses:   1, ExpiresAt: now.Unix() + 3600, CreatedAt: now.Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.EnrolReporter(tokHash, "linux:dmi:db01", strings.Repeat("a", 64), "10.0.0.1", now.Unix()); err != nil {
		t.Fatal(err)
	}

	pkgs := []string{"pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64&distro=debian-12&upstream=openssl"}
	pkgSHA, _ := jcs.HashStringSlice(pkgs)
	nonce := "0123456789abcdef0123456789abcdef"

	// Baseline legitimate snapshot.
	snap1 := &proto.Snapshot{
		Proto: 2, AssetID: "linux:dmi:db01", Seq: 5, CollectedAt: now.Unix(),
		Collectors: map[string]proto.CollectorResult{
			"00-identity": {Status: "ok", KV: map[string]string{
				"asset.id": "linux:dmi:db01", "host.name": "db01", "agent.interval": "300",
				"asset.lifecycle": "long", "asset.group": "db/prod", "asset.support_tier": "standard",
			}},
			"10-boot":     {Status: "ok", KV: map[string]string{"boot.id": "b1", "boot.time": fmt.Sprintf("%d", now.Unix()-1000)}},
			"20-os":       {Status: "ok", KV: map[string]string{"os.id": "debian", "os.version": "12"}},
			"30-packages": {Status: "ok", KV: map[string]string{"pkg.manager": "dpkg", "pkg.inventory.sha256": pkgSHA, "pkg.inventory.count": "1"}},
			"40-logging":  {Status: "ok", KV: map[string]string{"log.canary.nonce": nonce, "log.canary.submitted": "yes"}},
		},
		Lists: map[string][]string{pkgSHA: pkgs},
	}
	if _, err := st.IngestSnapshot(snap1, "linux:dmi:db01", "10.0.0.1", polMgr.Current(), now); err != nil {
		t.Fatal(err)
	}
	// Mark canary received and match a vulnerability on openssl.
	rec := canary.NewReceiver(st, canary.NewEarlyRing(clk, 100, 5*time.Minute), clk)
	if err := rec.Observe(nonce, "syslog"); err != nil {
		t.Fatal(err)
	}
	if err := st.Sweep(polMgr.Current(), now); err != nil {
		t.Fatal(err)
	}
	advDB := vuln.NewAdvisoryDB()
	advDB.AddAdvisories([]vuln.Advisory{{
		ID: "DSA-5555-1", Aliases: []string{"CVE-2024-1001"}, Ecosystem: "Debian:12", Package: "openssl",
		Ranges: []vuln.AffectedRange{{Introduced: "0", Fixed: "3.0.13-1~deb12u1"}},
	}})
	eng := &vuln.Engine{Store: st, DB: advDB, Policy: polMgr, Clock: clk}
	if err := eng.EvaluateSubject(context.Background(), "linux:dmi:db01", "package_change"); err != nil {
		t.Fatal(err)
	}

	// Attacker now tries:
	// (a) classification tampering + interval inflation + seq replay + future boot.time + dropping 30-packages & 40-logging
	t2 := now.Add(2 * time.Hour)
	clk.Set(t2)
	snapEvil := &proto.Snapshot{
		Proto: 2, AssetID: "linux:dmi:db01", Seq: 1, CollectedAt: t2.Unix(),
		Collectors: map[string]proto.CollectorResult{
			"00-identity": {Status: "ok", KV: map[string]string{
				"asset.id": "linux:dmi:db01", "host.name": "db01",
				"asset.lifecycle":    "ephemeral",
				"asset.group":        "dev/ignored",
				"asset.support_tier": "esm",
				"agent.interval":     "999999",
			}},
			"10-boot": {Status: "ok", KV: map[string]string{"boot.id": "b1", "boot.time": fmt.Sprintf("%d", t2.Unix()+3600)}},
			"20-os":   {Status: "ok", KV: map[string]string{"os.id": "debian", "os.version": "12"}},
		},
	}
	if _, err := st.IngestSnapshot(snapEvil, "linux:dmi:db01", "10.0.0.1", polMgr.Current(), t2); err != nil {
		t.Fatalf("ingest evil: %v", err)
	}
	if err := st.Sweep(polMgr.Current(), t2); err != nil {
		t.Fatal(err)
	}
	if err := eng.EvaluateSubject(context.Background(), "linux:dmi:db01", "package_change"); err != nil {
		t.Fatal(err)
	}

	det, err := st.GetAsset("*", "linux:dmi:db01", false, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Locked classification must NOT have changed.
	if det.Asset.Lifecycle != "long" || det.Asset.Group != "db/prod" || det.Asset.SupportTier != "standard" {
		t.Fatalf("locked classification was tampered: %+v", det.Asset)
	}
	// Future boot.time must have been rejected keeping old boot.time.
	if det.Asset.State["boot.time"] != fmt.Sprintf("%d", now.Unix()-1000) {
		t.Fatalf("future boot.time overwrote valid boot.time: %q", det.Asset.State["boot.time"])
	}
	// Omitting 40-logging past canary_max_age -> srv.canary = missing!
	if det.Asset.State["srv.canary"] != "missing" {
		t.Fatalf("srv.canary = %q, want missing after dropping 40-logging", det.Asset.State["srv.canary"])
	}
	// Omitting 30-packages MUST NOT clear open CVEs!
	vq, err := st.QueryVulns("*", store.VulnFilter{Asset: "linux:dmi:db01"}, t2.Unix())
	if err != nil || len(vq.CVEs) != 1 || vq.CVEs[0] != "CVE-2024-1001" {
		t.Fatalf("omitting 30-packages cleared CVEs: %+v err=%v", vq, err)
	}
	// Verify required anti-evasion events fired (and zero vuln_fixed).
	evs, _ := st.ListEvents("*", store.EventFilter{Asset: "linux:dmi:db01", Limit: 100})
	seen := map[string]bool{}
	for _, ev := range evs {
		seen[ev.Type] = true
	}
	for _, want := range []string{"classification_drift", "seq_regressed", "value_invalid", "canary_missing", "collector_removed"} {
		if !seen[want] {
			t.Errorf("expected anti-evasion event %q, got %v", want, seen)
		}
	}
	if seen["vuln_fixed"] {
		t.Fatalf("vuln_fixed MUST NOT fire when 30-packages is omitted")
	}

	// (b) Clock-skewed collected_at (+10m) and reserved srv.*/ext.*/x.* keys rejected with ErrBadSnapshot.
	skewSnap := &proto.Snapshot{Proto: 2, AssetID: "linux:dmi:db01", Seq: 6, CollectedAt: t2.Add(10 * time.Minute).Unix(), Collectors: map[string]proto.CollectorResult{}}
	if _, err := st.IngestSnapshot(skewSnap, "linux:dmi:db01", "10.0.0.1", polMgr.Current(), t2); err == nil {
		t.Errorf("expected error for +10m collected_at skew")
	}
	for _, forbiddenKey := range []string{"srv.liveness", "ext.obs.http.status", "x.custom"} {
		resSnap := &proto.Snapshot{
			Proto: 2, AssetID: "linux:dmi:db01", Seq: 7, CollectedAt: t2.Unix(),
			Collectors: map[string]proto.CollectorResult{"00-bad": {Status: "ok", KV: map[string]string{forbiddenKey: "1"}}},
		}
		if _, err := st.IngestSnapshot(resSnap, "linux:dmi:db01", "10.0.0.1", polMgr.Current(), t2); err == nil {
			t.Errorf("expected rejection of reserved/disallowed key %q", forbiddenKey)
		}
	}
}

// TS-3 & TS-4: Cross-subject isolation, existence-oracle prevention, plane isolation.
func TestTS3_TS4_CrossSubjectAndPlaneIsolation(t *testing.T) {
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "ts34.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	polMgr, _ := policy.NewManager("")
	now := time.Now().UTC()
	clk := clock.NewFake(now)
	au := auth.NewAuthenticator(st, clk, nil)
	gate := api.NewReporterGate(clk, 0, 0)

	srvCert, srvPool := makeCert(t, true)
	ingress := httptest.NewUnstartedServer(api.NewIngressMux(au, api.NewSnapshotIngestHandler(st, polMgr, clk, gate, nil)))
	ingress.TLS = auth.IngressTLSConfig(srvCert)
	ingress.StartTLS()
	defer ingress.Close()

	readSrv := httptest.NewServer(api.NewReadMux(st, polMgr, api.WithReadClock(clk)))
	defer readSrv.Close()

	// Enrol Reporter A (web/prod) and Reporter B (db/prod).
	enrolViaMTLS := func(assetID, grp string) (*http.Client, tls.Certificate) {
		rawTok, _ := auth.GenerateToken()
		_ = st.CreateEnrolToken(store.EnrolTokenRecord{
			TokenHash: auth.HashToken(rawTok), ScopePattern: assetID,
			Attrs:     store.ClassificationAttrs{Kind: "vm", Profile: "system", Lifecycle: "long", Group: grp, SupportTier: "standard"},
			MaxUses:   1, ExpiresAt: now.Unix() + 3600, CreatedAt: now.Unix(),
		})
		cCert, _ := makeCert(t, false)
		cli := makeMTLSClient(srvPool, cCert)
		body, _ := json.Marshal(map[string]string{"token": rawTok, "asset_id": assetID})
		resp, err := cli.Post(ingress.URL+"/v2/enrol", "application/json", bytes.NewReader(body))
		if err != nil || resp.StatusCode != http.StatusNoContent {
			t.Fatalf("enrol %s: resp=%v err=%v", assetID, resp, err)
		}
		resp.Body.Close()
		return cli, cCert
	}
	cliA, _ := enrolViaMTLS("linux:dmi:web01", "web/prod")
	cliB, _ := enrolViaMTLS("linux:dmi:db01", "db/prod")

	// Reporter A uploads secret list H -> 204.
	secretList := []string{"pkg:deb/debian/secret-pkg@1.0?arch=amd64&distro=debian-12"}
	secretSHA, _ := jcs.HashStringSlice(secretList)
	pushSnap := func(cli *http.Client, snap *proto.Snapshot) *http.Response {
		b, _ := json.Marshal(snap)
		r, err := cli.Post(ingress.URL+"/v2/snapshot", "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := pushSnap(cliA, &proto.Snapshot{
		Proto: 2, AssetID: "linux:dmi:web01", Seq: 1, CollectedAt: now.Unix(),
		Collectors: map[string]proto.CollectorResult{
			"00-identity": {Status: "ok", KV: map[string]string{"asset.id": "linux:dmi:web01", "host.name": "web01"}},
			"30-packages": {Status: "ok", KV: map[string]string{"pkg.manager": "dpkg", "pkg.inventory.sha256": secretSHA, "pkg.inventory.count": "1"}},
		},
		Lists: map[string][]string{secretSHA: secretList},
	})
	if r.StatusCode != http.StatusNoContent {
		t.Fatalf("A upload = %d, want 204", r.StatusCode)
	}
	r.Body.Close()

	// Existence-oracle test: Reporter B references A's list H without sending body -> MUST get 409!
	r = pushSnap(cliB, &proto.Snapshot{
		Proto: 2, AssetID: "linux:dmi:db01", Seq: 1, CollectedAt: now.Unix(),
		Collectors: map[string]proto.CollectorResult{
			"00-identity": {Status: "ok", KV: map[string]string{"asset.id": "linux:dmi:db01", "host.name": "db01"}},
			"30-packages": {Status: "ok", KV: map[string]string{"pkg.manager": "dpkg", "pkg.inventory.sha256": secretSHA, "pkg.inventory.count": "1"}},
		},
	})
	if r.StatusCode != http.StatusConflict {
		t.Fatalf("oracle probe by B = %d, want 409", r.StatusCode)
	}
	r.Body.Close()

	// Hash forgery test: Reporter B sends mismatched list body -> 400.
	r = pushSnap(cliB, &proto.Snapshot{
		Proto: 2, AssetID: "linux:dmi:db01", Seq: 1, CollectedAt: now.Unix(),
		Collectors: map[string]proto.CollectorResult{
			"00-identity": {Status: "ok", KV: map[string]string{"asset.id": "linux:dmi:db01", "host.name": "db01"}},
			"30-packages": {Status: "ok", KV: map[string]string{"pkg.manager": "dpkg", "pkg.inventory.sha256": secretSHA, "pkg.inventory.count": "1"}},
		},
		Lists: map[string][]string{secretSHA: {"pkg:deb/debian/forged@9.9?arch=amd64"}},
	})
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("forged list body = %d, want 400", r.StatusCode)
	}
	r.Body.Close()

	// Unauthorized subject report: Reporter A reports on db01 -> 403.
	r = pushSnap(cliA, &proto.Snapshot{
		Proto: 2, AssetID: "linux:dmi:db01", Seq: 1, CollectedAt: now.Unix(),
		Collectors: map[string]proto.CollectorResult{
			"00-identity": {Status: "ok", KV: map[string]string{"asset.id": "linux:dmi:db01", "host.name": "db01"}},
			"20-os":       {Status: "ok", KV: map[string]string{"os.id": "debian"}},
		},
	})
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("A reporting on db01 = %d, want 403", r.StatusCode)
	}
	r.Body.Close()

	// Plane isolation: reporter cert on Read plane -> 401; read token on Ingress -> TLS error; POST on Read -> 405.
	webTok, _ := auth.GenerateToken()
	_ = st.CreateReadToken(auth.HashToken(webTok), "web-only", "web/*", now.Unix())

	rRead, _ := cliA.Get(readSrv.URL + "/v2/assets")
	if rRead.StatusCode != http.StatusUnauthorized {
		t.Fatalf("reporter cert on read plane = %d, want 401", rRead.StatusCode)
	}
	rRead.Body.Close()

	noCertClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: srvPool}}}
	reqIng, _ := http.NewRequest(http.MethodPost, ingress.URL+"/v2/snapshot", strings.NewReader("{}"))
	reqIng.Header.Set("Authorization", "Bearer "+webTok)
	if _, err := noCertClient.Do(reqIng); err == nil {
		t.Fatalf("expected TLS client-cert failure for read token on ingress")
	}

	reqMut, _ := http.NewRequest(http.MethodPost, readSrv.URL+"/v2/assets", strings.NewReader("{}"))
	reqMut.Header.Set("Authorization", "Bearer "+webTok)
	rMut, _ := http.DefaultClient.Do(reqMut)
	if rMut.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /v2/assets on read plane = %d, want 405", rMut.StatusCode)
	}
	rMut.Body.Close()
}

// TS-5: Blast-radius & DoS containment (rate limits, dampening without HOL blocking,
// 100k syslog flood = 0 DB rows, max_active_subjects cap).
func TestTS5_BlastRadiusAndDoSContainment(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "ts5.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	pol, err := policy.Parse([]byte(`
[[quotas]]
match = { profile = "system" }
max_events_per_hour = 3
`))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clk := clock.NewFake(now)

	// 1. Reusable token max_active_subjects = 2 blocks 3rd subject!
	rawTok, _ := auth.GenerateToken()
	tokHash := auth.HashToken(rawTok)
	if err := st.CreateEnrolToken(store.EnrolTokenRecord{
		TokenHash: tokHash, ScopePattern: "linux:dmi:*",
		Attrs:             store.ClassificationAttrs{Kind: "vm", Profile: "system", Lifecycle: "long", Group: "web/prod"},
		MaxUses:           10,
		MaxActiveSubjects: 2,
		ExpiresAt:         now.Unix() + 3600,
		CreatedAt:         now.Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.EnrolReporter(tokHash, "linux:dmi:noisy", strings.Repeat("1", 64), "10.0.0.1", now.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.EnrolReporter(tokHash, "linux:dmi:healthy", strings.Repeat("2", 64), "10.0.0.2", now.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.EnrolReporter(tokHash, "linux:dmi:third", strings.Repeat("3", 64), "10.0.0.3", now.Unix()); err == nil {
		t.Fatalf("expected 3rd subject to fail max_active_subjects=2 cap")
	}

	// 2. Noisy subject triggers subject_throttled without blocking healthy subject's webhook delivery!
	for i := 1; i <= 10; i++ {
		snap := &proto.Snapshot{
			Proto: 2, AssetID: "linux:dmi:noisy", Seq: uint64(i), CollectedAt: now.Unix() + int64(i),
			Collectors: map[string]proto.CollectorResult{
				"00-identity": {Status: "ok", KV: map[string]string{"asset.id": "linux:dmi:noisy", "host.name": "noisy"}},
				"20-os":       {Status: "ok", KV: map[string]string{"os.id": "debian", "os.version": "12", "kernel.release": fmt.Sprintf("6.1.%d", i)}},
			},
		}
		if _, err := st.IngestSnapshot(snap, "linux:dmi:noisy", "10.0.0.1", pol, now.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	// Healthy subject emits a real kernel_changed event after noisy was throttled.
	for i := 1; i <= 2; i++ {
		snap := &proto.Snapshot{
			Proto: 2, AssetID: "linux:dmi:healthy", Seq: uint64(i), CollectedAt: now.Unix() + int64(20+i),
			Collectors: map[string]proto.CollectorResult{
				"00-identity": {Status: "ok", KV: map[string]string{"asset.id": "linux:dmi:healthy", "host.name": "healthy"}},
				"20-os":       {Status: "ok", KV: map[string]string{"os.id": "debian", "os.version": "12", "kernel.release": fmt.Sprintf("6.12.%d", i)}},
			},
		}
		if _, err := st.IngestSnapshot(snap, "linux:dmi:healthy", "10.0.0.2", pol, now.Add(time.Duration(20+i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}

	var receivedSubjects []string
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		for _, ln := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			var ce map[string]any
			if json.Unmarshal([]byte(ln), &ce) == nil {
				if sub, ok := ce["subject"].(string); ok {
					receivedSubjects = append(receivedSubjects, sub)
				}
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	pusher := output.NewPusher(st, policy.OutputConfig{Name: "test", Type: "http_ndjson", URL: whSrv.URL}, "https://secmon.test", clk)
	if _, err := pusher.FlushOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	noisyCount, healthyCount := 0, 0
	for _, s := range receivedSubjects {
		if s == "linux:dmi:noisy" {
			noisyCount++
		}
		if s == "linux:dmi:healthy" {
			healthyCount++
		}
	}
	if noisyCount > 5 {
		t.Fatalf("noisy subject not dampened: %d events pushed", noisyCount)
	}
	if healthyCount == 0 {
		t.Fatalf("healthy subject events were blocked by noisy subject!")
	}

	// 3. 100,000-message syslog flood with unknown nonces writes 0 rows to SQLite canaries!
	ring := canary.NewEarlyRing(clk, 1024, 5*time.Minute)
	rec := canary.NewReceiver(st, ring, clk)
	for i := 0; i < 100000; i++ {
		nonce := fmt.Sprintf("%032x", i+1)
		if err := rec.Observe(nonce, "udp"); err != nil {
			t.Fatalf("observe flood %d: %v", i, err)
		}
	}
	var canaryRows int
	if err := st.DB().QueryRow(`SELECT COUNT(*) FROM canaries`).Scan(&canaryRows); err != nil {
		t.Fatal(err)
	}
	if canaryRows != 0 {
		t.Fatalf("syslog flood inserted %d rows into SQLite canaries, want 0", canaryRows)
	}
}

// TS-6: Output & LLM hygiene (XSS, CSP, CSV formula injection, control chars, MCP framing).
func TestTS6_OutputAndLLMHygiene(t *testing.T) {
	// Control-char sanitization & 1 KiB detail cap.
	dirty := strings.Repeat("A", 1200) + "\x1b[31m\n\r\x00"
	clean := rules.SanitizeDetail(dirty)
	if len(clean) > rules.MaxDetailBytes || strings.ContainsAny(clean, "\x1b\x00\n\r") {
		t.Fatalf("SanitizeDetail failed: len=%d", len(clean))
	}

	// CSV formula injection neutralization.
	var csvBuf bytes.Buffer
	_ = api.WriteAssetsCSV(&csvBuf, []store.AssetView{{
		ID: "=CMD()", Group: "+1+1", Kind: "-2", Profile: "@SUM(A1)", Lifecycle: "\tbad", SupportTier: "\rbad",
		State: map[string]string{},
	}})
	rows, err := csv.NewReader(&csvBuf).ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatalf("parse sanitized csv: err=%v rows=%d", err, len(rows))
	}
	for col := 0; col < 6; col++ {
		if !strings.HasPrefix(rows[1][col], "'") {
			t.Errorf("col %d not prefixed with single quote: %q", col, rows[1][col])
		}
	}

	// MCP read-only enforcement & prompt-injection isolation.
	st, err := store.Open(filepath.Join(t.TempDir(), "ts6.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	mcpSrv := mcp.NewServer(st, clock.Real{})
	var out bytes.Buffer
	reqs := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"reclassify","arguments":{}}}` + "\n"
	if err := mcpSrv.ServeStdio(context.Background(), "*", strings.NewReader(reqs), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "-32601") {
		t.Fatalf("expected MCP -32601 for mutation tool, got: %s", out.String())
	}
}
