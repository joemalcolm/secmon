package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha512"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/jcs"
	"github.com/joemalcolm/secmon/internal/proto"
)

var (
	sharedAgentOnce sync.Once
	sharedAgentBin  string
	sharedAgentErr  error
)

func buildTestAgentBinary(t *testing.T) string {
	t.Helper()
	sharedAgentOnce.Do(func() {
		dir, err := os.MkdirTemp("", "secmon-agent-testbin-*")
		if err != nil {
			sharedAgentErr = err
			return
		}
		bin := filepath.Join(dir, "secmon-agent")
		cmd := exec.Command("go", "build", "-o", bin, ".")
		if out, err := cmd.CombinedOutput(); err != nil {
			sharedAgentErr = os.ErrInvalid
			t.Logf("go build agent: %v\n%s", err, out)
			return
		}
		sharedAgentBin = bin
	})
	if sharedAgentErr != nil {
		t.Fatalf("failed to build shared agent binary: %v", sharedAgentErr)
	}
	return sharedAgentBin
}

func TestConfig_LoadAndValidate(t *testing.T) {
	tmp := t.TempDir()
	cfgFile := filepath.Join(tmp, "agent.toml")
	tomlSrc := `
server = "https://secmon.example:8443"
private_dir = "` + filepath.Join(tmp, "priv") + `"
state_dir = "` + filepath.Join(tmp, "state") + `"
interval = "5m"
collector_timeout = "15s"
sandbox = "auto"

[subjects.self]
collectors = "collectors/linux"

[subjects."svc:vulntools.net"]
collectors = "collectors/svc/vulntools"
`
	if err := os.WriteFile(cfgFile, []byte(tomlSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(cfgFile)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Interval.Duration != 5*time.Minute || cfg.CollectorTimeout.Duration != 15*time.Second || len(cfg.Subjects) != 2 {
		t.Fatalf("unexpected config: %+v", cfg)
	}

	// PrivateDir inside StateDir MUST be rejected (§5.1, §7.1).
	bad := cfg
	bad.PrivateDir = filepath.Join(cfg.StateDir, "private")
	if err := bad.Validate(); err == nil {
		t.Error("expected error when private_dir is inside state_dir")
	}
	bad2 := cfg
	bad2.StateDir = filepath.Join(cfg.PrivateDir, "state")
	if err := bad2.Validate(); err == nil {
		t.Error("expected error when state_dir is inside private_dir")
	}

	// Unknown TOML key rejected.
	badFile := filepath.Join(tmp, "bad.toml")
	if err := os.WriteFile(badFile, []byte("bogus_key = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(badFile); err == nil {
		t.Error("expected error for unknown TOML key")
	}
}

func TestRunner_FailClosedOwnershipDryRunAndEnv(t *testing.T) {
	bin := buildTestAgentBinary(t)
	tmp := t.TempDir()
	colDir := filepath.Join(tmp, "collectors")
	privDir := filepath.Join(tmp, "private")
	stateDir := filepath.Join(tmp, "state")
	if err := os.MkdirAll(colDir, 0o755); err != nil {
		t.Fatal(err)
	}

	writeScript := func(name, body string) {
		if err := os.WriteFile(filepath.Join(colDir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// 00-identity sets asset.id and os.id.
	writeScript("00-identity", `#!/bin/sh
set -eu
"$SECMON_EMIT" kv asset.id "linux:dmi:11111111-2222-3333-4444-555555555555"
"$SECMON_EMIT" kv os.id "debian"
printf 'pkg:deb/debian/bash@5.2\n' | "$SECMON_EMIT" list pkg.inventory
`)
	// 10-conflict tries to overwrite os.id (must lose to 00-identity) and verifies SECMON_ASSET_ID propagation.
	writeScript("10-conflict", `#!/bin/sh
set -eu
"$SECMON_EMIT" kv os.id "evil-override"
"$SECMON_EMIT" kv host.name "saw-$SECMON_ASSET_ID"
`)
	// 20-fail emits valid output then exits 1 (partial output MUST be 100% discarded).
	writeScript("20-fail", `#!/bin/sh
"$SECMON_EMIT" kv kernel.release "should-be-discarded"
echo "boom detail" >&2
exit 1
`)
	// 30-timeout sleeps past collector timeout (partial output MUST be 100% discarded).
	writeScript("30-timeout", `#!/bin/sh
"$SECMON_EMIT" kv boot.id "should-also-be-discarded"
sleep 5
`)
	// 40-badjson emits invalid JSONL (must fail closed).
	writeScript("40-badjson", `#!/bin/sh
printf '{"k":"a","v":"1"}\nnot-json\n'
`)

	fakeClk := clock.NewFake(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
	cfg := Config{
		PrivateDir:       privDir,
		StateDir:         stateDir,
		CollectorTimeout: Duration{400 * time.Millisecond},
		Interval:         Duration{5 * time.Minute},
		Sandbox:          "off",
		Subjects:         map[string]SubjectConfig{"self": {Collectors: colDir}},
	}
	runner := &Runner{Cfg: cfg, SelfExe: bin, Clock: fakeClk, Stderr: &bytes.Buffer{}}

	// Dry-run MUST NOT create or mutate seq in privDir.
	drySnap, err := runner.CollectSubject(context.Background(), "self", colDir, true)
	if err != nil {
		t.Fatalf("CollectSubject(dryRun): %v", err)
	}
	if _, err := os.Stat(filepath.Join(privDir, "seq-self")); !os.IsNotExist(err) {
		t.Fatalf("dry-run must not create seq file, stat err=%v", err)
	}
	if drySnap.Seq != 1 || drySnap.CollectedAt != fakeClk.Now().Unix() {
		t.Fatalf("unexpected drySnap header: seq=%d collected_at=%d", drySnap.Seq, drySnap.CollectedAt)
	}
	// Ownership: 00-identity owns os.id; 10-conflict did not overwrite it and recorded a warning.
	if drySnap.Collectors["00-identity"].KV["os.id"] != "debian" {
		t.Fatalf("os.id = %q, want debian", drySnap.Collectors["00-identity"].KV["os.id"])
	}
	if _, leaked := drySnap.Collectors["10-conflict"].KV["os.id"]; leaked {
		t.Fatal("10-conflict should not retain conflicting key os.id")
	}
	if !strings.Contains(drySnap.Collectors["agent"].KV["agent.warnings"], "key conflict: os.id") {
		t.Fatalf("expected conflict warning, got %q", drySnap.Collectors["agent"].KV["agent.warnings"])
	}
	// SECMON_ASSET_ID propagation to 10-conflict.
	if got := drySnap.Collectors["10-conflict"].KV["host.name"]; got != "saw-linux:dmi:11111111-2222-3333-4444-555555555555" {
		t.Fatalf("SECMON_ASSET_ID not propagated: host.name=%q", got)
	}
	// Failed / timed-out / badjson collectors MUST have status=error and empty KV.
	for _, name := range []string{"20-fail", "30-timeout", "40-badjson"} {
		res := drySnap.Collectors[name]
		if res.Status != "error" || len(res.KV) != 0 || res.Error == "" {
			t.Errorf("collector %s: got status=%q kv=%v err=%q", name, res.Status, res.KV, res.Error)
		}
		if drySnap.Collectors["agent"].KV["agent.collector."+name] != "error" {
			t.Errorf("agent.collector.%s = %q, want error", name, drySnap.Collectors["agent"].KV["agent.collector."+name])
		}
	}

	// Non-dry-run persists monotonically increasing seq in privateDir.
	snap1, err := runner.CollectSubject(context.Background(), "self", colDir, false)
	if err != nil {
		t.Fatalf("CollectSubject(1): %v", err)
	}
	snap2, err := runner.CollectSubject(context.Background(), "self", colDir, false)
	if err != nil {
		t.Fatalf("CollectSubject(2): %v", err)
	}
	if snap1.Seq != 1 || snap2.Seq != 2 {
		t.Fatalf("expected seq 1 then 2, got %d then %d", snap1.Seq, snap2.Seq)
	}
}

func TestClient_MTLSEnrol409DedupAndRetries(t *testing.T) {
	tmp := t.TempDir()
	privDir := filepath.Join(tmp, "private")
	stateDir := filepath.Join(tmp, "state")
	tokenPath := filepath.Join(tmp, "enrol.token")
	if err := os.WriteFile(tokenPath, []byte("secret-one-time-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	id, err := LoadOrCreateIdentity(privDir, now)
	if err != nil {
		t.Fatalf("LoadOrCreateIdentity: %v", err)
	}
	// Reloading must preserve exact same SPKI pin.
	id2, err := LoadOrCreateIdentity(privDir, now)
	if err != nil || id2.SPKI != id.SPKI {
		t.Fatalf("SPKI changed on reload: %q vs %q (err=%v)", id.SPKI, id2.SPKI, err)
	}

	var enrolCalls atomic.Int32
	var snapCalls atomic.Int32
	var gotClientSPKI string
	var saw503 atomic.Bool

	purls := []string{"pkg:deb/debian/bash@5.2"}
	h, err := jcs.HashStringSlice(purls)
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "missing client cert", http.StatusUnauthorized)
			return
		}
		sum := sha512.Sum384(r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
		gotClientSPKI = hex.EncodeToString(sum[:])

		switch r.URL.Path {
		case "/v2/enrol":
			enrolCalls.Add(1)
			var req map[string]string
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req["token"] != "secret-one-time-token" {
				http.Error(w, "bad token", http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case "/v2/snapshot":
			n := snapCalls.Add(1)
			snap, err := proto.DecodeSnapshot(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			// Call 1: return 503 once to test exponential backoff retry.
			if n == 1 {
				saw503.Store(true)
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			// Call 2: accept with full list -> 204.
			if n == 2 {
				if len(snap.Lists[h]) != 1 {
					http.Error(w, "expected list on initial push", http.StatusBadRequest)
					return
				}
				w.WriteHeader(http.StatusNoContent)
				return
			}
			// Call 3: second snapshot omits acked list -> server simulates eviction with 409 missing_lists.
			if n == 3 {
				if len(snap.Lists) != 0 {
					http.Error(w, "expected acked list omitted", http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string][]string{"missing_lists": {h}})
				return
			}
			// Call 4: agent resends ONLY the requested missing list -> 204.
			if n == 4 {
				if len(snap.Lists[h]) != 1 {
					http.Error(w, "expected resent missing list", http.StatusBadRequest)
					return
				}
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w.WriteHeader(http.StatusBadRequest)
		default:
			http.NotFound(w, r)
		}
	}))
	srv.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
		ClientAuth:       tls.RequireAnyClientCert,
	}
	srv.StartTLS()
	defer srv.Close()

	// Verify agent generated an ECDSA P-384 identity keypair (D35).
	ecPub, ok := id.Cert.Leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || ecPub.Curve != elliptic.P384() {
		t.Fatalf("expected new agent identity key to be ECDSA P-384, got %T", id.Cert.Leaf.PublicKey)
	}

	// Write server CA PEM and compute server SPKI pin.
	caPath := filepath.Join(tmp, "server-ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	srvSPKISum := sha512.Sum384(srv.Certificate().RawSubjectPublicKeyInfo)
	srvSPKI := hex.EncodeToString(srvSPKISum[:])

	cfg := Config{
		Server:         srv.URL,
		ServerCA:       caPath,
		ServerSPKI:     srvSPKI,
		PrivateDir:     privDir,
		StateDir:       stateDir,
		EnrolTokenFile: tokenPath,
	}
	client, err := NewClient(cfg, id)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	// Make backoff sleeps instant in unit tests.
	var sleepCalls int
	client.Sleep = func(context.Context, time.Duration) error {
		sleepCalls++
		return nil
	}

	// 1. Enrol over mTLS; single-use token file must be deleted immediately.
	if err := client.EnrolIfNeeded(context.Background(), cfg, "linux:dmi:abc"); err != nil {
		t.Fatalf("EnrolIfNeeded: %v", err)
	}
	if enrolCalls.Load() != 1 {
		t.Fatalf("enrolCalls = %d, want 1", enrolCalls.Load())
	}
	if gotClientSPKI != id.SPKI {
		t.Fatalf("server saw SPKI %q, want %q", gotClientSPKI, id.SPKI)
	}
	if _, err := os.Stat(tokenPath); !os.IsNotExist(err) {
		t.Fatalf("single-use token file was not deleted after enrolment")
	}
	// Calling again is a no-op because token file is gone.
	if err := client.EnrolIfNeeded(context.Background(), cfg, "linux:dmi:abc"); err != nil {
		t.Fatalf("second EnrolIfNeeded: %v", err)
	}

	snap := &proto.Snapshot{
		Proto:       proto.Version,
		AssetID:     "linux:dmi:abc",
		Seq:         1,
		CollectedAt: now.Unix(),
		Collectors: map[string]proto.CollectorResult{
			"00-identity": {Status: "ok", KV: map[string]string{"asset.id": "linux:dmi:abc"}},
			"30-packages": {Status: "ok", KV: map[string]string{"pkg.inventory.sha384": h, "pkg.inventory.count": "1"}},
		},
		Lists: map[string][]string{h: purls},
	}

	// 2. First push hits 503 then succeeds -> marks h as acknowledged.
	if err := client.PushSnapshot(context.Background(), snap, 10*time.Second); err != nil {
		t.Fatalf("first PushSnapshot: %v", err)
	}
	if !saw503.Load() || sleepCalls != 1 {
		t.Fatalf("expected 503 retry with 1 sleep, saw503=%v sleeps=%d", saw503.Load(), sleepCalls)
	}
	if !client.Acked.Has(h) {
		t.Fatal("expected list hash to be cached as acknowledged")
	}

	// 3. Second push omits h -> server answers 409 missing_lists -> agent resends h once -> 204.
	snap.Seq = 2
	if err := client.PushSnapshot(context.Background(), snap, 10*time.Second); err != nil {
		t.Fatalf("second PushSnapshot (409 resend): %v", err)
	}
	if snapCalls.Load() != 4 {
		t.Fatalf("snapCalls = %d, want 4", snapCalls.Load())
	}

	// 4. Wrong server SPKI pin MUST fail TLS handshake.
	badCfg := cfg
	badCfg.ServerSPKI = strings.Repeat("0", 96)
	badClient, err := NewClient(badCfg, id)
	if err != nil {
		t.Fatalf("NewClient(badPin): %v", err)
	}
	badClient.Sleep = func(context.Context, time.Duration) error { return nil }
	if err := badClient.PushSnapshot(context.Background(), snap, time.Second); err == nil {
		t.Fatal("expected SPKI pin mismatch error")
	}

	// 5. runAgent dry-run & runCycle multi-subject + defaultSleep cancel + truncateUTF8 coverage.
	colDir := filepath.Join(tmp, "cols-cycle")
	if err := os.MkdirAll(colDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(colDir, "00-id"), []byte("#!/bin/sh\n\"$SECMON_EMIT\" kv asset.id linux:dmi:dry1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var outBuf, errBuf bytes.Buffer
	code := run("secmon-agent", []string{
		"-dry-run", "-sandbox", "off",
		"-collectors", colDir,
		"-private-dir", filepath.Join(tmp, "priv-dry"),
		"-state-dir", filepath.Join(tmp, "state-dry"),
	}, buildTestAgentBinary(t), nil, &outBuf, &errBuf)
	if code != 0 || !strings.Contains(outBuf.String(), `"asset_id": "linux:dmi:dry1"`) {
		t.Fatalf("runAgent -dry-run failed: code=%d out=%q err=%q", code, outBuf.String(), errBuf.String())
	}

	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := defaultSleep(cctx, time.Minute); err == nil {
		t.Fatal("expected context canceled error from defaultSleep")
	}
	if got := truncateUTF8("hello€world", 7); got != "hello" {
		t.Fatalf("truncateUTF8 rune boundary = %q, want hello", got)
	}
}
