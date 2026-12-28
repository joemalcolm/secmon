//go:build linux

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/joemalcolm/secmon/internal/clock"
)

func TestCollectorIsolation_LandlockBlocksPrivateDir(t *testing.T) {
	if abi := landlockABI(); abi < 1 {
		t.Skipf("Landlock LSM not enabled on this kernel (abi=%d); skipping Linux Landlock isolation test", abi)
	}

	bin := buildTestAgentBinary(t)
	tmp := t.TempDir()
	colDir := filepath.Join(tmp, "collectors")
	privDir := filepath.Join(tmp, "private")
	stateDir := filepath.Join(tmp, "state")
	if err := os.MkdirAll(colDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(privDir, 0o700); err != nil {
		t.Fatal(err)
	}
	secretKey := filepath.Join(privDir, "key.pem")
	secretSeq := filepath.Join(privDir, "seq-self")
	if err := os.WriteFile(secretKey, []byte("TOP-SECRET-PRIVATE-KEY\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretSeq, []byte("42\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 00-identity verifies collector can write its own $SECMON_STATE_DIR AND
	// cannot read privateDir/key.pem or privateDir/seq-self.
	probeScript := filepath.Join(colDir, "00-identity")
	src := `#!/bin/sh
set -eu
# Allowed: write inside own collector state dir.
printf 'ok\n' > "$SECMON_STATE_DIR/probe.txt"
"$SECMON_EMIT" kv asset.id "linux:dmi:11111111-2222-3333-4444-555555555555"

if cat "` + secretKey + `" >/dev/null 2>&1; then
	"$SECMON_EMIT" kv x.key_read "LEAKED"
else
	"$SECMON_EMIT" kv x.key_read "BLOCKED"
fi

if cat "` + secretSeq + `" >/dev/null 2>&1; then
	"$SECMON_EMIT" kv x.seq_read "LEAKED"
else
	"$SECMON_EMIT" kv x.seq_read "BLOCKED"
fi
`
	if err := os.WriteFile(probeScript, []byte(src), 0o755); err != nil {
		t.Fatal(err)
	}

	cfg := Config{
		PrivateDir:       privDir,
		StateDir:         stateDir,
		CollectorTimeout: Duration{10 * time.Second},
		Sandbox:          "require",
		Subjects:         map[string]SubjectConfig{"self": {Collectors: colDir}},
	}
	var stderr bytes.Buffer
	runner := &Runner{
		Cfg:     cfg,
		SelfExe: bin,
		Clock:   clock.NewFake(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)),
		Stderr:  &stderr,
	}

	snap, err := runner.CollectSubject(context.Background(), "self", colDir, true)
	if err != nil {
		t.Fatalf("CollectSubject under Landlock failed: %v (stderr=%s)", err, stderr.String())
	}
	kv := snap.Collectors["00-identity"].KV
	if kv["x.key_read"] != "BLOCKED" {
		t.Fatalf("collector was able to read privateDir/key.pem: x.key_read=%q", kv["x.key_read"])
	}
	if kv["x.seq_read"] != "BLOCKED" {
		t.Fatalf("collector was able to read privateDir/seq-self: x.seq_read=%q", kv["x.seq_read"])
	}
	// Verify collector state file was written inside its isolated state dir.
	written, err := os.ReadFile(filepath.Join(stateDir, "self", "00-identity", "probe.txt"))
	if err != nil || strings.TrimSpace(string(written)) != "ok" {
		t.Fatalf("expected collector state file probe.txt=ok, got %q err=%v", string(written), err)
	}
}
