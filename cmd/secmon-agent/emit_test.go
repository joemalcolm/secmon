package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/joemalcolm/secmon/internal/proto"
)

func TestRunEmit_KVAndList(t *testing.T) {
	var out bytes.Buffer
	if err := runEmit([]string{"kv", "os.version", "12"}, nil, &out); err != nil {
		t.Fatalf("emit kv: %v", err)
	}
	if err := runEmit([]string{"list", "pkg.inventory"}, strings.NewReader("pkg:deb/debian/bash@5.2\npkg:deb/debian/openssl@3.0\n"), &out); err != nil {
		t.Fatalf("emit list stdin: %v", err)
	}
	// Values containing LF passed as positional args (§5.4).
	if err := runEmit([]string{"list", "pkg.audit", "line1\nline2", "item2"}, nil, &out); err != nil {
		t.Fatalf("emit list args: %v", err)
	}
	// Empty list via empty stdin.
	if err := runEmit([]string{"list", "dns.aaaa"}, strings.NewReader(""), &out); err != nil {
		t.Fatalf("emit empty list: %v", err)
	}

	parsed, err := proto.ParseCollectorOutput(&out)
	if err != nil {
		t.Fatalf("ParseCollectorOutput: %v", err)
	}
	if parsed.KV["os.version"] != "12" {
		t.Fatalf("os.version = %q", parsed.KV["os.version"])
	}
	if parsed.KV["pkg.inventory.count"] != "2" {
		t.Fatalf("pkg.inventory.count = %q", parsed.KV["pkg.inventory.count"])
	}
	if parsed.KV["dns.aaaa.count"] != "0" {
		t.Fatalf("dns.aaaa.count = %q", parsed.KV["dns.aaaa.count"])
	}
	auditItems := parsed.Lists[parsed.KV["pkg.audit.sha256"]]
	if len(auditItems) != 2 || auditItems[0] != "line1\nline2" {
		t.Fatalf("unexpected pkg.audit list: %#v", auditItems)
	}
}

func TestRunEmit_Errors(t *testing.T) {
	badUTF8 := string([]byte{0xff})
	cases := [][]string{
		{},
		{"kv"},
		{"kv", "onlykey"},
		{"kv", "BADKEY", "val"},
		{"kv", "os.version", "has\x00nul"},
		{"kv", "os.version", badUTF8},
		{"kv", "os.version", strings.Repeat("a", proto.MaxScalarBytes+1)},
		{"list", "BADKEY"},
		{"list", "pkg.audit", "has\x00nul"},
		{"unknown", "a", "b"},
	}
	for _, args := range cases {
		var out bytes.Buffer
		if err := runEmit(args, strings.NewReader(""), &out); err == nil {
			t.Errorf("runEmit(%v) = nil, want error", args)
		}
		if out.Len() != 0 {
			t.Errorf("runEmit(%v) wrote partial output %q on error", args, out.String())
		}
	}

	// Bad UTF-8 / NUL via stdin.
	var out bytes.Buffer
	if err := runEmit([]string{"list", "pkg.audit"}, strings.NewReader("ok\nbad\x00line\n"), &out); err == nil {
		t.Error("expected error for NUL byte on stdin")
	}
}

func TestRunCollectorCmd_EndToEndWithBinary(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "secmon-agent")
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	script := filepath.Join(tmp, "20-test")
	src := `#!/bin/sh
set -eu
"$SECMON_EMIT" kv os.id debian
"$SECMON_EMIT" kv os.version 12
printf 'pkg:deb/debian/bash@5.2\npkg:deb/debian/curl@7.88\n' | "$SECMON_EMIT" list pkg.inventory
`
	if err := os.WriteFile(script, []byte(src), 0o755); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if err := runCollectorCmd([]string{"--pretty", script}, bin, &stdout, &stderr); err != nil {
		t.Fatalf("runCollectorCmd: %v\nstderr: %s", err, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Errorf("unexpected stderr warnings: %s", stderr.String())
	}
	got := stdout.String()
	if !strings.Contains(got, "os.id = debian") || !strings.Contains(got, "pkg.inventory.count = 2") || !strings.Contains(got, "pkg:deb/debian/bash@5.2") {
		t.Fatalf("unexpected pretty output:\n%s", got)
	}

	// Bad collector fails closed.
	badScript := filepath.Join(tmp, "99-bad")
	if err := os.WriteFile(badScript, []byte("#!/bin/sh\nprintf 'not json\\n'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if err := runCollectorCmd([]string{badScript}, bin, &stdout, &stderr); err == nil {
		t.Fatal("expected error for malformed collector output")
	}
}
