package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/joemalcolm/secmon/internal/proto"
)

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func TestRunDispatch(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run("secmon-agent", []string{"version"}, "/bin/agent", nil, &out, &errBuf); code != 0 || strings.TrimSpace(out.String()) != agentVersion {
		t.Fatalf("version: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run("secmon-emit", []string{"kv", "os.id", "debian"}, "/bin/agent", nil, &out, &errBuf); code != 0 || out.String() != "{\"k\":\"os.id\",\"v\":\"debian\"}\n" {
		t.Fatalf("secmon-emit: code=%d out=%q", code, out.String())
	}
	if code := run("secmon-emit", []string{"bad"}, "/bin/agent", nil, &out, &errBuf); code != 1 {
		t.Fatalf("secmon-emit bad: code=%d", code)
	}
	out.Reset()
	if code := run("secmon-agent", []string{"emit", "kv", "os.id", "debian"}, "/bin/agent", nil, &out, &errBuf); code != 0 {
		t.Fatalf("emit kv: code=%d", code)
	}
	if code := run("secmon-agent", []string{"emit", "bad"}, "/bin/agent", nil, &out, &errBuf); code != 1 {
		t.Fatalf("emit bad: code=%d", code)
	}
	out.Reset()
	if code := run("secmon-agent", []string{"kv", "os.id", "debian"}, "/bin/agent", nil, &out, &errBuf); code != 0 {
		t.Fatalf("direct kv: code=%d", code)
	}
	if code := run("secmon-agent", []string{"list", "BAD"}, "/bin/agent", strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("direct list bad: code=%d", code)
	}
	if code := run("secmon-agent", []string{"run-collector", "/no/such"}, "", nil, &out, &errBuf); code != 1 {
		t.Fatalf("run-collector missing selfExe: code=%d", code)
	}
	if code := run("secmon-agent", []string{"run-collector", "/no/such"}, "/bin/agent", nil, &out, &errBuf); code != 1 {
		t.Fatalf("run-collector missing file: code=%d", code)
	}
	if code := run("secmon-agent", []string{"-bad-flag"}, "/bin/agent", nil, &out, &errBuf); code != 1 {
		t.Fatalf("bad flag: code=%d", code)
	}
	if code := run("secmon-agent", []string{"sandbox-exec"}, "/bin/agent", nil, &out, &errBuf); code != 1 {
		t.Fatalf("sandbox-exec no target: code=%d", code)
	}
}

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

	// Bad UTF-8 / NUL via stdin, no trailing LF, read error, and oversized stdin.
	var out bytes.Buffer
	if err := runEmit([]string{"list", "pkg.audit"}, strings.NewReader("ok\nbad\x00line\n"), &out); err == nil {
		t.Error("expected error for NUL byte on stdin")
	}
	if err := runEmit([]string{"list", "pkg.audit"}, errReader{}, &out); err == nil {
		t.Error("expected error on failing stdin reader")
	}
	if err := runEmit([]string{"list", "pkg.audit"}, bytes.NewReader(make([]byte, proto.MaxListTotalBytes+proto.MaxListElements+2)), &out); !errors.Is(err, proto.ErrTooLarge) {
		t.Errorf("expected ErrTooLarge on oversized stdin, got %v", err)
	}
	out.Reset()
	if err := runEmit([]string{"list", "dns.a"}, strings.NewReader("192.0.2.1\n192.0.2.2"), &out); err != nil {
		t.Fatalf("stdin without trailing LF: %v", err)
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

	// Raw (non-pretty) mode + explicit state-dir + >10 list items + registry warnings.
	warnScript := filepath.Join(tmp, "30-warn")
	warnSrc := `#!/bin/sh
set -eu
"$SECMON_EMIT" kv os.support_end not-a-date
printf 'not-a-purl-0\nnot-a-purl-1\nnot-a-purl-2\nnot-a-purl-3\nnot-a-purl-4\nnot-a-purl-5\nnot-a-purl-6\nnot-a-purl-7\nnot-a-purl-8\nnot-a-purl-9\nnot-a-purl-10\nnot-a-purl-11\n' | "$SECMON_EMIT" list pkg.inventory
`
	if err := os.WriteFile(warnScript, []byte(warnSrc), 0o755); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(tmp, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if err := runCollectorCmd([]string{"--state-dir", stateDir, warnScript}, bin, &stdout, &stderr); err != nil {
		t.Fatalf("raw mode failed: %v", err)
	}
	if !strings.Contains(stdout.String(), `"os.support_end"`) || !strings.Contains(stderr.String(), "warning:") {
		t.Fatalf("expected raw JSONL and warnings; stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if err := runCollectorCmd([]string{"--pretty", warnScript}, bin, &stdout, &stderr); err != nil {
		t.Fatalf("pretty truncation failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "... (2 more)") {
		t.Fatalf("expected truncation summary, got:\n%s", stdout.String())
	}

	// Bad flags / wrong arg count.
	if err := runCollectorCmd([]string{"--nope"}, bin, &stdout, &stderr); err == nil {
		t.Error("expected flag parse error")
	}
	if err := runCollectorCmd([]string{}, bin, &stdout, &stderr); err == nil {
		t.Error("expected missing path error")
	}

	// setEnv replaces existing variables cleanly.
	env := setEnv([]string{"LC_ALL=en_US.UTF-8", "KEEP=1"}, map[string]string{"LC_ALL": "C", "ADDED": "2"})
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, "en_US") || !strings.Contains(joined, "LC_ALL=C") || !strings.Contains(joined, "KEEP=1") || !strings.Contains(joined, "ADDED=2") {
		t.Fatalf("unexpected env: %v", env)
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
