package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/joemalcolm/secmon/internal/api"
	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/store"
)

func TestServerCLI_VersionAndAdminSocket(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, &out, &errBuf); code != 0 || strings.TrimSpace(out.String()) != serverVersion {
		t.Fatalf("version: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if code := run([]string{"-tls-cert", ""}, &out, &errBuf); code != 1 {
		t.Fatalf("missing tls-cert should fail with 1, got %d", code)
	}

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
	sock := filepath.Join(tmp, "admin.sock")
	ln, err := api.ListenAdminSocket(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := api.NewHTTPServer("", api.NewAdminMux(st, polMgr, clock.NewFake(time.Now().UTC())), nil)
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"admin", "-sock", sock, "enrol-token", "-scope", "linux:dmi:*", "-group", "web/prod"}, &out, &errBuf); code != 0 {
		t.Fatalf("admin enrol-token failed: code=%d err=%s", code, errBuf.String())
	}
	var tok api.AdminTokenResp
	if err := json.Unmarshal(out.Bytes(), &tok); err != nil || tok.Token == "" {
		t.Fatalf("bad enrol-token output: %q (err=%v)", out.String(), err)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"admin", "-sock", sock, "read-token", "-name", "ui", "-group", "web/*"}, &out, &errBuf); code != 0 {
		t.Fatalf("admin read-token failed: code=%d err=%s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"admin", "-sock", sock, "reload-policy"}, &out, &errBuf); code != 0 {
		t.Fatalf("admin reload-policy failed: code=%d err=%s", code, errBuf.String())
	}

	// Enrol a subject directly so reclassify and revoke-pin CLI subcommands succeed.
	now := time.Now().UTC().Unix()
	if _, err := st.EnrolReporter(tok.TokenHash, "linux:dmi:cli1", strings.Repeat("d", 96), "127.0.0.1", now); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"admin", "-sock", sock, "reclassify", "-subject", "linux:dmi:cli1", "-group", "db/prod", "-support-tier", "esm"}, &out, &errBuf); code != 0 {
		t.Fatalf("admin reclassify failed: code=%d err=%s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"admin", "-sock", sock, "revoke-pin", "linux:dmi:cli1"}, &out, &errBuf); code != 0 {
		t.Fatalf("admin revoke-pin failed: code=%d err=%s", code, errBuf.String())
	}
	if code := run([]string{"admin", "-sock", sock, "bogus"}, &out, &errBuf); code != 1 {
		t.Fatalf("unknown admin subcommand should exit 1, got %d", code)
	}
}
