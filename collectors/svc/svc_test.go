package svc

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/joemalcolm/secmon/internal/proto"
)

func TestReadRecordsFile(t *testing.T) {
	tmp := t.TempDir()
	good := filepath.Join(tmp, "status.jsonl")
	content := "{\"k\":\"service.name\",\"v\":\"vivantrural\"}\n{\"k\":\"sync.nvd.status\",\"v\":\"ok\"}\n"
	if err := os.WriteFile(good, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := ReadRecordsFile(good)
	if err != nil {
		t.Fatalf("ReadRecordsFile: %v", err)
	}
	if out.KV["service.name"] != "vivantrural" || out.KV["sync.nvd.status"] != "ok" {
		t.Fatalf("unexpected KV: %v", out.KV)
	}

	bad := filepath.Join(tmp, "bad.jsonl")
	if err := os.WriteFile(bad, []byte("{\"k\":\"a\",\"v\":\"1\"}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRecordsFile(bad); err == nil {
		t.Fatal("expected error for truncated JSONL file")
	}
}

func TestFetchRecordsHTTP_SecurityControls(t *testing.T) {
	// 1. Valid authenticated localhost endpoint.
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ro-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("{\"k\":\"sync.nvd.status\",\"v\":\"ok\"}\n{\"k\":\"sync.nvd.records\",\"v\":\"42\"}\n"))
	}))
	defer okSrv.Close()

	out, err := FetchRecordsHTTP(context.Background(), okSrv.URL, "ro-token", 2*time.Second)
	if err != nil {
		t.Fatalf("FetchRecordsHTTP(valid): %v", err)
	}
	if out.KV["sync.nvd.status"] != "ok" || out.KV["sync.nvd.records"] != "42" {
		t.Fatalf("unexpected KV: %v", out.KV)
	}

	// 2. HTTP 302 redirect MUST fail (§8.3 SSRF defence).
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, okSrv.URL, http.StatusFound)
	}))
	defer redirSrv.Close()
	if _, err := FetchRecordsHTTP(context.Background(), redirSrv.URL, "ro-token", 2*time.Second); err == nil {
		t.Fatal("expected error when service endpoint returns 302 redirect")
	}

	// 3. Slow/hanging response past timeout MUST fail.
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(2 * time.Second):
		case <-r.Context().Done():
		}
	}))
	defer slowSrv.Close()
	if _, err := FetchRecordsHTTP(context.Background(), slowSrv.URL, "", 100*time.Millisecond); err == nil {
		t.Fatal("expected timeout error from slow service endpoint")
	}

	// 4. Oversized body (>16 MiB) MUST fail with ErrTooLarge.
	hugeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chunk := []byte(strings.Repeat("a", 64*1024))
		for i := 0; i <= (proto.MaxCollectorOutputBytes/len(chunk))+1; i++ {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer hugeSrv.Close()
	if _, err := FetchRecordsHTTP(context.Background(), hugeSrv.URL, "", 5*time.Second); !errors.Is(err, proto.ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge, got %v", err)
	}
}

func TestParseGoSum(t *testing.T) {
	src := `
github.com/BurntSushi/toml v1.6.0 h1:abc=
github.com/BurntSushi/toml v1.6.0/go.mod h1:def=
golang.org/x/sys v0.22.0 h1:ghi=
`
	got, err := ParseGoSum(strings.NewReader(src))
	if err != nil {
		t.Fatalf("ParseGoSum: %v", err)
	}
	want := []string{
		"pkg:golang/github.com/BurntSushi/toml@v1.6.0",
		"pkg:golang/golang.org/x/sys@v0.22.0",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParsePackageLockJSON(t *testing.T) {
	src := `{
  "name": "app",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0"},
    "node_modules/express": {"version": "4.21.0"},
    "node_modules/@babel/core": {"version": "7.24.0", "dev": true},
    "node_modules/nested/node_modules/lodash": {"version": "4.17.21"}
  }
}`
	rt, dev, err := ParsePackageLockJSON(strings.NewReader(src))
	if err != nil {
		t.Fatalf("ParsePackageLockJSON: %v", err)
	}
	wantRT := []string{
		"pkg:npm/express@4.21.0",
		"pkg:npm/lodash@4.17.21",
	}
	wantDev := []string{
		"pkg:npm/%40babel/core@7.24.0",
	}
	if !reflect.DeepEqual(rt, wantRT) || !reflect.DeepEqual(dev, wantDev) {
		t.Fatalf("rt=%v (want %v)\ndev=%v (want %v)", rt, wantRT, dev, wantDev)
	}
}

func TestParseComposerLock(t *testing.T) {
	src := `{
  "packages": [{"name": "monolog/monolog", "version": "3.7.0"}],
  "packages-dev": [{"name": "phpunit/phpunit", "version": "11.3.0"}]
}`
	rt, dev, err := ParseComposerLock(strings.NewReader(src))
	if err != nil {
		t.Fatalf("ParseComposerLock: %v", err)
	}
	if !reflect.DeepEqual(rt, []string{"pkg:composer/monolog/monolog@3.7.0"}) {
		t.Fatalf("unexpected rt: %v", rt)
	}
	if !reflect.DeepEqual(dev, []string{"pkg:composer/phpunit/phpunit@11.3.0"}) {
		t.Fatalf("unexpected dev: %v", dev)
	}
}
