package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/joemalcolm/secmon/internal/proto"
)

func TestUI_HeadersXSSAndLargeHistory(t *testing.T) {
	f := seedReadTestFleet(t)

	// 1. Inject XSS payload into an untrusted state field.
	now := f.clk.Now().Add(time.Minute)
	xss := `<script>alert("xss")</script>`
	snap := &proto.Snapshot{
		Proto:       proto.Version,
		Seq:         3,
		CollectedAt: now.Unix(),
		AssetID:     "linux:dmi:web01",
		Collectors: map[string]proto.CollectorResult{
			"00-identity": {Status: "ok", KV: map[string]string{
				"asset.id":       "linux:dmi:web01",
				"host.name":      xss,
				"agent.interval": "300",
			}},
			"20-os": {Status: "ok", KV: map[string]string{
				"os.id":          "debian",
				"os.version":     "12",
				"kernel.release": "6.1.0-21-amd64",
			}},
		},
	}
	if _, err := f.st.IngestSnapshot(snap, "linux:dmi:web01", "10.0.0.1", f.polMgr.Current(), now); err != nil {
		t.Fatal(err)
	}

	// 2. Insert 3,000 closed historical rows directly into SQLite to simulate a
	// long-lived host (regression test for v1's LIMIT 2000 bug!).
	tx, err := f.st.DB().Begin()
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := tx.Prepare(`INSERT INTO state(subject, key, value, valid_from, valid_to, reporter, collector) VALUES(?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		t.Fatal(err)
	}
	baseTS := now.Unix() - 50000
	for i := 0; i < 3000; i++ {
		if _, err := stmt.Exec("linux:dmi:web01", "net.ip4", fmt.Sprintf("10.1.%d.%d", i/256, i%256), baseTS+int64(i*10), baseTS+int64(i*10+9), "linux:dmi:web01", "10-net"); err != nil {
			t.Fatal(err)
		}
	}
	stmt.Close()
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	// 3. Overview page checks: strict CSP, nosniff, OS EOL & vuln info present, no unescaped XSS.
	resp, body := doGet(t, f.srv.URL+"/", f.allToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("overview status = %d", resp.StatusCode)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("missing nosniff header")
	}
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Errorf("weak/missing CSP: %q", resp.Header.Get("Content-Security-Policy"))
	}
	html := string(body)
	if !strings.Contains(html, "2026-07-31") || !strings.Contains(html, "eol_soon") {
		t.Errorf("overview page missing OS EOL details")
	}

	// 4. Asset detail page checks: escaped XSS + ALL unchanged current keys still visible despite 3,000 history rows!
	resp, body = doGet(t, f.srv.URL+"/asset?id=linux:dmi:web01", f.webToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("asset page status = %d", resp.StatusCode)
	}
	html = string(body)
	if strings.Contains(html, xss) {
		t.Fatalf("XSS payload was NOT escaped in /asset HTML!")
	}
	if !strings.Contains(html, "&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;") {
		t.Fatalf("expected HTML-escaped host.name in /asset HTML")
	}
	for _, wantKey := range []string{"asset.id", "os.id", "os.version", "kernel.release", "srv.os.eol_date", "CVE-2024-1001"} {
		if !strings.Contains(html, wantKey) {
			t.Errorf("asset page missing current key/CVE %q despite 3,000 history rows", wantKey)
		}
	}
}
