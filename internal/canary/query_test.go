package canary

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/store"
)

func TestAxiomAdapter_StaticQueryTemplateAndPoller(t *testing.T) {
	if _, err := NewAxiomAdapter("", "bad'; drop", "tok"); err == nil {
		t.Fatal("expected error for invalid Axiom dataset name")
	}
	if _, err := NewAxiomAdapter("", "secmon-logs", ""); err == nil {
		t.Fatal("expected error for missing Axiom token")
	}

	n1 := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	n2 := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	var sawAuth string
	var sawReq map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&sawReq); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp := map[string]any{
			"matches": []map[string]any{
				{"data": map[string]any{"message": "secmon-canary nonce=" + n1}},
				{"data": map[string]any{"raw": "<13>1 2026-12-29T12:00:00Z host secmon-canary - - - nonce=" + n2}},
				{"data": map[string]any{"message": "secmon-canary nonce=" + n1}}, // duplicate
				{"data": map[string]any{"message": "unrelated log line"}},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	adapter, err := NewAxiomAdapter(srv.URL, "secmon-logs", "ro-axiom-token")
	if err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(filepath.Join(t.TempDir(), "secmon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	t0 := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	clk := clock.NewFake(t0)
	// Insert n1 as pending in DB; leave n2 unknown so it lands only in EarlyRing.
	if _, err := st.DB().Exec(`INSERT INTO canaries(nonce, subject, sent_at) VALUES(?, 'linux:dmi:h1', ?)`, n1, t0.Add(-time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}

	ring := NewEarlyRing(clk, 64, 5*time.Minute)
	rec := NewReceiver(st, ring, clk)
	poller := &Poller{Adapter: adapter, Receiver: rec, Clock: clk, Lookback: 10 * time.Minute}

	count, err := poller.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if count != 2 {
		t.Fatalf("PollOnce count = %d, want 2 deduplicated nonces", count)
	}
	if sawAuth != "Bearer ro-axiom-token" {
		t.Fatalf("Authorization = %q", sawAuth)
	}
	apl, _ := sawReq["apl"].(string)
	if apl != `['secmon-logs'] | search "secmon-canary" | limit 10000` {
		t.Fatalf("APL query must be strictly static, got: %q", apl)
	}
	if _, ok := sawReq["startTime"].(string); !ok || !strings.HasSuffix(sawReq["endTime"].(string), "Z") {
		t.Fatalf("expected RFC 3339 UTC startTime/endTime, got: %+v", sawReq)
	}

	// Verify n1 was marked received in DB and n2 is ONLY in EarlyRing (not inserted into DB).
	var via string
	if err := st.DB().QueryRow(`SELECT via FROM canaries WHERE nonce = ? AND received_at IS NOT NULL`, n1).Scan(&via); err != nil || via != "query:axiom:secmon-logs" {
		t.Fatalf("n1 DB via = %q err=%v", via, err)
	}
	var dbTotal int
	_ = st.DB().QueryRow(`SELECT COUNT(*) FROM canaries`).Scan(&dbTotal)
	if dbTotal != 1 {
		t.Fatalf("expected exactly 1 row in canaries (n2 must stay in EarlyRing), got %d", dbTotal)
	}
	if _, evia, ok := ring.Consume(n2, t0); !ok || evia != "query:axiom:secmon-logs" {
		t.Fatalf("expected n2 in EarlyRing, got ok=%v via=%q", ok, evia)
	}
}
