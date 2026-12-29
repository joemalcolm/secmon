package output

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/proto"
	"github.com/joemalcolm/secmon/internal/store"
)

func TestWebhookPusher_RetrySigningAxiomAndRestartCursor(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "out.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	polMgr, _ := policy.NewManager("")
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clk := clock.NewFake(now)

	_ = st.CreateEnrolToken(store.EnrolTokenRecord{
		TokenHash: "tok-w", ScopePattern: "linux:dmi:web01",
		Attrs:     store.ClassificationAttrs{Kind: "vm", Profile: "system", Lifecycle: "long", Group: "web/prod", SupportTier: "standard"},
		MaxUses:   1, ExpiresAt: now.Unix() + 3600, CreatedAt: now.Unix(),
	})
	_, _ = st.EnrolReporter("tok-w", "linux:dmi:web01", "spki-w", "10.0.0.1", now.Unix())

	// Snapshot 1 -> emits initial asset/state events.
	snap1 := &proto.Snapshot{
		Proto: proto.Version, Seq: 1, CollectedAt: now.Unix(), AssetID: "linux:dmi:web01",
		Collectors: map[string]proto.CollectorResult{
			"00-identity": {Status: "ok", KV: map[string]string{"asset.id": "linux:dmi:web01", "host.name": "web01", "agent.interval": "300"}},
			"20-os":       {Status: "ok", KV: map[string]string{"os.id": "debian", "os.version": "12", "kernel.release": "6.1.0-1"}},
		},
	}
	if _, err := st.IngestSnapshot(snap1, "linux:dmi:web01", "10.0.0.1", polMgr.Current(), now); err != nil {
		t.Fatal(err)
	}
	// Snapshot 2 -> kernel_changed event!
	snap2 := &proto.Snapshot{
		Proto: proto.Version, Seq: 2, CollectedAt: now.Unix() + 60, AssetID: "linux:dmi:web01",
		Collectors: map[string]proto.CollectorResult{
			"00-identity": snap1.Collectors["00-identity"],
			"20-os":       {Status: "ok", KV: map[string]string{"os.id": "debian", "os.version": "12", "kernel.release": "6.1.0-2"}},
		},
	}
	if _, err := st.IngestSnapshot(snap2, "linux:dmi:web01", "10.0.0.1", polMgr.Current(), now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}

	secret := []byte("super-secret-webhook-key-32bytes")
	t.Setenv("TEST_AXIOM_AUTH", "Bearer test-token-123")

	var mu sync.Mutex
	attempts := 0
	var deliveredBatches [][]map[string]any

	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		attempts++
		// Verify auth header expansion and Standard Webhooks HMAC signature on every attempt!
		if r.Header.Get("Authorization") != "Bearer test-token-123" {
			t.Errorf("unexpected auth header: %q", r.Header.Get("Authorization"))
		}
		if r.Header.Get("Content-Type") != "application/x-ndjson" {
			t.Errorf("unexpected Content-Type: %q", r.Header.Get("Content-Type"))
		}
		wid := r.Header.Get("webhook-id")
		wts, _ := strconv.ParseInt(r.Header.Get("webhook-timestamp"), 10, 64)
		wsig := r.Header.Get("webhook-signature")
		if !VerifyStandardWebhook(secret, wid, wts, body, wsig) {
			t.Errorf("invalid Standard Webhooks signature: id=%s ts=%d sig=%s", wid, wts, wsig)
		}

		// Return 503 twice, then 200.
		if attempts <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		lines := strings.Split(strings.TrimSpace(string(body)), "\n")
		batch := make([]map[string]any, 0, len(lines))
		for _, ln := range lines {
			var obj map[string]any
			if err := json.Unmarshal([]byte(ln), &obj); err != nil {
				t.Errorf("invalid NDJSON line: %v", err)
			}
			batch = append(batch, obj)
		}
		deliveredBatches = append(deliveredBatches, batch)
		w.WriteHeader(http.StatusOK)
	}))
	defer recv.Close()

	cfg := policy.OutputConfig{
		Name:           "axiom",
		Type:           "http_ndjson",
		URL:            recv.URL,
		Headers:        map[string]string{"Authorization": "${TEST_AXIOM_AUTH}"},
		TimestampField: "_time",
	}

	pusher := NewPusher(st, cfg, "https://secmon.test", clk)
	pusher.Secret = secret

	// First two attempts get 503 -> cursor must NOT advance.
	for i := 1; i <= 2; i++ {
		if _, err := pusher.FlushOnce(context.Background()); err == nil {
			t.Fatalf("attempt %d: expected 503 error", i)
		}
		cur, _ := st.GetOutputCursor("axiom")
		if cur != 0 {
			t.Fatalf("attempt %d: cursor advanced on 503 to %d", i, cur)
		}
	}

	// Third attempt gets 200 -> events delivered & cursor persisted!
	n, err := pusher.FlushOnce(context.Background())
	if err != nil || n == 0 {
		t.Fatalf("attempt 3 failed: n=%d err=%v", n, err)
	}
	curAfterFirst, _ := st.GetOutputCursor("axiom")
	if curAfterFirst == 0 {
		t.Fatalf("cursor did not advance after 200")
	}

	// Verify CloudEvent 1.0 + Axiom `_time` == `time`.
	mu.Lock()
	if len(deliveredBatches) != 1 || len(deliveredBatches[0]) != n {
		t.Fatalf("unexpected delivered batches: %d", len(deliveredBatches))
	}
	firstEv := deliveredBatches[0][0]
	if firstEv["specversion"] != "1.0" || firstEv["source"] != "https://secmon.test" || firstEv["_time"] != firstEv["time"] {
		t.Fatalf("unexpected CloudEvent/Axiom fields: %+v", firstEv)
	}
	mu.Unlock()

	// Simulate server restart: new Pusher instance on same SQLite DB must NOT resend delivered events.
	pusherRestarted := NewPusher(st, cfg, "https://secmon.test", clk)
	pusherRestarted.Secret = secret
	n2, err := pusherRestarted.FlushOnce(context.Background())
	if err != nil || n2 != 0 {
		t.Fatalf("restarted pusher re-delivered %d old events (err=%v)", n2, err)
	}

	// Ingest a 3rd snapshot creating 1 new event -> restarted pusher delivers ONLY the new event!
	snap3 := &proto.Snapshot{
		Proto: proto.Version, Seq: 3, CollectedAt: now.Unix() + 120, AssetID: "linux:dmi:web01",
		Collectors: map[string]proto.CollectorResult{
			"00-identity": snap1.Collectors["00-identity"],
			"20-os":       {Status: "ok", KV: map[string]string{"os.id": "debian", "os.version": "12", "kernel.release": "6.1.0-3"}},
		},
	}
	if _, err := st.IngestSnapshot(snap3, "linux:dmi:web01", "10.0.0.1", polMgr.Current(), now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	n3, err := pusherRestarted.FlushOnce(context.Background())
	if err != nil || n3 != 1 {
		t.Fatalf("expected 1 new event after restart, got n=%d err=%v", n3, err)
	}
	curFinal, _ := st.GetOutputCursor("axiom")
	if curFinal <= curAfterFirst {
		t.Fatalf("expected cursor > %d, got %d", curAfterFirst, curFinal)
	}
}
