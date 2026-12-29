// Package output implements secmon's at-least-once HTTP NDJSON CloudEvents 1.0
// push worker with Standard Webhooks HMAC-SHA256 signing and durable SQLite
// cursors (§12.4).
package output

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/store"
)

// DefaultBatchSize is the maximum events pushed per HTTP NDJSON request.
const DefaultBatchSize = 200

// Pusher delivers non-suppressed CloudEvents 1.0 records in NDJSON format to an
// external HTTP endpoint (e.g., Axiom ingest or webhook receiver) with durable
// cursor persistence in SQLite (§12.4).
type Pusher struct {
	Store     *store.Store
	Config    policy.OutputConfig
	SourceURL string
	Clock     clock.Clock
	Client    *http.Client
	Secret    []byte // if empty, read from os.Getenv(Config.SigningSecretEnv)
	BatchSize int
	BaseDelay time.Duration
	MaxDelay  time.Duration
}

// NewPusher constructs a Pusher with strict HTTP defaults (redirects disabled,
// explicit timeout).
func NewPusher(st *store.Store, cfg policy.OutputConfig, sourceURL string, clk clock.Clock) *Pusher {
	if clk == nil {
		clk = clock.Real{}
	}
	if sourceURL == "" {
		sourceURL = "https://secmon.local"
	}
	var secret []byte
	if cfg.SigningSecretEnv != "" {
		secret = []byte(os.Getenv(cfg.SigningSecretEnv))
	}
	return &Pusher{
		Store:     st,
		Config:    cfg,
		SourceURL: sourceURL,
		Clock:     clk,
		Secret:    secret,
		BatchSize: DefaultBatchSize,
		BaseDelay: time.Second,
		MaxDelay:  30 * time.Second,
		Client: &http.Client{
			Timeout: 15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// SignStandardWebhook computes the Standard Webhooks v1 HMAC-SHA256 signature
// header value over "{webhook-id}.{webhook-timestamp}.{body}" (§12.4).
func SignStandardWebhook(secret []byte, webhookID string, ts int64, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(webhookID))
	mac.Write([]byte("."))
	mac.Write([]byte(strconv.FormatInt(ts, 10)))
	mac.Write([]byte("."))
	mac.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// VerifyStandardWebhook verifies a Standard Webhooks signature header.
func VerifyStandardWebhook(secret []byte, webhookID string, ts int64, body []byte, sigHeader string) bool {
	want := SignStandardWebhook(secret, webhookID, ts, body)
	for _, part := range strings.Fields(sigHeader) {
		if hmac.Equal([]byte(part), []byte(want)) {
			return true
		}
	}
	return false
}

// FlushOnce reads the next batch of unsent non-suppressed events after the
// stored cursor, pushes them as NDJSON, and advances output_cursors ONLY on 2xx.
// Returns the number of events delivered.
func (p *Pusher) FlushOnce(ctx context.Context) (int, error) {
	cursor, err := p.Store.GetOutputCursor(p.Config.Name)
	if err != nil {
		return 0, fmt.Errorf("read cursor %s: %w", p.Config.Name, err)
	}
	batchSize := p.BatchSize
	if batchSize <= 0 {
		batchSize = DefaultBatchSize
	}
	evs, err := p.Store.ListEvents("*", store.EventFilter{
		Since: cursor,
		Limit: batchSize,
	})
	if err != nil {
		return 0, fmt.Errorf("query events for %s: %w", p.Config.Name, err)
	}
	if len(evs) == 0 {
		return 0, nil
	}

	var buf bytes.Buffer
	var maxID int64
	for _, ev := range evs {
		if ev.ID > maxID {
			maxID = ev.ID
		}
		ce := ev.ToCloudEvent(p.SourceURL)
		raw, err := json.Marshal(ce)
		if err != nil {
			return 0, err
		}
		if p.Config.TimestampField != "" {
			var obj map[string]any
			if err := json.Unmarshal(raw, &obj); err != nil {
				return 0, err
			}
			obj[p.Config.TimestampField] = ce.Time
			raw, err = json.Marshal(obj)
			if err != nil {
				return 0, err
			}
		}
		buf.Write(raw)
		buf.WriteByte('\n')
	}
	body := buf.Bytes()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.Config.URL, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	for k, v := range p.Config.Headers {
		req.Header.Set(k, expandEnvValue(v))
	}

	nowTS := p.Clock.Now().Unix()
	webhookID := fmt.Sprintf("msg_%s_%d_%d", p.Config.Name, cursor+1, maxID)
	req.Header.Set("webhook-id", webhookID)
	req.Header.Set("webhook-timestamp", strconv.FormatInt(nowTS, 10))
	if len(p.Secret) > 0 {
		req.Header.Set("webhook-signature", SignStandardWebhook(p.Secret, webhookID, nowTS, body))
	}

	resp, err := p.Client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("post output %s: %w", p.Config.Name, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("output %s returned HTTP %d", p.Config.Name, resp.StatusCode)
	}

	if err := p.Store.SetOutputCursor(p.Config.Name, maxID, nowTS); err != nil {
		return 0, fmt.Errorf("advance cursor %s: %w", p.Config.Name, err)
	}
	return len(evs), nil
}

// Run loops pushing events on pollInterval with exponential backoff on errors
// until ctx is cancelled.
func (p *Pusher) Run(ctx context.Context, pollInterval time.Duration) error {
	if pollInterval <= 0 {
		pollInterval = 2 * time.Second
	}
	backoff := p.BaseDelay
	if backoff <= 0 {
		backoff = time.Second
	}
	maxBackoff := p.MaxDelay
	if maxBackoff <= 0 {
		maxBackoff = 30 * time.Second
	}
	for {
		n, err := p.FlushOnce(ctx)
		if err != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(backoff):
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}
		backoff = p.BaseDelay
		if backoff <= 0 {
			backoff = time.Second
		}
		if n > 0 {
			// Immediately drain next batch if available.
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(pollInterval):
		}
	}
}

// expandEnvValue supports "${ENV_VAR}" references in policy output headers
// without hardcoding secrets in policy.toml (§12.4).
func expandEnvValue(v string) string {
	return os.Expand(v, os.Getenv)
}
