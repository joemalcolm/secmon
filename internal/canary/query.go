package canary

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/joemalcolm/secmon/internal/clock"
)

// StoreAdapter queries an external log store for canary nonces seen between
// from and to (D34, §10). Implementations MUST use static query templates
// parameterized ONLY by server timestamps — NEVER reporter-controlled values.
type StoreAdapter interface {
	Name() string
	QueryNonces(ctx context.Context, from, to time.Time) ([]string, error)
}

var validDatasetRE = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

// AxiomAdapter implements StoreAdapter for Axiom's APL query API (§10, §12.5).
type AxiomAdapter struct {
	BaseURL string // default https://api.axiom.co
	Dataset string // validated static dataset name
	Token   string // read-only Axiom API token
	Client  *http.Client
}

// NewAxiomAdapter validates dataset and constructs an AxiomAdapter.
func NewAxiomAdapter(baseURL, dataset, token string) (*AxiomAdapter, error) {
	if !validDatasetRE.MatchString(dataset) {
		return nil, fmt.Errorf("invalid Axiom dataset name %q", dataset)
	}
	if token == "" {
		return nil, errors.New("Axiom read-only API token required")
	}
	if baseURL == "" {
		baseURL = "https://api.axiom.co"
	}
	return &AxiomAdapter{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Dataset: dataset,
		Token:   token,
		Client:  &http.Client{Timeout: 15 * time.Second},
	}, nil
}

func (a *AxiomAdapter) Name() string { return "axiom:" + a.Dataset }

// QueryNonces executes a static APL query parameterized ONLY by server UTC
// timestamps (from, to) and extracts secmon-canary nonces server-side (§10).
func (a *AxiomAdapter) QueryNonces(ctx context.Context, from, to time.Time) ([]string, error) {
	// Static query template: zero reporter-supplied input ever enters APL.
	apl := fmt.Sprintf("['%s'] | search \"secmon-canary\" | limit 10000", a.Dataset)
	body, err := json.Marshal(map[string]any{
		"apl":       apl,
		"startTime": from.UTC().Format(time.RFC3339),
		"endTime":   to.UTC().Format(time.RFC3339),
	})
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.BaseURL+"/v1/datasets/_apl?format=legacy", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+a.Token)
	req.Header.Set("Content-Type", "application/json")

	hc := a.Client
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("axiom query HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	return extractAllNoncesFromJSON(raw), nil
}

// extractAllNoncesFromJSON parses any JSON response and scans all string values
// for secmon-canary nonces, returning a sorted deduplicated slice.
func extractAllNoncesFromJSON(raw []byte) []string {
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil
	}
	seen := make(map[string]struct{})
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			for _, m := range canaryInLogRE.FindAllStringSubmatch(x, -1) {
				seen[m[1]] = struct{}{}
			}
		case []any:
			for _, el := range x {
				walk(el)
			}
		case map[string]any:
			for _, val := range x {
				walk(val)
			}
		}
	}
	walk(parsed)
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Poller periodically queries a StoreAdapter and delivers discovered nonces
// into a Receiver (§10).
type Poller struct {
	Adapter  StoreAdapter
	Receiver *Receiver
	Clock    clock.Clock
	Lookback time.Duration
}

// PollOnce executes one query window [now-Lookback, now] and records all nonces found.
func (p *Poller) PollOnce(ctx context.Context) (int, error) {
	clk := p.Clock
	if clk == nil {
		clk = clock.Real{}
	}
	lb := p.Lookback
	if lb <= 0 {
		lb = 10 * time.Minute
	}
	now := clk.Now()
	nonces, err := p.Adapter.QueryNonces(ctx, now.Add(-lb), now)
	if err != nil {
		return 0, err
	}
	via := "query:" + p.Adapter.Name()
	for _, n := range nonces {
		if err := p.Receiver.Observe(n, via); err != nil {
			return 0, err
		}
	}
	return len(nonces), nil
}
