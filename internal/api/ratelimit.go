package api

import (
	"sync"
	"time"

	"github.com/joemalcolm/secmon/internal/clock"
)

// ReporterGate enforces per-reporter snapshot ingress rate limits (default
// 1 snapshot per 30 s, burst 3) and concurrency cap (max 1 in-flight snapshot
// per reporter) BEFORE decoding the full body or taking DB write locks (§6.5).
type ReporterGate struct {
	mu       sync.Mutex
	clk      clock.Clock
	interval time.Duration
	burst    float64
	state    map[string]*reporterBucket
}

type reporterBucket struct {
	tokens   float64
	lastRef  time.Time
	inFlight bool
}

// NewReporterGate constructs a ReporterGate. Zero interval/burst uses §6.5 defaults (30s, burst 3).
func NewReporterGate(clk clock.Clock, refillInterval time.Duration, burst int) *ReporterGate {
	if clk == nil {
		clk = clock.Real{}
	}
	if refillInterval <= 0 {
		refillInterval = 30 * time.Second
	}
	if burst <= 0 {
		burst = 3
	}
	return &ReporterGate{
		clk:      clk,
		interval: refillInterval,
		burst:    float64(burst),
		state:    make(map[string]*reporterBucket),
	}
}

// Acquire checks concurrency (max 1 in-flight) and token bucket rate limit for
// reporterID. When allowed, it returns (releaseFn, true); callers MUST call
// releaseFn via defer. When rejected, it returns (nil, false) -> HTTP 429.
func (g *ReporterGate) Acquire(reporterID string) (release func(), ok bool) {
	g.mu.Lock()
	defer g.mu.Unlock()

	now := g.clk.Now()
	b, exists := g.state[reporterID]
	if !exists {
		b = &reporterBucket{
			tokens:  g.burst,
			lastRef: now,
		}
		g.state[reporterID] = b
	}

	if b.inFlight {
		return nil, false
	}

	elapsed := now.Sub(b.lastRef)
	if elapsed > 0 {
		b.tokens += float64(elapsed) / float64(g.interval)
		if b.tokens > g.burst {
			b.tokens = g.burst
		}
		b.lastRef = now
	}
	if b.tokens < 1.0 {
		return nil, false
	}

	b.tokens -= 1.0
	b.inFlight = true
	return func() {
		g.mu.Lock()
		b.inFlight = false
		g.mu.Unlock()
	}, true
}
