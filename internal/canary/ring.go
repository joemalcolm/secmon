// Package canary implements secmon v2 end-to-end logging canary verification
// (§9.2, §10): bounded in-memory ring buffer for early-arriving nonces,
// hardened UDP/TCP/TLS syslog listeners (RFC 5424/5425/5426/6587), and
// query-out log-store adapters (Axiom APL) using static timestamp-only queries.
package canary

import (
	"sync"
	"time"

	"github.com/joemalcolm/secmon/internal/clock"
)

// DefaultRingSize caps early-arrival nonces held in memory so unauthenticated
// syslog floods cannot exhaust RAM or write rows to SQLite (§10).
const DefaultRingSize = 4096

// DefaultRingTTL is how long an early-arriving nonce waits for its snapshot (§10).
const DefaultRingTTL = 5 * time.Minute

// EarlyEntry holds one early-arriving canary observation.
type EarlyEntry struct {
	Nonce      string
	ReceivedAt int64
	Via        string
}

// EarlyRing is a fixed-capacity, TTL-bounded, thread-safe in-memory ring buffer
// for canaries that arrive before their announcing snapshot.
type EarlyRing struct {
	mu      sync.Mutex
	clk     clock.Clock
	maxSize int
	ttl     time.Duration
	ring    []string
	next    int
	entries map[string]EarlyEntry
}

// NewEarlyRing creates a bounded EarlyRing. Zero maxSize/ttl uses defaults.
func NewEarlyRing(clk clock.Clock, maxSize int, ttl time.Duration) *EarlyRing {
	if clk == nil {
		clk = clock.Real{}
	}
	if maxSize <= 0 {
		maxSize = DefaultRingSize
	}
	if ttl <= 0 {
		ttl = DefaultRingTTL
	}
	return &EarlyRing{
		clk:     clk,
		maxSize: maxSize,
		ttl:     ttl,
		ring:    make([]string, maxSize),
		entries: make(map[string]EarlyEntry, minInt(maxSize, 256)),
	}
}

// Add inserts nonce into the ring buffer, evicting the oldest slot if full.
// Existing non-expired entries keep their earliest ReceivedAt timestamp.
func (r *EarlyRing) Add(nonce, via string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.clk.Now().Unix()
	if existing, ok := r.entries[nonce]; ok && now-existing.ReceivedAt <= int64(r.ttl.Seconds()) {
		return
	}
	// Evict whoever previously occupied ring[next].
	if old := r.ring[r.next]; old != "" {
		delete(r.entries, old)
	}
	r.ring[r.next] = nonce
	r.next = (r.next + 1) % r.maxSize
	r.entries[nonce] = EarlyEntry{
		Nonce:      nonce,
		ReceivedAt: now,
		Via:        via,
	}
}

// Consume checks whether nonce is present and unexpired in the ring buffer.
// If found, it removes the entry and returns (receivedAt, via, true).
// Implements store.EarlyCanaryLookup.
func (r *EarlyRing) Consume(nonce string, now time.Time) (int64, string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	e, ok := r.entries[nonce]
	if !ok {
		return 0, "", false
	}
	delete(r.entries, nonce)
	if now.Unix()-e.ReceivedAt > int64(r.ttl.Seconds()) {
		return 0, "", false
	}
	return e.ReceivedAt, e.Via, true
}

// Len returns the current number of entries stored in the ring buffer (<= maxSize).
func (r *EarlyRing) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.entries)
}

// PendingUpdater marks an already-pending canary row in persistent storage.
type PendingUpdater interface {
	MarkPendingCanaryReceived(nonce, via string, now int64) (matched bool, err error)
}

// Receiver coordinates persistent pending-canary updates with the in-memory EarlyRing.
type Receiver struct {
	Store PendingUpdater
	Ring  *EarlyRing
	Clock clock.Clock
}

// NewReceiver creates a Receiver backed by st and ring.
func NewReceiver(st PendingUpdater, ring *EarlyRing, clk clock.Clock) *Receiver {
	if clk == nil {
		clk = clock.Real{}
	}
	if ring == nil {
		ring = NewEarlyRing(clk, DefaultRingSize, DefaultRingTTL)
	}
	return &Receiver{Store: st, Ring: ring, Clock: clk}
}

// Observe records a received canary nonce. If a pending row exists in Store,
// it marks that row received; otherwise it stores the nonce ONLY in the
// bounded in-memory EarlyRing (never inserting unknown rows into SQLite, §10).
func (rc *Receiver) Observe(nonce, via string) error {
	if !ValidNonce(nonce) {
		return nil
	}
	now := rc.Clock.Now().Unix()
	if rc.Store != nil {
		matched, err := rc.Store.MarkPendingCanaryReceived(nonce, via, now)
		if err != nil {
			return err
		}
		if matched {
			return nil
		}
	}
	rc.Ring.Add(nonce, via)
	return nil
}

// ValidNonce reports whether s is exactly 32 lowercase hexadecimal characters.
func ValidNonce(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < 32; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
