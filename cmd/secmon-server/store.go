package main

import (
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"sync"

	_ "modernc.org/sqlite"

	"secmon/internal/proto"
)

// State is kept as change points: one row per (asset, key, value) span.
// The current value has valid_to NULL; a removed key just gets its row closed.
// Keys under "srv." are derived by the server (liveness, canary) and live in
// the same table so that every state change, reported or derived, flows
// through the same rules.
const schema = `
CREATE TABLE IF NOT EXISTS assets(
	id           TEXT PRIMARY KEY,
	first_seen   INTEGER NOT NULL,
	last_seen    INTEGER NOT NULL,
	last_seq     INTEGER NOT NULL DEFAULT 0,
	collected_at INTEGER NOT NULL DEFAULT 0,
	remote_addr  TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS state(
	asset      TEXT NOT NULL,
	key        TEXT NOT NULL,
	value      TEXT NOT NULL,
	valid_from INTEGER NOT NULL,
	valid_to   INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS state_current ON state(asset, key) WHERE valid_to IS NULL;
CREATE INDEX IF NOT EXISTS state_history ON state(asset, valid_from);
CREATE TABLE IF NOT EXISTS volatile(
	asset   TEXT NOT NULL,
	key     TEXT NOT NULL,
	value   TEXT NOT NULL,
	updated INTEGER NOT NULL,
	PRIMARY KEY(asset, key)
);
CREATE TABLE IF NOT EXISTS blobs(
	sha256     TEXT PRIMARY KEY,
	body       TEXT NOT NULL,
	first_seen INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS events(
	id       INTEGER PRIMARY KEY,
	ts       INTEGER NOT NULL,
	asset    TEXT NOT NULL,
	type     TEXT NOT NULL,
	severity TEXT NOT NULL,
	detail   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS events_asset ON events(asset, ts);
CREATE TABLE IF NOT EXISTS canaries(
	nonce       TEXT PRIMARY KEY,
	asset       TEXT,
	sent_at     INTEGER,
	received_at INTEGER,
	via         TEXT
);
CREATE INDEX IF NOT EXISTS canaries_asset ON canaries(asset, sent_at);
`

// volatileKeys change on every snapshot by design; keeping their history
// would drown the real changes. Only the latest value is kept.
var volatileKeys = map[string]bool{
	"log.canary.nonce": true,
}

type Store struct {
	db *sql.DB
	mu sync.Mutex // serialises writers; SQLite has one anyway
}

func OpenStore(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		return nil, fmt.Errorf("schema: %w", err)
	}
	return &Store{db: db}, nil
}

type Change struct {
	Asset    string
	Key      string
	Old, New string
	Existed  bool // key had a current value before
	Removed  bool // key no longer reported
}

type Event struct {
	Asset    string
	Type     string
	Severity string // info, warn
	Detail   string
}

// Ingest applies a full snapshot: every reported key is compared against
// current state, and every current (non-derived) key that wasn't reported is
// closed. Rules turn the resulting changes into events.
func (s *Store) Ingest(snap *proto.Snapshot, remote string, now int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var events []Event
	id := snap.AssetID

	var lastSeq int64
	err = tx.QueryRow(`SELECT last_seq FROM assets WHERE id = ?`, id).Scan(&lastSeq)
	switch {
	case err == sql.ErrNoRows:
		if _, err := tx.Exec(`INSERT INTO assets(id, first_seen, last_seen) VALUES(?, ?, ?)`, id, now, now); err != nil {
			return err
		}
		events = append(events, Event{id, "asset_new", "info",
			fmt.Sprintf("kind=%s id_source=%s hostname=%s", snap.KV["asset.kind"], snap.KV["asset.id_source"], snap.KV["asset.hostname"])})
	case err != nil:
		return err
	case int64(snap.Seq) <= lastSeq:
		// Agent state was reset (reinstall, wiped state dir) or two agents
		// share an asset id (cloned image). Either is worth a look.
		events = append(events, Event{id, "seq_regressed", "warn",
			fmt.Sprintf("seq %d after %d from %s: agent state reset, or two assets share this id", snap.Seq, lastSeq, remote)})
	}
	if _, err := tx.Exec(`UPDATE assets SET last_seen = ?, last_seq = ?, collected_at = ?, remote_addr = ? WHERE id = ?`,
		now, snap.Seq, snap.CollectedAt, remote, id); err != nil {
		return err
	}

	for h, body := range snap.Blobs {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO blobs(sha256, body, first_seen) VALUES(?, ?, ?)`, h, body, now); err != nil {
			return err
		}
	}

	current, err := currentState(tx, id)
	if err != nil {
		return err
	}
	var changes []Change
	keys := make([]string, 0, len(snap.KV))
	for k := range snap.KV {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := snap.KV[k]
		if volatileKeys[k] {
			if _, err := tx.Exec(`INSERT INTO volatile(asset, key, value, updated) VALUES(?, ?, ?, ?)
				ON CONFLICT(asset, key) DO UPDATE SET value = excluded.value, updated = excluded.updated`, id, k, v, now); err != nil {
				return err
			}
			continue
		}
		c, err := setState(tx, id, k, v, now)
		if err != nil {
			return err
		}
		if c != nil {
			changes = append(changes, *c)
		}
	}
	for k, old := range current {
		if _, ok := snap.KV[k]; ok || strings.HasPrefix(k, "srv.") || volatileKeys[k] {
			continue
		}
		if _, err := tx.Exec(`UPDATE state SET valid_to = ? WHERE asset = ? AND key = ? AND valid_to IS NULL`, now, id, k); err != nil {
			return err
		}
		changes = append(changes, Change{Asset: id, Key: k, Old: old, Existed: true, Removed: true})
	}

	if nonce := snap.KV["log.canary.nonce"]; nonce != "" {
		if _, err := tx.Exec(`INSERT INTO canaries(nonce, asset, sent_at) VALUES(?, ?, ?)
			ON CONFLICT(nonce) DO UPDATE SET asset = excluded.asset, sent_at = excluded.sent_at`, nonce, id, now); err != nil {
			return err
		}
	}

	// A snapshot is proof of life.
	if c, err := setState(tx, id, "srv.liveness", "alive", now); err != nil {
		return err
	} else if c != nil {
		changes = append(changes, *c)
	}

	for _, c := range changes {
		evs, err := applyRules(tx, c)
		if err != nil {
			return err
		}
		events = append(events, evs...)
	}
	if err := insertEvents(tx, events, now); err != nil {
		return err
	}
	return tx.Commit()
}

// setState records key=value for an asset if it differs from the current
// value, returning the change (nil when unchanged).
func setState(tx *sql.Tx, asset, key, value string, now int64) (*Change, error) {
	var old string
	err := tx.QueryRow(`SELECT value FROM state WHERE asset = ? AND key = ? AND valid_to IS NULL`, asset, key).Scan(&old)
	existed := err == nil
	if err != nil && err != sql.ErrNoRows {
		return nil, err
	}
	if existed && old == value {
		return nil, nil
	}
	if existed {
		if _, err := tx.Exec(`UPDATE state SET valid_to = ? WHERE asset = ? AND key = ? AND valid_to IS NULL`, now, asset, key); err != nil {
			return nil, err
		}
	}
	if _, err := tx.Exec(`INSERT INTO state(asset, key, value, valid_from) VALUES(?, ?, ?, ?)`, asset, key, value, now); err != nil {
		return nil, err
	}
	return &Change{Asset: asset, Key: key, Old: old, New: value, Existed: existed}, nil
}

func currentState(q interface {
	Query(string, ...any) (*sql.Rows, error)
}, asset string) (map[string]string, error) {
	rows, err := q.Query(`SELECT key, value FROM state WHERE asset = ? AND valid_to IS NULL`, asset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		m[k] = v
	}
	return m, rows.Err()
}

func insertEvents(tx *sql.Tx, events []Event, now int64) error {
	for _, e := range events {
		if _, err := tx.Exec(`INSERT INTO events(ts, asset, type, severity, detail) VALUES(?, ?, ?, ?, ?)`,
			now, e.Asset, e.Type, e.Severity, e.Detail); err != nil {
			return err
		}
	}
	return nil
}

// CanaryReceived records that a canary nonce came through the log pipeline.
// It may arrive before the snapshot that announces it.
func (s *Store) CanaryReceived(nonce, via string, now int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT INTO canaries(nonce, received_at, via) VALUES(?, ?, ?)
		ON CONFLICT(nonce) DO UPDATE SET received_at = COALESCE(canaries.received_at, excluded.received_at), via = COALESCE(canaries.via, excluded.via)`,
		nonce, now, via)
	return err
}

type SweepConfig struct {
	DefaultInterval int64 // seconds, for agents run once from cron (agent.interval=0)
	SilentAfter     int64 // multiples of the interval
	CanaryGrace     int64 // seconds
}

// Sweep derives time-based state: liveness from last_seen, and canary health
// from the most recent canary that has either arrived or run out of time.
func (s *Store) Sweep(cfg SweepConfig, now int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	type row struct {
		id                    string
		lastSeen              int64
		interval, lifecycle   string
		liveness, canarySubmt string
	}
	rows, err := tx.Query(`
		SELECT a.id, a.last_seen,
			COALESCE((SELECT value FROM state WHERE asset = a.id AND key = 'agent.interval' AND valid_to IS NULL), ''),
			COALESCE((SELECT value FROM state WHERE asset = a.id AND key = 'asset.lifecycle' AND valid_to IS NULL), ''),
			COALESCE((SELECT value FROM state WHERE asset = a.id AND key = 'srv.liveness' AND valid_to IS NULL), ''),
			COALESCE((SELECT value FROM state WHERE asset = a.id AND key = 'log.canary.submitted' AND valid_to IS NULL), '')
		FROM assets a`)
	if err != nil {
		return err
	}
	var assets []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.lastSeen, &r.interval, &r.lifecycle, &r.liveness, &r.canarySubmt); err != nil {
			rows.Close()
			return err
		}
		assets = append(assets, r)
	}
	rows.Close()

	var changes []Change
	for _, a := range assets {
		interval := cfg.DefaultInterval
		if n, err := parseInt(a.interval); err == nil && n > 0 {
			interval = n
		}
		live := a.liveness
		if a.liveness == "alive" && now-a.lastSeen > cfg.SilentAfter*interval {
			live = "silent"
			if a.lifecycle == "ephemeral" {
				live = "gone"
			}
			c, err := setState(tx, a.id, "srv.liveness", live, now)
			if err != nil {
				return err
			}
			if c != nil {
				changes = append(changes, *c)
			}
		}

		// Canary health is only meaningful while the asset is reporting.
		if live != "alive" || a.canarySubmt == "" {
			continue
		}
		var received sql.NullInt64
		err := tx.QueryRow(`SELECT received_at FROM canaries
			WHERE asset = ? AND (received_at IS NOT NULL OR sent_at < ?)
			ORDER BY sent_at DESC LIMIT 1`, a.id, now-cfg.CanaryGrace).Scan(&received)
		if err == sql.ErrNoRows {
			continue
		} else if err != nil {
			return err
		}
		status := "missing"
		if received.Valid {
			status = "ok"
		}
		c, err := setState(tx, a.id, "srv.canary", status, now)
		if err != nil {
			return err
		}
		if c != nil {
			changes = append(changes, *c)
		}
	}

	var events []Event
	for _, c := range changes {
		evs, err := applyRules(tx, c)
		if err != nil {
			return err
		}
		events = append(events, evs...)
	}
	if err := insertEvents(tx, events, now); err != nil {
		return err
	}
	return tx.Commit()
}

func parseInt(s string) (int64, error) {
	var n int64
	_, err := fmt.Sscan(s, &n)
	return n, err
}
