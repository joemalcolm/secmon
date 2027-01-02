// Package store implements the SQLite (WAL) persistence layer for secmon v2
// with a Postgres-portable relational schema (§13).
package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	_ "modernc.org/sqlite"

	"github.com/joemalcolm/secmon/internal/policy"
)

// ErrNotFound is returned when a requested record does not exist.
var ErrNotFound = errors.New("not found")

// ErrConflict is returned when an operation violates a uniqueness or state precondition.
var ErrConflict = errors.New("conflict")

const schemaSQL = `
CREATE TABLE IF NOT EXISTS subjects(
	id           TEXT PRIMARY KEY,
	first_seen   INTEGER NOT NULL,
	last_seen    INTEGER NOT NULL,
	remote_addr  TEXT NOT NULL DEFAULT '',
	kind         TEXT NOT NULL DEFAULT '',
	profile      TEXT NOT NULL DEFAULT '',
	lifecycle    TEXT NOT NULL DEFAULT '',
	group_name   TEXT NOT NULL DEFAULT '',
	support_tier TEXT NOT NULL DEFAULT 'standard',
	locked_at    INTEGER NOT NULL DEFAULT 0,
	archived_at  INTEGER
);

CREATE TABLE IF NOT EXISTS reporter_seq(
	reporter  TEXT NOT NULL,
	subject   TEXT NOT NULL,
	max_seq   INTEGER NOT NULL DEFAULT 0,
	last_seen INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY(reporter, subject)
);

CREATE TABLE IF NOT EXISTS reporter_pins(
	reporter           TEXT PRIMARY KEY,
	spki               TEXT NOT NULL,
	pending_spki       TEXT NOT NULL DEFAULT '',
	pending_expires_at INTEGER NOT NULL DEFAULT 0,
	created_at         INTEGER NOT NULL,
	updated_at         INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS reporter_pins_spki ON reporter_pins(spki);

CREATE TABLE IF NOT EXISTS enrol_tokens(
	token_hash          TEXT PRIMARY KEY,
	scope_pattern       TEXT NOT NULL,
	is_reenrol          INTEGER NOT NULL DEFAULT 0,
	attrs_json          TEXT NOT NULL DEFAULT '{}',
	max_uses            INTEGER NOT NULL DEFAULT 1,
	uses                INTEGER NOT NULL DEFAULT 0,
	max_active_subjects INTEGER NOT NULL DEFAULT 0,
	expires_at          INTEGER NOT NULL,
	created_at          INTEGER NOT NULL,
	revoked_at          INTEGER
);

CREATE TABLE IF NOT EXISTS enrol_token_subjects(
	token_hash  TEXT NOT NULL,
	subject     TEXT NOT NULL,
	enrolled_at INTEGER NOT NULL,
	PRIMARY KEY(token_hash, subject)
);

CREATE TABLE IF NOT EXISTS state(
	subject    TEXT NOT NULL,
	key        TEXT NOT NULL,
	value      TEXT NOT NULL,
	valid_from INTEGER NOT NULL,
	valid_to   INTEGER,
	reporter   TEXT NOT NULL,
	collector  TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS state_current ON state(subject, key) WHERE valid_to IS NULL;
CREATE INDEX IF NOT EXISTS state_history ON state(subject, valid_from);

CREATE TABLE IF NOT EXISTS volatile(
	subject   TEXT NOT NULL,
	key       TEXT NOT NULL,
	value     TEXT NOT NULL,
	updated   INTEGER NOT NULL,
	reporter  TEXT NOT NULL,
	collector TEXT NOT NULL,
	PRIMARY KEY(subject, key)
);

CREATE TABLE IF NOT EXISTS lists(
	sha384     TEXT PRIMARY KEY,
	body       TEXT NOT NULL,
	byte_size  INTEGER NOT NULL,
	first_seen INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS reporter_lists(
	reporter TEXT NOT NULL,
	sha384   TEXT NOT NULL,
	acked_at INTEGER NOT NULL,
	PRIMARY KEY(reporter, sha384)
);

CREATE TABLE IF NOT EXISTS subject_list_ring(
	subject   TEXT NOT NULL,
	key       TEXT NOT NULL,
	sha384    TEXT NOT NULL,
	seq_order INTEGER NOT NULL,
	byte_size INTEGER NOT NULL,
	PRIMARY KEY(subject, key, sha384)
);
CREATE INDEX IF NOT EXISTS subject_list_ring_order ON subject_list_ring(subject, seq_order);

CREATE TABLE IF NOT EXISTS events(
	id             INTEGER PRIMARY KEY AUTOINCREMENT,
	ts             INTEGER NOT NULL,
	subject        TEXT NOT NULL,
	reporter       TEXT NOT NULL,
	type           TEXT NOT NULL,
	severity       TEXT NOT NULL,
	suppressed     INTEGER NOT NULL DEFAULT 0,
	detail         TEXT NOT NULL,
	change_json    TEXT NOT NULL DEFAULT '',
	condition_json TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS events_subject ON events(subject, ts);

CREATE TABLE IF NOT EXISTS conditions(
	subject    TEXT NOT NULL,
	cond_id    TEXT NOT NULL,
	state      TEXT NOT NULL,
	severity   TEXT NOT NULL,
	event_id   INTEGER NOT NULL,
	updated_at INTEGER NOT NULL,
	PRIMARY KEY(subject, cond_id)
);

CREATE TABLE IF NOT EXISTS canaries(
	nonce       TEXT PRIMARY KEY,
	subject     TEXT NOT NULL,
	sent_at     INTEGER NOT NULL,
	received_at INTEGER,
	via         TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS canaries_subject ON canaries(subject, sent_at);

CREATE TABLE IF NOT EXISTS findings(
	subject         TEXT NOT NULL,
	vuln_id         TEXT NOT NULL,
	purl            TEXT NOT NULL,
	fixed           TEXT NOT NULL DEFAULT '',
	severity        TEXT NOT NULL,
	kev             INTEGER NOT NULL DEFAULT 0,
	kev_added       TEXT NOT NULL DEFAULT '',
	cvss            REAL,
	cvss_vector     TEXT NOT NULL DEFAULT '',
	distro_priority TEXT NOT NULL DEFAULT '',
	epss            REAL,
	first_seen      INTEGER NOT NULL,
	updated_at      INTEGER NOT NULL,
	PRIMARY KEY(subject, vuln_id, purl)
);
CREATE INDEX IF NOT EXISTS findings_vuln ON findings(vuln_id);

CREATE TABLE IF NOT EXISTS vuln_aliases(
	vuln_id TEXT NOT NULL,
	alias   TEXT NOT NULL,
	PRIMARY KEY(vuln_id, alias)
);
CREATE INDEX IF NOT EXISTS vuln_aliases_alias ON vuln_aliases(alias);

CREATE TABLE IF NOT EXISTS vuln_triage(
	subject       TEXT NOT NULL,
	vuln_id       TEXT NOT NULL,
	status        TEXT NOT NULL,
	justification TEXT NOT NULL DEFAULT '',
	expires_at    INTEGER,
	created_at    INTEGER NOT NULL,
	PRIMARY KEY(subject, vuln_id)
);

CREATE TABLE IF NOT EXISTS os_lifecycle(
	os_id      TEXT NOT NULL,
	os_version TEXT NOT NULL,
	tier       TEXT NOT NULL,
	eol_date   TEXT NOT NULL,
	source     TEXT NOT NULL,
	updated_at INTEGER NOT NULL,
	PRIMARY KEY(os_id, os_version, tier)
);

CREATE TABLE IF NOT EXISTS output_cursors(
	output_name   TEXT PRIMARY KEY,
	last_event_id INTEGER NOT NULL DEFAULT 0,
	updated_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS read_tokens(
	token_hash TEXT PRIMARY KEY,
	name       TEXT NOT NULL,
	group_glob TEXT NOT NULL DEFAULT '*',
	created_at INTEGER NOT NULL,
	revoked_at INTEGER
);
`

// Store wraps the SQLite database with serialized write locking.
type Store struct {
	db          *sql.DB
	mu          sync.Mutex
	earlyCanary EarlyCanaryLookup
}

// Open opens (or creates) a SQLite database in WAL mode and applies the v2 schema.
func Open(path string) (*Store, error) {
	dsn := "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(schemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("apply v2 schema: %w", err)
	}
	return &Store{db: db}, nil
}

// Close closes the underlying database handle.
func (s *Store) Close() error { return s.db.Close() }

// DB exposes the underlying *sql.DB for internal query modules.
func (s *Store) DB() *sql.DB { return s.db }

// WithWriteTx executes fn inside a write transaction serialized by Store.mu so
// external writers (such as async vulnerability persistence) never collide with
// snapshot ingest, sweeps, or GC on SQLite's single-writer lock.
func (s *Store) WithWriteTx(fn func(tx *sql.Tx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// ClassificationAttrs are the server-authoritative classification attributes (§4.6).
type ClassificationAttrs struct {
	Kind        string `json:"kind,omitempty"`
	Profile     string `json:"profile,omitempty"`
	Lifecycle   string `json:"lifecycle,omitempty"`
	Group       string `json:"group,omitempty"`
	SupportTier string `json:"support_tier,omitempty"`
}

// EnrolTokenRecord represents a hashed enrolment token stored on the server (§7.3).
type EnrolTokenRecord struct {
	TokenHash         string
	ScopePattern      string
	IsReenrol         bool
	Attrs             ClassificationAttrs
	MaxUses           int
	Uses              int
	MaxActiveSubjects int
	ExpiresAt         int64
	CreatedAt         int64
	RevokedAt         sql.NullInt64
}

// ReporterPin represents a Mode 1 pinned Ed25519 reporter identity (§7.1).
type ReporterPin struct {
	Reporter         string
	SPKI             string
	PendingSPKI      string
	PendingExpiresAt int64
	CreatedAt        int64
	UpdatedAt        int64
}

// ReadTokenRecord represents a read-only API/MCP token with optional group scope (§7.5).
type ReadTokenRecord struct {
	TokenHash string
	Name      string
	GroupGlob string
	CreatedAt int64
	RevokedAt sql.NullInt64
}

// AuditEvent is a simplified event record written by auth/admin operations.
type AuditEvent struct {
	TS       int64
	Subject  string
	Reporter string
	Type     string
	Severity string
	Detail   string
	Change   map[string]string
}

// CreateEnrolToken inserts a new hashed enrolment token.
func (s *Store) CreateEnrolToken(rec EnrolTokenRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	attrsBytes, err := json.Marshal(rec.Attrs)
	if err != nil {
		return err
	}
	reenrol := 0
	if rec.IsReenrol {
		reenrol = 1
	}
	_, err = s.db.Exec(`INSERT INTO enrol_tokens(
		token_hash, scope_pattern, is_reenrol, attrs_json, max_uses, uses, max_active_subjects, expires_at, created_at
	) VALUES(?, ?, ?, ?, ?, 0, ?, ?, ?)`,
		rec.TokenHash, rec.ScopePattern, reenrol, string(attrsBytes),
		rec.MaxUses, rec.MaxActiveSubjects, rec.ExpiresAt, rec.CreatedAt)
	return err
}

// EnrolReporter atomically validates tokenHash against assetID and records
// assetID -> spki in reporter_pins, locking server-authoritative classification
// and emitting reporter_enrolled / reporter_reenrolled (§7.1, §7.3).
func (s *Store) EnrolReporter(tokenHash, assetID, spki, remoteAddr string, now int64) (isReenrol bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	var (
		scope     string
		reenrolI  int
		attrsJSON string
		maxUses   int
		uses      int
		maxActive int
		expiresAt int64
		revokedAt sql.NullInt64
	)
	err = tx.QueryRow(`SELECT scope_pattern, is_reenrol, attrs_json, max_uses, uses, max_active_subjects, expires_at, revoked_at
		FROM enrol_tokens WHERE token_hash = ?`, tokenHash).
		Scan(&scope, &reenrolI, &attrsJSON, &maxUses, &uses, &maxActive, &expiresAt, &revokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrNotFound
	}
	if err != nil {
		return false, err
	}
	if revokedAt.Valid {
		return false, fmt.Errorf("%w: token revoked", ErrConflict)
	}
	if now > expiresAt {
		return false, fmt.Errorf("%w: token expired", ErrConflict)
	}
	if maxUses > 0 && uses >= maxUses {
		return false, fmt.Errorf("%w: token use limit reached", ErrConflict)
	}
	if !policy.MatchGlob(scope, assetID) {
		return false, fmt.Errorf("%w: asset_id outside token scope", ErrConflict)
	}

	// Check if SPKI is already bound to a different reporter.
	var spkiOwner string
	err = tx.QueryRow(`SELECT reporter FROM reporter_pins WHERE spki = ?`, spki).Scan(&spkiOwner)
	if err == nil && spkiOwner != assetID {
		return false, fmt.Errorf("%w: key already bound to another reporter", ErrConflict)
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}

	// Check if assetID already has a pinned key (§7.1 item 4).
	var existingSPKI string
	err = tx.QueryRow(`SELECT spki FROM reporter_pins WHERE reporter = ?`, assetID).Scan(&existingSPKI)
	alreadyPinned := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if alreadyPinned && reenrolI == 0 {
		return false, fmt.Errorf("%w: reporter already enrolled; re-enrol token required", ErrConflict)
	}

	// Enforce max_active_subjects for reusable tokens (§7.3).
	if maxActive > 0 && !alreadyPinned {
		var activeCount int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM enrol_token_subjects ets
			LEFT JOIN subjects s ON s.id = ets.subject
			WHERE ets.token_hash = ? AND (s.archived_at IS NULL)`, tokenHash).Scan(&activeCount); err != nil {
			return false, err
		}
		if activeCount >= maxActive {
			return false, fmt.Errorf("%w: token max_active_subjects cap reached", ErrConflict)
		}
	}

	// Record/update pin.
	if alreadyPinned {
		if _, err := tx.Exec(`UPDATE reporter_pins SET spki = ?, pending_spki = '', pending_expires_at = 0, updated_at = ? WHERE reporter = ?`,
			spki, now, assetID); err != nil {
			return false, err
		}
	} else {
		if _, err := tx.Exec(`INSERT INTO reporter_pins(reporter, spki, created_at, updated_at) VALUES(?, ?, ?, ?)`,
			assetID, spki, now, now); err != nil {
			return false, err
		}
	}

	// Increment token usage and track subject enrollment.
	if _, err := tx.Exec(`UPDATE enrol_tokens SET uses = uses + 1 WHERE token_hash = ?`, tokenHash); err != nil {
		return false, err
	}
	if _, err := tx.Exec(`INSERT OR IGNORE INTO enrol_token_subjects(token_hash, subject, enrolled_at) VALUES(?, ?, ?)`,
		tokenHash, assetID, now); err != nil {
		return false, err
	}

	// Lock server-authoritative classification attributes from token (§4.6).
	var attrs ClassificationAttrs
	_ = json.Unmarshal([]byte(attrsJSON), &attrs)
	if attrs.SupportTier == "" {
		attrs.SupportTier = "standard"
	}
	if _, err := tx.Exec(`INSERT INTO subjects(id, first_seen, last_seen, remote_addr, kind, profile, lifecycle, group_name, support_tier, locked_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			remote_addr = excluded.remote_addr,
			kind = CASE WHEN excluded.kind != '' THEN excluded.kind ELSE subjects.kind END,
			profile = CASE WHEN excluded.profile != '' THEN excluded.profile ELSE subjects.profile END,
			lifecycle = CASE WHEN excluded.lifecycle != '' THEN excluded.lifecycle ELSE subjects.lifecycle END,
			group_name = CASE WHEN excluded.group_name != '' THEN excluded.group_name ELSE subjects.group_name END,
			support_tier = CASE WHEN excluded.support_tier != '' THEN excluded.support_tier ELSE subjects.support_tier END,
			locked_at = CASE WHEN subjects.locked_at = 0 THEN excluded.locked_at ELSE subjects.locked_at END`,
		assetID, now, now, remoteAddr, attrs.Kind, attrs.Profile, attrs.Lifecycle, attrs.Group, attrs.SupportTier, now); err != nil {
		return false, err
	}

	spkiPrefix := spki
	if len(spkiPrefix) > 12 {
		spkiPrefix = spkiPrefix[:12]
	}
	evType, sev, detail := "reporter_enrolled", "info", "enrolled SPKI "+spkiPrefix
	if alreadyPinned {
		evType, sev, detail = "reporter_reenrolled", "warn", "re-enrolled SPKI "+spkiPrefix
		isReenrol = true
	}
	changeJSON, _ := json.Marshal(map[string]string{"key": "pin", "old": existingSPKI, "new": spki})
	if _, err := tx.Exec(`INSERT INTO events(ts, subject, reporter, type, severity, detail, change_json) VALUES(?, ?, ?, ?, ?, ?, ?)`,
		now, assetID, assetID, evType, sev, detail, string(changeJSON)); err != nil {
		return false, err
	}

	return isReenrol, tx.Commit()
}

// AuthenticateSPKI looks up a Mode 1 client SPKI pin, promoting a matching
// unexpired pending rotation pin to active (§7.1).
func (s *Store) AuthenticateSPKI(spki string, now int64) (string, error) {
	return s.AuthenticateSPKIWithPolicy(spki, now, true)
}

// AuthenticateSPKIWithPolicy looks up a Mode 1 client SPKI pin. When
// allowPendingPromotion is false (e.g. a weak client key rejected by D35
// policy), existing active pins still authenticate so legacy reporters can
// rotate to a stronger key, but pending weak keys are never promoted.
func (s *Store) AuthenticateSPKIWithPolicy(spki string, now int64, allowPendingPromotion bool) (string, error) {
	// Fast read path for active pin.
	var reporter string
	err := s.db.QueryRow(`SELECT reporter FROM reporter_pins WHERE spki = ?`, spki).Scan(&reporter)
	if err == nil {
		return reporter, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	if !allowPendingPromotion {
		return "", ErrNotFound
	}

	// Check pending rotation pin under write lock and promote atomically.
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()

	var oldSPKI string
	var exp int64
	err = tx.QueryRow(`SELECT reporter, spki, pending_expires_at FROM reporter_pins WHERE pending_spki = ?`, spki).
		Scan(&reporter, &oldSPKI, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if now > exp {
		// Pending pin expired; clear it cleanly.
		_, _ = tx.Exec(`UPDATE reporter_pins SET pending_spki = '', pending_expires_at = 0, updated_at = ? WHERE reporter = ?`, now, reporter)
		_ = tx.Commit()
		return "", ErrNotFound
	}
	if _, err := tx.Exec(`UPDATE reporter_pins SET spki = ?, pending_spki = '', pending_expires_at = 0, updated_at = ? WHERE reporter = ?`,
		spki, now, reporter); err != nil {
		return "", err
	}
	changeJSON, _ := json.Marshal(map[string]string{"key": "pin", "old": oldSPKI, "new": "active:" + spki})
	if _, err := tx.Exec(`INSERT INTO events(ts, subject, reporter, type, severity, detail, change_json) VALUES(?, ?, ?, 'reporter_key_rotated', 'warn', ?, ?)`,
		now, reporter, reporter, "completed key rotation to "+spki[:12], string(changeJSON)); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return reporter, nil
}

// RequestKeyRotation registers at most one pending rotation SPKI for reporter
// with the given TTL (default 24h) and raises reporter_key_rotated (pending:<spki>) (§7.1).
func (s *Store) RequestKeyRotation(reporter, newSPKI string, now, ttlSeconds int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var curSPKI, pendingSPKI string
	var pendingExp int64
	err = tx.QueryRow(`SELECT spki, pending_spki, pending_expires_at FROM reporter_pins WHERE reporter = ?`, reporter).
		Scan(&curSPKI, &pendingSPKI, &pendingExp)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if pendingSPKI != "" && now <= pendingExp {
		return fmt.Errorf("%w: rotation already pending", ErrConflict)
	}
	if newSPKI == curSPKI {
		return fmt.Errorf("%w: new_spki matches current pin", ErrConflict)
	}
	// Ensure newSPKI is not already pinned to another reporter.
	var other string
	if err := tx.QueryRow(`SELECT reporter FROM reporter_pins WHERE spki = ? OR pending_spki = ?`, newSPKI, newSPKI).Scan(&other); err == nil {
		return fmt.Errorf("%w: new_spki already in use", ErrConflict)
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	exp := now + ttlSeconds
	if _, err := tx.Exec(`UPDATE reporter_pins SET pending_spki = ?, pending_expires_at = ?, updated_at = ? WHERE reporter = ?`,
		newSPKI, exp, now, reporter); err != nil {
		return err
	}
	changeJSON, _ := json.Marshal(map[string]string{"key": "pin", "old": curSPKI, "new": "pending:" + newSPKI})
	if _, err := tx.Exec(`INSERT INTO events(ts, subject, reporter, type, severity, detail, change_json) VALUES(?, ?, ?, 'reporter_key_rotated', 'warn', ?, ?)`,
		now, reporter, reporter, "requested key rotation to "+newSPKI[:12], string(changeJSON)); err != nil {
		return err
	}
	return tx.Commit()
}

// RevokePin permanently deletes a reporter's pinned keys (§7.1 item 6).
func (s *Store) RevokePin(reporter string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`DELETE FROM reporter_pins WHERE reporter = ?`, reporter)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ReclassifySubject updates server-authoritative classification attributes via admin plane (§4.6).
func (s *Store) ReclassifySubject(subjectID string, attrs ClassificationAttrs, now int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`UPDATE subjects SET
		kind = CASE WHEN ? != '' THEN ? ELSE kind END,
		profile = CASE WHEN ? != '' THEN ? ELSE profile END,
		lifecycle = CASE WHEN ? != '' THEN ? ELSE lifecycle END,
		group_name = CASE WHEN ? != '' THEN ? ELSE group_name END,
		support_tier = CASE WHEN ? != '' THEN ? ELSE support_tier END,
		locked_at = ?
		WHERE id = ?`,
		attrs.Kind, attrs.Kind,
		attrs.Profile, attrs.Profile,
		attrs.Lifecycle, attrs.Lifecycle,
		attrs.Group, attrs.Group,
		attrs.SupportTier, attrs.SupportTier,
		now, subjectID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// CreateReadToken inserts a hashed read-only API/MCP token with an optional group glob (§7.5).
func (s *Store) CreateReadToken(tokenHash, name, groupGlob string, now int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if groupGlob == "" {
		groupGlob = "*"
	}
	_, err := s.db.Exec(`INSERT INTO read_tokens(token_hash, name, group_glob, created_at) VALUES(?, ?, ?, ?)`,
		tokenHash, name, groupGlob, now)
	return err
}

// AuthenticateReadToken validates a hashed read-only token and returns its record.
func (s *Store) AuthenticateReadToken(tokenHash string) (ReadTokenRecord, error) {
	var rec ReadTokenRecord
	err := s.db.QueryRow(`SELECT token_hash, name, group_glob, created_at, revoked_at FROM read_tokens WHERE token_hash = ?`, tokenHash).
		Scan(&rec.TokenHash, &rec.Name, &rec.GroupGlob, &rec.CreatedAt, &rec.RevokedAt)
	if errors.Is(err, sql.ErrNoRows) || rec.RevokedAt.Valid {
		return rec, ErrNotFound
	}
	return rec, err
}

// CountEventsByType returns how many events of eventType exist for subject (helper for tests/audits).
func (s *Store) CountEventsByType(subject, eventType string) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM events WHERE subject = ? AND type = ?`, subject, eventType).Scan(&n)
	return n, err
}
