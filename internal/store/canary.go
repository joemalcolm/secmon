package store

import (
	"database/sql"
	"errors"
	"strconv"
	"time"

	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/rules"
)

// EarlyCanaryLookup reconciles canaries that arrived (e.g. via syslog or
// query-out) before the snapshot announcing them (§10).
type EarlyCanaryLookup interface {
	Consume(nonce string, now time.Time) (receivedAt int64, via string, ok bool)
}

// SetEarlyCanaryLookup attaches an in-memory EarlyRing to Store so incoming
// snapshots reconcile early-arriving canaries inside the ingest transaction.
func (s *Store) SetEarlyCanaryLookup(l EarlyCanaryLookup) {
	s.mu.Lock()
	s.earlyCanary = l
	s.mu.Unlock()
}

// MarkPendingCanaryReceived updates an ALREADY-PENDING canary row in SQLite.
// Per §10, it NEVER inserts unknown nonces into the database (protecting
// SQLite against unauthenticated syslog DoS floods).
func (s *Store) MarkPendingCanaryReceived(nonce, via string, now int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`UPDATE canaries
		SET received_at = COALESCE(received_at, ?),
		    via = CASE WHEN via = '' THEN ? ELSE via END
		WHERE nonce = ?`, now, via, nonce)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// sweepCanaryTx evaluates srv.canary for every profile=system subject while
// srv.liveness == "alive", enforcing canary_max_age regardless of whether
// 40-logging emitted keys in the latest snapshot (§9.2, §10 item 3).
func sweepCanaryTx(
	tx *sql.Tx,
	attrs policy.SubjectAttrs,
	th policy.EffectiveThresholds,
	effectiveMax time.Duration,
	firstSeen int64,
	nowUnix int64,
) ([]rules.Change, error) {
	if attrs.Profile != "system" {
		return nil, nil
	}

	expectedSec := int64(th.DefaultInterval.Seconds())
	var reportedInt string
	if err := tx.QueryRow(`SELECT value FROM state WHERE subject = ? AND key = 'agent.interval' AND valid_to IS NULL`,
		attrs.AssetID).Scan(&reportedInt); err == nil {
		if n, err := strconv.ParseInt(reportedInt, 10, 64); err == nil && n > 0 {
			minSec := int64(th.MinInterval.Seconds())
			maxSec := int64(effectiveMax.Seconds())
			if n >= minSec && n <= maxSec {
				expectedSec = n
			}
		}
	}

	graceSec := int64(th.CanaryGrace.Seconds())
	maxAgeSec := th.SilentAfter*expectedSec + graceSec

	var sentAt int64
	var receivedAt sql.NullInt64
	err := tx.QueryRow(`SELECT sent_at, received_at FROM canaries
		WHERE subject = ? AND (received_at IS NOT NULL OR sent_at <= ?)
		ORDER BY sent_at DESC LIMIT 1`, attrs.AssetID, nowUnix-graceSec).
		Scan(&sentAt, &receivedAt)

	var status string
	switch {
	case err == nil:
		if receivedAt.Valid && nowUnix-sentAt <= maxAgeSec {
			status = "ok"
		} else {
			status = "missing"
		}
	case errors.Is(err, sql.ErrNoRows):
		// If the subject has been alive past canary_grace with no received or
		// grace-elapsed canary (e.g. 40-logging omitted from start), mark missing.
		if nowUnix-firstSeen >= graceSec {
			status = "missing"
		} else {
			return nil, nil
		}
	default:
		return nil, err
	}

	c, err := setStateTx(tx, attrs.AssetID, "srv.canary", status, nowUnix, "server", "server")
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, nil
	}
	return []rules.Change{*c}, nil
}
