package store

import (
	"database/sql"
	"time"
)

const (
	// DefaultRingLists is the number of historical unique lists retained per
	// subject in addition to currently active lists (§13).
	DefaultRingLists = 10

	// DefaultRingBytes is the per-subject historical list ring byte budget (§13).
	DefaultRingBytes = 32 << 20 // 32 MiB

	// DefaultRetentionDays is the default state/event retention window (§13).
	DefaultRetentionDays = 400

	// DefaultCanaryRetention is how long old canary rows are kept before cleanup.
	DefaultCanaryRetention = 7 * 24 * time.Hour
)

// GCConfig controls storage garbage collection and retention bounds (§13).
type GCConfig struct {
	MaxRingListsPerSubject int
	MaxRingBytesPerSubject int64
	RetentionDays          int
	CanaryRetention        time.Duration
}

// DefaultGCConfig returns the spec §13 default retention & GC parameters.
func DefaultGCConfig() GCConfig {
	return GCConfig{
		MaxRingListsPerSubject: DefaultRingLists,
		MaxRingBytesPerSubject: DefaultRingBytes,
		RetentionDays:          DefaultRetentionDays,
		CanaryRetention:        DefaultCanaryRetention,
	}
}

// GCStats summarizes what a single GC pass reclaimed.
type GCStats struct {
	RingEvicted      int
	ListsDeleted     int
	SubjectsArchived int
	PinsDeleted      int
	StateRowsPruned  int
	EventsPruned     int
	CanariesPruned   int
}

// GC runs an atomic storage retention & garbage-collection pass (§13):
//  1. Archives `gone` / long-`silent` subjects untouched for > RetentionDays and
//     deletes their SPKI pins.
//  2. Trims each active subject's historical list ring to current lists + at most
//     MaxRingListsPerSubject recent historical lists within MaxRingBytesPerSubject.
//  3. Deletes unreferenced list bodies from `lists` and `reporter_lists` while
//     preserving shared lists still referenced by any other active subject.
//  4. Prunes closed `state` rows and `events` older than RetentionDays, plus
//     expired `canaries`.
func (s *Store) GC(cfg GCConfig, now time.Time) (GCStats, error) {
	if cfg.MaxRingListsPerSubject <= 0 {
		cfg.MaxRingListsPerSubject = DefaultRingLists
	}
	if cfg.MaxRingBytesPerSubject <= 0 {
		cfg.MaxRingBytesPerSubject = DefaultRingBytes
	}
	if cfg.RetentionDays <= 0 {
		cfg.RetentionDays = DefaultRetentionDays
	}
	if cfg.CanaryRetention <= 0 {
		cfg.CanaryRetention = DefaultCanaryRetention
	}

	nowUnix := now.Unix()
	retentionCutoff := now.Add(-time.Duration(cfg.RetentionDays) * 24 * time.Hour).Unix()
	canaryCutoff := now.Add(-cfg.CanaryRetention).Unix()

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return GCStats{}, err
	}
	defer tx.Rollback()

	var stats GCStats

	// 1. Archive `gone` or long-`silent` subjects past retentionCutoff and delete their SPKI pins.
	archRows, err := tx.Query(`
		SELECT s.id
		FROM subjects s
		LEFT JOIN state st ON st.subject = s.id AND st.key = 'srv.liveness' AND st.valid_to IS NULL
		WHERE s.archived_at IS NULL
		  AND s.last_seen < ?
		  AND COALESCE(st.value, '') IN ('gone', 'silent')`, retentionCutoff)
	if err != nil {
		return stats, err
	}
	var toArchive []string
	for archRows.Next() {
		var id string
		if err := archRows.Scan(&id); err != nil {
			archRows.Close()
			return stats, err
		}
		toArchive = append(toArchive, id)
	}
	archRows.Close()
	if err := archRows.Err(); err != nil {
		return stats, err
	}

	for _, id := range toArchive {
		if _, err := tx.Exec(`UPDATE subjects SET archived_at = ? WHERE id = ?`, nowUnix, id); err != nil {
			return stats, err
		}
		stats.SubjectsArchived++

		res, err := tx.Exec(`DELETE FROM reporter_pins WHERE reporter = ?`, id)
		if err != nil {
			return stats, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			stats.PinsDeleted += int(n)
		}
		if _, err := tx.Exec(`DELETE FROM subject_list_ring WHERE subject = ?`, id); err != nil {
			return stats, err
		}
		if _, err := tx.Exec(`DELETE FROM reporter_lists WHERE reporter = ?`, id); err != nil {
			return stats, err
		}
	}

	// 2. Enforce per-subject list ring bounds (current + last N historical lists within byte cap).
	evicted, err := trimListRingsTx(tx, cfg.MaxRingListsPerSubject, cfg.MaxRingBytesPerSubject)
	if err != nil {
		return stats, err
	}
	stats.RingEvicted = evicted

	// 3. Delete list bodies not referenced by any active subject's current state OR retained ring.
	delLists, err := tx.Exec(`
		DELETE FROM lists
		WHERE sha256 NOT IN (
			SELECT DISTINCT st.value
			FROM state st
			JOIN subjects s ON s.id = st.subject
			WHERE st.valid_to IS NULL
			  AND st.key LIKE '%.sha256'
			  AND s.archived_at IS NULL
		)
		AND sha256 NOT IN (
			SELECT DISTINCT r.sha256
			FROM subject_list_ring r
			JOIN subjects s ON s.id = r.subject
			WHERE s.archived_at IS NULL
		)`)
	if err != nil {
		return stats, err
	}
	if n, _ := delLists.RowsAffected(); n > 0 {
		stats.ListsDeleted = int(n)
	}
	if _, err := tx.Exec(`DELETE FROM reporter_lists WHERE sha256 NOT IN (SELECT sha256 FROM lists)`); err != nil {
		return stats, err
	}

	// 4. Prune closed historical state rows and events older than RetentionDays.
	resState, err := tx.Exec(`DELETE FROM state WHERE valid_to IS NOT NULL AND valid_to < ?`, retentionCutoff)
	if err != nil {
		return stats, err
	}
	if n, _ := resState.RowsAffected(); n > 0 {
		stats.StateRowsPruned = int(n)
	}

	resEvents, err := tx.Exec(`DELETE FROM events WHERE ts < ?`, retentionCutoff)
	if err != nil {
		return stats, err
	}
	if n, _ := resEvents.RowsAffected(); n > 0 {
		stats.EventsPruned = int(n)
	}

	// 5. Prune expired canaries.
	resCanaries, err := tx.Exec(`DELETE FROM canaries WHERE sent_at < ?`, canaryCutoff)
	if err != nil {
		return stats, err
	}
	if n, _ := resCanaries.RowsAffected(); n > 0 {
		stats.CanariesPruned = int(n)
	}

	if err := tx.Commit(); err != nil {
		return stats, err
	}
	return stats, nil
}

func trimListRingsTx(tx *sql.Tx, maxHistLists int, maxBytes int64) (int, error) {
	// Load all current list hashes per active subject so they are always retained.
	curRows, err := tx.Query(`
		SELECT st.subject, st.value
		FROM state st
		JOIN subjects s ON s.id = st.subject
		WHERE st.valid_to IS NULL AND st.key LIKE '%.sha256' AND s.archived_at IS NULL`)
	if err != nil {
		return 0, err
	}
	currentHashes := make(map[string]map[string]bool)
	for curRows.Next() {
		var sub, sha string
		if err := curRows.Scan(&sub, &sha); err != nil {
			curRows.Close()
			return 0, err
		}
		if currentHashes[sub] == nil {
			currentHashes[sub] = make(map[string]bool)
		}
		currentHashes[sub][sha] = true
	}
	curRows.Close()
	if err := curRows.Err(); err != nil {
		return 0, err
	}

	// Collect all ring entries ordered newest-first per subject.
	type ringRow struct {
		subject  string
		key      string
		sha256   string
		byteSize int64
	}
	rrows, err := tx.Query(`
		SELECT r.subject, r.key, r.sha256, r.byte_size
		FROM subject_list_ring r
		JOIN subjects s ON s.id = r.subject
		WHERE s.archived_at IS NULL
		ORDER BY r.subject ASC, r.seq_order DESC, r.sha256 ASC`)
	if err != nil {
		return 0, err
	}
	bySub := make(map[string][]ringRow)
	for rrows.Next() {
		var rr ringRow
		if err := rrows.Scan(&rr.subject, &rr.key, &rr.sha256, &rr.byteSize); err != nil {
			rrows.Close()
			return 0, err
		}
		bySub[rr.subject] = append(bySub[rr.subject], rr)
	}
	rrows.Close()
	if err := rrows.Err(); err != nil {
		return 0, err
	}

	evicted := 0
	for sub, entries := range bySub {
		curSet := currentHashes[sub]
		// Current lists are always retained and count toward byte usage.
		var usedBytes int64
		seenCur := make(map[string]bool)
		for _, e := range entries {
			if curSet[e.sha256] && !seenCur[e.sha256] {
				usedBytes += e.byteSize
				seenCur[e.sha256] = true
			}
		}

		// Retain up to maxHistLists unique historical lists newest-first while within maxBytes.
		keptHist := make(map[string]bool)
		for _, e := range entries {
			if curSet[e.sha256] {
				continue
			}
			if keptHist[e.sha256] {
				continue
			}
			if len(keptHist) < maxHistLists && usedBytes+e.byteSize <= maxBytes {
				keptHist[e.sha256] = true
				usedBytes += e.byteSize
				continue
			}
			// Evict from subject's ring.
			if _, err := tx.Exec(`DELETE FROM subject_list_ring WHERE subject = ? AND key = ? AND sha256 = ?`,
				e.subject, e.key, e.sha256); err != nil {
				return evicted, err
			}
			evicted++
		}
	}
	return evicted, nil
}
