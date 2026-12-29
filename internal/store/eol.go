package store

import (
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/rules"
)

// OSLifecycleEntry represents one row in the os_lifecycle cache table (§9.6).
type OSLifecycleEntry struct {
	OSID      string
	OSVersion string
	Tier      string // standard | lts | esm | elts | eus
	EOLDate   string // YYYY-MM-DD
	Source    string // endoflife.date | override
}

// UpsertOSLifecycle stores or updates OS lifecycle entries in SQLite.
// Operator overrides (source='override') are never overwritten by feed syncs.
func (s *Store) UpsertOSLifecycle(entries []OSLifecycleEntry, now int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for _, e := range entries {
		if e.Source == "override" {
			_, err = tx.Exec(`INSERT INTO os_lifecycle(os_id, os_version, tier, eol_date, source, updated_at)
				VALUES(?, ?, ?, ?, ?, ?)
				ON CONFLICT(os_id, os_version, tier) DO UPDATE SET
					eol_date = excluded.eol_date,
					source = excluded.source,
					updated_at = excluded.updated_at`,
				e.OSID, e.OSVersion, e.Tier, e.EOLDate, e.Source, now)
		} else {
			_, err = tx.Exec(`INSERT INTO os_lifecycle(os_id, os_version, tier, eol_date, source, updated_at)
				VALUES(?, ?, ?, ?, ?, ?)
				ON CONFLICT(os_id, os_version, tier) DO UPDATE SET
					eol_date = CASE WHEN os_lifecycle.source = 'override' THEN os_lifecycle.eol_date ELSE excluded.eol_date END,
					source = CASE WHEN os_lifecycle.source = 'override' THEN os_lifecycle.source ELSE excluded.source END,
					updated_at = excluded.updated_at`,
				e.OSID, e.OSVersion, e.Tier, e.EOLDate, e.Source, now)
		}
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RecordServerSync writes secmon-server's own feed sync status (e.g.
// sync.endoflife.*, sync.osv.*, sync.cisa-kev.*) under serverSubject so
// stale server feeds raise the exact same sync_stale events (§9.6, §11).
func (s *Store) RecordServerSync(serverSubject, source, status, errClass, upstreamVer string, records int, now int64) error {
	if serverSubject == "" {
		serverSubject = "app:secmon-server"
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`INSERT INTO subjects(id, first_seen, last_seen, remote_addr, kind, profile, lifecycle, group_name, support_tier, locked_at)
		VALUES(?, ?, ?, 'local', 'service', 'service', 'long', 'secmon', 'standard', ?)
		ON CONFLICT(id) DO UPDATE SET last_seen = excluded.last_seen`,
		serverSubject, now, now, now); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO reporter_seq(reporter, subject, max_seq, last_seen) VALUES('server', ?, 1, ?)
		ON CONFLICT(reporter, subject) DO UPDATE SET max_seq = reporter_seq.max_seq + 1, last_seen = excluded.last_seen`,
		serverSubject, now); err != nil {
		return err
	}
	if _, err := setStateTx(tx, serverSubject, "srv.liveness", "alive", now, "server", "server"); err != nil {
		return err
	}

	prefix := "sync." + source + "."
	if _, err := setStateTx(tx, serverSubject, prefix+"status", status, now, "server", "server"); err != nil {
		return err
	}
	if errClass != "" {
		if _, err := setStateTx(tx, serverSubject, prefix+"error", errClass, now, "server", "server"); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`INSERT INTO volatile(subject, key, value, updated, reporter, collector)
		VALUES(?, ?, ?, ?, 'server', 'server')
		ON CONFLICT(subject, key) DO UPDATE SET value = excluded.value, updated = excluded.updated`,
		serverSubject, prefix+"last_attempt", strconv.FormatInt(now, 10), now); err != nil {
		return err
	}
	if status == "ok" {
		if _, err := tx.Exec(`INSERT INTO volatile(subject, key, value, updated, reporter, collector)
			VALUES(?, ?, ?, ?, 'server', 'server')
			ON CONFLICT(subject, key) DO UPDATE SET value = excluded.value, updated = excluded.updated`,
			serverSubject, prefix+"last_success", strconv.FormatInt(now, 10), now); err != nil {
			return err
		}
		if _, err := setStateTx(tx, serverSubject, prefix+"records", strconv.Itoa(records), now, "server", "server"); err != nil {
			return err
		}
		if upstreamVer != "" {
			if _, err := setStateTx(tx, serverSubject, prefix+"upstream_version", upstreamVer, now, "server", "server"); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// NormalizeOSCycle normalizes (os.id, os.version) into candidate lifecycle
// cycle keys and reports whether the OS is a rolling release with no fixed EOL (§9.6).
func NormalizeOSCycle(osID, osVersion string) (normID string, candidates []string, rolling bool) {
	normID = strings.ToLower(strings.TrimSpace(osID))
	ver := strings.TrimSpace(osVersion)

	switch normID {
	case "redhat":
		normID = "rhel"
	case "rocky-linux":
		normID = "rocky"
	}

	// Rolling distros and SmartOS platform images have no fixed calendar EOL (§9.6).
	switch normID {
	case "arch", "archlinux", "gentoo", "void", "smartos", "manjaro", "opensuse-tumbleweed":
		return normID, nil, true
	}
	lowVer := strings.ToLower(ver)
	if lowVer == "" || lowVer == "sid" || lowVer == "testing" || lowVer == "unstable" || lowVer == "rolling" {
		return normID, nil, true
	}

	addCand := func(c string) {
		if c == "" {
			return
		}
		for _, ex := range candidates {
			if ex == c {
				return
			}
		}
		candidates = append(candidates, c)
	}

	switch normID {
	case "freebsd":
		// "14.3-RELEASE-p2" -> "14.3"
		base, _, _ := strings.Cut(ver, "-")
		addCand(base)
		addCand(ver)
	case "debian":
		// "12.7" -> "12"
		addCand(ver)
		if major, _, ok := strings.Cut(ver, "."); ok {
			addCand(major)
		}
	case "ubuntu", "alpine":
		// "24.04.1" -> "24.04", "3.20.3" -> "3.20"
		parts := strings.Split(ver, ".")
		if len(parts) >= 2 {
			addCand(parts[0] + "." + parts[1])
		}
		addCand(ver)
	case "rhel", "rocky", "almalinux":
		// Try exact minor first (for EUS), then major cycle ("9.4" -> "9").
		addCand(ver)
		if major, _, ok := strings.Cut(ver, "."); ok {
			addCand(major)
		}
	default:
		addCand(ver)
		if major, _, ok := strings.Cut(ver, "."); ok {
			addCand(major)
		}
	}
	return normID, candidates, false
}

// ResolveOSEOL resolves the final end-of-support date for (osID, osVersion, tier)
// using os_lifecycle (override > endoflife.date), falling back to os.support_end
// hint only when the feed has no entry (§9.6).
func resolveOSEOLTx(tx *sql.Tx, osID, osVersion, supportTier, supportEndHint string) (eolDate, source string) {
	normID, candidates, rolling := NormalizeOSCycle(osID, osVersion)
	if rolling {
		return "unknown", "none"
	}
	if supportTier == "" {
		supportTier = "standard"
	}

	tiersToTry := []string{supportTier}
	if supportTier != "standard" {
		tiersToTry = append(tiersToTry, "standard")
	}

	for _, tier := range tiersToTry {
		for _, cyc := range candidates {
			var date, src string
			err := tx.QueryRow(`SELECT eol_date, source FROM os_lifecycle WHERE os_id = ? AND os_version = ? AND tier = ?`,
				normID, cyc, tier).Scan(&date, &src)
			if err == nil && date != "" {
				return date, src
			}
		}
	}

	// Fallback to /etc/os-release SUPPORT_END hint when feed has no entry (§9.6).
	if len(supportEndHint) == 10 {
		if t, err := time.Parse("2006-01-02", supportEndHint); err == nil && t.Format("2006-01-02") == supportEndHint {
			return supportEndHint, "hint"
		}
	}
	return "unknown", "none"
}

// EvaluateOSSupportStatus computes supported | eol_soon | eol | unknown (§9.6).
func EvaluateOSSupportStatus(eolDate string, now time.Time, warnDays int) string {
	if eolDate == "" || eolDate == "unknown" {
		return "unknown"
	}
	eolTime, err := time.Parse("2006-01-02", eolDate)
	if err != nil {
		return "unknown"
	}
	utcNow := now.UTC()
	todayUTC := time.Date(utcNow.Year(), utcNow.Month(), utcNow.Day(), 0, 0, 0, 0, time.UTC)
	if todayUTC.After(eolTime) {
		return "eol"
	}
	if warnDays <= 0 {
		warnDays = 90
	}
	warnDeadline := todayUTC.AddDate(0, 0, warnDays)
	if !warnDeadline.Before(eolTime) {
		return "eol_soon"
	}
	return "supported"
}

// evalOSEOLTx computes and persists srv.os.eol_date and srv.os.support_status
// inside an ingest or sweep transaction (§9.6).
func evalOSEOLTx(tx *sql.Tx, attrs policy.SubjectAttrs, th policy.EffectiveThresholds, now time.Time) ([]rules.Change, error) {
	if attrs.Profile != "system" {
		return nil, nil
	}
	lookup := &txLookup{tx: tx}
	osID, hasID := lookup.CurrentValue(attrs.AssetID, "os.id")
	osVer, hasVer := lookup.CurrentValue(attrs.AssetID, "os.version")
	if !hasID && !hasVer {
		return nil, nil
	}
	hint, _ := lookup.CurrentValue(attrs.AssetID, "os.support_end")

	eolDate, _ := resolveOSEOLTx(tx, osID, osVer, attrs.SupportTier, hint)
	status := EvaluateOSSupportStatus(eolDate, now, th.OSEOLWarnDays)
	nowUnix := now.Unix()

	var changes []rules.Change
	// Write srv.os.eol_date first so ruleOSSupport sees the up-to-date date in detail.
	if c, err := setStateTx(tx, attrs.AssetID, "srv.os.eol_date", eolDate, nowUnix, "server", "server"); err != nil {
		return nil, fmt.Errorf("set srv.os.eol_date: %w", err)
	} else if c != nil {
		changes = append(changes, *c)
	}
	if c, err := setStateTx(tx, attrs.AssetID, "srv.os.support_status", status, nowUnix, "server", "server"); err != nil {
		return nil, fmt.Errorf("set srv.os.support_status: %w", err)
	} else if c != nil {
		changes = append(changes, *c)
	}
	return changes, nil
}
