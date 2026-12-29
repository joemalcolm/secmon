package store

import (
	"database/sql"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/registry"
	"github.com/joemalcolm/secmon/internal/rules"
)

// Sweep evaluates time-based derived state across all active subjects:
//   - per-(reporter, subject) liveness (§9.1)
//   - TLS certificate expiry (§9.3)
//   - upstream sync freshness (§9.4)
//
// Canary (§9.2) and OS EOL (§9.6) sweeps hook into subsequent milestones cleanly.
func (s *Store) Sweep(pol *policy.Policy, now time.Time) error {
	if pol == nil {
		pol = policy.DefaultPolicy()
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	nowUnix := now.Unix()

	rows, err := tx.Query(`SELECT id, first_seen, kind, profile, lifecycle, group_name, support_tier FROM subjects WHERE archived_at IS NULL ORDER BY id`)
	if err != nil {
		return err
	}
	type subItem struct {
		attrs     policy.SubjectAttrs
		firstSeen int64
	}
	var subjects []subItem
	for rows.Next() {
		var it subItem
		if err := rows.Scan(&it.attrs.AssetID, &it.firstSeen, &it.attrs.Kind, &it.attrs.Profile, &it.attrs.Lifecycle, &it.attrs.Group, &it.attrs.SupportTier); err != nil {
			rows.Close()
			return err
		}
		subjects = append(subjects, it)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	lookup := &txLookup{tx: tx}

	for _, item := range subjects {
		attrs := item.attrs
		th := pol.ThresholdsFor(attrs, "")
		quotas := pol.QuotasFor(attrs)
		effectiveMax := th.MaxInterval
		if quotas.MaxInterval > 0 && quotas.MaxInterval < effectiveMax {
			effectiveMax = quotas.MaxInterval
		}

		var changes []rules.Change

		// 1. Evaluate liveness for each (reporter, subject) pair (§9.1).
		livenessChanges, primaryAlive, err := sweepLivenessTx(tx, pol, attrs, th, effectiveMax, nowUnix)
		if err != nil {
			return err
		}
		changes = append(changes, livenessChanges...)

		// 2. Evaluate TLS expiry (§9.3) and base OS EOL lifecycle (§9.6).
		tlsChanges, err := sweepTLSExpiryTx(tx, attrs, th, nowUnix)
		if err != nil {
			return err
		}
		changes = append(changes, tlsChanges...)

		eolChanges, err := evalOSEOLTx(tx, attrs, th, now)
		if err != nil {
			return err
		}
		changes = append(changes, eolChanges...)

		// 3. Evaluate sync freshness (§9.4) and log canary (§9.2, §10) while subject is alive.
		if primaryAlive {
			syncChanges, err := sweepSyncFreshnessTx(tx, pol, attrs, nowUnix)
			if err != nil {
				return err
			}
			changes = append(changes, syncChanges...)

			canaryChanges, err := sweepCanaryTx(tx, attrs, th, effectiveMax, item.firstSeen, nowUnix)
			if err != nil {
				return err
			}
			changes = append(changes, canaryChanges...)
		}

		if len(changes) == 0 {
			continue
		}
		var evs []rules.Event
		for _, c := range changes {
			evs = append(evs, rules.Evaluate(lookup, c)...)
		}
		if _, err := persistEventsWithDampening(tx, pol, attrs, quotas, evs, nowUnix); err != nil {
			return err
		}
	}

	return tx.Commit()
}

func sweepLivenessTx(
	tx *sql.Tx,
	pol *policy.Policy,
	attrs policy.SubjectAttrs,
	th policy.EffectiveThresholds,
	effectiveMax time.Duration,
	nowUnix int64,
) ([]rules.Change, bool, error) {
	rows, err := tx.Query(`SELECT reporter, last_seen FROM reporter_seq WHERE subject = ? ORDER BY reporter`, attrs.AssetID)
	if err != nil {
		return nil, false, err
	}
	type repRow struct {
		reporter string
		lastSeen int64
	}
	var reps []repRow
	for rows.Next() {
		var rr repRow
		if err := rows.Scan(&rr.reporter, &rr.lastSeen); err != nil {
			rows.Close()
			return nil, false, err
		}
		reps = append(reps, rr)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, false, err
	}

	var changes []rules.Change
	hasPrimary := false
	primaryAlive := false
	anyObserverAlive := false

	for _, rr := range reps {
		role, alias := pol.GrantRole(rr.reporter, attrs.AssetID)
		isObserver := role == "observer"
		liveKey := "srv.liveness"
		intervalKey := "agent.interval"
		if isObserver {
			liveKey = "srv.ext." + alias + ".liveness"
			intervalKey = "ext." + alias + ".agent.interval"
		} else {
			hasPrimary = true
		}

		// Clamp reported interval to [min_interval, effectiveMax]; fallback default_interval (§9.1).
		expectedSec := int64(th.DefaultInterval.Seconds())
		var reportedInt string
		if err := tx.QueryRow(`SELECT value FROM state WHERE subject = ? AND key = ? AND valid_to IS NULL`,
			attrs.AssetID, intervalKey).Scan(&reportedInt); err == nil {
			if n, err := strconv.ParseInt(reportedInt, 10, 64); err == nil && n > 0 {
				minSec := int64(th.MinInterval.Seconds())
				maxSec := int64(effectiveMax.Seconds())
				if n >= minSec && n <= maxSec {
					expectedSec = n
				}
			}
		}

		var curLive string
		_ = tx.QueryRow(`SELECT value FROM state WHERE subject = ? AND key = ? AND valid_to IS NULL`,
			attrs.AssetID, liveKey).Scan(&curLive)

		live := curLive
		if curLive == "alive" && nowUnix-rr.lastSeen > th.SilentAfter*expectedSec {
			live = "silent"
			if attrs.Lifecycle == "ephemeral" {
				live = "gone"
			}
			c, err := setStateTx(tx, attrs.AssetID, liveKey, live, nowUnix, "server", "server")
			if err != nil {
				return nil, false, err
			}
			if c != nil {
				changes = append(changes, *c)
			}
		}

		if isObserver {
			if live == "alive" {
				anyObserverAlive = true
			}
		} else if live == "alive" {
			primaryAlive = true
		}
	}

	// Observer-only services derive srv.liveness from their observers (§9.1).
	if !hasPrimary && len(reps) > 0 {
		want := "silent"
		if attrs.Lifecycle == "ephemeral" {
			want = "gone"
		}
		if anyObserverAlive {
			want = "alive"
		}
		primaryAlive = anyObserverAlive
		c, err := setStateTx(tx, attrs.AssetID, "srv.liveness", want, nowUnix, "server", "server")
		if err != nil {
			return nil, false, err
		}
		if c != nil {
			changes = append(changes, *c)
		}
	}

	return changes, primaryAlive, nil
}

func sweepTLSExpiryTx(tx *sql.Tx, attrs policy.SubjectAttrs, th policy.EffectiveThresholds, nowUnix int64) ([]rules.Change, error) {
	rows, err := tx.Query(`SELECT key, value FROM state WHERE subject = ? AND valid_to IS NULL AND (key = 'tls.cert.not_after' OR key LIKE 'ext.%.tls.cert.not_after')`,
		attrs.AssetID)
	if err != nil {
		return nil, err
	}
	var earliest int64
	found := false
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			rows.Close()
			return nil, err
		}
		ts, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			continue
		}
		if !found || ts < earliest {
			earliest = ts
			found = true
		}
	}
	rows.Close()
	if !found {
		return nil, nil
	}

	warnSec := int64(th.TLSWarnDays) * 86400
	status := "ok"
	if nowUnix >= earliest {
		status = "expired"
	} else if earliest-nowUnix <= warnSec {
		status = "soon"
	}

	c, err := setStateTx(tx, attrs.AssetID, "srv.tls.expiry", status, nowUnix, "server", "server")
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, nil
	}
	return []rules.Change{*c}, nil
}

func sweepSyncFreshnessTx(tx *sql.Tx, pol *policy.Policy, attrs policy.SubjectAttrs, nowUnix int64) ([]rules.Change, error) {
	sources := make(map[string]bool)
	expectedSet := make(map[string]bool)

	baseTh := pol.ThresholdsFor(attrs, "")
	for _, s := range baseTh.ExpectedSyncs {
		sources[s] = true
		expectedSet[s] = true
	}

	collectSyncSources := func(query string) error {
		rows, err := tx.Query(query, attrs.AssetID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k string
			if err := rows.Scan(&k); err != nil {
				return err
			}
			_, bare, _ := registry.StripObserverPrefix(k)
			if rest, ok := strings.CutPrefix(bare, "sync."); ok {
				if src, _, ok := strings.Cut(rest, "."); ok && src != "" {
					sources[src] = true
				}
			}
		}
		return rows.Err()
	}
	if err := collectSyncSources(`SELECT key FROM state WHERE subject = ? AND valid_to IS NULL AND key LIKE 'sync.%'`); err != nil {
		return nil, err
	}
	if err := collectSyncSources(`SELECT key FROM volatile WHERE subject = ? AND key LIKE 'sync.%'`); err != nil {
		return nil, err
	}
	if len(sources) == 0 {
		return nil, nil
	}

	sortedSources := make([]string, 0, len(sources))
	for src := range sources {
		sortedSources = append(sortedSources, src)
	}
	sort.Strings(sortedSources)

	lookup := &txLookup{tx: tx}
	var changes []rules.Change
	for _, src := range sortedSources {
		th := pol.ThresholdsFor(attrs, src)
		maxAgeSec := int64(th.SyncMaxAge.Seconds())

		lsStr, hasSuccess := lookup.CurrentValue(attrs.AssetID, "sync."+src+".last_success")
		laStr, hasAttempt := lookup.CurrentValue(attrs.AssetID, "sync."+src+".last_attempt")

		var status string
		if hasSuccess {
			if ts, err := strconv.ParseInt(lsStr, 10, 64); err == nil {
				if nowUnix-ts <= maxAgeSec {
					status = "ok"
				} else {
					status = "stale"
				}
			}
		} else if hasAttempt {
			if ts, err := strconv.ParseInt(laStr, 10, 64); err == nil && nowUnix-ts > maxAgeSec {
				status = "stale"
			}
		} else if expectedSet[src] {
			// Policy-expected source completely absent (§9.4).
			status = "stale"
		}

		if status == "" {
			continue
		}
		c, err := setStateTx(tx, attrs.AssetID, "srv.sync."+src+".freshness", status, nowUnix, "server", "server")
		if err != nil {
			return nil, err
		}
		if c != nil {
			changes = append(changes, *c)
		}
	}
	return changes, nil
}
