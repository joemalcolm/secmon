package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/joemalcolm/secmon/internal/jcs"
	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/proto"
	"github.com/joemalcolm/secmon/internal/registry"
	"github.com/joemalcolm/secmon/internal/rules"
)

// ErrForbidden indicates the authenticated reporter lacks a grant for the subject (HTTP 403).
var ErrForbidden = errors.New("forbidden: no grant for subject")

// ErrBadSnapshot indicates a policy/protocol validation failure on the snapshot (HTTP 400).
var ErrBadSnapshot = errors.New("invalid snapshot")

// MissingListsError signals HTTP 409 {"missing_lists":[...]} per §6.3.
type MissingListsError struct {
	Missing []string
}

func (e *MissingListsError) Error() string {
	return fmt.Sprintf("missing %d lists for reporter", len(e.Missing))
}

// IngestResult summarizes the outcome of an accepted snapshot transaction.
type IngestResult struct {
	Subject          string
	Role             string
	EventsRecorded   int
	InventoryChanged bool
	OSChanged        bool
}

// IngestSnapshot applies a validated v2 snapshot atomically per §6.5.
func (s *Store) IngestSnapshot(
	snap *proto.Snapshot,
	reporterID string,
	remoteAddr string,
	pol *policy.Policy,
	now time.Time,
) (*IngestResult, error) {
	if pol == nil {
		pol = policy.DefaultPolicy()
	}
	if err := proto.ValidateSnapshot(snap); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadSnapshot, err)
	}

	// 1. Grant check (§6.2).
	role, alias := pol.GrantRole(reporterID, snap.AssetID)
	if role == "" {
		return nil, ErrForbidden
	}

	// 2. Clock skew check on collected_at (§6.3, §15: default 5 min).
	nowUnix := now.Unix()
	skewSec := int64(registry.DefaultMaxClockSkew.Seconds())
	if snap.CollectedAt < nowUnix-skewSec || snap.CollectedAt > nowUnix+skewSec {
		return nil, fmt.Errorf("%w: collected_at %d outside max_clock_skew (%ds) of server time %d",
			ErrBadSnapshot, snap.CollectedAt, skewSec, nowUnix)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	subject := snap.AssetID
	isObserver := role == "observer"
	keyPrefix := ""
	if isObserver {
		keyPrefix = "ext." + alias + "."
	}

	// Load or initialize subject classification (§4.6).
	subAttrs, subExists, lockedAt, err := loadSubjectAttrs(tx, subject)
	if err != nil {
		return nil, err
	}
	reportedAttrs := extractClassificationFromSnap(snap)
	if !subExists {
		subAttrs = mergeInitialAttrs(subject, reportedAttrs)
	}

	// Resolve server-authoritative policy quotas and thresholds.
	quotas := pol.QuotasFor(subAttrs)
	thresholds := pol.ThresholdsFor(subAttrs, "")
	effectiveMaxInterval := thresholds.MaxInterval
	if quotas.MaxInterval > 0 && quotas.MaxInterval < effectiveMaxInterval {
		effectiveMaxInterval = quotas.MaxInterval
	}

	// Pre-validate key namespaces & gather referenced list hashes across ok collectors.
	referencedHashes := make(map[string]string) // sha384 -> base key name (unprefixed)
	for colName, col := range snap.Collectors {
		if col.Status != "ok" {
			continue
		}
		for k, v := range col.KV {
			if registry.IsReservedServerKey(k) || registry.IsObserverKey(k) {
				return nil, fmt.Errorf("%w: collector %q cannot set reserved key %q", ErrBadSnapshot, colName, k)
			}
			if registry.IsExperimentalKey(k) && !quotas.AllowExperimentalX {
				return nil, fmt.Errorf("%w: collector %q key %q disallowed (allow_experimental_x=false)", ErrBadSnapshot, colName, k)
			}
			if base, ok := strings.CutSuffix(k, ".sha384"); ok {
				if _, hasCount := col.KV[base+".count"]; hasCount {
					if !proto.ValidHash(v) {
						return nil, fmt.Errorf("%w: collector %q invalid hash for %q", ErrBadSnapshot, colName, k)
					}
					referencedHashes[v] = base
				}
			}
		}
	}

	// 3. Per-reporter list deduplication & JCS verification (§6.3).
	var missing []string
	for h := range referencedHashes {
		if _, uploaded := snap.Lists[h]; uploaded {
			continue
		}
		var ok1, ok2 int
		err1 := tx.QueryRow(`SELECT 1 FROM reporter_lists WHERE reporter = ? AND sha384 = ?`, reporterID, h).Scan(&ok1)
		err2 := tx.QueryRow(`SELECT 1 FROM lists WHERE sha384 = ?`, h).Scan(&ok2)
		if err1 != nil || err2 != nil {
			missing = append(missing, h)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, &MissingListsError{Missing: missing}
	}

	// Store newly uploaded lists and record per-reporter acknowledgements + subject list ring.
	var directEvents []rules.Event
	invalidListHashes := make(map[string]bool)
	for h, items := range snap.Lists {
		bodyBytes, err := jcs.MarshalStringSlice(items)
		if err != nil {
			return nil, fmt.Errorf("%w: list %s: %v", ErrBadSnapshot, h, err)
		}
		gotHash, _ := jcs.HashStringSlice(items)
		if gotHash != h {
			return nil, fmt.Errorf("%w: list hash mismatch %s != %s", ErrBadSnapshot, h, gotHash)
		}
		// Validate list elements (e.g. purl syntax) against registry (§5.5).
		if baseKey := referencedHashes[h]; baseKey != "" {
			if err := registry.ValidateList(baseKey, items); err != nil {
				invalidListHashes[h] = true
				directEvents = append(directEvents, rules.Event{
					Subject:  subject,
					Reporter: reporterID,
					Type:     "value_invalid",
					Severity: "warn",
					Detail:   rules.SanitizeDetail(fmt.Sprintf("list %s invalid: %v", baseKey, err)),
					Change:   &rules.ChangeData{Key: keyPrefix + baseKey, New: h},
				})
				continue
			}
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO lists(sha384, body, byte_size, first_seen) VALUES(?, ?, ?, ?)`,
			h, string(bodyBytes), len(bodyBytes), nowUnix); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`INSERT INTO reporter_lists(reporter, sha384, acked_at) VALUES(?, ?, ?)
			ON CONFLICT(reporter, sha384) DO UPDATE SET acked_at = excluded.acked_at`,
			reporterID, h, nowUnix); err != nil {
			return nil, err
		}
		if baseKey := referencedHashes[h]; baseKey != "" {
			if err := upsertListRingTx(tx, subject, keyPrefix+baseKey, h, int64(len(bodyBytes))); err != nil {
				return nil, err
			}
		}
	}

	// Ensure dedup-referenced (already acked) lists are also recorded in this
	// subject's ring so shared/reused lists stay pinned in seq order (§13).
	for h, baseKey := range referencedHashes {
		if invalidListHashes[h] {
			continue
		}
		if _, uploaded := snap.Lists[h]; uploaded {
			continue
		}
		var sz int64
		if err := tx.QueryRow(`SELECT byte_size FROM lists WHERE sha384 = ?`, h).Scan(&sz); err == nil {
			if err := upsertListRingTx(tx, subject, keyPrefix+baseKey, h, sz); err != nil {
				return nil, err
			}
		}
	}

	// Ensure subject row exists & lock classification on first sight (§4.6).
	if !subExists {
		if _, err := tx.Exec(`INSERT INTO subjects(id, first_seen, last_seen, remote_addr, kind, profile, lifecycle, group_name, support_tier, locked_at)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			subject, nowUnix, nowUnix, remoteAddr,
			subAttrs.Kind, subAttrs.Profile, subAttrs.Lifecycle, subAttrs.Group, subAttrs.SupportTier, nowUnix); err != nil {
			return nil, err
		}
		lockedAt = nowUnix
		directEvents = append(directEvents, rules.Event{
			Subject:  subject,
			Reporter: reporterID,
			Type:     "asset_new",
			Severity: "info",
			Detail:   rules.SanitizeDetail(fmt.Sprintf("kind=%s profile=%s lifecycle=%s group=%s", subAttrs.Kind, subAttrs.Profile, subAttrs.Lifecycle, subAttrs.Group)),
		})
	} else {
		// Fill any empty locked fields on first snapshot (e.g. token had blank kind/profile).
		if !isObserver {
			subAttrs = fillMissingLockedAttrs(tx, subject, subAttrs, reportedAttrs, nowUnix)
		}
		if _, err := tx.Exec(`UPDATE subjects SET last_seen = ?, remote_addr = ? WHERE id = ?`, nowUnix, remoteAddr, subject); err != nil {
			return nil, err
		}
	}

	// 4. Sequence high-water mark: retain MAX(max_seq, seq) (§6.4).
	var maxSeq int64
	err = tx.QueryRow(`SELECT max_seq FROM reporter_seq WHERE reporter = ? AND subject = ?`, reporterID, subject).Scan(&maxSeq)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if _, err := tx.Exec(`INSERT INTO reporter_seq(reporter, subject, max_seq, last_seen) VALUES(?, ?, ?, ?)`,
			reporterID, subject, int64(snap.Seq), nowUnix); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, err
	default:
		if int64(snap.Seq) <= maxSeq {
			directEvents = append(directEvents, rules.Event{
				Subject:  subject,
				Reporter: reporterID,
				Type:     "seq_regressed",
				Severity: "warn",
				Detail:   fmt.Sprintf("seq %d <= max_seq %d from %s (%s)", snap.Seq, maxSeq, reporterID, remoteAddr),
				Change:   &rules.ChangeData{Key: "seq", Old: strconv.FormatInt(maxSeq, 10), New: strconv.FormatUint(snap.Seq, 10)},
			})
		}
		newMax := maxSeq
		if int64(snap.Seq) > newMax {
			newMax = int64(snap.Seq)
		}
		if _, err := tx.Exec(`UPDATE reporter_seq SET max_seq = ?, last_seen = ? WHERE reporter = ? AND subject = ?`,
			newMax, nowUnix, reporterID, subject); err != nil {
			return nil, err
		}
	}

	// 5. Apply successful collectors & carry failed collectors forward (§5.3, §6.5).
	var changes []rules.Change
	colNames := make([]string, 0, len(snap.Collectors))
	for name := range snap.Collectors {
		colNames = append(colNames, name)
	}
	sort.Strings(colNames)

	for _, colName := range colNames {
		col := snap.Collectors[colName]
		if col.Status == "error" {
			// Carry failed collector's previous keys forward unchanged (§5.3, §6.5).
			continue
		}

		// Record collector recovery if it was previously removed.
		if !isObserver && colName != "agent" {
			if isConditionFiring(tx, subject, subject+"/collector."+colName) {
				// Only resolve if collector isn't already handled by agent.collector.<name> transition.
				var curStatus string
				_ = tx.QueryRow(`SELECT value FROM state WHERE subject = ? AND key = ? AND valid_to IS NULL`,
					subject, "agent.collector."+colName).Scan(&curStatus)
				if curStatus != "error" {
					directEvents = append(directEvents, rules.Event{
						Subject:   subject,
						Reporter:  reporterID,
						Type:      "collector_recovered",
						Severity:  "info",
						Detail:    fmt.Sprintf("collector %s reporting again", colName),
						Condition: &rules.Condition{ID: subject + "/collector." + colName, State: "resolved"},
					})
				}
			}
		}

		emittedKeys := make(map[string]bool, len(col.KV))
		kvKeys := make([]string, 0, len(col.KV))
		for k := range col.KV {
			kvKeys = append(kvKeys, k)
		}
		sort.Strings(kvKeys)

		for _, rawKey := range kvKeys {
			val := col.KV[rawKey]
			fullKey := keyPrefix + rawKey

			// Skip invalid list metadata keys if their uploaded list failed purl validation.
			if strings.HasSuffix(rawKey, ".sha384") && invalidListHashes[val] {
				emittedKeys[fullKey] = true
				continue
			}
			if base, ok := strings.CutSuffix(rawKey, ".count"); ok {
				if h, exists := col.KV[base+".sha384"]; exists && invalidListHashes[h] {
					emittedKeys[fullKey] = true
					continue
				}
			}

			// Server-authoritative classification enforcement (§4.6).
			if !isObserver && lockedAt > 0 {
				if lockedVal, isClass := lockedClassificationValue(subAttrs, rawKey); isClass && lockedVal != "" && val != lockedVal {
					emittedKeys[fullKey] = true
					directEvents = append(directEvents, rules.Event{
						Subject:  subject,
						Reporter: reporterID,
						Type:     "classification_drift",
						Severity: "warn",
						Detail:   fmt.Sprintf("reporter attempted to change locked %s from %q to %q", rawKey, lockedVal, val),
						Change:   &rules.ChangeData{Key: rawKey, Old: lockedVal, New: val},
					})
					// Keep server-authoritative value in state.
					val = lockedVal
				}
			}

			// Type check registered keys (§5.5).
			if err := registry.ValidateValue(fullKey, val, now, registry.DefaultMaxClockSkew); err != nil {
				emittedKeys[fullKey] = true
				evVal := val
				if rawKey == "log.canary.nonce" {
					evVal = "[redacted]"
				}
				directEvents = append(directEvents, rules.Event{
					Subject:  subject,
					Reporter: reporterID,
					Type:     "value_invalid",
					Severity: "warn",
					Detail:   rules.SanitizeDetail(err.Error()),
					Change:   &rules.ChangeData{Key: fullKey, New: evVal},
				})
				continue
			}

			// agent.interval > max_interval check (§9.1).
			if !isObserver && rawKey == "agent.interval" {
				if iv, err := strconv.ParseInt(val, 10, 64); err == nil && iv > int64(effectiveMaxInterval.Seconds()) {
					directEvents = append(directEvents, rules.Event{
						Subject:  subject,
						Reporter: reporterID,
						Type:     "classification_drift",
						Severity: "warn",
						Detail:   fmt.Sprintf("agent.interval=%ds exceeds policy max_interval=%s", iv, effectiveMaxInterval),
						Change:   &rules.ChangeData{Key: "agent.interval", New: val},
					})
				}
			}

			// Ownership check (§5.6): refuse overwrite if another reporter owns this key.
			if ownerRep, owned := currentKeyOwner(tx, subject, fullKey); owned && ownerRep != reporterID {
				directEvents = append(directEvents, rules.Event{
					Subject:  subject,
					Reporter: reporterID,
					Type:     "key_conflict",
					Severity: "warn",
					Detail:   fmt.Sprintf("reporter %s attempted to overwrite key %s owned by %s", reporterID, fullKey, ownerRep),
					Change:   &rules.ChangeData{Key: fullKey, New: val},
				})
				continue
			}

			emittedKeys[fullKey] = true

			// Volatile keys go to volatile table (§13).
			if registry.IsVolatile(fullKey) {
				if _, err := tx.Exec(`INSERT INTO volatile(subject, key, value, updated, reporter, collector)
					VALUES(?, ?, ?, ?, ?, ?)
					ON CONFLICT(subject, key) DO UPDATE SET value = excluded.value, updated = excluded.updated, reporter = excluded.reporter, collector = excluded.collector`,
					subject, fullKey, val, nowUnix, reporterID, colName); err != nil {
					return nil, err
				}
				if !isObserver && rawKey == "log.canary.nonce" && len(val) == 32 {
					var earlyRec sql.NullInt64
					earlyVia := ""
					if s.earlyCanary != nil {
						if recTS, via, ok := s.earlyCanary.Consume(val, now); ok {
							earlyRec = sql.NullInt64{Int64: recTS, Valid: true}
							earlyVia = via
						}
					}
					if _, err := tx.Exec(`INSERT INTO canaries(nonce, subject, sent_at, received_at, via) VALUES(?, ?, ?, ?, ?)
						ON CONFLICT(nonce) DO NOTHING`, val, subject, nowUnix, earlyRec, earlyVia); err != nil {
						return nil, err
					}
				}
				continue
			}

			c, err := setStateTx(tx, subject, fullKey, val, nowUnix, reporterID, colName)
			if err != nil {
				return nil, err
			}
			if c != nil {
				changes = append(changes, *c)
			}
		}

		// Close absent keys previously owned by this (reporter, collector) (§5.7).
		closed, err := closeAbsentCollectorKeys(tx, subject, reporterID, colName, emittedKeys, nowUnix)
		if err != nil {
			return nil, err
		}
		changes = append(changes, closed...)
	}

	// 6. Removed collectors (§6.5): previously seen collectors omitted from snap.Collectors.
	removedCols, err := findRemovedCollectors(tx, subject, reporterID, snap.Collectors)
	if err != nil {
		return nil, err
	}
	for _, rc := range removedCols {
		closed, err := closeAbsentCollectorKeys(tx, subject, reporterID, rc, nil, nowUnix)
		if err != nil {
			return nil, err
		}
		changes = append(changes, closed...)
		directEvents = append(directEvents, rules.Event{
			Subject:   subject,
			Reporter:  reporterID,
			Type:      "collector_removed",
			Severity:  "warn",
			Detail:    fmt.Sprintf("previously seen collector %s omitted from snapshot", rc),
			Condition: &rules.Condition{ID: subject + "/collector." + rc, State: "firing"},
		})
	}

	// 7. Missing required keys for primary/self subjects (§6.5, §8.1).
	if !isObserver && subAttrs.Profile != "" {
		curMap, err := currentMergedKeys(tx, subject)
		if err != nil {
			return nil, err
		}
		missingReq := registry.MissingRequiredKeys(registry.Profile(subAttrs.Profile), curMap)
		missingSet := make(map[string]bool, len(missingReq))
		for _, mk := range missingReq {
			missingSet[mk] = true
			cid := subject + "/required." + mk
			if !isConditionFiring(tx, subject, cid) {
				directEvents = append(directEvents, rules.Event{
					Subject:   subject,
					Reporter:  reporterID,
					Type:      "required_key_missing",
					Severity:  "warn",
					Detail:    fmt.Sprintf("required key %s missing for profile %s", mk, subAttrs.Profile),
					Condition: &rules.Condition{ID: cid, State: "firing"},
				})
			}
		}
		// Resolve any previously firing required.<key> conditions that are now present.
		firingReqs, err := firingConditionsWithPrefix(tx, subject, subject+"/required.")
		if err != nil {
			return nil, err
		}
		for _, cid := range firingReqs {
			k := strings.TrimPrefix(cid, subject+"/required.")
			if !missingSet[k] {
				if err := upsertConditionTx(tx, subject, cid, "resolved", "info", 0, nowUnix); err != nil {
					return nil, err
				}
			}
		}
	}

	// 8. Derived liveness & immediate OS EOL evaluation (§9.1, §9.6).
	livenessKey := "srv.liveness"
	if isObserver {
		livenessKey = "srv.ext." + alias + ".liveness"
	}
	if c, err := setStateTx(tx, subject, livenessKey, "alive", nowUnix, "server", "server"); err != nil {
		return nil, err
	} else if c != nil {
		changes = append(changes, *c)
	}
	if !isObserver {
		eolChanges, err := evalOSEOLTx(tx, subAttrs, thresholds, now)
		if err != nil {
			return nil, err
		}
		changes = append(changes, eolChanges...)
	}

	// 9. Evaluate rules on all state changes.
	lookup := &txLookup{tx: tx}
	allEvents := append([]rules.Event(nil), directEvents...)
	invChanged := false
	osChanged := false
	for _, c := range changes {
		if c.Key == "pkg.inventory.sha384" || c.Key == "app.deps.sha384" {
			invChanged = true
		}
		if c.Key == "os.id" || c.Key == "os.version" || c.Key == "os.support_end" {
			osChanged = true
		}
		allEvents = append(allEvents, rules.Evaluate(lookup, c)...)
	}

	// 10. Apply policy severities, enforce per-subject event dampening (§12.4), and store events.
	recorded, err := persistEventsWithDampening(tx, pol, subAttrs, quotas, allEvents, nowUnix)
	if err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &IngestResult{
		Subject:          subject,
		Role:             role,
		EventsRecorded:   recorded,
		InventoryChanged: invChanged,
		OSChanged:        osChanged,
	}, nil
}

// --- helpers used by ingest and sweep ---

func upsertListRingTx(tx *sql.Tx, subject, key, sha string, byteSize int64) error {
	var nextSeq int64
	if err := tx.QueryRow(`SELECT COALESCE(MAX(seq_order), 0) + 1 FROM subject_list_ring WHERE subject = ?`, subject).Scan(&nextSeq); err != nil {
		return err
	}
	_, err := tx.Exec(`INSERT INTO subject_list_ring(subject, key, sha384, seq_order, byte_size) VALUES(?, ?, ?, ?, ?)
		ON CONFLICT(subject, key, sha384) DO UPDATE SET seq_order = excluded.seq_order, byte_size = excluded.byte_size`,
		subject, key, sha, nextSeq, byteSize)
	return err
}

func loadSubjectAttrs(tx *sql.Tx, id string) (attrs policy.SubjectAttrs, exists bool, lockedAt int64, err error) {
	attrs.AssetID = id
	err = tx.QueryRow(`SELECT kind, profile, lifecycle, group_name, support_tier, locked_at FROM subjects WHERE id = ?`, id).
		Scan(&attrs.Kind, &attrs.Profile, &attrs.Lifecycle, &attrs.Group, &attrs.SupportTier, &lockedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return attrs, false, 0, nil
	}
	if err != nil {
		return attrs, false, 0, err
	}
	return attrs, true, lockedAt, nil
}

func extractClassificationFromSnap(snap *proto.Snapshot) ClassificationAttrs {
	var a ClassificationAttrs
	for _, col := range snap.Collectors {
		if col.Status != "ok" {
			continue
		}
		if v := col.KV["asset.kind"]; v != "" && a.Kind == "" {
			a.Kind = v
		}
		if v := col.KV["asset.profile"]; v != "" && a.Profile == "" {
			a.Profile = v
		}
		if v := col.KV["asset.lifecycle"]; v != "" && a.Lifecycle == "" {
			a.Lifecycle = v
		}
		if v := col.KV["asset.group"]; v != "" && a.Group == "" {
			a.Group = v
		}
		if v := col.KV["asset.support_tier"]; v != "" && a.SupportTier == "" {
			a.SupportTier = v
		}
	}
	return a
}

func mergeInitialAttrs(subject string, rep ClassificationAttrs) policy.SubjectAttrs {
	a := policy.SubjectAttrs{
		AssetID:     subject,
		Kind:        rep.Kind,
		Profile:     rep.Profile,
		Lifecycle:   rep.Lifecycle,
		Group:       rep.Group,
		SupportTier: "standard", // reporter cannot self-assign extended support tier
	}
	if a.Profile == "" {
		if a.Kind == "service" {
			a.Profile = "service"
		} else if a.Kind != "" {
			a.Profile = "system"
		}
	}
	if a.Lifecycle == "" {
		if a.Kind == "container" {
			a.Lifecycle = "ephemeral"
		} else {
			a.Lifecycle = "long"
		}
	}
	return a
}

func fillMissingLockedAttrs(tx *sql.Tx, subject string, cur policy.SubjectAttrs, rep ClassificationAttrs, now int64) policy.SubjectAttrs {
	changed := false
	if cur.Kind == "" && rep.Kind != "" {
		cur.Kind = rep.Kind
		changed = true
	}
	if cur.Profile == "" {
		if rep.Profile != "" {
			cur.Profile = rep.Profile
			changed = true
		} else if cur.Kind == "service" {
			cur.Profile = "service"
			changed = true
		} else if cur.Kind != "" {
			cur.Profile = "system"
			changed = true
		}
	}
	if cur.Lifecycle == "" && rep.Lifecycle != "" {
		cur.Lifecycle = rep.Lifecycle
		changed = true
	}
	if cur.Group == "" && rep.Group != "" {
		cur.Group = rep.Group
		changed = true
	}
	if cur.SupportTier == "" {
		cur.SupportTier = "standard"
		changed = true
	}
	if changed {
		_, _ = tx.Exec(`UPDATE subjects SET kind=?, profile=?, lifecycle=?, group_name=?, support_tier=?, locked_at=CASE WHEN locked_at=0 THEN ? ELSE locked_at END WHERE id=?`,
			cur.Kind, cur.Profile, cur.Lifecycle, cur.Group, cur.SupportTier, now, subject)
	}
	return cur
}

func lockedClassificationValue(a policy.SubjectAttrs, key string) (string, bool) {
	switch key {
	case "asset.kind":
		return a.Kind, true
	case "asset.profile":
		return a.Profile, true
	case "asset.lifecycle":
		return a.Lifecycle, true
	case "asset.group":
		return a.Group, true
	case "asset.support_tier":
		return a.SupportTier, true
	default:
		return "", false
	}
}

func currentKeyOwner(tx *sql.Tx, subject, key string) (string, bool) {
	var owner string
	err := tx.QueryRow(`SELECT reporter FROM state WHERE subject = ? AND key = ? AND valid_to IS NULL`, subject, key).Scan(&owner)
	if err == nil {
		return owner, true
	}
	err = tx.QueryRow(`SELECT reporter FROM volatile WHERE subject = ? AND key = ?`, subject, key).Scan(&owner)
	if err == nil {
		return owner, true
	}
	return "", false
}

func setStateTx(tx *sql.Tx, subject, key, value string, now int64, reporter, collector string) (*rules.Change, error) {
	var old string
	err := tx.QueryRow(`SELECT value FROM state WHERE subject = ? AND key = ? AND valid_to IS NULL`, subject, key).Scan(&old)
	existed := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if existed && old == value {
		return nil, nil
	}
	if existed {
		if _, err := tx.Exec(`UPDATE state SET valid_to = ? WHERE subject = ? AND key = ? AND valid_to IS NULL`, now, subject, key); err != nil {
			return nil, err
		}
	}
	if _, err := tx.Exec(`INSERT INTO state(subject, key, value, valid_from, reporter, collector) VALUES(?, ?, ?, ?, ?, ?)`,
		subject, key, value, now, reporter, collector); err != nil {
		return nil, err
	}
	return &rules.Change{
		Subject:   subject,
		Key:       key,
		Old:       old,
		New:       value,
		Existed:   existed,
		Reporter:  reporter,
		Collector: collector,
	}, nil
}

func closeAbsentCollectorKeys(tx *sql.Tx, subject, reporter, collector string, emitted map[string]bool, now int64) ([]rules.Change, error) {
	rows, err := tx.Query(`SELECT key, value FROM state WHERE subject = ? AND reporter = ? AND collector = ? AND valid_to IS NULL`,
		subject, reporter, collector)
	if err != nil {
		return nil, err
	}
	type kv struct{ k, v string }
	var toClose []kv
	for rows.Next() {
		var item kv
		if err := rows.Scan(&item.k, &item.v); err != nil {
			rows.Close()
			return nil, err
		}
		if strings.HasPrefix(item.k, "srv.") {
			continue
		}
		if emitted != nil && emitted[item.k] {
			continue
		}
		toClose = append(toClose, item)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var changes []rules.Change
	for _, item := range toClose {
		if _, err := tx.Exec(`UPDATE state SET valid_to = ? WHERE subject = ? AND key = ? AND valid_to IS NULL`,
			now, subject, item.k); err != nil {
			return nil, err
		}
		changes = append(changes, rules.Change{
			Subject:   subject,
			Key:       item.k,
			Old:       item.v,
			Existed:   true,
			Removed:   true,
			Reporter:  reporter,
			Collector: collector,
		})
	}
	return changes, nil
}

func findRemovedCollectors(tx *sql.Tx, subject, reporter string, present map[string]proto.CollectorResult) ([]string, error) {
	rows, err := tx.Query(`SELECT DISTINCT collector FROM state WHERE subject = ? AND reporter = ? AND valid_to IS NULL AND collector != 'agent' AND collector != 'server'`,
		subject, reporter)
	if err != nil {
		return nil, err
	}
	var removed []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			rows.Close()
			return nil, err
		}
		if _, ok := present[c]; !ok {
			removed = append(removed, c)
		}
	}
	rows.Close()
	sort.Strings(removed)
	return removed, rows.Err()
}

func currentMergedKeys(tx *sql.Tx, subject string) (map[string]string, error) {
	out := make(map[string]string)
	rows, err := tx.Query(`SELECT key, value FROM state WHERE subject = ? AND valid_to IS NULL`, subject)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			rows.Close()
			return nil, err
		}
		out[k] = v
	}
	rows.Close()
	vrows, err := tx.Query(`SELECT key, value FROM volatile WHERE subject = ?`, subject)
	if err != nil {
		return nil, err
	}
	for vrows.Next() {
		var k, v string
		if err := vrows.Scan(&k, &v); err != nil {
			vrows.Close()
			return nil, err
		}
		out[k] = v
	}
	vrows.Close()
	return out, nil
}

func isConditionFiring(tx *sql.Tx, subject, condID string) bool {
	var st string
	err := tx.QueryRow(`SELECT state FROM conditions WHERE subject = ? AND cond_id = ?`, subject, condID).Scan(&st)
	return err == nil && st == "firing"
}

func firingConditionsWithPrefix(tx *sql.Tx, subject, prefix string) ([]string, error) {
	rows, err := tx.Query(`SELECT cond_id FROM conditions WHERE subject = ? AND state = 'firing'`, subject)
	if err != nil {
		return nil, err
	}
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		if strings.HasPrefix(id, prefix) {
			out = append(out, id)
		}
	}
	rows.Close()
	return out, rows.Err()
}

func upsertConditionTx(tx *sql.Tx, subject, condID, state, severity string, eventID, now int64) error {
	_, err := tx.Exec(`INSERT INTO conditions(subject, cond_id, state, severity, event_id, updated_at)
		VALUES(?, ?, ?, ?, ?, ?)
		ON CONFLICT(subject, cond_id) DO UPDATE SET state = excluded.state, severity = excluded.severity, event_id = excluded.event_id, updated_at = excluded.updated_at`,
		subject, condID, state, severity, eventID, now)
	return err
}

func persistEventsWithDampening(
	tx *sql.Tx,
	pol *policy.Policy,
	attrs policy.SubjectAttrs,
	quotas policy.EffectiveQuotas,
	events []rules.Event,
	now int64,
) (int, error) {
	if len(events) == 0 {
		return 0, nil
	}
	var recentCount int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM events WHERE subject = ? AND ts > ? AND type != 'subject_throttled'`,
		attrs.AssetID, now-3600).Scan(&recentCount); err != nil {
		return 0, err
	}
	maxPerHour := quotas.MaxEventsPerHour
	if maxPerHour <= 0 {
		maxPerHour = 50
	}

	throttledCID := attrs.AssetID + "/throttled"
	alreadyThrottled := isConditionFiring(tx, attrs.AssetID, throttledCID)
	if recentCount < maxPerHour && alreadyThrottled {
		_ = upsertConditionTx(tx, attrs.AssetID, throttledCID, "resolved", "info", 0, now)
		alreadyThrottled = false
	}

	recorded := 0
	for i := range events {
		ev := events[i]
		ev.TS = now
		ev.Detail = rules.SanitizeDetail(ev.Detail)
		rules.ApplyPolicy(pol, attrs, &ev)

		if recentCount >= maxPerHour {
			if !alreadyThrottled {
				tEv := rules.Event{
					TS:        now,
					Subject:   attrs.AssetID,
					Reporter:  ev.Reporter,
					Type:      "subject_throttled",
					Severity:  "warn",
					Detail:    fmt.Sprintf("subject exceeded quota of %d events/hour; suppressing further events until window resets", maxPerHour),
					Condition: &rules.Condition{ID: throttledCID, State: "firing"},
				}
				rules.ApplyPolicy(pol, attrs, &tEv)
				if err := insertEventTx(tx, tEv); err != nil {
					return recorded, err
				}
				alreadyThrottled = true
				recorded++
			}
			continue
		}

		if err := insertEventTx(tx, ev); err != nil {
			return recorded, err
		}
		recentCount++
		recorded++
	}
	return recorded, nil
}

func insertEventTx(tx *sql.Tx, ev rules.Event) error {
	changeJSON, condJSON := rules.MarshalJSONFields(ev)
	supp := 0
	if ev.Suppressed {
		supp = 1
	}
	res, err := tx.Exec(`INSERT INTO events(ts, subject, reporter, type, severity, suppressed, detail, change_json, condition_json)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.TS, ev.Subject, ev.Reporter, ev.Type, ev.Severity, supp, ev.Detail, changeJSON, condJSON)
	if err != nil {
		return err
	}
	evID, _ := res.LastInsertId()
	if ev.Condition != nil {
		if err := upsertConditionTx(tx, ev.Subject, ev.Condition.ID, ev.Condition.State, ev.Severity, evID, ev.TS); err != nil {
			return err
		}
	}
	return nil
}

// txLookup implements rules.LookupContext backed by the active SQLite transaction.
type txLookup struct {
	tx *sql.Tx
}

func (l *txLookup) CurrentValue(subject, key string) (string, bool) {
	var v string
	if err := l.tx.QueryRow(`SELECT value FROM state WHERE subject = ? AND key = ? AND valid_to IS NULL`, subject, key).Scan(&v); err == nil {
		return v, true
	}
	if err := l.tx.QueryRow(`SELECT value FROM volatile WHERE subject = ? AND key = ?`, subject, key).Scan(&v); err == nil {
		return v, true
	}
	return "", false
}

func (l *txLookup) RecentValues(subject, key string, limit int) []string {
	rows, err := l.tx.Query(`SELECT value FROM state WHERE subject = ? AND key = ? ORDER BY valid_to IS NULL DESC, valid_from DESC, rowid DESC LIMIT ?`,
		subject, key, limit)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var vals []string
	for rows.Next() {
		var v string
		if rows.Scan(&v) == nil {
			vals = append(vals, v)
		}
	}
	return vals
}

func (l *txLookup) ListBody(sha string) ([]string, bool) {
	var body string
	if err := l.tx.QueryRow(`SELECT body FROM lists WHERE sha384 = ?`, sha).Scan(&body); err != nil {
		return nil, false
	}
	var items []string
	if err := json.Unmarshal([]byte(body), &items); err != nil {
		return nil, false
	}
	return items, true
}

func (l *txLookup) SubjectKind(subject string) string {
	var kind string
	_ = l.tx.QueryRow(`SELECT kind FROM subjects WHERE id = ?`, subject).Scan(&kind)
	return kind
}
