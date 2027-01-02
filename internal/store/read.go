package store

import (
	"database/sql"
	"encoding/json"
	"sort"
	"strconv"
	"strings"

	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/rules"
)

// FleetSummary is returned by GET /v2/summary and MCP fleet_summary (§14.1, §14.3).
type FleetSummary struct {
	TotalAssets       int            `json:"total_assets"`
	ByProfile         map[string]int `json:"by_profile"`
	ByKind            map[string]int `json:"by_kind"`
	ByLiveness        map[string]int `json:"by_liveness"`
	FiringConditions  map[string]int `json:"firing_conditions"`
	OSSupportStatus   map[string]int `json:"os_support_status"`
	OpenFindings      map[string]int `json:"open_findings"`
	OpenKEVFindings   int            `json:"open_kev_findings"`
	DistinctOpenCVEs  int            `json:"distinct_open_cves"`
}

// ConditionView represents one active firing condition.
type ConditionView struct {
	Subject   string `json:"subject"`
	Group     string `json:"group"`
	CondID    string `json:"cond_id"`
	State     string `json:"state"`
	Severity  string `json:"severity"`
	EventID   int64  `json:"event_id"`
	UpdatedAt int64  `json:"updated_at"`
}

// AssetFilter filters GET /v2/assets queries.
type AssetFilter struct {
	Group           string
	Kind            string
	Profile         string
	Liveness        string
	OSSupportStatus string
	HasKEV          bool
	Limit           int
}

// AssetView is a single subject's summary and current state.
type AssetView struct {
	ID          string            `json:"id"`
	FirstSeen   int64             `json:"first_seen"`
	LastSeen    int64             `json:"last_seen"`
	RemoteAddr  string            `json:"remote_addr"`
	Kind        string            `json:"kind"`
	Profile     string            `json:"profile"`
	Lifecycle   string            `json:"lifecycle"`
	Group       string            `json:"group"`
	SupportTier string            `json:"support_tier"`
	State       map[string]string `json:"state"`
}

// StateSpan represents one row in state (current or historical).
type StateSpan struct {
	Key       string `json:"key"`
	Value     string `json:"value"`
	ValidFrom int64  `json:"valid_from"`
	ValidTo   *int64 `json:"valid_to,omitempty"`
	Reporter  string `json:"reporter"`
	Collector string `json:"collector"`
}

// AssetDetail is returned by GET /v2/assets/{id} and HTML /asset.
type AssetDetail struct {
	Asset      AssetView       `json:"asset"`
	Current    []StateSpan     `json:"current"`
	History    []StateSpan     `json:"history,omitempty"`
	Conditions []ConditionView `json:"conditions"`
	Events     []rules.Event   `json:"events,omitempty"`
}

// EventFilter filters GET /v2/events.
type EventFilter struct {
	Since    int64
	Asset    string
	Group    string
	Type     string
	Severity string
	Limit    int
}

// VulnFilter filters GET /v2/vulns and MCP query_vulns.
type VulnFilter struct {
	Asset          string
	Group          string
	CVE            string
	OSVID          string
	PURL           string
	Severity       string
	KEVOnly        bool
	IncludeTriaged bool
	GroupBy        string // "" | "asset" | "cve"
	Limit          int
}

// FindingView is one vulnerability finding returned by GET /v2/vulns.
type FindingView struct {
	Subject        string   `json:"subject"`
	Group          string   `json:"group"`
	ID             string   `json:"id"`
	Aliases        []string `json:"aliases"`
	CVEs           []string `json:"cves"`
	PURL           string   `json:"purl"`
	Fixed          string   `json:"fixed"`
	Severity       string   `json:"severity"`
	KEV            bool     `json:"kev"`
	KEVAdded       string   `json:"kev_added,omitempty"`
	CVSS           float64  `json:"cvss"`
	CVSSVector     string   `json:"cvss_vector,omitempty"`
	DistroPriority string   `json:"distro_priority,omitempty"`
	TriageStatus   string   `json:"triage_status,omitempty"`
}

// AssetVulnSummary groups findings and deduplicated CVEs per asset.
type AssetVulnSummary struct {
	Asset    string        `json:"asset"`
	Group    string        `json:"group"`
	CVEs     []string      `json:"cves"`
	Findings []FindingView `json:"findings"`
}

// CVEVulnSummary groups affected assets per CVE.
type CVEVulnSummary struct {
	CVE      string   `json:"cve"`
	KEV      bool     `json:"kev"`
	Severity string   `json:"severity"`
	Assets   []string `json:"assets"`
}

// VulnQueryResult is returned by GET /v2/vulns.
type VulnQueryResult struct {
	CVEs     []string           `json:"cves"`
	Findings []FindingView      `json:"findings,omitempty"`
	ByAsset  []AssetVulnSummary `json:"by_asset,omitempty"`
	ByCVE    []CVEVulnSummary   `json:"by_cve,omitempty"`
	HasMore  bool               `json:"has_more"`
}

// OSEOLView represents one system asset's base OS support lifecycle (§9.6, §14.3).
type OSEOLView struct {
	Asset         string `json:"asset"`
	Group         string `json:"group"`
	OSID          string `json:"os_id"`
	OSVersion     string `json:"os_version"`
	SupportTier   string `json:"support_tier"`
	EOLDate       string `json:"eol_date"`
	SupportStatus string `json:"support_status"`
}

// DiffEntry describes one key difference in GET /v2/diff.
type DiffEntry struct {
	Key    string `json:"key"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
	Status string `json:"status"` // added | removed | changed
}

// DiffResult is returned by GET /v2/diff.
type DiffResult struct {
	Left    string      `json:"left"`
	Right   string      `json:"right"`
	Changes []DiffEntry `json:"changes"`
}

func allowedGroup(tokenGlob, subjectGroup string) bool {
	if tokenGlob == "" || tokenGlob == "*" {
		return true
	}
	return policy.MatchGlob(tokenGlob, subjectGroup)
}

func clampLimit(limit, def, max int) int {
	if limit <= 0 {
		return def
	}
	if limit > max {
		return max
	}
	return limit
}

// FleetSummary computes fleet-wide counts strictly scoped to groupGlob.
func (s *Store) FleetSummary(groupGlob string, now int64) (*FleetSummary, error) {
	assets, err := s.ListAssets(groupGlob, AssetFilter{Limit: 10000})
	if err != nil {
		return nil, err
	}
	sum := &FleetSummary{
		ByProfile:        map[string]int{},
		ByKind:           map[string]int{},
		ByLiveness:       map[string]int{},
		FiringConditions: map[string]int{},
		OSSupportStatus:  map[string]int{},
		OpenFindings:     map[string]int{"crit": 0, "warn": 0, "info": 0},
	}
	for _, a := range assets {
		sum.TotalAssets++
		if a.Profile != "" {
			sum.ByProfile[a.Profile]++
		}
		if a.Kind != "" {
			sum.ByKind[a.Kind]++
		}
		if l := a.State["srv.liveness"]; l != "" {
			sum.ByLiveness[l]++
		}
		if st := a.State["srv.os.support_status"]; st != "" {
			sum.OSSupportStatus[st]++
		}
	}

	conds, err := s.ListConditions(groupGlob, "", "", "", 10000)
	if err != nil {
		return nil, err
	}
	for _, c := range conds {
		sum.FiringConditions[c.Severity]++
	}

	vq, err := s.QueryVulns(groupGlob, VulnFilter{Limit: 10000}, now)
	if err != nil {
		return nil, err
	}
	sum.DistinctOpenCVEs = len(vq.CVEs)
	for _, f := range vq.Findings {
		sum.OpenFindings[f.Severity]++
		if f.KEV {
			sum.OpenKEVFindings++
		}
	}
	return sum, nil
}

// ListConditions returns currently firing conditions within groupGlob.
func (s *Store) ListConditions(groupGlob, asset, severity, typ string, limit int) ([]ConditionView, error) {
	limit = clampLimit(limit, 100, 10000)
	rows, err := s.db.Query(`
		SELECT c.subject, s.group_name, c.cond_id, c.state, c.severity, c.event_id, c.updated_at
		FROM conditions c
		JOIN subjects s ON s.id = c.subject
		WHERE c.state = 'firing' AND s.archived_at IS NULL
		ORDER BY c.updated_at DESC, c.subject, c.cond_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []ConditionView{}
	for rows.Next() {
		var cv ConditionView
		if err := rows.Scan(&cv.Subject, &cv.Group, &cv.CondID, &cv.State, &cv.Severity, &cv.EventID, &cv.UpdatedAt); err != nil {
			return nil, err
		}
		if !allowedGroup(groupGlob, cv.Group) {
			continue
		}
		if asset != "" && cv.Subject != asset {
			continue
		}
		if severity != "" && cv.Severity != severity {
			continue
		}
		if typ != "" && !strings.Contains(cv.CondID, "/"+typ) {
			continue
		}
		out = append(out, cv)
		if len(out) >= limit {
			break
		}
	}
	return out, rows.Err()
}

// ListAssets returns non-archived subjects and their current state within groupGlob.
// log.canary.nonce is never stored in state and is explicitly excluded.
func (s *Store) ListAssets(groupGlob string, f AssetFilter) ([]AssetView, error) {
	limit := clampLimit(f.Limit, 100, 10000)
	rows, err := s.db.Query(`SELECT id, first_seen, last_seen, remote_addr, kind, profile, lifecycle, group_name, support_tier
		FROM subjects WHERE archived_at IS NULL ORDER BY id`)
	if err != nil {
		return nil, err
	}
	var all []AssetView
	idx := make(map[string]int)
	for rows.Next() {
		var a AssetView
		if err := rows.Scan(&a.ID, &a.FirstSeen, &a.LastSeen, &a.RemoteAddr, &a.Kind, &a.Profile, &a.Lifecycle, &a.Group, &a.SupportTier); err != nil {
			rows.Close()
			return nil, err
		}
		if !allowedGroup(groupGlob, a.Group) {
			continue
		}
		if f.Group != "" && !policy.MatchGlob(f.Group, a.Group) {
			continue
		}
		if f.Kind != "" && a.Kind != f.Kind {
			continue
		}
		if f.Profile != "" && a.Profile != f.Profile {
			continue
		}
		a.State = make(map[string]string)
		idx[a.ID] = len(all)
		all = append(all, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	srows, err := s.db.Query(`SELECT subject, key, value FROM state WHERE valid_to IS NULL`)
	if err != nil {
		return nil, err
	}
	for srows.Next() {
		var sub, k, v string
		if err := srows.Scan(&sub, &k, &v); err != nil {
			srows.Close()
			return nil, err
		}
		if k == "log.canary.nonce" {
			continue
		}
		if i, ok := idx[sub]; ok {
			all[i].State[k] = v
		}
	}
	srows.Close()

	// Check KEV presence if filter requested.
	kevSubjects := make(map[string]bool)
	if f.HasKEV {
		krows, err := s.db.Query(`SELECT DISTINCT subject FROM findings WHERE kev = 1`)
		if err == nil {
			for krows.Next() {
				var sub string
				if krows.Scan(&sub) == nil {
					kevSubjects[sub] = true
				}
			}
			krows.Close()
		}
	}

	out := make([]AssetView, 0, len(all))
	for _, a := range all {
		if f.Liveness != "" && a.State["srv.liveness"] != f.Liveness {
			continue
		}
		if f.OSSupportStatus != "" && a.State["srv.os.support_status"] != f.OSSupportStatus {
			continue
		}
		if f.HasKEV && !kevSubjects[a.ID] {
			continue
		}
		out = append(out, a)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// GetAsset returns one subject's detail with SEPARATE queries for current state
// (valid_to IS NULL) and change history (valid_to IS NOT NULL) so current keys
// never disappear regardless of history size (fixing v1's LIMIT 2000 bug!).
func (s *Store) GetAsset(groupGlob, assetID string, includeHistory bool, fromTS, toTS int64) (*AssetDetail, error) {
	var a AssetView
	err := s.db.QueryRow(`SELECT id, first_seen, last_seen, remote_addr, kind, profile, lifecycle, group_name, support_tier
		FROM subjects WHERE id = ? AND archived_at IS NULL`, assetID).
		Scan(&a.ID, &a.FirstSeen, &a.LastSeen, &a.RemoteAddr, &a.Kind, &a.Profile, &a.Lifecycle, &a.Group, &a.SupportTier)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if !allowedGroup(groupGlob, a.Group) {
		return nil, ErrNotFound
	}
	a.State = make(map[string]string)

	// 1. Current state (unbounded by history size!).
	crows, err := s.db.Query(`SELECT key, value, valid_from, reporter, collector
		FROM state WHERE subject = ? AND valid_to IS NULL ORDER BY key`, assetID)
	if err != nil {
		return nil, err
	}
	current := []StateSpan{}
	for crows.Next() {
		var sp StateSpan
		if err := crows.Scan(&sp.Key, &sp.Value, &sp.ValidFrom, &sp.Reporter, &sp.Collector); err != nil {
			crows.Close()
			return nil, err
		}
		if sp.Key == "log.canary.nonce" {
			continue
		}
		a.State[sp.Key] = sp.Value
		current = append(current, sp)
	}
	crows.Close()

	// 2. Optional closed history spans (separate query).
	var history []StateSpan
	if includeHistory {
		q := `SELECT key, value, valid_from, valid_to, reporter, collector
			FROM state WHERE subject = ? AND valid_to IS NOT NULL`
		args := []any{assetID}
		if fromTS > 0 {
			q += ` AND valid_to >= ?`
			args = append(args, fromTS)
		}
		if toTS > 0 {
			q += ` AND valid_from <= ?`
			args = append(args, toTS)
		}
		q += ` ORDER BY valid_from DESC, key LIMIT 1000`
		hrows, err := s.db.Query(q, args...)
		if err != nil {
			return nil, err
		}
		for hrows.Next() {
			var sp StateSpan
			var vt sql.NullInt64
			if err := hrows.Scan(&sp.Key, &sp.Value, &sp.ValidFrom, &vt, &sp.Reporter, &sp.Collector); err != nil {
				hrows.Close()
				return nil, err
			}
			if sp.Key == "log.canary.nonce" {
				continue
			}
			if vt.Valid {
				v := vt.Int64
				sp.ValidTo = &v
			}
			history = append(history, sp)
		}
		hrows.Close()
	}

	conds, err := s.ListConditions(groupGlob, assetID, "", "", 500)
	if err != nil {
		return nil, err
	}
	evs, err := s.ListEvents(groupGlob, EventFilter{Asset: assetID, Limit: 100})
	if err != nil {
		return nil, err
	}
	return &AssetDetail{
		Asset:      a,
		Current:    current,
		History:    history,
		Conditions: conds,
		Events:     evs,
	}, nil
}

// ListEvents returns non-suppressed events strictly scoped to groupGlob.
func (s *Store) ListEvents(groupGlob string, f EventFilter) ([]rules.Event, error) {
	limit := clampLimit(f.Limit, 100, 1000)
	q := `SELECT e.id, e.ts, e.subject, e.reporter, e.type, e.severity, e.detail, e.change_json, e.condition_json, COALESCE(s.group_name, '')
		FROM events e
		LEFT JOIN subjects s ON s.id = e.subject
		WHERE e.suppressed = 0 AND e.id > ?`
	args := []any{f.Since}
	if f.Asset != "" {
		q += ` AND e.subject = ?`
		args = append(args, f.Asset)
	}
	if f.Type != "" {
		q += ` AND e.type = ?`
		args = append(args, f.Type)
	}
	if f.Severity != "" {
		q += ` AND e.severity = ?`
		args = append(args, f.Severity)
	}
	if f.Since > 0 {
		q += ` ORDER BY e.id ASC`
	} else {
		q += ` ORDER BY e.id DESC`
	}

	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []rules.Event{}
	for rows.Next() {
		var ev rules.Event
		var chJSON, condJSON, grp string
		if err := rows.Scan(&ev.ID, &ev.TS, &ev.Subject, &ev.Reporter, &ev.Type, &ev.Severity, &ev.Detail, &chJSON, &condJSON, &grp); err != nil {
			return nil, err
		}
		if !allowedGroup(groupGlob, grp) {
			continue
		}
		if f.Group != "" && !policy.MatchGlob(f.Group, grp) {
			continue
		}
		if chJSON != "" {
			var ch rules.ChangeData
			if json.Unmarshal([]byte(chJSON), &ch) == nil {
				ev.Change = &ch
			}
		}
		if condJSON != "" {
			var cd rules.Condition
			if json.Unmarshal([]byte(condJSON), &cd) == nil {
				ev.Condition = &cd
			}
		}
		out = append(out, ev)
		if len(out) >= limit {
			break
		}
	}
	return out, rows.Err()
}

// QueryVulns queries normalized findings + aliases, returning deduplicated CVE
// sets and optional asset/CVE groupings strictly within groupGlob (§11, §14.1).
func (s *Store) QueryVulns(groupGlob string, f VulnFilter, now int64) (*VulnQueryResult, error) {
	limit := clampLimit(f.Limit, 200, 10000)

	// Load alias map once.
	aliasMap := make(map[string][]string)
	arows, err := s.db.Query(`SELECT vuln_id, alias FROM vuln_aliases ORDER BY vuln_id, alias`)
	if err != nil {
		return nil, err
	}
	for arows.Next() {
		var vid, al string
		if arows.Scan(&vid, &al) == nil {
			aliasMap[vid] = append(aliasMap[vid], al)
		}
	}
	arows.Close()

	// Load active triage map: (subject, vuln_id) -> status.
	type tKey struct{ sub, id string }
	triageMap := make(map[tKey]string)
	trows, err := s.db.Query(`SELECT subject, vuln_id, status FROM vuln_triage WHERE expires_at IS NULL OR expires_at > ?`, now)
	if err != nil {
		return nil, err
	}
	for trows.Next() {
		var sub, vid, st string
		if trows.Scan(&sub, &vid, &st) == nil {
			triageMap[tKey{sub, vid}] = st
		}
	}
	trows.Close()

	rows, err := s.db.Query(`
		SELECT f.subject, s.group_name, f.vuln_id, f.purl, f.fixed, f.severity, f.kev, f.kev_added, COALESCE(f.cvss, 0), f.cvss_vector, f.distro_priority
		FROM findings f
		JOIN subjects s ON s.id = f.subject
		WHERE s.archived_at IS NULL
		ORDER BY f.kev DESC, COALESCE(f.cvss, 0) DESC, f.subject, f.vuln_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	wantCVE := strings.ToUpper(strings.TrimSpace(f.CVE))
	var findings []FindingView
	cveSet := make(map[string]struct{})
	hasMore := false

	for rows.Next() {
		var fv FindingView
		var kevI int
		if err := rows.Scan(&fv.Subject, &fv.Group, &fv.ID, &fv.PURL, &fv.Fixed, &fv.Severity, &kevI, &fv.KEVAdded, &fv.CVSS, &fv.CVSSVector, &fv.DistroPriority); err != nil {
			return nil, err
		}
		fv.KEV = kevI != 0
		if !allowedGroup(groupGlob, fv.Group) {
			continue
		}
		if f.Asset != "" && fv.Subject != f.Asset {
			continue
		}
		if f.Group != "" && !policy.MatchGlob(f.Group, fv.Group) {
			continue
		}
		if f.OSVID != "" && fv.ID != f.OSVID {
			continue
		}
		if f.PURL != "" && !strings.Contains(fv.PURL, f.PURL) {
			continue
		}
		if f.Severity != "" && fv.Severity != f.Severity {
			continue
		}
		if f.KEVOnly && !fv.KEV {
			continue
		}

		fv.Aliases = aliasMap[fv.ID]
		if fv.Aliases == nil {
			fv.Aliases = []string{}
		}
		fv.CVEs = extractCVEsFromPair(fv.ID, fv.Aliases)

		if wantCVE != "" {
			matched := false
			for _, c := range fv.CVEs {
				if c == wantCVE {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}

		// Triage resolution (KEV overrides triage, §11).
		ts := triageMap[tKey{fv.Subject, fv.ID}]
		if ts == "" {
			for _, c := range fv.CVEs {
				if s := triageMap[tKey{fv.Subject, c}]; s != "" {
					ts = s
					break
				}
			}
		}
		if ts != "" && !fv.KEV {
			fv.TriageStatus = ts
			if !f.IncludeTriaged {
				continue
			}
		}

		if len(findings) >= limit {
			hasMore = true
			break
		}
		for _, c := range fv.CVEs {
			cveSet[c] = struct{}{}
		}
		findings = append(findings, fv)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	cves := make([]string, 0, len(cveSet))
	for c := range cveSet {
		cves = append(cves, c)
	}
	sort.Strings(cves)

	res := &VulnQueryResult{
		CVEs:    cves,
		HasMore: hasMore,
	}

	switch f.GroupBy {
	case "asset":
		byA := make(map[string]*AssetVulnSummary)
		aCVEs := make(map[string]map[string]struct{})
		for _, fv := range findings {
			ag, ok := byA[fv.Subject]
			if !ok {
				ag = &AssetVulnSummary{Asset: fv.Subject, Group: fv.Group}
				byA[fv.Subject] = ag
				aCVEs[fv.Subject] = make(map[string]struct{})
			}
			ag.Findings = append(ag.Findings, fv)
			for _, c := range fv.CVEs {
				aCVEs[fv.Subject][c] = struct{}{}
			}
		}
		keys := make([]string, 0, len(byA))
		for k := range byA {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			ag := byA[k]
			for c := range aCVEs[k] {
				ag.CVEs = append(ag.CVEs, c)
			}
			sort.Strings(ag.CVEs)
			if ag.CVEs == nil {
				ag.CVEs = []string{}
			}
			res.ByAsset = append(res.ByAsset, *ag)
		}
	case "cve":
		type cveAgg struct {
			kev    bool
			sev    string
			assets map[string]struct{}
		}
		byC := make(map[string]*cveAgg)
		for _, fv := range findings {
			for _, c := range fv.CVEs {
				agg, ok := byC[c]
				if !ok {
					agg = &cveAgg{sev: fv.Severity, assets: make(map[string]struct{})}
					byC[c] = agg
				}
				if fv.KEV {
					agg.kev = true
					agg.sev = "crit"
				} else if fv.Severity == "warn" && agg.sev == "info" {
					agg.sev = "warn"
				}
				agg.assets[fv.Subject] = struct{}{}
			}
		}
		for _, c := range cves {
			agg := byC[c]
			alist := make([]string, 0, len(agg.assets))
			for a := range agg.assets {
				alist = append(alist, a)
			}
			sort.Strings(alist)
			res.ByCVE = append(res.ByCVE, CVEVulnSummary{CVE: c, KEV: agg.kev, Severity: agg.sev, Assets: alist})
		}
	default:
		res.Findings = findings
		if res.Findings == nil {
			res.Findings = []FindingView{}
		}
	}
	return res, nil
}

// ListOSEOL lists system subjects sorted by srv.os.eol_date ascending (§9.6, §14.3).
func (s *Store) ListOSEOL(groupGlob, statusFilter string, limit int) ([]OSEOLView, error) {
	assets, err := s.ListAssets(groupGlob, AssetFilter{Profile: "system", OSSupportStatus: statusFilter, Limit: clampLimit(limit, 200, 10000)})
	if err != nil {
		return nil, err
	}
	out := make([]OSEOLView, 0, len(assets))
	for _, a := range assets {
		out = append(out, OSEOLView{
			Asset:         a.ID,
			Group:         a.Group,
			OSID:          a.State["os.id"],
			OSVersion:     a.State["os.version"],
			SupportTier:   a.SupportTier,
			EOLDate:       a.State["srv.os.eol_date"],
			SupportStatus: a.State["srv.os.support_status"],
		})
	}
	sort.Slice(out, func(i, j int) bool {
		di, dj := out[i].EOLDate, out[j].EOLDate
		if di == "" || di == "unknown" {
			di = "9999-99-99"
		}
		if dj == "" || dj == "unknown" {
			dj = "9999-99-99"
		}
		if di != dj {
			return di < dj
		}
		return out[i].Asset < out[j].Asset
	})
	return out, nil
}

// GetAuthorizedList returns a list body ONLY if referenced by at least one
// subject within groupGlob (§14.2).
func (s *Store) GetAuthorizedList(groupGlob, sha string) ([]string, error) {
	rows, err := s.db.Query(`
		SELECT DISTINCT s.group_name
		FROM state st
		JOIN subjects s ON s.id = st.subject
		WHERE st.value = ? AND st.key LIKE '%.sha384' AND s.archived_at IS NULL`, sha)
	if err != nil {
		return nil, err
	}
	authorized := false
	for rows.Next() {
		var grp string
		if rows.Scan(&grp) == nil && allowedGroup(groupGlob, grp) {
			authorized = true
			break
		}
	}
	rows.Close()
	if !authorized {
		return nil, ErrNotFound
	}
	var body string
	if err := s.db.QueryRow(`SELECT body FROM lists WHERE sha384 = ?`, sha).Scan(&body); err != nil {
		return nil, ErrNotFound
	}
	var items []string
	if err := json.Unmarshal([]byte(body), &items); err != nil {
		return nil, err
	}
	return items, nil
}

// DiffState compares one asset's state at two timestamps (fromTS vs toTS) or
// compares current state of two subjects (assetA vs assetB) within groupGlob (§14.1).
func (s *Store) DiffState(groupGlob, assetID string, fromTS, toTS int64, assetA, assetB string) (*DiffResult, error) {
	var leftMap, rightMap map[string]string
	var leftLabel, rightLabel string
	var err error

	if assetA != "" && assetB != "" {
		a1, err := s.GetAsset(groupGlob, assetA, false, 0, 0)
		if err != nil {
			return nil, err
		}
		a2, err := s.GetAsset(groupGlob, assetB, false, 0, 0)
		if err != nil {
			return nil, err
		}
		leftMap, rightMap = a1.Asset.State, a2.Asset.State
		leftLabel, rightLabel = assetA, assetB
	} else {
		// Verify subject is in groupGlob.
		if _, err = s.GetAsset(groupGlob, assetID, false, 0, 0); err != nil {
			return nil, err
		}
		leftMap, err = s.stateAt(assetID, fromTS)
		if err != nil {
			return nil, err
		}
		rightMap, err = s.stateAt(assetID, toTS)
		if err != nil {
			return nil, err
		}
		leftLabel = assetID + "@" + strconv.FormatInt(fromTS, 10)
		rightLabel = assetID + "@" + strconv.FormatInt(toTS, 10)
	}

	keys := make(map[string]struct{}, len(leftMap)+len(rightMap))
	for k := range leftMap {
		keys[k] = struct{}{}
	}
	for k := range rightMap {
		keys[k] = struct{}{}
	}
	sortedKeys := make([]string, 0, len(keys))
	for k := range keys {
		sortedKeys = append(sortedKeys, k)
	}
	sort.Strings(sortedKeys)

	changes := []DiffEntry{}
	for _, k := range sortedKeys {
		lv, lok := leftMap[k]
		rv, rok := rightMap[k]
		switch {
		case !lok && rok:
			changes = append(changes, DiffEntry{Key: k, After: rv, Status: "added"})
		case lok && !rok:
			changes = append(changes, DiffEntry{Key: k, Before: lv, Status: "removed"})
		case lv != rv:
			changes = append(changes, DiffEntry{Key: k, Before: lv, After: rv, Status: "changed"})
		}
	}
	return &DiffResult{Left: leftLabel, Right: rightLabel, Changes: changes}, nil
}

func (s *Store) stateAt(assetID string, ts int64) (map[string]string, error) {
	rows, err := s.db.Query(`SELECT key, value FROM state
		WHERE subject = ? AND valid_from <= ? AND (valid_to IS NULL OR valid_to > ?)`, assetID, ts, ts)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := make(map[string]string)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		if k != "log.canary.nonce" {
			m[k] = v
		}
	}
	return m, rows.Err()
}

func extractCVEsFromPair(id string, aliases []string) []string {
	seen := make(map[string]struct{})
	add := func(s string) {
		if u := strings.ToUpper(strings.TrimSpace(s)); strings.HasPrefix(u, "CVE-") {
			seen[u] = struct{}{}
		}
	}
	add(id)
	for _, a := range aliases {
		add(a)
	}
	out := make([]string, 0, len(seen))
	for c := range seen {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// GetOutputCursor returns the last durably delivered event ID for an output sink (§12.4).
func (s *Store) GetOutputCursor(outputName string) (int64, error) {
	var id int64
	err := s.db.QueryRow(`SELECT last_event_id FROM output_cursors WHERE output_name = ?`, outputName).Scan(&id)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return id, err
}

// SetOutputCursor advances the persistent event cursor for an output sink (§12.4).
func (s *Store) SetOutputCursor(outputName string, lastEventID, now int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`
		INSERT INTO output_cursors(output_name, last_event_id, updated_at)
		VALUES(?, ?, ?)
		ON CONFLICT(output_name) DO UPDATE SET
			last_event_id = MAX(output_cursors.last_event_id, excluded.last_event_id),
			updated_at = excluded.updated_at`,
		outputName, lastEventID, now)
	return err
}
