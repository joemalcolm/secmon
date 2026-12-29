package vuln

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/jcs"
	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/rules"
	"github.com/joemalcolm/secmon/internal/store"
)

// Finding is the §11 vulnerability finding record stored both in normalized
// tables and as compact JSON elements in srv.vuln.findings.
type Finding struct {
	ID             string   `json:"id"`
	Aliases        []string `json:"aliases"`
	PURL           string   `json:"purl"`
	Fixed          string   `json:"fixed"`
	Severity       string   `json:"severity"`
	KEV            bool     `json:"kev"`
	KEVAdded       string   `json:"kev_added"`
	CVSS           float64  `json:"cvss"`
	CVSSVector     string   `json:"cvss_vector"`
	DistroPriority string   `json:"distro_priority"`
	EPSS           float64  `json:"epss"`
}

// MatchPURLs matches a list of purls against AdvisoryDB, deduplicating purls
// first and respecting ctx cancellation for bounded per-subject timeouts (§11).
func (db *AdvisoryDB) MatchPURLs(ctx context.Context, purls []string, cvssWarn float64) ([]Finding, error) {
	// Deduplicate purls before matching (§11).
	seenPURL := make(map[string]struct{}, len(purls))
	unique := make([]string, 0, len(purls))
	for _, p := range purls {
		if p == "" {
			continue
		}
		if _, dup := seenPURL[p]; dup {
			continue
		}
		seenPURL[p] = struct{}{}
		unique = append(unique, p)
	}
	sort.Strings(unique)

	type findingKey struct{ id, purl string }
	foundMap := make(map[findingKey]Finding)

	for i, raw := range unique {
		if i%64 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		parsed, err := ParsePURL(raw)
		if err != nil || parsed.Version == "" {
			continue
		}
		ecosystems, pkgName, cmp := resolveEcosystemAndPkg(parsed)
		if len(ecosystems) == 0 || pkgName == "" || cmp == nil {
			continue
		}

		for _, eco := range ecosystems {
			advs := db.lookup(eco, pkgName)
			for _, adv := range advs {
				matched, fixed := adv.MatchesVersion(parsed.Version, cmp)
				if !matched {
					continue
				}
				isKEV, kevAdded := db.lookupKEV(adv.ID, adv.Aliases)
				nvdScore, nvdVec := db.lookupNVD(adv.ID, adv.Aliases)
				score, vec := ScoreCVSS(adv.Severities, nvdScore, nvdVec)
				sev := ClassifySeverity(isKEV, score, cvssWarn)

				aliases := append([]string(nil), adv.Aliases...)
				sort.Strings(aliases)
				if aliases == nil {
					aliases = []string{}
				}
				fk := findingKey{id: adv.ID, purl: raw}
				foundMap[fk] = Finding{
					ID:             adv.ID,
					Aliases:        aliases,
					PURL:           raw,
					Fixed:          fixed,
					Severity:       sev,
					KEV:            isKEV,
					KEVAdded:       kevAdded,
					CVSS:           score,
					CVSSVector:     vec,
					DistroPriority: adv.DistroPriority,
					EPSS:           adv.EPSS,
				}
			}
		}
	}

	out := make([]Finding, 0, len(foundMap))
	for _, f := range foundMap {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return out[i].PURL < out[j].PURL
	})
	return out, nil
}

func resolveEcosystemAndPkg(p ParsedPURL) (ecosystems []string, pkg string, cmp func(a, b string) int) {
	switch p.Type {
	case "deb":
		// §8.2 / §11: Debian/Ubuntu advisories are keyed by source package (upstream).
		pkg = p.Qualifiers["upstream"]
		if pkg == "" {
			pkg = p.Name
		}
		distro := strings.ToLower(p.Qualifiers["distro"])
		if distro == "" {
			distro = strings.ToLower(p.Namespace)
		}
		switch {
		case strings.HasPrefix(distro, "debian-"):
			ver := strings.TrimPrefix(distro, "debian-")
			major, _, _ := strings.Cut(ver, ".")
			ecosystems = []string{"Debian:" + major, "Debian"}
		case strings.HasPrefix(distro, "ubuntu-"):
			ver := strings.TrimPrefix(distro, "ubuntu-")
			ecosystems = []string{"Ubuntu:" + ver + ":LTS", "Ubuntu:" + ver, "Ubuntu"}
		default:
			ecosystems = []string{p.Namespace}
		}
		return ecosystems, pkg, CompareDpkg

	case "npm":
		pkg = p.Name
		if p.Namespace != "" {
			pkg = p.Namespace + "/" + p.Name
		}
		return []string{"npm"}, pkg, CompareSemver

	case "golang":
		pkg = p.Name
		if p.Namespace != "" {
			pkg = p.Namespace + "/" + p.Name
		}
		return []string{"Go"}, pkg, CompareSemver

	case "freebsd":
		return []string{"FreeBSD"}, p.Name, CompareFreeBSDPkg

	case "pkgsrc":
		return []string{"pkgsrc"}, p.Name, ComparePkgsrc

	case "generic":
		switch strings.ToLower(p.Namespace) {
		case "freebsd":
			return []string{"FreeBSD"}, p.Name, CompareFreeBSDPkg
		case "smartos", "netbsd", "pkgsrc":
			return []string{"pkgsrc"}, p.Name, ComparePkgsrc
		}
		return nil, "", nil

	case "apk":
		distro := strings.ToLower(p.Qualifiers["distro"])
		pkg = p.Qualifiers["upstream"]
		if pkg == "" {
			pkg = p.Name
		}
		if ver, ok := strings.CutPrefix(distro, "alpine-"); ok {
			parts := strings.Split(ver, ".")
			if len(parts) >= 2 {
				ver = parts[0] + "." + parts[1]
			}
			ecosystems = []string{"Alpine:v" + ver, "Alpine"}
		} else {
			ecosystems = []string{"Alpine"}
		}
		return ecosystems, pkg, CompareAPK

	case "rpm":
		pkg = p.Name
		distro := strings.ToLower(p.Qualifiers["distro"])
		return []string{distro, p.Namespace}, pkg, CompareRPM
	}
	return nil, "", nil
}

func isOSPURL(raw string) bool {
	return strings.HasPrefix(raw, "pkg:deb/") ||
		strings.HasPrefix(raw, "pkg:rpm/") ||
		strings.HasPrefix(raw, "pkg:apk/") ||
		strings.HasPrefix(raw, "pkg:freebsd/") ||
		strings.HasPrefix(raw, "pkg:pkgsrc/") ||
		strings.HasPrefix(raw, "pkg:generic/freebsd/") ||
		strings.HasPrefix(raw, "pkg:generic/smartos/")
}

// Engine evaluates subjects against AdvisoryDB and persists normalized findings,
// aliases, derived srv.vuln.* state, and vulnerability events (§11).
type Engine struct {
	Store  *store.Store
	DB     *AdvisoryDB
	Policy *policy.Manager
	Clock  clock.Clock
}

// EvaluateSubject computes findings for subject, applies OpenVEX triage,
// diffs against previous findings, and commits normalized tables + events.
func (e *Engine) EvaluateSubject(ctx context.Context, subject, cause string) error {
	if cause == "" {
		cause = "package_change"
	}
	clk := e.Clock
	if clk == nil {
		clk = clock.Real{}
	}
	now := clk.Now()
	nowUnix := now.Unix()
	pol := policy.DefaultPolicy()
	if e.Policy != nil && e.Policy.Current() != nil {
		pol = e.Policy.Current()
	}

	// 1. Read subject attrs and current inventories outside any write transaction.
	attrs, pkgPURLs, hasPkgInv, depPURLs, hasDepInv, auditItems, err := e.loadSubjectInputs(subject)
	if err != nil {
		return err
	}
	th := pol.ThresholdsFor(attrs, "")

	// 2. Run CPU-bound matching outside any SQLite write lock (§6.5, §11).
	var allPURLs []string
	if hasPkgInv {
		allPURLs = append(allPURLs, pkgPURLs...)
	}
	if hasDepInv {
		allPURLs = append(allPURLs, depPURLs...)
	}
	matched, err := e.DB.MatchPURLs(ctx, allPURLs, th.CVSSWarn)
	if err != nil {
		return err
	}

	// 3. Persist diff atomically under a brief DB transaction.
	return e.commitSubjectFindings(subject, attrs, pol, cause, hasPkgInv, hasDepInv, matched, auditItems, nowUnix)
}

// EvaluateFleet re-evaluates all active non-archived subjects (e.g. on OSV/KEV update).
func (e *Engine) EvaluateFleet(ctx context.Context, cause string) error {
	rows, err := e.Store.DB().Query(`SELECT id FROM subjects WHERE archived_at IS NULL ORDER BY id`)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := e.EvaluateSubject(ctx, id, cause); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) loadSubjectInputs(subject string) (
	attrs policy.SubjectAttrs,
	pkgPURLs []string, hasPkg bool,
	depPURLs []string, hasDep bool,
	auditItems []string,
	err error,
) {
	db := e.Store.DB()
	attrs.AssetID = subject
	if err = db.QueryRow(`SELECT kind, profile, lifecycle, group_name, support_tier FROM subjects WHERE id = ?`, subject).
		Scan(&attrs.Kind, &attrs.Profile, &attrs.Lifecycle, &attrs.Group, &attrs.SupportTier); err != nil {
		return
	}

	loadListByKey := func(key string) ([]string, bool, error) {
		var sha string
		qErr := db.QueryRow(`SELECT value FROM state WHERE subject = ? AND key = ? AND valid_to IS NULL`, subject, key).Scan(&sha)
		if qErr == sql.ErrNoRows {
			return nil, false, nil
		}
		if qErr != nil {
			return nil, false, qErr
		}
		var body string
		if err := db.QueryRow(`SELECT body FROM lists WHERE sha256 = ?`, sha).Scan(&body); err != nil {
			return nil, false, nil
		}
		var items []string
		if err := json.Unmarshal([]byte(body), &items); err != nil {
			return nil, false, err
		}
		return items, true, nil
	}

	pkgPURLs, hasPkg, err = loadListByKey("pkg.inventory.sha256")
	if err != nil {
		return
	}
	depPURLs, hasDep, err = loadListByKey("app.deps.sha256")
	if err != nil {
		return
	}
	auditItems, _, err = loadListByKey("pkg.audit.sha256")
	return
}

func (e *Engine) commitSubjectFindings(
	subject string,
	attrs policy.SubjectAttrs,
	pol *policy.Policy,
	cause string,
	hasPkgInv, hasDepInv bool,
	matched []Finding,
	auditItems []string,
	nowUnix int64,
) error {
	db := e.Store.DB()
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Load previous findings for subject.
	type fKey struct{ id, purl string }
	prevMap := make(map[fKey]Finding)
	rows, err := tx.Query(`SELECT vuln_id, purl, fixed, severity, kev, kev_added, COALESCE(cvss, 0), cvss_vector, distro_priority, COALESCE(epss, 0)
		FROM findings WHERE subject = ?`, subject)
	if err != nil {
		return err
	}
	for rows.Next() {
		var f Finding
		var kevI int
		if err := rows.Scan(&f.ID, &f.PURL, &f.Fixed, &f.Severity, &kevI, &f.KEVAdded, &f.CVSS, &f.CVSSVector, &f.DistroPriority, &f.EPSS); err != nil {
			rows.Close()
			return err
		}
		f.KEV = kevI != 0
		prevMap[fKey{f.ID, f.PURL}] = f
	}
	rows.Close()

	// Build desired findings map; preserve existing OS findings if pkg.inventory disappeared (§6.5, §11)!
	nextMap := make(map[fKey]Finding, len(matched))
	for _, f := range matched {
		nextMap[fKey{f.ID, f.PURL}] = f
	}
	if !hasPkgInv {
		for k, oldF := range prevMap {
			if isOSPURL(oldF.PURL) {
				if _, exists := nextMap[k]; !exists {
					// Keep previous aliases from vuln_aliases.
					oldF.Aliases = loadAliasesTx(tx, oldF.ID)
					nextMap[k] = oldF
				}
			}
		}
	}
	if !hasDepInv {
		for k, oldF := range prevMap {
			if !isOSPURL(oldF.PURL) {
				if _, exists := nextMap[k]; !exists {
					oldF.Aliases = loadAliasesTx(tx, oldF.ID)
					nextMap[k] = oldF
				}
			}
		}
	}

	// Load active OpenVEX triage annotations (§11).
	triaged := make(map[string]bool)
	trows, err := tx.Query(`SELECT vuln_id, status, expires_at FROM vuln_triage WHERE subject = ?`, subject)
	if err != nil {
		return err
	}
	for trows.Next() {
		var vid, status string
		var exp sql.NullInt64
		if err := trows.Scan(&vid, &status, &exp); err != nil {
			trows.Close()
			return err
		}
		// Expired triage automatically re-opens (§11).
		if exp.Valid && exp.Int64 <= nowUnix {
			continue
		}
		if status == "not_affected" || status == "accepted" || status == "mitigated" {
			triaged[vid] = true
		}
	}
	trows.Close()

	// Upsert findings and vuln_aliases, and delete resolved findings.
	for k := range prevMap {
		if _, stillOpen := nextMap[k]; !stillOpen {
			if _, err := tx.Exec(`DELETE FROM findings WHERE subject = ? AND vuln_id = ? AND purl = ?`, subject, k.id, k.purl); err != nil {
				return err
			}
		}
	}
	for _, f := range nextMap {
		kevI := 0
		if f.KEV {
			kevI = 1
		}
		if _, err := tx.Exec(`INSERT INTO findings(subject, vuln_id, purl, fixed, severity, kev, kev_added, cvss, cvss_vector, distro_priority, epss, first_seen, updated_at)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(subject, vuln_id, purl) DO UPDATE SET
				fixed = excluded.fixed,
				severity = excluded.severity,
				kev = excluded.kev,
				kev_added = excluded.kev_added,
				cvss = excluded.cvss,
				cvss_vector = excluded.cvss_vector,
				distro_priority = excluded.distro_priority,
				epss = excluded.epss,
				updated_at = excluded.updated_at`,
			subject, f.ID, f.PURL, f.Fixed, f.Severity, kevI, f.KEVAdded, f.CVSS, f.CVSSVector, f.DistroPriority, f.EPSS, nowUnix, nowUnix); err != nil {
			return err
		}
		for _, alias := range f.Aliases {
			if _, err := tx.Exec(`INSERT OR IGNORE INTO vuln_aliases(vuln_id, alias) VALUES(?, ?)`, f.ID, alias); err != nil {
				return err
			}
		}
	}

	// Compute open (non-triaged, or KEV-escalated) counts, deduplicated CVE set, and events.
	counts := map[string]int{"crit": 0, "warn": 0, "info": 0}
	openCVEs := make(map[string]struct{})
	matchedIDs := make(map[string]struct{})
	sortedNext := make([]Finding, 0, len(nextMap))
	for _, f := range nextMap {
		sortedNext = append(sortedNext, f)
	}
	sort.Slice(sortedNext, func(i, j int) bool {
		if sortedNext[i].ID != sortedNext[j].ID {
			return sortedNext[i].ID < sortedNext[j].ID
		}
		return sortedNext[i].PURL < sortedNext[j].PURL
	})

	var events []rules.Event
	var findingJSONItems []string

	for _, f := range sortedNext {
		// KEV escalation overrides triage (§11)!
		isSuppressedByTriage := triaged[f.ID] && !f.KEV
		for _, cve := range ExtractCVEs(f.ID, f.Aliases) {
			if triaged[cve] && !f.KEV {
				isSuppressedByTriage = true
			}
		}
		if b, err := json.Marshal(f); err == nil {
			findingJSONItems = append(findingJSONItems, string(b))
		}
		if !isSuppressedByTriage {
			counts[f.Severity]++
			for _, cve := range ExtractCVEs(f.ID, f.Aliases) {
				openCVEs[cve] = struct{}{}
				matchedIDs[cve] = struct{}{}
			}
			matchedIDs[strings.ToUpper(f.ID)] = struct{}{}
		}

		k := fKey{f.ID, f.PURL}
		oldF, existed := prevMap[k]
		if !existed {
			if !isSuppressedByTriage {
				events = append(events, rules.Event{
					TS:        nowUnix,
					Subject:   subject,
					Reporter:  "server",
					Type:      "vuln_new",
					Severity:  f.Severity,
					Detail:    rules.SanitizeDetail(fmt.Sprintf("%s in %s (cvss=%.1f kev=%v fixed=%s)", f.ID, f.PURL, f.CVSS, f.KEV, f.Fixed)),
					Change:    &rules.ChangeData{Key: "srv.vuln.findings", New: f.ID},
					Condition: &rules.Condition{ID: subject + "/vuln." + f.ID, State: "firing"},
				})
			}
		} else if !oldF.KEV && f.KEV {
			// Existing finding added to CISA KEV -> vuln_exploited (crit) (§11)!
			events = append(events, rules.Event{
				TS:       nowUnix,
				Subject:  subject,
				Reporter: "server",
				Type:     "vuln_exploited",
				Severity: "crit",
				Detail:   rules.SanitizeDetail(fmt.Sprintf("%s in %s added to CISA KEV (%s)", f.ID, f.PURL, f.KEVAdded)),
				Change:   &rules.ChangeData{Key: "srv.vuln.findings", Old: oldF.Severity, New: "crit"},
			})
		}
	}

	// Fixed findings.
	for k, oldF := range prevMap {
		if _, stillOpen := nextMap[k]; !stillOpen {
			events = append(events, rules.Event{
				TS:        nowUnix,
				Subject:   subject,
				Reporter:  "server",
				Type:      "vuln_fixed",
				Severity:  "info",
				Detail:    rules.SanitizeDetail(fmt.Sprintf("%s in %s fixed (cause: %s)", oldF.ID, oldF.PURL, cause)),
				Change:    &rules.ChangeData{Key: "srv.vuln.findings", Old: oldF.ID},
				Condition: &rules.Condition{ID: subject + "/vuln." + oldF.ID, State: "resolved"},
			})
		}
	}

	// Native pkg.audit cross-check (§11).
	if len(auditItems) > 0 {
		auditCVEs := make(map[string]struct{})
		for _, item := range auditItems {
			for _, c := range cveExtractRE.FindAllString(item, -1) {
				auditCVEs[strings.ToUpper(c)] = struct{}{}
			}
		}
		if len(auditCVEs) > 0 && !stringSetsEqual(auditCVEs, openCVEs) {
			events = append(events, rules.Event{
				TS:       nowUnix,
				Subject:  subject,
				Reporter: "server",
				Type:     "vuln_mismatch",
				Severity: "info",
				Detail:   rules.SanitizeDetail(fmt.Sprintf("pkg.audit reported %d CVEs vs server matched %d CVEs", len(auditCVEs), len(openCVEs))),
			})
		}
	}

	// Persist derived srv.vuln.* state keys and JCS list.
	findingsHash, err := jcs.HashStringSlice(findingJSONItems)
	if err != nil {
		return err
	}
	findingsBody, err := jcs.MarshalStringSlice(findingJSONItems)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT OR IGNORE INTO lists(sha256, body, byte_size, first_seen) VALUES(?, ?, ?, ?)`,
		findingsHash, string(findingsBody), len(findingsBody), nowUnix); err != nil {
		return err
	}

	derived := map[string]string{
		"srv.vuln.count.crit":      strconv.Itoa(counts["crit"]),
		"srv.vuln.count.warn":      strconv.Itoa(counts["warn"]),
		"srv.vuln.count.info":      strconv.Itoa(counts["info"]),
		"srv.vuln.cve_count":       strconv.Itoa(len(openCVEs)),
		"srv.vuln.findings.sha256": findingsHash,
		"srv.vuln.findings.count":  strconv.Itoa(len(findingJSONItems)),
	}
	for k, v := range derived {
		if err := upsertDerivedStateTx(tx, subject, k, v, nowUnix); err != nil {
			return err
		}
	}

	// Apply policy severity overrides and persist events + conditions.
	for i := range events {
		ev := events[i]
		rules.ApplyPolicy(pol, attrs, &ev)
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
			if _, err := tx.Exec(`INSERT INTO conditions(subject, cond_id, state, severity, event_id, updated_at)
				VALUES(?, ?, ?, ?, ?, ?)
				ON CONFLICT(subject, cond_id) DO UPDATE SET state = excluded.state, severity = excluded.severity, event_id = excluded.event_id, updated_at = excluded.updated_at`,
				ev.Subject, ev.Condition.ID, ev.Condition.State, ev.Severity, evID, ev.TS); err != nil {
				return err
			}
		}
	}

	return tx.Commit()
}

func loadAliasesTx(tx *sql.Tx, vulnID string) []string {
	rows, err := tx.Query(`SELECT alias FROM vuln_aliases WHERE vuln_id = ? ORDER BY alias`, vulnID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var a string
		if rows.Scan(&a) == nil {
			out = append(out, a)
		}
	}
	return out
}

func upsertDerivedStateTx(tx *sql.Tx, subject, key, value string, now int64) error {
	var old string
	err := tx.QueryRow(`SELECT value FROM state WHERE subject = ? AND key = ? AND valid_to IS NULL`, subject, key).Scan(&old)
	if err == nil && old == value {
		return nil
	}
	if err == nil {
		if _, err := tx.Exec(`UPDATE state SET valid_to = ? WHERE subject = ? AND key = ? AND valid_to IS NULL`, now, subject, key); err != nil {
			return err
		}
	}
	_, err = tx.Exec(`INSERT INTO state(subject, key, value, valid_from, reporter, collector) VALUES(?, ?, ?, ?, 'server', 'server')`,
		subject, key, value, now)
	return err
}

func stringSetsEqual(a, b map[string]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}
