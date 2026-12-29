package vuln

import (
	"bufio"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// AffectedRange defines a vulnerable version interval for one advisory.
type AffectedRange struct {
	Introduced       string // inclusive lower bound ("0" or "" means unbounded)
	IntroducedExcl   string // exclusive lower bound (VuXML <gt>, pkgsrc >)
	Fixed            string // exclusive upper bound (OSV fixed, VuXML <lt>, pkgsrc <)
	LastAffected     string // inclusive upper bound (OSV last_affected, VuXML <le>, pkgsrc <=)
}

// Advisory is the unified internal vulnerability representation loaded from
// OSV, FreeBSD VuXML, or SmartOS pkgsrc pkg-vulnerabilities (§11, D33).
type Advisory struct {
	ID             string
	Aliases        []string
	Ecosystem      string // e.g. "Debian:12", "Ubuntu:24.04:LTS", "npm", "Go", "FreeBSD", "pkgsrc"
	Package        string
	Ranges         []AffectedRange
	Severities     []SeverityVector
	DistroPriority string
	EPSS           float64
}

// MatchesVersion reports whether ver falls inside any affected range of adv
// using comparator cmp. Returns (matched, fixedVersion).
func (adv Advisory) MatchesVersion(ver string, cmp func(a, b string) int) (bool, string) {
	if ver == "" {
		return false, ""
	}
	for _, r := range adv.Ranges {
		if r.Introduced != "" && r.Introduced != "0" {
			if cmp(ver, r.Introduced) < 0 {
				continue
			}
		}
		if r.IntroducedExcl != "" {
			if cmp(ver, r.IntroducedExcl) <= 0 {
				continue
			}
		}
		if r.Fixed != "" {
			if cmp(ver, r.Fixed) >= 0 {
				continue
			}
			return true, r.Fixed
		}
		if r.LastAffected != "" {
			if cmp(ver, r.LastAffected) > 0 {
				continue
			}
			return true, ""
		}
		// Introduced with no upper bound -> all versions >= introduced are affected.
		if r.Introduced != "" || r.IntroducedExcl != "" {
			return true, ""
		}
	}
	return false, ""
}

// ParseOSVJSON parses an OSV 1.x advisory JSON document into per-(ecosystem, package) Advisories.
func ParseOSVJSON(raw []byte) ([]Advisory, error) {
	var doc struct {
		ID       string           `json:"id"`
		Aliases  []string         `json:"aliases"`
		Severity []SeverityVector `json:"severity"`
		Affected []struct {
			Package struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
			} `json:"package"`
			Ranges []struct {
				Type   string `json:"type"`
				Events []struct {
					Introduced   string `json:"introduced"`
					Fixed        string `json:"fixed"`
					LastAffected string `json:"last_affected"`
				} `json:"events"`
			} `json:"ranges"`
			EcosystemSpecific struct {
				Urgency  string `json:"urgency"`
				Priority string `json:"priority"`
			} `json:"ecosystem_specific"`
		} `json:"affected"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse OSV JSON: %w", err)
	}
	if doc.ID == "" {
		return nil, fmt.Errorf("OSV advisory missing id")
	}

	var out []Advisory
	for _, aff := range doc.Affected {
		if aff.Package.Ecosystem == "" || aff.Package.Name == "" {
			continue
		}
		var ranges []AffectedRange
		for _, rg := range aff.Ranges {
			var cur *AffectedRange
			for _, ev := range rg.Events {
				if ev.Introduced != "" {
					if cur != nil {
						ranges = append(ranges, *cur)
					}
					cur = &AffectedRange{Introduced: ev.Introduced}
				}
				if ev.Fixed != "" {
					if cur == nil {
						cur = &AffectedRange{Introduced: "0"}
					}
					cur.Fixed = ev.Fixed
					ranges = append(ranges, *cur)
					cur = nil
				}
				if ev.LastAffected != "" {
					if cur == nil {
						cur = &AffectedRange{Introduced: "0"}
					}
					cur.LastAffected = ev.LastAffected
					ranges = append(ranges, *cur)
					cur = nil
				}
			}
			if cur != nil {
				ranges = append(ranges, *cur)
			}
		}
		if len(ranges) == 0 {
			continue
		}
		prio := aff.EcosystemSpecific.Urgency
		if prio == "" {
			prio = aff.EcosystemSpecific.Priority
		}
		out = append(out, Advisory{
			ID:             doc.ID,
			Aliases:        append([]string(nil), doc.Aliases...),
			Ecosystem:      aff.Package.Ecosystem,
			Package:        aff.Package.Name,
			Ranges:         ranges,
			Severities:     append([]SeverityVector(nil), doc.Severity...),
			DistroPriority: prio,
		})
	}
	return out, nil
}

// ParseVuXML parses a FreeBSD VuXML XML document into FreeBSD Advisories (§11, D33).
func ParseVuXML(r io.Reader) ([]Advisory, error) {
	var doc struct {
		Vulns []struct {
			VID     string `xml:"vid,attr"`
			Affects struct {
				Packages []struct {
					Names  []string `xml:"name"`
					Ranges []struct {
						LT string `xml:"lt"`
						LE string `xml:"le"`
						GT string `xml:"gt"`
						GE string `xml:"ge"`
						EQ string `xml:"eq"`
					} `xml:"range"`
				} `xml:"package"`
			} `xml:"affects"`
			References struct {
				CVEs []string `xml:"cvename"`
			} `xml:"references"`
		} `xml:"vuln"`
	}
	if err := xml.NewDecoder(r).Decode(&doc); err != nil {
		return nil, fmt.Errorf("parse VuXML: %w", err)
	}
	var out []Advisory
	for _, v := range doc.Vulns {
		if v.VID == "" {
			continue
		}
		id := "VUXML-" + v.VID
		var aliases []string
		for _, cve := range v.References.CVEs {
			if c := strings.TrimSpace(cve); c != "" {
				aliases = append(aliases, c)
			}
		}
		for _, pkg := range v.Affects.Packages {
			var ranges []AffectedRange
			for _, rg := range pkg.Ranges {
				ar := AffectedRange{
					Introduced:     strings.TrimSpace(rg.GE),
					IntroducedExcl: strings.TrimSpace(rg.GT),
					Fixed:          strings.TrimSpace(rg.LT),
					LastAffected:   strings.TrimSpace(rg.LE),
				}
				if eq := strings.TrimSpace(rg.EQ); eq != "" {
					ar.Introduced = eq
					ar.LastAffected = eq
				}
				if ar.Introduced == "" && ar.IntroducedExcl == "" {
					ar.Introduced = "0"
				}
				ranges = append(ranges, ar)
			}
			for _, name := range pkg.Names {
				name = strings.TrimSpace(name)
				if name == "" || len(ranges) == 0 {
					continue
				}
				out = append(out, Advisory{
					ID:        id,
					Aliases:   append([]string(nil), aliases...),
					Ecosystem: "FreeBSD",
					Package:   name,
					Ranges:    ranges,
				})
			}
		}
	}
	return out, nil
}

var cveExtractRE = regexp.MustCompile(`CVE-[0-9]{4}-[0-9]{4,}`)
var pkgsrcPatternRE = regexp.MustCompile(`^([A-Za-z0-9_+.-]+?)(>=|<=|>|<)(.+)$`)

// ParsePkgsrcVulns parses SmartOS/NetBSD pkg-vulnerabilities lines (§11, D33):
//
//	openssl<3.3.2nb1   remote-code-execution   https://nvd.nist.gov/vuln/detail/CVE-2024-5535
//	openssl>=3.0<3.0.15  denial-of-service     https://nvd.nist.gov/vuln/detail/CVE-2024-9999
func ParsePkgsrcVulns(r io.Reader) ([]Advisory, error) {
	sc := bufio.NewScanner(r)
	var out []Advisory
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-----") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		pat, vulnType, urlStr := fields[0], fields[1], fields[2]
		pkgName, rg, ok := parsePkgsrcPattern(pat)
		if !ok {
			continue
		}
		cves := cveExtractRE.FindAllString(urlStr, -1)
		id := fmt.Sprintf("PKGSRC-%s-%d", pkgName, lineNo)
		var aliases []string
		if len(cves) > 0 {
			id = cves[0]
			if len(cves) > 1 {
				aliases = cves[1:]
			}
		}
		out = append(out, Advisory{
			ID:             id,
			Aliases:        aliases,
			Ecosystem:      "pkgsrc",
			Package:        pkgName,
			Ranges:         []AffectedRange{rg},
			DistroPriority: vulnType,
		})
	}
	return out, sc.Err()
}

func parsePkgsrcPattern(pat string) (string, AffectedRange, bool) {
	m := pkgsrcPatternRE.FindStringSubmatch(pat)
	if m == nil {
		return "", AffectedRange{}, false
	}
	pkgName, op1, rest := m[1], m[2], m[3]
	var ar AffectedRange
	// Check for compound range like ">=3.0<3.0.15" or ">=3.0<=3.0.14".
	if idx := strings.IndexAny(rest, "<>"); idx > 0 {
		v1 := rest[:idx]
		rem := rest[idx:]
		op2 := rem[:1]
		v2 := rem[1:]
		if strings.HasPrefix(rem, "<=") || strings.HasPrefix(rem, ">=") {
			op2 = rem[:2]
			v2 = rem[2:]
		}
		applyPkgsrcOp(&ar, op1, v1)
		applyPkgsrcOp(&ar, op2, v2)
	} else {
		applyPkgsrcOp(&ar, op1, rest)
	}
	if ar.Introduced == "" && ar.IntroducedExcl == "" {
		ar.Introduced = "0"
	}
	return pkgName, ar, true
}

func applyPkgsrcOp(ar *AffectedRange, op, ver string) {
	switch op {
	case ">=":
		ar.Introduced = ver
	case ">":
		ar.IntroducedExcl = ver
	case "<":
		ar.Fixed = ver
	case "<=":
		ar.LastAffected = ver
	}
}

// ParseCISAKEV parses the official CISA Known Exploited Vulnerabilities JSON
// catalog into a map of CVE ID -> dateAdded (YYYY-MM-DD) (§11).
func ParseCISAKEV(raw []byte) (map[string]string, error) {
	var doc struct {
		Vulnerabilities []struct {
			CVEID     string `json:"cveID"`
			DateAdded string `json:"dateAdded"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse CISA KEV JSON: %w", err)
	}
	out := make(map[string]string, len(doc.Vulnerabilities))
	for _, v := range doc.Vulnerabilities {
		if v.CVEID != "" {
			out[strings.ToUpper(strings.TrimSpace(v.CVEID))] = strings.TrimSpace(v.DateAdded)
		}
	}
	return out, nil
}

// NVDScore holds fallback CVSS data from NVD when OSV has no severity vector (§11).
type NVDScore struct {
	Score  float64
	Vector string
}

// AdvisoryDB holds indexed advisories, CISA KEV entries, and NVD CVSS fallbacks.
type AdvisoryDB struct {
	mu      sync.RWMutex
	byKey   map[advKey][]Advisory
	kev     map[string]string // CVE -> dateAdded
	nvd     map[string]NVDScore
}

type advKey struct {
	ecosystem string
	pkg       string
}

// NewAdvisoryDB constructs an empty thread-safe AdvisoryDB.
func NewAdvisoryDB() *AdvisoryDB {
	return &AdvisoryDB{
		byKey: make(map[advKey][]Advisory),
		kev:   make(map[string]string),
		nvd:   make(map[string]NVDScore),
	}
}

// AddAdvisories indexes advisories into the DB (case-insensitive ecosystem lookup).
func (db *AdvisoryDB) AddAdvisories(advs []Advisory) {
	db.mu.Lock()
	defer db.mu.Unlock()
	for _, a := range advs {
		k := advKey{ecosystem: strings.ToLower(a.Ecosystem), pkg: a.Package}
		db.byKey[k] = append(db.byKey[k], a)
	}
}

// ReplaceEcosystem replaces all advisories for ecosystem (used on feed refresh).
func (db *AdvisoryDB) ReplaceEcosystem(ecosystem string, advs []Advisory) {
	db.mu.Lock()
	defer db.mu.Unlock()
	lowEco := strings.ToLower(ecosystem)
	for k := range db.byKey {
		if k.ecosystem == lowEco {
			delete(db.byKey, k)
		}
	}
	for _, a := range advs {
		k := advKey{ecosystem: strings.ToLower(a.Ecosystem), pkg: a.Package}
		db.byKey[k] = append(db.byKey[k], a)
	}
}

// SetKEV replaces the CISA KEV catalog map (CVE -> dateAdded).
func (db *AdvisoryDB) SetKEV(kev map[string]string) {
	db.mu.Lock()
	defer db.mu.Unlock()
	cp := make(map[string]string, len(kev))
	for k, v := range kev {
		cp[strings.ToUpper(k)] = v
	}
	db.kev = cp
}

// SetNVDScore registers an NVD fallback CVSS score/vector for a CVE ID.
func (db *AdvisoryDB) SetNVDScore(cve string, score float64, vector string) {
	db.mu.Lock()
	defer db.mu.Unlock()
	db.nvd[strings.ToUpper(cve)] = NVDScore{Score: score, Vector: vector}
}

func (db *AdvisoryDB) lookup(ecosystem, pkg string) []Advisory {
	db.mu.RLock()
	defer db.mu.RUnlock()
	list := db.byKey[advKey{ecosystem: strings.ToLower(ecosystem), pkg: pkg}]
	return append([]Advisory(nil), list...)
}

func (db *AdvisoryDB) lookupKEV(id string, aliases []string) (bool, string) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	if added, ok := db.kev[strings.ToUpper(id)]; ok {
		return true, added
	}
	for _, a := range aliases {
		if added, ok := db.kev[strings.ToUpper(a)]; ok {
			return true, added
		}
	}
	return false, ""
}

func (db *AdvisoryDB) lookupNVD(id string, aliases []string) (float64, string) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	if s, ok := db.nvd[strings.ToUpper(id)]; ok {
		return s.Score, s.Vector
	}
	for _, a := range aliases {
		if s, ok := db.nvd[strings.ToUpper(a)]; ok {
			return s.Score, s.Vector
		}
	}
	return 0, ""
}

// ExtractCVEs returns the sorted, deduplicated set of CVE-* IDs across id and aliases.
func ExtractCVEs(id string, aliases []string) []string {
	seen := make(map[string]struct{})
	check := func(s string) {
		u := strings.ToUpper(strings.TrimSpace(s))
		if strings.HasPrefix(u, "CVE-") {
			seen[u] = struct{}{}
		}
	}
	check(id)
	for _, a := range aliases {
		check(a)
	}
	out := make([]string, 0, len(seen))
	for c := range seen {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}
