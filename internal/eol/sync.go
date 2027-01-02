// Package eol implements base OS end-of-support (EOL) lifecycle syncing
// (endoflife.date + local overrides) and resolution (§9.6, D26, D30).
package eol

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/store"
)

// DefaultBaseURL is the upstream endoflife.date API base URL (D30).
const DefaultBaseURL = "https://endoflife.date"

// DefaultProducts maps canonical os.id values to endoflife.date product slugs.
var DefaultProducts = map[string]string{
	"ubuntu":    "ubuntu",
	"debian":    "debian",
	"alpine":    "alpine",
	"rhel":      "rhel",
	"rocky":     "rocky-linux",
	"almalinux": "almalinux",
	"fedora":    "fedora",
	"freebsd":   "freebsd",
}

// ParseEndOfLifeJSON parses either endoflife.date v0 array JSON (/api/<product>.json)
// or v1 object JSON (/api/v1/products/<product>) into normalized store.OSLifecycleEntry rows.
func ParseEndOfLifeJSON(osID string, raw []byte) ([]store.OSLifecycleEntry, error) {
	osID = strings.ToLower(strings.TrimSpace(osID))
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, fmt.Errorf("empty lifecycle JSON for %s", osID)
	}

	type cycleRecord struct {
		cycle    string
		support  string // active / standard security support (Debian standard, RHEL full)
		eol      string // main EOL (Ubuntu standard, Debian LTS, RHEL maintenance, FreeBSD/Alpine EOL)
		extended string // extended paid support (Ubuntu ESM, Debian ELTS, RHEL ELS/EUS)
	}

	var cycles []cycleRecord

	if strings.HasPrefix(trimmed, "[") {
		// v0 format: [{"cycle":"24.04","support":"...","eol":"2029-05-31","extendedSupport":"2034-04-25"}]
		var arr []map[string]any
		if err := json.Unmarshal(raw, &arr); err != nil {
			return nil, fmt.Errorf("parse endoflife v0 JSON for %s: %w", osID, err)
		}
		for _, item := range arr {
			c := anyString(item["cycle"])
			if c == "" {
				continue
			}
			cycles = append(cycles, cycleRecord{
				cycle:    c,
				support:  isoDateOrEmpty(item["support"]),
				eol:      isoDateOrEmpty(item["eol"]),
				extended: isoDateOrEmpty(item["extendedSupport"]),
			})
		}
	} else {
		// v1 format: {"result":{"releases":[{"name":"24.04","eoasFrom":"...","eolFrom":"...","eoesFrom":"..."}]}}
		var doc struct {
			Result struct {
				Releases []map[string]any `json:"releases"`
			} `json:"result"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("parse endoflife v1 JSON for %s: %w", osID, err)
		}
		for _, rel := range doc.Result.Releases {
			c := anyString(rel["name"])
			if c == "" {
				continue
			}
			cycles = append(cycles, cycleRecord{
				cycle:    c,
				support:  isoDateOrEmpty(rel["eoasFrom"]),
				eol:      isoDateOrEmpty(rel["eolFrom"]),
				extended: isoDateOrEmpty(rel["eoesFrom"]),
			})
		}
	}

	var entries []store.OSLifecycleEntry
	add := func(cycle, tier, date string) {
		if date == "" {
			return
		}
		entries = append(entries, store.OSLifecycleEntry{
			OSID:      osID,
			OSVersion: cycle,
			Tier:      tier,
			EOLDate:   date,
			Source:    "endoflife.date",
		})
	}

	for _, c := range cycles {
		switch osID {
		case "debian":
			// In endoflife.date for Debian:
			//   support/eoasFrom         = Debian standard security support (~3y)
			//   eol/eolFrom              = Debian LTS (~5y)
			//   extendedSupport/eoesFrom = Debian ELTS (~10y)
			stdDate := c.support
			if stdDate == "" {
				stdDate = c.eol
			}
			add(c.cycle, "standard", stdDate)
			add(c.cycle, "lts", c.eol)
			add(c.cycle, "elts", c.extended)
		case "ubuntu":
			// In endoflife.date for Ubuntu:
			//   eol/eolFrom              = Standard support
			//   extendedSupport/eoesFrom = Ubuntu Pro ESM
			add(c.cycle, "standard", c.eol)
			add(c.cycle, "esm", c.extended)
			if c.extended != "" {
				add(c.cycle, "lts", c.eol)
			}
		case "rhel", "redhat":
			// In endoflife.date for RHEL:
			//   eol/eolFrom              = Maintenance / standard support
			//   extendedSupport/eoesFrom = ELS / EUS extended support
			add(c.cycle, "standard", c.eol)
			add(c.cycle, "eus", c.extended)
			add(c.cycle, "elts", c.extended)
		default:
			add(c.cycle, "standard", c.eol)
			if c.extended != "" {
				add(c.cycle, "esm", c.extended)
				add(c.cycle, "elts", c.extended)
				add(c.cycle, "eus", c.extended)
			}
		}
	}
	return entries, nil
}

func anyString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%f", x), "0"), ".")
	default:
		return ""
	}
}

func isoDateOrEmpty(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	s = strings.TrimSpace(s)
	if len(s) != 10 {
		return ""
	}
	if t, err := time.Parse("2006-01-02", s); err != nil || t.Format("2006-01-02") != s {
		return ""
	}
	return s
}

// Syncer fetches OS lifecycle feeds from endoflife.date into Store and records
// its own sync status under sync.endoflife.* on the server subject (§9.6, §11).
type Syncer struct {
	Store         *store.Store
	Clock         clock.Clock
	BaseURL       string
	Products      map[string]string
	ServerSubject string
	Client        *http.Client
}

// NewSyncer creates a Syncer with default products and timeouts.
func NewSyncer(st *store.Store, clk clock.Clock) *Syncer {
	if clk == nil {
		clk = clock.Real{}
	}
	prods := make(map[string]string, len(DefaultProducts))
	for k, v := range DefaultProducts {
		prods[k] = v
	}
	return &Syncer{
		Store:         st,
		Clock:         clk,
		BaseURL:       DefaultBaseURL,
		Products:      prods,
		ServerSubject: "app:secmon-server",
		Client:        &http.Client{Timeout: 20 * time.Second},
	}
}

// SyncOnce fetches all configured products, updates os_lifecycle, and records
// sync.endoflife.* health on the server subject.
func (s *Syncer) SyncOnce(ctx context.Context) (int, error) {
	now := s.Clock.Now().Unix()
	base := strings.TrimRight(s.BaseURL, "/")
	if base == "" {
		base = DefaultBaseURL
	}
	hc := s.Client
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}

	osIDs := make([]string, 0, len(s.Products))
	for id := range s.Products {
		osIDs = append(osIDs, id)
	}
	sort.Strings(osIDs)

	var allEntries []store.OSLifecycleEntry
	hasher := sha512.New384()

	for _, osID := range osIDs {
		slug := s.Products[osID]
		url := fmt.Sprintf("%s/api/%s.json", base, slug)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			_ = s.Store.RecordServerSync(s.ServerSubject, "endoflife", "error", "request", "", 0, now)
			return 0, err
		}
		req.Header.Set("Accept", "application/json")
		resp, err := hc.Do(req)
		if err != nil {
			_ = s.Store.RecordServerSync(s.ServerSubject, "endoflife", "error", "network", "", 0, now)
			return 0, err
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if readErr != nil {
			_ = s.Store.RecordServerSync(s.ServerSubject, "endoflife", "error", "read", "", 0, now)
			return 0, readErr
		}
		if resp.StatusCode != http.StatusOK {
			errClass := fmt.Sprintf("http_%d", resp.StatusCode)
			_ = s.Store.RecordServerSync(s.ServerSubject, "endoflife", "error", errClass, "", 0, now)
			return 0, fmt.Errorf("endoflife %s: HTTP %d", slug, resp.StatusCode)
		}
		entries, err := ParseEndOfLifeJSON(osID, raw)
		if err != nil {
			_ = s.Store.RecordServerSync(s.ServerSubject, "endoflife", "error", "parse", "", 0, now)
			return 0, err
		}
		hasher.Write([]byte(osID))
		hasher.Write(raw)
		allEntries = append(allEntries, entries...)
	}

	if err := s.Store.UpsertOSLifecycle(allEntries, now); err != nil {
		_ = s.Store.RecordServerSync(s.ServerSubject, "endoflife", "error", "db", "", 0, now)
		return 0, err
	}
	versionHash := hex.EncodeToString(hasher.Sum(nil))[:16]
	if err := s.Store.RecordServerSync(s.ServerSubject, "endoflife", "ok", "", versionHash, len(allEntries), now); err != nil {
		return len(allEntries), err
	}
	return len(allEntries), nil
}
