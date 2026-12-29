// Package policy parses, JSON-Schema-validates, hot-reloads, and evaluates
// secmon v2 TOML policy files (§12.3).
package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/joemalcolm/secmon/schemas"
)

var (
	compiledSchemaOnce sync.Once
	compiledSchema     *jsonschema.Schema
	compiledSchemaErr  error
)

func getCompiledSchema() (*jsonschema.Schema, error) {
	compiledSchemaOnce.Do(func() {
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.PolicySchemaJSON))
		if err != nil {
			compiledSchemaErr = err
			return
		}
		c := jsonschema.NewCompiler()
		if err := c.AddResource("policy.schema.json", doc); err != nil {
			compiledSchemaErr = err
			return
		}
		compiledSchema, compiledSchemaErr = c.Compile("policy.schema.json")
	})
	return compiledSchema, compiledSchemaErr
}

// SubjectAttrs holds server-authoritative classification attributes used for
// selector matching (§4.6, §12.3).
type SubjectAttrs struct {
	AssetID     string
	Group       string
	Kind        string
	Profile     string
	Lifecycle   string
	SupportTier string
}

// Selector matches events or subjects against server-authoritative attributes.
type Selector struct {
	Type    string `toml:"type" json:"type,omitempty"`
	Asset   string `toml:"asset" json:"asset,omitempty"`
	Group   string `toml:"group" json:"group,omitempty"`
	Kind    string `toml:"kind" json:"kind,omitempty"`
	Profile string `toml:"profile" json:"profile,omitempty"`
	Source  string `toml:"source" json:"source,omitempty"`
}

func (s Selector) Matches(eventType string, attrs SubjectAttrs, source string) bool {
	if s.Type != "" && s.Type != eventType {
		return false
	}
	if s.Asset != "" && !MatchGlob(s.Asset, attrs.AssetID) {
		return false
	}
	if s.Group != "" && !MatchGlob(s.Group, attrs.Group) {
		return false
	}
	if s.Kind != "" && s.Kind != attrs.Kind {
		return false
	}
	if s.Profile != "" && s.Profile != attrs.Profile {
		return false
	}
	if s.Source != "" && s.Source != source {
		return false
	}
	return true
}

// SeverityRule overrides the default severity for matching events.
type SeverityRule struct {
	Match    Selector `toml:"match"`
	Severity string   `toml:"severity"`
}

// ThresholdRule overrides one or more timing/threshold fields for matching subjects.
type ThresholdRule struct {
	Match           Selector `toml:"match"`
	DefaultInterval string   `toml:"default_interval"`
	MinInterval     string   `toml:"min_interval"`
	MaxInterval     string   `toml:"max_interval"`
	SilentAfter     *int64   `toml:"silent_after"`
	CanaryGrace     string   `toml:"canary_grace"`
	TLSWarnDays     *int     `toml:"tls_warn_days"`
	OSEOLWarnDays   *int     `toml:"os_eol_warn_days"`
	SyncMaxAge      string   `toml:"sync_max_age"`
	CVSSWarn        *float64 `toml:"cvss_warn"`
	ExpectedSyncs   []string `toml:"expected_syncs"`
}

// QuotaRule overrides one or more blast-radius quotas for matching subjects.
type QuotaRule struct {
	Match                  Selector `toml:"match"`
	MaxInterval            string   `toml:"max_interval"`
	MaxEventsPerHour       *int     `toml:"max_events_per_hour"`
	MaxStateChangesPerHour *int     `toml:"max_state_changes_per_hour"`
	AllowExperimentalX     *bool    `toml:"allow_experimental_x"`
}

// Grant authorizes a reporter to report on other subjects (§6.2).
type Grant struct {
	Reporter string   `toml:"reporter"`
	Subjects []string `toml:"subjects"`
	Role     string   `toml:"role"`  // primary | observer
	Alias    string   `toml:"alias"` // required when role == observer
}

// OutputConfig configures an external CloudEvents push output (§12.4).
type OutputConfig struct {
	Name             string            `toml:"name"`
	Type             string            `toml:"type"`
	URL              string            `toml:"url"`
	Headers          map[string]string `toml:"headers"`
	SigningSecretEnv string            `toml:"signing_secret_env"`
	TimestampField   string            `toml:"timestamp_field"`
}

// Policy is a validated, immutable snapshot of the server's TOML policy.
type Policy struct {
	Severity   []SeverityRule  `toml:"severity"`
	Thresholds []ThresholdRule `toml:"thresholds"`
	Quotas     []QuotaRule     `toml:"quotas"`
	Grants     []Grant         `toml:"grants"`
	Outputs    []OutputConfig  `toml:"outputs"`
}

// EffectiveThresholds holds resolved per-subject/per-source thresholds.
type EffectiveThresholds struct {
	DefaultInterval time.Duration
	MinInterval     time.Duration
	MaxInterval     time.Duration
	SilentAfter     int64
	CanaryGrace     time.Duration
	TLSWarnDays     int
	OSEOLWarnDays   int
	SyncMaxAge      time.Duration
	CVSSWarn        float64
	ExpectedSyncs   []string
}

// EffectiveQuotas holds resolved per-subject quotas.
type EffectiveQuotas struct {
	MaxInterval            time.Duration
	MaxEventsPerHour       int
	MaxStateChangesPerHour int
	AllowExperimentalX     bool
}

// DefaultPolicy returns an empty policy using all spec catalogue defaults.
func DefaultPolicy() *Policy { return &Policy{} }

// Parse decodes TOML bytes, validates against schemas/policy.schema.json, and
// parses all duration strings so invalid policies fail cleanly on load (§12.3).
func Parse(tomlBytes []byte) (*Policy, error) {
	// Decode into generic structure first for JSON Schema validation.
	var raw any
	if _, err := toml.Decode(string(tomlBytes), &raw); err != nil {
		return nil, fmt.Errorf("parse policy TOML: %w", err)
	}
	if raw == nil {
		raw = map[string]any{}
	}
	// Round-trip through JSON to normalize TOML int64/float types for JSON Schema.
	jsonBytes, err := json.Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("normalize policy for schema validation: %w", err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(jsonBytes))
	if err != nil {
		return nil, fmt.Errorf("unmarshal normalized policy: %w", err)
	}
	sch, err := getCompiledSchema()
	if err != nil {
		return nil, fmt.Errorf("compile policy schema: %w", err)
	}
	if err := sch.Validate(inst); err != nil {
		return nil, fmt.Errorf("policy schema validation failed: %w", err)
	}

	var p Policy
	if _, err := toml.Decode(string(tomlBytes), &p); err != nil {
		return nil, fmt.Errorf("decode policy structs: %w", err)
	}
	// Validate all duration strings explicitly.
	for i, th := range p.Thresholds {
		for _, pair := range [][2]string{
			{"default_interval", th.DefaultInterval},
			{"min_interval", th.MinInterval},
			{"max_interval", th.MaxInterval},
			{"canary_grace", th.CanaryGrace},
			{"sync_max_age", th.SyncMaxAge},
		} {
			if pair[1] != "" {
				d, err := time.ParseDuration(pair[1])
				if err != nil || d <= 0 {
					return nil, fmt.Errorf("thresholds[%d].%s: invalid positive duration %q", i, pair[0], pair[1])
				}
			}
		}
	}
	for i, q := range p.Quotas {
		if q.MaxInterval != "" {
			d, err := time.ParseDuration(q.MaxInterval)
			if err != nil || d <= 0 {
				return nil, fmt.Errorf("quotas[%d].max_interval: invalid positive duration %q", i, q.MaxInterval)
			}
		}
	}
	return &p, nil
}

// LoadFile reads and validates a TOML policy file from disk.
func LoadFile(filePath string) (*Policy, error) {
	b, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// SeverityFor resolves event severity via first-match over [[severity]] (§12.3).
func (p *Policy) SeverityFor(eventType, defaultSeverity string, attrs SubjectAttrs) string {
	for _, r := range p.Severity {
		if r.Match.Matches(eventType, attrs, "") {
			return r.Severity
		}
	}
	return defaultSeverity
}

// ThresholdsFor resolves thresholds via first-match-per-field over [[thresholds]] (§12.3).
func (p *Policy) ThresholdsFor(attrs SubjectAttrs, source string) EffectiveThresholds {
	res := EffectiveThresholds{
		DefaultInterval: 5 * time.Minute,
		MinInterval:     30 * time.Second,
		MaxInterval:     15 * time.Minute,
		SilentAfter:     3,
		CanaryGrace:     2 * time.Minute,
		TLSWarnDays:     21,
		OSEOLWarnDays:   90,
		SyncMaxAge:      25 * time.Hour,
		CVSSWarn:        7.0,
	}
	var setDef, setMin, setMax, setSilent, setGrace, setTLS, setEOL, setSync, setCVSS, setExpected bool
	for _, r := range p.Thresholds {
		if !r.Match.Matches("", attrs, source) {
			continue
		}
		if !setDef && r.DefaultInterval != "" {
			res.DefaultInterval, _ = time.ParseDuration(r.DefaultInterval)
			setDef = true
		}
		if !setMin && r.MinInterval != "" {
			res.MinInterval, _ = time.ParseDuration(r.MinInterval)
			setMin = true
		}
		if !setMax && r.MaxInterval != "" {
			res.MaxInterval, _ = time.ParseDuration(r.MaxInterval)
			setMax = true
		}
		if !setSilent && r.SilentAfter != nil {
			res.SilentAfter = *r.SilentAfter
			setSilent = true
		}
		if !setGrace && r.CanaryGrace != "" {
			res.CanaryGrace, _ = time.ParseDuration(r.CanaryGrace)
			setGrace = true
		}
		if !setTLS && r.TLSWarnDays != nil {
			res.TLSWarnDays = *r.TLSWarnDays
			setTLS = true
		}
		if !setEOL && r.OSEOLWarnDays != nil {
			res.OSEOLWarnDays = *r.OSEOLWarnDays
			setEOL = true
		}
		if !setSync && r.SyncMaxAge != "" {
			res.SyncMaxAge, _ = time.ParseDuration(r.SyncMaxAge)
			setSync = true
		}
		if !setCVSS && r.CVSSWarn != nil {
			res.CVSSWarn = *r.CVSSWarn
			setCVSS = true
		}
		if !setExpected && len(r.ExpectedSyncs) > 0 {
			res.ExpectedSyncs = append([]string(nil), r.ExpectedSyncs...)
			setExpected = true
		}
	}
	return res
}

// QuotasFor resolves quotas via first-match-per-field over [[quotas]] (§12.3).
func (p *Policy) QuotasFor(attrs SubjectAttrs) EffectiveQuotas {
	res := EffectiveQuotas{
		MaxInterval:            15 * time.Minute,
		MaxEventsPerHour:       50,
		MaxStateChangesPerHour: 2000,
		AllowExperimentalX:     false,
	}
	var setMaxInt, setEvents, setChanges, setX bool
	for _, r := range p.Quotas {
		if !r.Match.Matches("", attrs, "") {
			continue
		}
		if !setMaxInt && r.MaxInterval != "" {
			res.MaxInterval, _ = time.ParseDuration(r.MaxInterval)
			setMaxInt = true
		}
		if !setEvents && r.MaxEventsPerHour != nil {
			res.MaxEventsPerHour = *r.MaxEventsPerHour
			setEvents = true
		}
		if !setChanges && r.MaxStateChangesPerHour != nil {
			res.MaxStateChangesPerHour = *r.MaxStateChangesPerHour
			setChanges = true
		}
		if !setX && r.AllowExperimentalX != nil {
			res.AllowExperimentalX = *r.AllowExperimentalX
			setX = true
		}
	}
	return res
}

// GrantRole returns the authorized role ("self", "primary", or "observer") and
// observer alias for (reporter, subject). Empty role means denied (403).
func (p *Policy) GrantRole(reporter, subject string) (role, alias string) {
	if reporter == subject {
		return "self", ""
	}
	for _, g := range p.Grants {
		if g.Reporter != reporter {
			continue
		}
		for _, pat := range g.Subjects {
			if MatchGlob(pat, subject) {
				return g.Role, g.Alias
			}
		}
	}
	return "", ""
}

// MatchGlob matches s against a simple '*' / '?' glob pattern where '*' matches
// any sequence of characters (including '/' and ':').
func MatchGlob(pattern, s string) bool {
	if pattern == "*" {
		return true
	}
	if !strings.ContainsAny(pattern, "*?") {
		return pattern == s
	}
	// If pattern contains no '/', path.Match matches '*' across everything except '/';
	// implement standard wildcard DP so "container:docker:*" and "db/*" work across all chars.
	if !strings.Contains(s, "/") && !strings.Contains(pattern, "/") {
		ok, err := path.Match(pattern, s)
		if err == nil {
			return ok
		}
	}
	return wildcardMatch(pattern, s)
}

func wildcardMatch(pattern, s string) bool {
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(s) {
		if pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == s[si]) {
			pi++
			si++
		} else if pi < len(pattern) && pattern[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

// Manager holds the active policy and supports atomic reload on SIGHUP (§12.3).
type Manager struct {
	mu   sync.RWMutex
	path string
	cur  *Policy
}

// NewManager creates a Manager loaded from filePath (or DefaultPolicy if empty).
func NewManager(filePath string) (*Manager, error) {
	if filePath == "" {
		return &Manager{cur: DefaultPolicy()}, nil
	}
	p, err := LoadFile(filePath)
	if err != nil {
		return nil, err
	}
	return &Manager{path: filePath, cur: p}, nil
}

// Current returns the currently active Policy pointer.
func (m *Manager) Current() *Policy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cur
}

// Reload re-reads and re-validates the policy file. On error, the previous
// policy remains active unchanged.
func (m *Manager) Reload() error {
	if m.path == "" {
		return nil
	}
	p, err := LoadFile(m.path)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.cur = p
	m.mu.Unlock()
	return nil
}
