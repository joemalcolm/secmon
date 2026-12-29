package policy

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

const samplePolicy = `
[[severity]]
match    = { type = "reboot", group = "db/*" }
severity = "warn"

[[severity]]
match    = { type = "reboot" }
severity = "info"

[[severity]]
match    = { type = "asset_gone" }
severity = "suppress"

[[thresholds]]
match        = { asset = "svc:vulntools.net", source = "nvd" }
sync_max_age = "6h"

[[thresholds]]
match         = { profile = "service" }
tls_warn_days = 30
sync_max_age  = "12h"

[[thresholds]]
match            = { profile = "system" }
os_eol_warn_days = 120
cvss_warn        = 6.5

[[quotas]]
match               = { group = "db/*" }
max_events_per_hour = 200

[[quotas]]
match                = { profile = "system" }
max_interval         = "10m"
max_events_per_hour  = 50
allow_experimental_x = false

[[grants]]
reporter = "linux:dmi:host1"
subjects = ["svc:vulntools.net"]
role     = "primary"

[[grants]]
reporter = "linux:dmi:probe1"
subjects = ["svc:*"]
role     = "observer"
alias    = "probe-eu1"
`

func TestParseAndEvaluatePolicy(t *testing.T) {
	p, err := Parse([]byte(samplePolicy))
	if err != nil {
		t.Fatalf("Parse(sample): %v", err)
	}

	// First-match [[severity]].
	dbHost := SubjectAttrs{AssetID: "linux:dmi:db1", Group: "db/primary", Kind: "vm", Profile: "system"}
	webHost := SubjectAttrs{AssetID: "linux:dmi:web1", Group: "web/frontend", Kind: "vm", Profile: "system"}
	if got := p.SeverityFor("reboot", "info", dbHost); got != "warn" {
		t.Fatalf("db reboot severity = %q, want warn", got)
	}
	if got := p.SeverityFor("reboot", "crit", webHost); got != "info" {
		t.Fatalf("web reboot severity = %q, want info", got)
	}
	if got := p.SeverityFor("asset_gone", "info", webHost); got != "suppress" {
		t.Fatalf("asset_gone severity = %q, want suppress", got)
	}
	if got := p.SeverityFor("os_eol", "crit", dbHost); got != "crit" {
		t.Fatalf("unmatched event should keep default crit, got %q", got)
	}

	// First-match-per-field [[thresholds]]:
	// For svc:vulntools.net + source=nvd, sync_max_age comes from rule 1 (6h)
	// while tls_warn_days comes from rule 2 (30d)!
	vt := SubjectAttrs{AssetID: "svc:vulntools.net", Profile: "service", Kind: "service"}
	th := p.ThresholdsFor(vt, "nvd")
	if th.SyncMaxAge != 6*time.Hour || th.TLSWarnDays != 30 {
		t.Fatalf("first-match-per-field thresholds failed: sync=%v tls=%d", th.SyncMaxAge, th.TLSWarnDays)
	}
	thOther := p.ThresholdsFor(vt, "osv")
	if thOther.SyncMaxAge != 12*time.Hour || thOther.TLSWarnDays != 30 {
		t.Fatalf("service fallback thresholds failed: sync=%v tls=%d", thOther.SyncMaxAge, thOther.TLSWarnDays)
	}
	thSys := p.ThresholdsFor(dbHost, "")
	if thSys.OSEOLWarnDays != 120 || thSys.CVSSWarn != 6.5 {
		t.Fatalf("system thresholds failed: eol=%d cvss=%v", thSys.OSEOLWarnDays, thSys.CVSSWarn)
	}

	// First-match-per-field [[quotas]]:
	// dbHost gets max_events_per_hour=200 from rule 1 and max_interval=10m from rule 2.
	q := p.QuotasFor(dbHost)
	if q.MaxEventsPerHour != 200 || q.MaxInterval != 10*time.Minute || q.AllowExperimentalX {
		t.Fatalf("first-match-per-field quotas failed: %+v", q)
	}

	// Grants: self, primary, observer, denied.
	if role, _ := p.GrantRole("linux:dmi:a", "linux:dmi:a"); role != "self" {
		t.Fatalf("self grant = %q", role)
	}
	if role, _ := p.GrantRole("linux:dmi:host1", "svc:vulntools.net"); role != "primary" {
		t.Fatalf("primary grant = %q", role)
	}
	if role, alias := p.GrantRole("linux:dmi:probe1", "svc:vivantrural.com"); role != "observer" || alias != "probe-eu1" {
		t.Fatalf("observer grant = (%q, %q)", role, alias)
	}
	if role, _ := p.GrantRole("linux:dmi:host1", "svc:other.net"); role != "" {
		t.Fatalf("unexpected grant = %q", role)
	}
}

func TestParse_SchemaRejections(t *testing.T) {
	badPolicies := []struct {
		name string
		toml string
	}{
		{"unknown top-level key", `bogus = 1`},
		{"bad severity value", "[[severity]]\nmatch = { type = \"reboot\" }\nseverity = \"fatal\"\n"},
		{"observer missing alias", "[[grants]]\nreporter = \"linux:dmi:p\"\nsubjects = [\"svc:a\"]\nrole = \"observer\"\n"},
		{"invalid duration", "[[thresholds]]\nmatch = { profile = \"system\" }\ncanary_grace = \"forever\"\n"},
		{"negative tls_warn_days", "[[thresholds]]\nmatch = { profile = \"service\" }\ntls_warn_days = 0\n"},
		{"bad kind enum", "[[severity]]\nmatch = { kind = \"toaster\" }\nseverity = \"warn\"\n"},
		{"invalid TOML syntax", `[[severity`},
	}
	for _, tc := range badPolicies {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.toml)); err == nil {
				t.Errorf("Parse(%s) = nil, want schema/syntax error", tc.name)
			}
		})
	}
}

func TestManager_ReloadKeepsPreviousOnError(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "policy.toml")
	if err := os.WriteFile(path, []byte(samplePolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	mgr, err := NewManager(path)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	dbHost := SubjectAttrs{Group: "db/1", Profile: "system"}
	if got := mgr.Current().SeverityFor("reboot", "info", dbHost); got != "warn" {
		t.Fatalf("initial severity = %q, want warn", got)
	}

	// Write broken policy -> Reload MUST fail and keep previous policy active.
	if err := os.WriteFile(path, []byte("unknown_field = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Reload(); err == nil {
		t.Fatal("expected Reload error on invalid policy")
	}
	if got := mgr.Current().SeverityFor("reboot", "info", dbHost); got != "warn" {
		t.Fatalf("active policy corrupted after failed reload: got %q", got)
	}

	// Write valid updated policy -> Reload succeeds and swaps atomically.
	updated := "[[severity]]\nmatch = { type = \"reboot\", group = \"db/*\" }\nseverity = \"crit\"\n"
	if err := os.WriteFile(path, []byte(updated), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Reload(); err != nil {
		t.Fatalf("valid Reload failed: %v", err)
	}
	if got := mgr.Current().SeverityFor("reboot", "info", dbHost); got != "crit" {
		t.Fatalf("after reload severity = %q, want crit", got)
	}
}

func TestMatchGlob(t *testing.T) {
	cases := []struct {
		pat, s string
		want   bool
	}{
		{"*", "anything/at:all", true},
		{"db/*", "db/primary/1", true},
		{"db/*", "web/frontend", false},
		{"container:docker:*", "container:docker:abcdef", true},
		{"svc:?.net", "svc:a.net", true},
		{"svc:?.net", "svc:ab.net", false},
		{"exact", "exact", true},
		{"exact", "other", false},
	}
	for _, tc := range cases {
		if got := MatchGlob(tc.pat, tc.s); got != tc.want {
			t.Errorf("MatchGlob(%q, %q) = %v, want %v", tc.pat, tc.s, got, tc.want)
		}
	}
}
