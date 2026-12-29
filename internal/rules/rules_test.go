package rules

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/joemalcolm/secmon/internal/policy"
)

type fakeLookup struct {
	cur    map[string]string
	recent map[string][]string
	lists  map[string][]string
	kind   string
}

func (f *fakeLookup) CurrentValue(_, key string) (string, bool) {
	v, ok := f.cur[key]
	return v, ok
}
func (f *fakeLookup) RecentValues(_, key string, limit int) []string {
	v := f.recent[key]
	if len(v) > limit {
		return v[:limit]
	}
	return v
}
func (f *fakeLookup) ListBody(sha string) ([]string, bool) {
	v, ok := f.lists[sha]
	return v, ok
}
func (f *fakeLookup) SubjectKind(string) string { return f.kind }

func TestCloudEventEnvelope(t *testing.T) {
	ev := Event{
		ID:       19,
		TS:       1792247496,
		Subject:  "linux:dmi:abc",
		Reporter: "linux:dmi:abc",
		Type:     "reboot",
		Severity: "info",
		Detail:   "booted",
		Change:   &ChangeData{Key: "boot.id", Old: "a", New: "b"},
	}
	ce := ev.ToCloudEvent("https://secmon.example/")
	raw, err := json.Marshal(ce)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m["specversion"] != "1.0" || m["id"] != "19" || m["type"] != "com.uraeus.secmon.reboot" || m["datacontenttype"] != "application/json" {
		t.Fatalf("invalid CloudEvent envelope: %s", string(raw))
	}
}

func TestRules_CatalogueAndObserverPrefix(t *testing.T) {
	ctx := &fakeLookup{
		kind: "container",
		cur: map[string]string{
			"log.canary.local": "found",
			"srv.os.eol_date":  "2026-06-30",
		},
		recent: map[string][]string{
			"boot.time":        {"1700000100", "1700000200"}, // regression: new < prev
			"sync.nvd.records": {"500", "450"},
		},
		lists: map[string][]string{
			"oldsha": {
				"pkg:deb/debian/bash@5.1?arch=amd64",
				"pkg:deb/debian/removed@1.0?arch=amd64",
				"pkg:rpm/rhel/kernel@5.14.0-427?arch=x86_64",
				"pkg:rpm/rhel/kernel@5.14.0-428?arch=x86_64",
			},
			"newsha": {
				"pkg:deb/debian/bash@5.2?arch=amd64",
				"pkg:deb/debian/added@2.0?arch=amd64",
				"pkg:rpm/rhel/kernel@5.14.0-428?arch=x86_64",
				"pkg:rpm/rhel/kernel@5.14.0-429?arch=x86_64",
			},
		},
	}

	// Container boot.id -> host_reboot + boot_time_regressed.
	evs := Evaluate(ctx, Change{Subject: "ctr:1", Reporter: "ctr:1", Key: "boot.id", Old: "a", New: "b", Existed: true})
	if len(evs) != 2 || evs[0].Type != "host_reboot" || evs[1].Type != "boot_time_regressed" {
		t.Fatalf("container reboot events = %+v", evs)
	}

	// Container proc1.started -> container_restarted; host kind should not fire.
	evs = Evaluate(ctx, Change{Subject: "ctr:1", Reporter: "ctr:1", Key: "proc1.started", Old: "1", New: "2", Existed: true})
	if len(evs) != 1 || evs[0].Type != "container_restarted" {
		t.Fatalf("container_restarted = %+v", evs)
	}
	ctx.kind = "vm"
	if got := Evaluate(ctx, Change{Subject: "vm:1", Reporter: "vm:1", Key: "proc1.started", Old: "1", New: "2", Existed: true}); len(got) != 0 {
		t.Fatalf("vm proc1.started should not fire, got %+v", got)
	}

	// Packages diff with multi-version RPM kernels.
	evs = Evaluate(ctx, Change{Subject: "vm:1", Reporter: "vm:1", Key: "pkg.inventory.sha256", Old: "oldsha", New: "newsha", Existed: true})
	if len(evs) != 1 || evs[0].Type != "packages_changed" || !strings.Contains(evs[0].Detail, "5.1->5.2") || !strings.Contains(evs[0].Detail, "5.14.0-429") {
		t.Fatalf("packages_changed = %+v", evs)
	}

	// Observer-prefixed TLS cert change preserves reporter.
	evs = Evaluate(ctx, Change{Subject: "svc:a", Reporter: "probe:eu1", Key: "ext.probe-eu1.tls.cert.sha256", Old: "a", New: "b", Existed: true})
	if len(evs) != 1 || evs[0].Type != "tls_cert_changed" || evs[0].Reporter != "probe:eu1" {
		t.Fatalf("observer tls_cert_changed = %+v", evs)
	}

	// Canary missing includes local diagnostic.
	evs = Evaluate(ctx, Change{Subject: "vm:1", Reporter: "server", Key: "srv.canary", Old: "ok", New: "missing", Existed: true})
	if len(evs) != 1 || evs[0].Type != "canary_missing" || !strings.Contains(evs[0].Detail, "last seen: local") || evs[0].Condition.State != "firing" {
		t.Fatalf("canary_missing = %+v", evs)
	}

	// OS EOL events.
	evs = Evaluate(ctx, Change{Subject: "vm:1", Reporter: "server", Key: "srv.os.support_status", Old: "eol_soon", New: "eol", Existed: true})
	if len(evs) != 1 || evs[0].Type != "os_eol" || evs[0].Severity != "crit" || evs[0].Condition.State != "firing" {
		t.Fatalf("os_eol = %+v", evs)
	}
	evs = Evaluate(ctx, Change{Subject: "vm:1", Reporter: "server", Key: "srv.os.support_status", Old: "eol", New: "supported", Existed: true})
	if len(evs) != 1 || evs[0].Type != "os_supported" || evs[0].Condition.State != "resolved" {
		t.Fatalf("os_supported = %+v", evs)
	}

	// Sync upstream_changed includes before/after record count.
	evs = Evaluate(ctx, Change{Subject: "svc:v", Reporter: "h:1", Key: "sync.nvd.upstream_version", Old: "v1", New: "v2", Existed: true})
	if len(evs) != 1 || !strings.Contains(evs[0].Detail, "450 -> 500") {
		t.Fatalf("upstream_changed = %+v", evs)
	}

	// SanitizeDetail caps at 1 KiB and strips control chars.
	long := "hi\x00\n\t" + strings.Repeat("x", MaxDetailBytes+200)
	san := SanitizeDetail(long)
	if len(san) > MaxDetailBytes || strings.ContainsAny(san, "\x00\n\t") {
		t.Fatalf("SanitizeDetail failed: len=%d", len(san))
	}

	// Policy override and suppress.
	pol, err := policy.Parse([]byte("[[severity]]\nmatch = { type = \"reboot\" }\nseverity = \"suppress\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	ev := Event{Type: "reboot", Severity: "info"}
	ApplyPolicy(pol, policy.SubjectAttrs{}, &ev)
	if !ev.Suppressed {
		t.Fatal("expected event to be suppressed by policy")
	}
}
