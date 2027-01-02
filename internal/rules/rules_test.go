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
	evs = Evaluate(ctx, Change{Subject: "vm:1", Reporter: "vm:1", Key: "pkg.inventory.sha384", Old: "oldsha", New: "newsha", Existed: true})
	if len(evs) != 1 || evs[0].Type != "packages_changed" || !strings.Contains(evs[0].Detail, "5.1->5.2") || !strings.Contains(evs[0].Detail, "5.14.0-429") {
		t.Fatalf("packages_changed = %+v", evs)
	}

	// Observer-prefixed TLS cert change preserves reporter.
	evs = Evaluate(ctx, Change{Subject: "svc:a", Reporter: "probe:eu1", Key: "ext.probe-eu1.tls.cert.sha384", Old: "a", New: "b", Existed: true})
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

func TestRules_AllRemainingBranches(t *testing.T) {
	ctx := &fakeLookup{
		kind: "vm",
		cur:  map[string]string{"srv.os.eol_date": "2027-06-30"},
	}

	// Reboot required firing + resolved.
	evs := Evaluate(ctx, Change{Subject: "vm:1", Reporter: "vm:1", Key: "pkg.reboot_required", New: "yes"})
	if len(evs) != 1 || evs[0].Type != "reboot_required" || evs[0].Condition.State != "firing" {
		t.Fatalf("reboot_required firing = %+v", evs)
	}
	evs = Evaluate(ctx, Change{Subject: "vm:1", Reporter: "vm:1", Key: "pkg.reboot_required", Old: "yes", New: "no", Existed: true})
	if len(evs) != 1 || evs[0].Condition.State != "resolved" {
		t.Fatalf("reboot_required resolved = %+v", evs)
	}

	// Logging changed: info vs warn (none/stopped/removed).
	evs = Evaluate(ctx, Change{Subject: "vm:1", Reporter: "vm:1", Key: "log.syslog", Old: "rsyslogd", New: "syslog-ng", Existed: true})
	if len(evs) != 1 || evs[0].Severity != "info" {
		t.Fatalf("logging info = %+v", evs)
	}
	for _, tc := range []Change{
		{Subject: "vm:1", Reporter: "vm:1", Key: "log.syslog", Old: "rsyslogd", New: "none", Existed: true},
		{Subject: "vm:1", Reporter: "vm:1", Key: "log.auditd", Old: "running", New: "stopped", Existed: true},
		{Subject: "vm:1", Reporter: "vm:1", Key: "log.forwarder", Old: "vector", Existed: true, Removed: true},
	} {
		evs = Evaluate(ctx, tc)
		if len(evs) != 1 || evs[0].Type != "logging_changed" || evs[0].Severity != "warn" {
			t.Fatalf("logging warn (%+v) = %+v", tc, evs)
		}
	}

	// Collector failed / recovered.
	evs = Evaluate(ctx, Change{Subject: "vm:1", Reporter: "vm:1", Key: "agent.collector.20-os", Old: "ok", New: "error", Existed: true})
	if len(evs) != 1 || evs[0].Type != "collector_failed" || evs[0].Condition.State != "firing" {
		t.Fatalf("collector_failed = %+v", evs)
	}
	evs = Evaluate(ctx, Change{Subject: "vm:1", Reporter: "vm:1", Key: "agent.collector.20-os", Old: "error", New: "ok", Existed: true})
	if len(evs) != 1 || evs[0].Type != "collector_recovered" || evs[0].Condition.State != "resolved" {
		t.Fatalf("collector_recovered = %+v", evs)
	}

	// Liveness (primary & observer): silent, gone, returned.
	evs = Evaluate(ctx, Change{Subject: "vm:1", Reporter: "server", Key: "srv.liveness", Old: "alive", New: "silent", Existed: true})
	if len(evs) != 1 || evs[0].Type != "asset_silent" || evs[0].Condition.State != "firing" {
		t.Fatalf("asset_silent = %+v", evs)
	}
	evs = Evaluate(ctx, Change{Subject: "vm:1", Reporter: "server", Key: "srv.liveness", Old: "silent", New: "alive", Existed: true})
	if len(evs) != 1 || evs[0].Type != "asset_returned" || evs[0].Condition.State != "resolved" {
		t.Fatalf("asset_returned = %+v", evs)
	}
	evs = Evaluate(ctx, Change{Subject: "svc:1", Reporter: "server", Key: "srv.ext.eu1.liveness", Old: "alive", New: "gone", Existed: true})
	if len(evs) != 1 || evs[0].Type != "asset_gone" {
		t.Fatalf("observer asset_gone = %+v", evs)
	}

	// Canary missing (none) + recovered.
	evs = Evaluate(ctx, Change{Subject: "vm:1", Reporter: "server", Key: "srv.canary", Old: "ok", New: "missing", Existed: true})
	if len(evs) != 1 || !strings.Contains(evs[0].Detail, "last seen: none") {
		t.Fatalf("canary_missing none = %+v", evs)
	}
	evs = Evaluate(ctx, Change{Subject: "vm:1", Reporter: "server", Key: "srv.canary", Old: "missing", New: "ok", Existed: true})
	if len(evs) != 1 || evs[0].Type != "canary_recovered" || evs[0].Condition.State != "resolved" {
		t.Fatalf("canary_recovered = %+v", evs)
	}

	// TLS expiry: soon -> expired -> ok resolved.
	evs = Evaluate(ctx, Change{Subject: "svc:1", Reporter: "server", Key: "srv.tls.expiry", Old: "ok", New: "soon", Existed: true})
	if len(evs) != 1 || evs[0].Type != "tls_cert_expiring" || evs[0].Condition.State != "firing" {
		t.Fatalf("tls_cert_expiring = %+v", evs)
	}
	evs = Evaluate(ctx, Change{Subject: "svc:1", Reporter: "server", Key: "srv.tls.expiry", Old: "soon", New: "expired", Existed: true})
	if len(evs) != 1 || evs[0].Type != "tls_cert_expired" || evs[0].Severity != "crit" {
		t.Fatalf("tls_cert_expired = %+v", evs)
	}
	evs = Evaluate(ctx, Change{Subject: "svc:1", Reporter: "server", Key: "srv.tls.expiry", Old: "expired", New: "ok", Existed: true})
	if len(evs) != 1 || evs[0].Condition.State != "resolved" {
		t.Fatalf("tls resolved = %+v", evs)
	}

	// Sync status failed/recovered & freshness stale/fresh.
	evs = Evaluate(ctx, Change{Subject: "svc:1", Reporter: "h:1", Key: "sync.nvd.status", Old: "ok", New: "error", Existed: true})
	if len(evs) != 1 || evs[0].Type != "sync_failed" || evs[0].Condition.State != "firing" {
		t.Fatalf("sync_failed = %+v", evs)
	}
	evs = Evaluate(ctx, Change{Subject: "svc:1", Reporter: "h:1", Key: "sync.nvd.status", Old: "error", New: "ok", Existed: true})
	if len(evs) != 1 || evs[0].Type != "sync_recovered" || evs[0].Condition.State != "resolved" {
		t.Fatalf("sync_recovered = %+v", evs)
	}
	evs = Evaluate(ctx, Change{Subject: "svc:1", Reporter: "server", Key: "srv.sync.nvd.freshness", Old: "ok", New: "stale", Existed: true})
	if len(evs) != 1 || evs[0].Type != "sync_stale" || evs[0].Condition.State != "firing" {
		t.Fatalf("sync_stale = %+v", evs)
	}
	evs = Evaluate(ctx, Change{Subject: "svc:1", Reporter: "server", Key: "srv.sync.nvd.freshness", Old: "stale", New: "ok", Existed: true})
	if len(evs) != 1 || evs[0].Type != "sync_fresh" || evs[0].Condition.State != "resolved" {
		t.Fatalf("sync_fresh = %+v", evs)
	}

	// Simple rules + OS eol_soon + MarshalJSONFields.
	evs = Evaluate(ctx, Change{Subject: "vm:1", Reporter: "server", Key: "srv.os.support_status", Old: "supported", New: "eol_soon", Existed: true})
	if len(evs) != 1 || evs[0].Type != "os_eol_soon" || evs[0].Severity != "warn" {
		t.Fatalf("os_eol_soon = %+v", evs)
	}
	cj, condj := MarshalJSONFields(evs[0])
	if !strings.Contains(cj, `"srv.os.support_status"`) || !strings.Contains(condj, `"firing"`) {
		t.Fatalf("MarshalJSONFields = (%q, %q)", cj, condj)
	}
	for _, pair := range [][2]string{
		{"kernel.release", "kernel_changed"},
		{"os.version", "os_upgraded"},
		{"os.id", "os_changed"},
		{"service.version", "app_deployed"},
		{"id.machine_id", "identity_drift"},
		{"agent.version", "agent_upgraded"},
	} {
		got := Evaluate(ctx, Change{Subject: "vm:1", Reporter: "vm:1", Key: pair[0], Old: "a", New: "b", Existed: true})
		if len(got) != 1 || got[0].Type != pair[1] {
			t.Errorf("key %s: got %+v, want %s", pair[0], got, pair[1])
		}
	}
}
