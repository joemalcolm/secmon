// Package rules implements secmon v2 state-change rules, CloudEvents 1.0
// envelope formatting (§12.1), condition tracking (§12.2), and package/dep
// purl diff summarization.
package rules

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/registry"
)

// MaxDetailBytes is the hard cap on event detail strings (§12.1, §15).
const MaxDetailBytes = 1024

// EventTypePrefix is the CloudEvents reverse-DNS type prefix (D21, §12.1).
const EventTypePrefix = "com.uraeus.secmon."

// Change describes a single state key transition.
type Change struct {
	Subject   string
	Key       string
	Old       string
	New       string
	Existed   bool
	Removed   bool
	Reporter  string
	Collector string
}

// Condition represents an opening ("firing") or closing ("resolved") condition (§12.1).
type Condition struct {
	ID    string `json:"id"`
	State string `json:"state"` // firing | resolved
}

// ChangeData is the structured change payload embedded in a CloudEvent.
type ChangeData struct {
	Key string `json:"key"`
	Old string `json:"old"`
	New string `json:"new"`
}

// Event is an internal event produced by rules before/after persistence.
type Event struct {
	ID         int64
	TS         int64
	Subject    string
	Reporter   string
	Type       string
	Severity   string // info | warn | crit
	Suppressed bool
	Detail     string
	Change     *ChangeData
	Condition  *Condition
}

// CloudEvent is the CloudEvents 1.0 structured JSON representation (§12.1).
type CloudEvent struct {
	SpecVersion     string         `json:"specversion"`
	ID              string         `json:"id"`
	Source          string         `json:"source"`
	Type            string         `json:"type"`
	Subject         string         `json:"subject"`
	Time            string         `json:"time"`
	DataContentType string         `json:"datacontenttype"`
	Data            CloudEventData `json:"data"`
}

// CloudEventData holds the structured data object inside a CloudEvent.
type CloudEventData struct {
	Severity  string      `json:"severity"`
	Reporter  string      `json:"reporter"`
	Detail    string      `json:"detail"`
	Change    *ChangeData `json:"change"`
	Condition *Condition  `json:"condition"`
}

// ToCloudEvent converts an Event into a CloudEvents 1.0 envelope (§12.1).
func (e Event) ToCloudEvent(sourceURL string) CloudEvent {
	return CloudEvent{
		SpecVersion:     "1.0",
		ID:              strconv.FormatInt(e.ID, 10),
		Source:          sourceURL,
		Type:            EventTypePrefix + e.Type,
		Subject:         e.Subject,
		Time:            time.Unix(e.TS, 0).UTC().Format(time.RFC3339),
		DataContentType: "application/json",
		Data: CloudEventData{
			Severity:  e.Severity,
			Reporter:  e.Reporter,
			Detail:    e.Detail,
			Change:    e.Change,
			Condition: e.Condition,
		},
	}
}

// LookupContext provides read-only state/list lookups needed by context-aware rules
// (such as boot.time history, asset.kind, list contents, and sync record counts).
type LookupContext interface {
	CurrentValue(subject, key string) (string, bool)
	RecentValues(subject, key string, limit int) []string
	ListBody(sha256 string) ([]string, bool)
	SubjectKind(subject string) string
}

// Evaluate applies §12.2 rules to a single state change, stripping any
// ext.<alias>. observer prefix before rule lookup (§6.2, §12.1).
func Evaluate(ctx LookupContext, c Change) []Event {
	_, bareKey, _ := registry.StripObserverPrefix(c.Key)

	var evs []Event
	switch bareKey {
	case "boot.id":
		evs = ruleReboot(ctx, c)
	case "proc1.started":
		if ctx != nil && ctx.SubjectKind(c.Subject) == "container" && c.Existed && !c.Removed {
			evs = []Event{makeEvent(c, "container_restarted", "info", describe(c), nil)}
		}
	case "kernel.release":
		evs = simpleEvent(c, "kernel_changed", "info")
	case "os.version":
		evs = simpleEvent(c, "os_upgraded", "info")
	case "os.id":
		evs = simpleEvent(c, "os_changed", "warn")
	case "pkg.inventory.sha256":
		evs = ruleInventoryDiff(ctx, c, "packages_changed")
	case "pkg.reboot_required":
		evs = ruleRebootRequired(c)
	case "service.version", "app.commit":
		evs = simpleEvent(c, "app_deployed", "info")
	case "app.deps.sha256":
		evs = ruleInventoryDiff(ctx, c, "deps_changed")
	case "tls.cert.sha256":
		evs = simpleEvent(c, "tls_cert_changed", "info")
	case "srv.tls.expiry":
		evs = ruleTLSExpiry(c)
	case "log.syslog", "log.auditd", "log.forwarder":
		evs = ruleLogging(c)
	case "srv.liveness":
		evs = ruleLiveness(c, "liveness")
	case "srv.canary":
		evs = ruleCanary(ctx, c)
	case "srv.os.support_status":
		evs = ruleOSSupport(ctx, c)
	case "agent.version":
		evs = simpleEvent(c, "agent_upgraded", "info")
	default:
		switch {
		case strings.HasPrefix(bareKey, "id."):
			evs = simpleEvent(c, "identity_drift", "warn")
		case strings.HasPrefix(bareKey, "agent.collector."):
			evs = ruleCollector(c, strings.TrimPrefix(bareKey, "agent.collector."))
		case strings.HasPrefix(bareKey, "sync."):
			evs = ruleSync(ctx, c, bareKey)
		case strings.HasPrefix(bareKey, "srv.sync.") && strings.HasSuffix(bareKey, ".freshness"):
			src := strings.TrimSuffix(strings.TrimPrefix(bareKey, "srv.sync."), ".freshness")
			evs = ruleSyncFreshness(c, src)
		case strings.HasPrefix(bareKey, "srv.ext.") && strings.HasSuffix(bareKey, ".liveness"):
			alias := strings.TrimSuffix(strings.TrimPrefix(bareKey, "srv.ext."), ".liveness")
			evs = ruleLiveness(c, "liveness."+alias)
		}
	}

	for i := range evs {
		evs[i].Detail = SanitizeDetail(evs[i].Detail)
	}
	return evs
}

// ApplyPolicy applies [[severity]] overrides from pol using server-authoritative attrs.
func ApplyPolicy(pol *policy.Policy, attrs policy.SubjectAttrs, ev *Event) {
	if pol == nil {
		return
	}
	sev := pol.SeverityFor(ev.Type, ev.Severity, attrs)
	if sev == "suppress" {
		ev.Suppressed = true
	} else {
		ev.Severity = sev
	}
}

// SanitizeDetail strips control characters and caps s at MaxDetailBytes (1 KiB).
func SanitizeDetail(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == 0 || r == '\n' || r == '\r' || r == '\t' || r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
		} else if r == utf8.RuneError {
			b.WriteByte('?')
		} else {
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if len(out) <= MaxDetailBytes {
		return out
	}
	n := MaxDetailBytes
	for n > 0 && !utf8.RuneStart(out[n]) {
		n--
	}
	return out[:n]
}

func makeEvent(c Change, typ, sev, detail string, cond *Condition) Event {
	return Event{
		Subject:   c.Subject,
		Reporter:  c.Reporter,
		Type:      typ,
		Severity:  sev,
		Detail:    detail,
		Change:    &ChangeData{Key: c.Key, Old: c.Old, New: c.New},
		Condition: cond,
	}
}

func condID(subject, name string) string { return subject + "/" + name }

func describe(c Change) string {
	switch {
	case c.Removed:
		return fmt.Sprintf("%s removed (was %q)", c.Key, c.Old)
	case !c.Existed:
		return fmt.Sprintf("%s = %q", c.Key, c.New)
	default:
		return fmt.Sprintf("%s: %q -> %q", c.Key, c.Old, c.New)
	}
}

func simpleEvent(c Change, typ, sev string) []Event {
	if !c.Existed {
		return nil
	}
	return []Event{makeEvent(c, typ, sev, describe(c), nil)}
}

func fmtUnix(s string) string {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n == 0 {
		return "?"
	}
	return time.Unix(n, 0).UTC().Format(time.RFC3339)
}

func ruleReboot(ctx LookupContext, c Change) []Event {
	if !c.Existed || c.Removed {
		return nil
	}
	var newTime, prevTime string
	if ctx != nil {
		vals := ctx.RecentValues(c.Subject, "boot.time", 2)
		if len(vals) > 0 {
			newTime = vals[0]
		}
		if len(vals) > 1 {
			prevTime = vals[1]
		}
	}
	typ := "reboot"
	if ctx != nil && ctx.SubjectKind(c.Subject) == "container" {
		typ = "host_reboot"
	}
	evs := []Event{makeEvent(c, typ, "info",
		fmt.Sprintf("booted %s (previous boot %s)", fmtUnix(newTime), fmtUnix(prevTime)), nil)}

	pt, err1 := strconv.ParseInt(prevTime, 10, 64)
	nt, err2 := strconv.ParseInt(newTime, 10, 64)
	if err1 == nil && err2 == nil && nt < pt {
		evs = append(evs, makeEvent(c, "boot_time_regressed", "warn",
			fmt.Sprintf("new boot %s is older than previous %s: clock problem or asset ID collision", fmtUnix(newTime), fmtUnix(prevTime)), nil))
	}
	return evs
}

func ruleRebootRequired(c Change) []Event {
	switch {
	case c.New == "yes":
		return []Event{makeEvent(c, "reboot_required", "warn", describe(c),
			&Condition{ID: condID(c.Subject, "reboot_required"), State: "firing"})}
	case c.Existed && c.Old == "yes" && (c.New == "no" || c.Removed):
		return []Event{makeEvent(c, "reboot_required", "info", describe(c),
			&Condition{ID: condID(c.Subject, "reboot_required"), State: "resolved"})}
	}
	return nil
}

func ruleLogging(c Change) []Event {
	if !c.Existed {
		return nil
	}
	sev := "info"
	if c.New == "none" || c.New == "stopped" || c.Removed {
		sev = "warn"
	}
	return []Event{makeEvent(c, "logging_changed", sev, describe(c), nil)}
}

func ruleCollector(c Change, name string) []Event {
	switch {
	case c.New == "error":
		return []Event{makeEvent(c, "collector_failed", "warn", describe(c),
			&Condition{ID: condID(c.Subject, "collector."+name), State: "firing"})}
	case c.Existed && c.Old == "error" && c.New == "ok":
		return []Event{makeEvent(c, "collector_recovered", "info", describe(c),
			&Condition{ID: condID(c.Subject, "collector."+name), State: "resolved"})}
	}
	return nil
}

func ruleLiveness(c Change, condName string) []Event {
	switch c.New {
	case "silent":
		return []Event{makeEvent(c, "asset_silent", "warn", "no snapshot within expected interval",
			&Condition{ID: condID(c.Subject, condName), State: "firing"})}
	case "gone":
		return []Event{makeEvent(c, "asset_gone", "info", "ephemeral asset stopped reporting", nil)}
	case "alive":
		if c.Existed && (c.Old == "silent" || c.Old == "gone") {
			var cond *Condition
			if c.Old == "silent" {
				cond = &Condition{ID: condID(c.Subject, condName), State: "resolved"}
			}
			return []Event{makeEvent(c, "asset_returned", "info", "reporting again after being "+c.Old, cond)}
		}
	}
	return nil
}

func ruleCanary(ctx LookupContext, c Change) []Event {
	switch {
	case c.New == "missing":
		where := "none"
		if ctx != nil {
			if local, ok := ctx.CurrentValue(c.Subject, "log.canary.local"); ok && local == "found" {
				where = "local"
			}
		}
		return []Event{makeEvent(c, "canary_missing", "warn",
			fmt.Sprintf("log canary did not arrive through pipeline (last seen: %s)", where),
			&Condition{ID: condID(c.Subject, "canary"), State: "firing"})}
	case c.New == "ok" && c.Existed && c.Old == "missing":
		return []Event{makeEvent(c, "canary_recovered", "info", "log canary arriving again",
			&Condition{ID: condID(c.Subject, "canary"), State: "resolved"})}
	}
	return nil
}

func ruleTLSExpiry(c Change) []Event {
	switch c.New {
	case "soon":
		return []Event{makeEvent(c, "tls_cert_expiring", "warn", "TLS certificate expiring soon",
			&Condition{ID: condID(c.Subject, "tls_expiry"), State: "firing"})}
	case "expired":
		return []Event{makeEvent(c, "tls_cert_expired", "crit", "TLS certificate expired",
			&Condition{ID: condID(c.Subject, "tls_expiry"), State: "firing"})}
	case "ok":
		if c.Existed && (c.Old == "soon" || c.Old == "expired") {
			return []Event{makeEvent(c, "tls_cert_changed", "info", "TLS certificate expiry healthy again",
				&Condition{ID: condID(c.Subject, "tls_expiry"), State: "resolved"})}
		}
	}
	return nil
}

func ruleOSSupport(ctx LookupContext, c Change) []Event {
	eolDate := "unknown"
	if ctx != nil {
		if d, ok := ctx.CurrentValue(c.Subject, "srv.os.eol_date"); ok && d != "" {
			eolDate = d
		}
	}
	switch c.New {
	case "eol_soon":
		return []Event{makeEvent(c, "os_eol_soon", "warn",
			fmt.Sprintf("base OS reaches end of support on %s", eolDate),
			&Condition{ID: condID(c.Subject, "os_eol"), State: "firing"})}
	case "eol":
		return []Event{makeEvent(c, "os_eol", "crit",
			fmt.Sprintf("base OS reached end of support on %s", eolDate),
			&Condition{ID: condID(c.Subject, "os_eol"), State: "firing"})}
	case "supported":
		if c.Existed && (c.Old == "eol_soon" || c.Old == "eol") {
			return []Event{makeEvent(c, "os_supported", "info",
				fmt.Sprintf("base OS is now supported through %s", eolDate),
				&Condition{ID: condID(c.Subject, "os_eol"), State: "resolved"})}
		}
	}
	return nil
}

func ruleSync(ctx LookupContext, c Change, bareKey string) []Event {
	rest := strings.TrimPrefix(bareKey, "sync.")
	src, field, ok := strings.Cut(rest, ".")
	if !ok || src == "" {
		return nil
	}
	switch field {
	case "status":
		switch {
		case c.New == "error":
			return []Event{makeEvent(c, "sync_failed", "warn", describe(c),
				&Condition{ID: condID(c.Subject, "sync."+src), State: "firing"})}
		case c.Existed && c.Old == "error" && c.New == "ok":
			return []Event{makeEvent(c, "sync_recovered", "info", describe(c),
				&Condition{ID: condID(c.Subject, "sync."+src), State: "resolved"})}
		}
	case "upstream_version":
		if !c.Existed {
			return nil
		}
		detail := describe(c)
		if ctx != nil {
			recs := ctx.RecentValues(c.Subject, "sync."+src+".records", 2)
			if len(recs) == 2 {
				detail += fmt.Sprintf(" (records %s -> %s)", recs[1], recs[0])
			} else if len(recs) == 1 {
				detail += fmt.Sprintf(" (records %s)", recs[0])
			}
		}
		return []Event{makeEvent(c, "upstream_changed", "info", detail, nil)}
	}
	return nil
}

func ruleSyncFreshness(c Change, src string) []Event {
	switch {
	case c.New == "stale":
		return []Event{makeEvent(c, "sync_stale", "warn", fmt.Sprintf("sync %s is stale", src),
			&Condition{ID: condID(c.Subject, "sync_fresh."+src), State: "firing"})}
	case c.Existed && c.Old == "stale" && c.New == "ok":
		return []Event{makeEvent(c, "sync_fresh", "info", fmt.Sprintf("sync %s is fresh again", src),
			&Condition{ID: condID(c.Subject, "sync_fresh."+src), State: "resolved"})}
	}
	return nil
}

func ruleInventoryDiff(ctx LookupContext, c Change, eventType string) []Event {
	if !c.Existed || c.Removed {
		return nil
	}
	var oldItems, newItems []string
	if ctx != nil {
		oldItems, _ = ctx.ListBody(c.Old)
		newItems, _ = ctx.ListBody(c.New)
	}
	oldMap := purlVersionMap(oldItems)
	newMap := purlVersionMap(newItems)

	var added, removed, changed []string
	for k, nv := range newMap {
		if ov, ok := oldMap[k]; !ok {
			added = append(added, k+"@"+nv)
		} else if ov != nv {
			changed = append(changed, k+" "+ov+"->"+nv)
		}
	}
	for k, ov := range oldMap {
		if _, ok := newMap[k]; !ok {
			removed = append(removed, k+"@"+ov)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	sort.Strings(changed)

	var b strings.Builder
	fmt.Fprintf(&b, "+%d -%d ~%d", len(added), len(removed), len(changed))
	appendList := func(sign string, items []string) {
		for i, s := range items {
			if i == 8 {
				fmt.Fprintf(&b, "; %s...%d more", sign, len(items)-i)
				return
			}
			fmt.Fprintf(&b, "; %s%s", sign, s)
		}
	}
	appendList("~", changed)
	appendList("+", added)
	appendList("-", removed)
	return []Event{makeEvent(c, eventType, "info", b.String(), nil)}
}

// purlVersionMap maps purl package identity (without version) to version,
// preserving multi-version packages (e.g. RPM kernels) by keeping distinct
// full purls when multiple versions share the same base key.
func purlVersionMap(items []string) map[string]string {
	m := make(map[string]string, len(items))
	counts := make(map[string]int, len(items))
	type parsed struct{ base, ver, full string }
	list := make([]parsed, 0, len(items))
	for _, p := range items {
		base, ver := splitPURLVersion(p)
		counts[base]++
		list = append(list, parsed{base, ver, p})
	}
	for _, it := range list {
		if counts[it.base] > 1 {
			m[it.full] = it.ver
		} else {
			m[it.base] = it.ver
		}
	}
	return m
}

func splitPURLVersion(p string) (base, ver string) {
	noFrag, _, _ := strings.Cut(p, "#")
	pathPart, quals, _ := strings.Cut(noFrag, "?")
	lastSlash := strings.LastIndexByte(pathPart, '/')
	namePart := pathPart
	prefix := ""
	if lastSlash >= 0 {
		prefix = pathPart[:lastSlash+1]
		namePart = pathPart[lastSlash+1:]
	}
	name, v, hasAt := strings.Cut(namePart, "@")
	if !hasAt {
		return p, ""
	}
	// Include arch qualifier if present so multi-arch packages stay distinct.
	arch := ""
	if quals != "" {
		for _, pair := range strings.Split(quals, "&") {
			if a, ok := strings.CutPrefix(pair, "arch="); ok {
				arch = ":" + a
				break
			}
		}
	}
	return prefix + name + arch, v
}

// MarshalJSONFields serializes Change and Condition for SQLite storage.
func MarshalJSONFields(e Event) (changeJSON, condJSON string) {
	if e.Change != nil {
		if b, err := json.Marshal(e.Change); err == nil {
			changeJSON = string(b)
		}
	}
	if e.Condition != nil {
		if b, err := json.Marshal(e.Condition); err == nil {
			condJSON = string(b)
		}
	}
	return changeJSON, condJSON
}
