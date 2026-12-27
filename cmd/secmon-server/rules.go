package main

import (
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"
)

// A rule looks at one state change and may turn it into events. Changes with
// no matching rule are still in the state history; they just aren't events.
type rule func(tx *sql.Tx, c Change) ([]Event, error)

var rulesByKey = map[string]rule{
	"boot.id":              ruleReboot,
	"proc1.started":        onlyKind("container", simple("container_restarted", "info")),
	"kernel.release":       simple("kernel_changed", "info"),
	"os.id":                simple("os_changed", "warn"),
	"os.version_id":        simple("os_upgraded", "info"),
	"pkg.inventory.sha256": rulePackages,
	"pkg.reboot_required":  whenNew("yes", "reboot_required", "warn"),
	"log.syslog":           ruleLogging,
	"log.auditd":           ruleLogging,
	"log.forwarder":        ruleLogging,
	"id.machine_id":        simple("identity_drift", "warn"),
	"id.dmi_uuid":          simple("identity_drift", "warn"),
	"id.container_id":      simple("identity_drift", "warn"),
	"agent.version":        simple("agent_upgraded", "info"),
	"srv.liveness":         ruleLiveness,
	"srv.canary":           ruleCanary,
}

var rulesByPrefix = map[string]rule{
	"agent.collector.": ruleCollector,
}

func applyRules(tx *sql.Tx, c Change) ([]Event, error) {
	if r, ok := rulesByKey[c.Key]; ok {
		return r(tx, c)
	}
	for p, r := range rulesByPrefix {
		if strings.HasPrefix(c.Key, p) {
			return r(tx, c)
		}
	}
	return nil, nil
}

func describe(c Change) string {
	switch {
	case c.Removed:
		return fmt.Sprintf("%s removed (was %q)", c.Key, c.Old)
	case !c.Existed:
		return fmt.Sprintf("%s = %q", c.Key, c.New)
	default:
		return fmt.Sprintf("%s: %q → %q", c.Key, c.Old, c.New)
	}
}

// simple fires on any change to an existing key (not on first sight).
func simple(typ, sev string) rule {
	return func(_ *sql.Tx, c Change) ([]Event, error) {
		if !c.Existed {
			return nil, nil
		}
		return []Event{{c.Asset, typ, sev, describe(c)}}, nil
	}
}

// whenNew fires whenever the key takes the given value, including first sight.
func whenNew(value, typ, sev string) rule {
	return func(_ *sql.Tx, c Change) ([]Event, error) {
		if c.New != value {
			return nil, nil
		}
		return []Event{{c.Asset, typ, sev, describe(c)}}, nil
	}
}

func onlyKind(kind string, r rule) rule {
	return func(tx *sql.Tx, c Change) ([]Event, error) {
		var k string
		tx.QueryRow(`SELECT value FROM state WHERE asset = ? AND key = 'asset.kind' AND valid_to IS NULL`, c.Asset).Scan(&k)
		if k != kind {
			return nil, nil
		}
		return r(tx, c)
	}
}

func fmtUnix(s string) string {
	n, err := parseInt(s)
	if err != nil || n == 0 {
		return "?"
	}
	return time.Unix(n, 0).UTC().Format(time.RFC3339)
}

func ruleReboot(tx *sql.Tx, c Change) ([]Event, error) {
	if !c.Existed || c.Removed {
		return nil, nil
	}
	// Rules run after the whole snapshot is applied, so the newest boot.time
	// row is this boot and the one before it is the previous boot.
	var prevTime, newTime string
	rows, err := tx.Query(`SELECT value FROM state WHERE asset = ? AND key = 'boot.time' ORDER BY valid_from DESC LIMIT 2`, c.Asset)
	if err != nil {
		return nil, err
	}
	var vals []string
	for rows.Next() {
		var v string
		rows.Scan(&v)
		vals = append(vals, v)
	}
	rows.Close()
	if len(vals) > 0 {
		newTime = vals[0]
	}
	if len(vals) > 1 {
		prevTime = vals[1]
	}
	// A container shares its host's kernel: a new boot.id there means the
	// host rebooted, which may be the only sign of the host we ever get.
	typ := "reboot"
	var kind string
	tx.QueryRow(`SELECT value FROM state WHERE asset = ? AND key = 'asset.kind' AND valid_to IS NULL`, c.Asset).Scan(&kind)
	if kind == "container" {
		typ = "host_reboot"
	}
	evs := []Event{{c.Asset, typ, "info",
		fmt.Sprintf("booted %s (previous boot %s)", fmtUnix(newTime), fmtUnix(prevTime))}}
	pt, err1 := parseInt(prevTime)
	nt, err2 := parseInt(newTime)
	if err1 == nil && err2 == nil && nt < pt {
		evs = append(evs, Event{c.Asset, "boot_time_regressed", "warn",
			fmt.Sprintf("new boot %s is older than previous %s: clock problem, or two assets share this id", fmtUnix(newTime), fmtUnix(prevTime))})
	}
	return evs, nil
}

func ruleLogging(_ *sql.Tx, c Change) ([]Event, error) {
	if !c.Existed {
		return nil, nil
	}
	sev := "info"
	if c.New == "none" || c.New == "stopped" || c.Removed {
		sev = "warn"
	}
	return []Event{{c.Asset, "logging_changed", sev, describe(c)}}, nil
}

func ruleCollector(_ *sql.Tx, c Change) ([]Event, error) {
	switch {
	case c.New == "error":
		return []Event{{c.Asset, "collector_failed", "warn", describe(c)}}, nil
	case c.Existed && c.Old == "error" && c.New == "ok":
		return []Event{{c.Asset, "collector_recovered", "info", describe(c)}}, nil
	}
	return nil, nil
}

func ruleLiveness(_ *sql.Tx, c Change) ([]Event, error) {
	switch c.New {
	case "silent":
		return []Event{{c.Asset, "asset_silent", "warn", "no snapshot within the expected interval"}}, nil
	case "gone":
		return []Event{{c.Asset, "asset_gone", "info", "ephemeral asset stopped reporting"}}, nil
	case "alive":
		if c.Existed {
			return []Event{{c.Asset, "asset_returned", "info", "reporting again after being " + c.Old}}, nil
		}
	}
	return nil, nil
}

func ruleCanary(_ *sql.Tx, c Change) ([]Event, error) {
	switch {
	case c.New == "missing":
		return []Event{{c.Asset, "canary_missing", "warn", "log canary did not arrive through the logging pipeline"}}, nil
	case c.New == "ok" && c.Existed:
		return []Event{{c.Asset, "canary_recovered", "info", "log canary arriving again"}}, nil
	}
	return nil, nil
}

// rulePackages diffs the old and new inventories and summarises the change.
func rulePackages(tx *sql.Tx, c Change) ([]Event, error) {
	if !c.Existed || c.Removed {
		return nil, nil
	}
	oldInv, err := loadInventory(tx, c.Old)
	if err != nil {
		return nil, err
	}
	newInv, err := loadInventory(tx, c.New)
	if err != nil {
		return nil, err
	}
	var added, removed, changed []string
	for k, nv := range newInv {
		if ov, ok := oldInv[k]; !ok {
			added = append(added, k+" "+nv)
		} else if ov != nv {
			changed = append(changed, k+" "+ov+" → "+nv)
		}
	}
	for k, ov := range oldInv {
		if _, ok := newInv[k]; !ok {
			removed = append(removed, k+" "+ov)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	sort.Strings(changed)
	var b strings.Builder
	fmt.Fprintf(&b, "+%d -%d ~%d", len(added), len(removed), len(changed))
	list := func(sign string, items []string) {
		for i, s := range items {
			if i == 8 {
				fmt.Fprintf(&b, "; %s…%d more", sign, len(items)-i)
				return
			}
			fmt.Fprintf(&b, "; %s%s", sign, s)
		}
	}
	list("~", changed)
	list("+", added)
	list("-", removed)
	return []Event{{c.Asset, "packages_changed", "info", b.String()}}, nil
}

// loadInventory maps "name:arch" to version from a package inventory blob.
func loadInventory(tx *sql.Tx, sha string) (map[string]string, error) {
	var body string
	err := tx.QueryRow(`SELECT body FROM blobs WHERE sha256 = ?`, sha).Scan(&body)
	if err == sql.ErrNoRows {
		return map[string]string{}, nil
	} else if err != nil {
		return nil, err
	}
	inv := map[string]string{}
	for _, line := range strings.Split(body, "\n") {
		f := strings.Split(line, "\t")
		if len(f) < 3 || f[0] == "" {
			continue
		}
		inv[f[0]+":"+f[2]] = f[1]
	}
	return inv, nil
}
