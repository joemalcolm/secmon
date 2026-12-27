package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

type assetRow struct {
	ID         string
	FirstSeen  int64
	LastSeen   int64
	RemoteAddr string
	State      map[string]string
}

type eventRow struct {
	ID       int64  `json:"id"`
	TS       int64  `json:"ts"`
	Asset    string `json:"asset"`
	Type     string `json:"type"`
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
}

type stateRow struct {
	Key       string
	Value     string
	ValidFrom int64
	ValidTo   sql.NullInt64
}

func registerWeb(mux *http.ServeMux, st *Store) {
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		assets, err := st.assets()
		if err != nil {
			serverError(w, err)
			return
		}
		events, err := st.events("", 0, 100)
		if err != nil {
			serverError(w, err)
			return
		}
		render(w, "overview", map[string]any{"Assets": assets, "Events": events, "Now": time.Now().Unix()})
	})

	mux.HandleFunc("GET /asset", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		a, err := st.asset(id)
		if err == sql.ErrNoRows {
			http.NotFound(w, r)
			return
		} else if err != nil {
			serverError(w, err)
			return
		}
		current, history, err := st.stateRows(id)
		if err != nil {
			serverError(w, err)
			return
		}
		events, err := st.events(id, 0, 200)
		if err != nil {
			serverError(w, err)
			return
		}
		render(w, "asset", map[string]any{"A": a, "Current": current, "History": history, "Events": events, "Now": time.Now().Unix()})
	})

	mux.HandleFunc("GET /blob/{sha}", func(w http.ResponseWriter, r *http.Request) {
		var body string
		if err := st.db.QueryRow(`SELECT body FROM blobs WHERE sha256 = ?`, r.PathValue("sha")).Scan(&body); err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte(body))
	})

	// JSON read API. /v1/events?since=<id> lets other consumers tail events.
	mux.HandleFunc("GET /v1/assets", func(w http.ResponseWriter, r *http.Request) {
		assets, err := st.assets()
		if err != nil {
			serverError(w, err)
			return
		}
		writeJSON(w, assets)
	})
	mux.HandleFunc("GET /v1/events", func(w http.ResponseWriter, r *http.Request) {
		since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
		events, err := st.events(r.URL.Query().Get("asset"), since, 1000)
		if err != nil {
			serverError(w, err)
			return
		}
		writeJSON(w, events)
	})
}

func (s *Store) assets() ([]assetRow, error) {
	rows, err := s.db.Query(`SELECT id, first_seen, last_seen, remote_addr FROM assets ORDER BY id`)
	if err != nil {
		return nil, err
	}
	var out []assetRow
	idx := map[string]int{}
	for rows.Next() {
		var a assetRow
		if err := rows.Scan(&a.ID, &a.FirstSeen, &a.LastSeen, &a.RemoteAddr); err != nil {
			rows.Close()
			return nil, err
		}
		a.State = map[string]string{}
		idx[a.ID] = len(out)
		out = append(out, a)
	}
	rows.Close()
	rows, err = s.db.Query(`SELECT asset, key, value FROM state WHERE valid_to IS NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, k, v string
		if err := rows.Scan(&id, &k, &v); err != nil {
			return nil, err
		}
		if i, ok := idx[id]; ok {
			out[i].State[k] = v
		}
	}
	return out, rows.Err()
}

func (s *Store) asset(id string) (assetRow, error) {
	a := assetRow{ID: id}
	err := s.db.QueryRow(`SELECT first_seen, last_seen, remote_addr FROM assets WHERE id = ?`, id).Scan(&a.FirstSeen, &a.LastSeen, &a.RemoteAddr)
	if err != nil {
		return a, err
	}
	a.State, err = currentState(s.db, id)
	return a, err
}

func (s *Store) stateRows(id string) (current, history []stateRow, err error) {
	rows, err := s.db.Query(`SELECT key, value, valid_from, valid_to FROM state WHERE asset = ? ORDER BY valid_from DESC, key LIMIT 2000`, id)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	seen := map[string]int{}
	for rows.Next() {
		var r stateRow
		if err := rows.Scan(&r.Key, &r.Value, &r.ValidFrom, &r.ValidTo); err != nil {
			return nil, nil, err
		}
		if !r.ValidTo.Valid {
			current = append(current, r)
		}
		seen[r.Key]++
		history = append(history, r)
	}
	// History is only interesting for keys that have actually changed.
	h := history[:0]
	for _, r := range history {
		if seen[r.Key] > 1 || r.ValidTo.Valid {
			h = append(h, r)
		}
	}
	sort.Slice(current, func(i, j int) bool { return current[i].Key < current[j].Key })
	return current, h, rows.Err()
}

func (s *Store) events(asset string, since int64, limit int) ([]eventRow, error) {
	q := `SELECT id, ts, asset, type, severity, detail FROM events WHERE id > ?`
	args := []any{since}
	if asset != "" {
		q += ` AND asset = ?`
		args = append(args, asset)
	}
	if since > 0 {
		q += ` ORDER BY id ASC LIMIT ?`
	} else {
		q += ` ORDER BY id DESC LIMIT ?`
	}
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []eventRow{}
	for rows.Next() {
		var e eventRow
		if err := rows.Scan(&e.ID, &e.TS, &e.Asset, &e.Type, &e.Severity, &e.Detail); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func serverError(w http.ResponseWriter, err error) {
	log.Printf("web: %v", err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}

func render(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.ExecuteTemplate(w, name, data); err != nil {
		log.Printf("template %s: %v", name, err)
	}
}

func ago(now, t int64) string {
	d := time.Duration(now-t) * time.Second
	switch {
	case t == 0:
		return "never"
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}

var tmpl = template.Must(template.New("").Funcs(template.FuncMap{
	"ago": ago,
	"ts":  func(t int64) string { return time.Unix(t, 0).UTC().Format("2006-01-02 15:04:05Z") },
	"unix": func(s string) string {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n == 0 {
			return s
		}
		return time.Unix(n, 0).UTC().Format("2006-01-02 15:04Z")
	},
	"isTime": func(k string) bool { return k == "boot.time" || strings.HasSuffix(k, ".started") },
	"isBlob": func(k string) bool { return strings.HasSuffix(k, ".sha256") },
	"short": func(s string) string {
		if len(s) > 16 {
			return s[:12] + "…"
		}
		return s
	},
	"dict": func(kv ...any) map[string]any {
		m := map[string]any{}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	},
}).Parse(templates))

const templates = `
{{define "head"}}<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="30">
<title>{{.}}</title>
<style>
:root { --bg:#fbfbfa; --fg:#1d1d1b; --muted:#6b6b66; --line:#e3e3df; --card:#fff;
        --ok:#1f7a4d; --okbg:#e3f3ea; --warn:#9a5b00; --warnbg:#fdf0d9; --bad:#b42318; --badbg:#fde8e6; --link:#2457c5; }
@media (prefers-color-scheme: dark) { :root { --bg:#161615; --fg:#e8e8e3; --muted:#9a9a93; --line:#2c2c2a; --card:#1d1d1c;
        --ok:#6fcf97; --okbg:#173326; --warn:#f2b85b; --warnbg:#3a2a10; --bad:#f58b80; --badbg:#3d1714; --link:#86a8f0; } }
body { background:var(--bg); color:var(--fg); font:14px/1.45 ui-sans-serif, system-ui, sans-serif; margin:0; padding:24px 16px; }
main { max-width:1200px; margin:0 auto; }
h1 { font-size:20px; margin:0 0 4px; } h2 { font-size:15px; margin:28px 0 8px; }
.sub { color:var(--muted); margin-bottom:16px; }
a { color:var(--link); text-decoration:none; } a:hover { text-decoration:underline; }
.scroll { overflow-x:auto; background:var(--card); border:1px solid var(--line); border-radius:8px; }
table { border-collapse:collapse; width:100%; }
th, td { text-align:left; padding:6px 10px; border-bottom:1px solid var(--line); vertical-align:top; white-space:nowrap; }
th { color:var(--muted); font-weight:500; font-size:12px; }
tr:last-child td { border-bottom:0; }
td.wrap { white-space:normal; word-break:break-word; }
code, .mono { font:12.5px ui-monospace, SFMono-Regular, Menlo, monospace; }
.pill { display:inline-block; padding:1px 8px; border-radius:99px; font-size:12px; }
.ok { color:var(--ok); background:var(--okbg); } .warn { color:var(--warn); background:var(--warnbg); }
.bad { color:var(--bad); background:var(--badbg); } .info, .na { color:var(--muted); }
.muted { color:var(--muted); }
</style></head><body><main>{{end}}

{{define "status"}}{{if eq . "alive" "ok"}}<span class="pill ok">{{.}}</span>{{else if eq . "silent" "missing"}}<span class="pill bad">{{.}}</span>{{else if eq . "gone"}}<span class="pill na">{{.}}</span>{{else if .}}<span class="pill warn">{{.}}</span>{{else}}<span class="muted">–</span>{{end}}{{end}}

{{define "events"}}<div class="scroll"><table>
<tr><th>when</th>{{if not .One}}<th>asset</th>{{end}}<th>event</th><th>detail</th></tr>
{{range .Events}}<tr><td title="{{ts .TS}}">{{ago $.Now .TS}}</td>
{{if not $.One}}<td class="mono"><a href="/asset?id={{.Asset}}">{{.Asset}}</a></td>{{end}}
<td><span class="pill {{.Severity}}">{{.Type}}</span></td><td class="wrap">{{.Detail}}</td></tr>
{{else}}<tr><td colspan="4" class="muted">no events yet</td></tr>{{end}}
</table></div>{{end}}

{{define "overview"}}{{template "head" "secmon"}}
<h1>secmon</h1><div class="sub">{{len .Assets}} assets · refreshes every 30s</div>
<div class="scroll"><table>
<tr><th>asset</th><th>kind</th><th>host</th><th>os</th><th>kernel</th><th>booted</th><th>last seen</th><th>liveness</th><th>log canary</th><th>logging</th><th>pkgs</th><th>reboot req.</th></tr>
{{range .Assets}}{{$s := .State}}<tr>
<td class="mono"><a href="/asset?id={{.ID}}">{{.ID}}</a></td>
<td>{{index $s "asset.kind"}}{{with index $s "asset.lifecycle"}} <span class="muted">({{.}})</span>{{end}}</td>
<td>{{index $s "asset.hostname"}}</td>
<td>{{index $s "os.pretty_name"}}</td>
<td class="mono">{{index $s "kernel.release"}}</td>
<td>{{unix (index $s "boot.time")}}</td>
<td title="{{ts .LastSeen}}">{{ago $.Now .LastSeen}}</td>
<td>{{template "status" index $s "srv.liveness"}}</td>
<td>{{template "status" index $s "srv.canary"}}</td>
<td>{{index $s "log.syslog"}} / {{index $s "log.forwarder"}}</td>
<td>{{index $s "pkg.inventory.lines"}}</td>
<td>{{with index $s "pkg.reboot_required"}}{{if eq . "yes"}}<span class="pill warn">yes</span>{{else}}{{.}}{{end}}{{end}}</td>
</tr>{{else}}<tr><td colspan="12" class="muted">no assets have reported yet</td></tr>{{end}}
</table></div>
<h2>Recent events</h2>
{{template "events" .}}
</main></body></html>{{end}}

{{define "asset"}}{{template "head" .A.ID}}
<div class="sub"><a href="/">← all assets</a></div>
<h1 class="mono">{{.A.ID}}</h1>
<div class="sub">first seen {{ts .A.FirstSeen}} · last seen {{ago .Now .A.LastSeen}} from {{.A.RemoteAddr}} ·
liveness {{template "status" index .A.State "srv.liveness"}} · log canary {{template "status" index .A.State "srv.canary"}}</div>
<h2>Events</h2>
{{template "events" (dict "Events" .Events "Now" .Now "One" true)}}
<h2>Current state</h2>
<div class="scroll"><table><tr><th>key</th><th>value</th><th>since</th></tr>
{{range .Current}}<tr><td class="mono">{{.Key}}</td>
<td class="wrap mono">{{if isBlob .Key}}<a href="/blob/{{.Value}}">{{short .Value}}</a>{{else if isTime .Key}}{{.Value}} <span class="muted">({{unix .Value}})</span>{{else}}{{.Value}}{{end}}</td>
<td title="{{ts .ValidFrom}}">{{ago $.Now .ValidFrom}}</td></tr>{{end}}
</table></div>
<h2>Change history</h2>
<div class="scroll"><table><tr><th>from</th><th>to</th><th>key</th><th>value</th></tr>
{{range .History}}<tr><td>{{ts .ValidFrom}}</td><td>{{if .ValidTo.Valid}}{{ts .ValidTo.Int64}}{{else}}<span class="muted">current</span>{{end}}</td>
<td class="mono">{{.Key}}</td><td class="wrap mono">{{if isBlob .Key}}<a href="/blob/{{.Value}}">{{short .Value}}</a>{{else}}{{.Value}}{{end}}</td></tr>
{{else}}<tr><td colspan="4" class="muted">nothing has changed yet</td></tr>{{end}}
</table></div>
</main></body></html>{{end}}
`
