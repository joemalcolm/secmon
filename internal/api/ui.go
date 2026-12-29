package api

import (
	"html/template"
	"net/http"
	"net/url"
	"time"

	"github.com/joemalcolm/secmon/internal/rules"
	"github.com/joemalcolm/secmon/internal/store"
)

var uiFuncs = template.FuncMap{
	"fmtTime": func(ts int64) string {
		if ts <= 0 {
			return "-"
		}
		return time.Unix(ts, 0).UTC().Format(time.RFC3339)
	},
	"fmtTimePtr": func(ts *int64) string {
		if ts == nil || *ts <= 0 {
			return "-"
		}
		return time.Unix(*ts, 0).UTC().Format(time.RFC3339)
	},
	"urlQuery": url.QueryEscape,
}

var overviewTmpl = template.Must(template.New("overview").Funcs(uiFuncs).Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>secmon — Fleet Overview</title>
<style>
body { font-family: system-ui, sans-serif; margin: 1.5rem; color: #111; background: #fff; }
table { border-collapse: collapse; width: 100%; margin: 1rem 0 2rem; font-size: 0.9rem; }
th, td { border: 1px solid #ddd; padding: 0.4rem 0.6rem; text-align: left; }
th { background: #f4f4f4; }
.crit { color: #b00020; font-weight: 600; }
.warn { color: #9a5b00; font-weight: 600; }
.ok { color: #0b6b2c; }
.cards { display: flex; gap: 1rem; flex-wrap: wrap; margin-bottom: 1.5rem; }
.card { border: 1px solid #ddd; padding: 0.75rem 1rem; border-radius: 4px; min-width: 140px; }
</style>
</head>
<body>
<h1>secmon Fleet Overview</h1>
<div class="cards">
  <div class="card"><strong>Assets</strong><div>{{.Summary.TotalAssets}}</div></div>
  <div class="card"><strong>Distinct Open CVEs</strong><div>{{.Summary.DistinctOpenCVEs}}</div></div>
  <div class="card"><strong>Open KEV Findings</strong><div class="{{if gt .Summary.OpenKEVFindings 0}}crit{{end}}">{{.Summary.OpenKEVFindings}}</div></div>
  <div class="card"><strong>Firing Conditions</strong><div>{{len .Conditions}}</div></div>
</div>

<h2>Assets</h2>
<table>
<thead><tr>
  <th>Asset ID</th><th>Group</th><th>Profile</th><th>Liveness</th><th>Canary</th>
  <th>OS</th><th>OS EOL</th><th>OS Status</th><th>Vulns (crit/warn/cves)</th><th>Last Seen</th>
</tr></thead>
<tbody>
{{range .Assets}}
<tr>
  <td><a href="/asset?id={{urlQuery .ID}}">{{.ID}}</a></td>
  <td>{{.Group}}</td>
  <td>{{.Profile}}</td>
  <td>{{index .State "srv.liveness"}}</td>
  <td>{{index .State "srv.canary"}}</td>
  <td>{{index .State "os.id"}} {{index .State "os.version"}}</td>
  <td>{{index .State "srv.os.eol_date"}}</td>
  <td>{{index .State "srv.os.support_status"}}</td>
  <td>{{index .State "srv.vuln.count.crit"}} / {{index .State "srv.vuln.count.warn"}} / {{index .State "srv.vuln.cve_count"}}</td>
  <td>{{fmtTime .LastSeen}}</td>
</tr>
{{end}}
</tbody>
</table>

<h2>Firing Conditions</h2>
<table>
<thead><tr><th>Subject</th><th>Condition</th><th>Severity</th><th>Updated</th></tr></thead>
<tbody>
{{range .Conditions}}
<tr>
  <td><a href="/asset?id={{urlQuery .Subject}}">{{.Subject}}</a></td>
  <td>{{.CondID}}</td>
  <td class="{{.Severity}}">{{.Severity}}</td>
  <td>{{fmtTime .UpdatedAt}}</td>
</tr>
{{end}}
</tbody>
</table>

<h2>Recent Events</h2>
<table>
<thead><tr><th>ID</th><th>Time</th><th>Subject</th><th>Type</th><th>Severity</th><th>Detail</th></tr></thead>
<tbody>
{{range .Events}}
<tr>
  <td>{{.ID}}</td>
  <td>{{fmtTime .TS}}</td>
  <td><a href="/asset?id={{urlQuery .Subject}}">{{.Subject}}</a></td>
  <td>{{.Type}}</td>
  <td class="{{.Severity}}">{{.Severity}}</td>
  <td>{{.Detail}}</td>
</tr>
{{end}}
</tbody>
</table>
</body>
</html>`))

var assetTmpl = template.Must(template.New("asset").Funcs(uiFuncs).Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>secmon — {{.Detail.Asset.ID}}</title>
<style>
body { font-family: system-ui, sans-serif; margin: 1.5rem; color: #111; background: #fff; }
table { border-collapse: collapse; width: 100%; margin: 1rem 0 2rem; font-size: 0.9rem; }
th, td { border: 1px solid #ddd; padding: 0.4rem 0.6rem; text-align: left; }
th { background: #f4f4f4; }
.crit { color: #b00020; font-weight: 600; }
.warn { color: #9a5b00; font-weight: 600; }
</style>
</head>
<body>
<p><a href="/">&larr; Fleet Overview</a></p>
<h1>{{.Detail.Asset.ID}}</h1>
<p>
  <strong>Group:</strong> {{.Detail.Asset.Group}} |
  <strong>Kind:</strong> {{.Detail.Asset.Kind}} |
  <strong>Profile:</strong> {{.Detail.Asset.Profile}} |
  <strong>Support Tier:</strong> {{.Detail.Asset.SupportTier}} |
  <strong>OS EOL:</strong> {{index .Detail.Asset.State "srv.os.eol_date"}} ({{index .Detail.Asset.State "srv.os.support_status"}})
</p>

<h2>Open Vulnerabilities ({{len .CVEs}} CVEs)</h2>
<table>
<thead><tr><th>Advisory</th><th>CVEs</th><th>Package</th><th>Fixed</th><th>Severity</th><th>KEV</th><th>CVSS</th></tr></thead>
<tbody>
{{range .Findings}}
<tr>
  <td>{{.ID}}</td>
  <td>{{range $i, $c := .CVEs}}{{if $i}}, {{end}}{{$c}}{{end}}</td>
  <td>{{.PURL}}</td>
  <td>{{.Fixed}}</td>
  <td class="{{.Severity}}">{{.Severity}}</td>
  <td>{{if .KEV}}YES{{else}}no{{end}}</td>
  <td>{{.CVSS}}</td>
</tr>
{{end}}
</tbody>
</table>

<h2>Firing Conditions</h2>
<table>
<thead><tr><th>Condition</th><th>Severity</th><th>Updated</th></tr></thead>
<tbody>
{{range .Detail.Conditions}}
<tr>
  <td>{{.CondID}}</td>
  <td class="{{.Severity}}">{{.Severity}}</td>
  <td>{{fmtTime .UpdatedAt}}</td>
</tr>
{{end}}
</tbody>
</table>

<h2>Current State ({{len .Detail.Current}} keys)</h2>
<table>
<thead><tr><th>Key</th><th>Value</th><th>Valid From</th><th>Reporter</th><th>Collector</th></tr></thead>
<tbody>
{{range .Detail.Current}}
<tr>
  <td>{{.Key}}</td>
  <td>{{.Value}}</td>
  <td>{{fmtTime .ValidFrom}}</td>
  <td>{{.Reporter}}</td>
  <td>{{.Collector}}</td>
</tr>
{{end}}
</tbody>
</table>

<h2>Change History ({{len .Detail.History}} entries)</h2>
<table>
<thead><tr><th>Key</th><th>Value</th><th>Valid From</th><th>Valid To</th><th>Reporter</th></tr></thead>
<tbody>
{{range .Detail.History}}
<tr>
  <td>{{.Key}}</td>
  <td>{{.Value}}</td>
  <td>{{fmtTime .ValidFrom}}</td>
  <td>{{fmtTimePtr .ValidTo}}</td>
  <td>{{.Reporter}}</td>
</tr>
{{end}}
</tbody>
</table>

<h2>Recent Events</h2>
<table>
<thead><tr><th>ID</th><th>Time</th><th>Type</th><th>Severity</th><th>Detail</th></tr></thead>
<tbody>
{{range .Detail.Events}}
<tr>
  <td>{{.ID}}</td>
  <td>{{fmtTime .TS}}</td>
  <td>{{.Type}}</td>
  <td class="{{.Severity}}">{{.Severity}}</td>
  <td>{{.Detail}}</td>
</tr>
{{end}}
</tbody>
</table>
</body>
</html>`))

type overviewData struct {
	Summary    *store.FleetSummary
	Assets     []store.AssetView
	Conditions []store.ConditionView
	Events     []rules.Event
}

type assetPageData struct {
	Detail   *store.AssetDetail
	CVEs     []string
	Findings []store.FindingView
}

func renderOverviewHTML(w http.ResponseWriter, data overviewData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = overviewTmpl.Execute(w, data)
}

func renderAssetHTML(w http.ResponseWriter, data assetPageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = assetTmpl.Execute(w, data)
}
