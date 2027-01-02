package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/joemalcolm/secmon/internal/auth"
	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/mcp"
	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/rules"
	"github.com/joemalcolm/secmon/internal/store"
	"github.com/joemalcolm/secmon/schemas"
)

// ReadMuxOption customizes NewReadMux behavior.
type ReadMuxOption func(*readMuxConfig)

type readMuxConfig struct {
	clk       clock.Clock
	sourceURL string
	mcpSrv    *mcp.Server
}

// WithReadClock sets the clock used for triage expiry and SBOM timestamps.
func WithReadClock(clk clock.Clock) ReadMuxOption {
	return func(c *readMuxConfig) { c.clk = clk }
}

// WithEventSourceURL sets the CloudEvents `source` URI for GET /v2/events.
func WithEventSourceURL(u string) ReadMuxOption {
	return func(c *readMuxConfig) { c.sourceURL = u }
}

// WithMCPServer overrides the default read-only MCP server on POST /v2/mcp.
func WithMCPServer(srv *mcp.Server) ReadMuxOption {
	return func(c *readMuxConfig) { c.mcpSrv = srv }
}

// NewReadMux returns the read-only Read & LLM router (§7.5, §14).
// Reporter mTLS certificates are NEVER accepted here; every endpoint requires
// a valid group-scoped read-only token.
func NewReadMux(st *store.Store, pol *policy.Manager, opts ...ReadMuxOption) http.Handler {
	cfg := &readMuxConfig{
		clk:       clock.Real{},
		sourceURL: "https://secmon.local",
	}
	for _, o := range opts {
		if o != nil {
			o(cfg)
		}
	}
	if cfg.clk == nil {
		cfg.clk = clock.Real{}
	}
	if cfg.mcpSrv == nil {
		cfg.mcpSrv = mcp.NewServer(st, cfg.clk)
	}
	_ = pol // retained for signature compatibility and future policy-aware views

	mux := http.NewServeMux()

	guard := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
			rec, err := auth.AuthenticateReadToken(st, r)
			if err != nil {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			ctx := context.WithValue(r.Context(), readTokenCtxKey, rec)
			h(w, r.WithContext(ctx))
		}
	}

	writeJSON := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}

	wantsCSV := func(r *http.Request) bool {
		if strings.EqualFold(r.URL.Query().Get("format"), "csv") {
			return true
		}
		return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/csv")
	}

	parseInt := func(s string) int {
		n, _ := strconv.Atoi(s)
		return n
	}
	parseInt64 := func(s string) int64 {
		n, _ := strconv.ParseInt(s, 10, 64)
		return n
	}

	mux.HandleFunc("GET /v2/openapi.json", guard(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(schemas.OpenAPIJSON)
	}))

	mux.HandleFunc("GET /v2/summary", guard(func(w http.ResponseWriter, r *http.Request) {
		tok, _ := ReadTokenFromContext(r.Context())
		sum, err := st.FleetSummary(tok.GroupGlob, cfg.clk.Now().Unix())
		if err != nil {
			http.Error(w, "summary query failed", http.StatusInternalServerError)
			return
		}
		writeJSON(w, sum)
	}))

	mux.HandleFunc("GET /v2/conditions", guard(func(w http.ResponseWriter, r *http.Request) {
		tok, _ := ReadTokenFromContext(r.Context())
		q := r.URL.Query()
		conds, err := st.ListConditions(tok.GroupGlob, q.Get("asset"), q.Get("severity"), q.Get("type"), parseInt(q.Get("limit")))
		if err != nil {
			http.Error(w, "conditions query failed", http.StatusInternalServerError)
			return
		}
		writeJSON(w, conds)
	}))

	mux.HandleFunc("GET /v2/assets", guard(func(w http.ResponseWriter, r *http.Request) {
		tok, _ := ReadTokenFromContext(r.Context())
		q := r.URL.Query()
		assets, err := st.ListAssets(tok.GroupGlob, store.AssetFilter{
			Group:           q.Get("group"),
			Kind:            q.Get("kind"),
			Profile:         q.Get("profile"),
			Liveness:        q.Get("liveness"),
			OSSupportStatus: q.Get("os_support_status"),
			HasKEV:          strings.EqualFold(q.Get("has_kev"), "true"),
			Limit:           parseInt(q.Get("limit")),
		})
		if err != nil {
			http.Error(w, "assets query failed", http.StatusInternalServerError)
			return
		}
		if wantsCSV(r) {
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="assets.csv"`)
			_ = WriteAssetsCSV(w, assets)
			return
		}
		writeJSON(w, assets)
	}))

	mux.HandleFunc("GET /v2/assets/{id}", guard(func(w http.ResponseWriter, r *http.Request) {
		tok, _ := ReadTokenFromContext(r.Context())
		id, err := url.PathUnescape(r.PathValue("id"))
		if err != nil || id == "" {
			http.Error(w, "invalid asset id", http.StatusBadRequest)
			return
		}
		q := r.URL.Query()
		det, err := st.GetAsset(
			tok.GroupGlob,
			id,
			strings.EqualFold(q.Get("history"), "true"),
			parseInt64(q.Get("from")),
			parseInt64(q.Get("to")),
		)
		if errors.Is(err, store.ErrNotFound) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if err != nil {
			http.Error(w, "asset query failed", http.StatusInternalServerError)
			return
		}
		writeJSON(w, det)
	}))

	mux.HandleFunc("GET /v2/assets/{id}/sbom", guard(func(w http.ResponseWriter, r *http.Request) {
		tok, _ := ReadTokenFromContext(r.Context())
		id, err := url.PathUnescape(r.PathValue("id"))
		if err != nil || id == "" {
			http.Error(w, "invalid asset id", http.StatusBadRequest)
			return
		}
		det, err := st.GetAsset(tok.GroupGlob, id, false, 0, 0)
		if errors.Is(err, store.ErrNotFound) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if err != nil {
			http.Error(w, "asset query failed", http.StatusInternalServerError)
			return
		}
		var pkgPURLs, depPURLs []string
		if sha := det.Asset.State["pkg.inventory.sha384"]; sha != "" {
			if items, err := st.GetAuthorizedList(tok.GroupGlob, sha); err == nil {
				pkgPURLs = items
			}
		}
		if sha := det.Asset.State["app.deps.sha384"]; sha != "" {
			if items, err := st.GetAuthorizedList(tok.GroupGlob, sha); err == nil {
				depPURLs = items
			}
		}
		format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
		if format == "" {
			format = "cyclonedx"
		}
		switch format {
		case "cyclonedx":
			w.Header().Set("Content-Type", "application/vnd.cyclonedx+json")
			_ = json.NewEncoder(w).Encode(BuildCycloneDX(det, pkgPURLs, depPURLs, cfg.clk.Now()))
		case "spdx":
			w.Header().Set("Content-Type", "application/spdx+json")
			_ = json.NewEncoder(w).Encode(BuildSPDX(det, pkgPURLs, depPURLs, cfg.clk.Now()))
		default:
			http.Error(w, "unsupported sbom format (want cyclonedx or spdx)", http.StatusBadRequest)
		}
	}))

	mux.HandleFunc("GET /v2/events", guard(func(w http.ResponseWriter, r *http.Request) {
		tok, _ := ReadTokenFromContext(r.Context())
		q := r.URL.Query()
		evs, err := st.ListEvents(tok.GroupGlob, store.EventFilter{
			Since:    parseInt64(q.Get("since")),
			Asset:    q.Get("asset"),
			Group:    q.Get("group"),
			Type:     q.Get("type"),
			Severity: q.Get("severity"),
			Limit:    parseInt(q.Get("limit")),
		})
		if err != nil {
			http.Error(w, "events query failed", http.StatusInternalServerError)
			return
		}
		batch := make([]rules.CloudEvent, 0, len(evs))
		for _, ev := range evs {
			batch = append(batch, ev.ToCloudEvent(cfg.sourceURL))
		}
		w.Header().Set("Content-Type", "application/cloudevents-batch+json")
		_ = json.NewEncoder(w).Encode(batch)
	}))

	mux.HandleFunc("GET /v2/vulns", guard(func(w http.ResponseWriter, r *http.Request) {
		tok, _ := ReadTokenFromContext(r.Context())
		q := r.URL.Query()
		isCSV := wantsCSV(r)
		groupBy := strings.ToLower(q.Get("group_by"))
		if isCSV {
			groupBy = ""
		}
		res, err := st.QueryVulns(tok.GroupGlob, store.VulnFilter{
			Asset:          q.Get("asset"),
			Group:          q.Get("group"),
			CVE:            q.Get("cve"),
			OSVID:          q.Get("osv_id"),
			PURL:           q.Get("purl"),
			Severity:       q.Get("severity"),
			KEVOnly:        strings.EqualFold(q.Get("kev"), "true"),
			IncludeTriaged: strings.EqualFold(q.Get("triage"), "all"),
			GroupBy:        groupBy,
			Limit:          parseInt(q.Get("limit")),
		}, cfg.clk.Now().Unix())
		if err != nil {
			http.Error(w, "vulns query failed", http.StatusInternalServerError)
			return
		}
		if isCSV {
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="vulns.csv"`)
			_ = WriteVulnsCSV(w, res.Findings)
			return
		}
		writeJSON(w, res)
	}))

	mux.HandleFunc("GET /v2/diff", guard(func(w http.ResponseWriter, r *http.Request) {
		tok, _ := ReadTokenFromContext(r.Context())
		q := r.URL.Query()
		asset := q.Get("asset")
		a := q.Get("a")
		b := q.Get("b")
		if (a == "" || b == "") && asset == "" {
			http.Error(w, "specify either (?asset=&from=&to=) or (?a=&b=)", http.StatusBadRequest)
			return
		}
		res, err := st.DiffState(tok.GroupGlob, asset, parseInt64(q.Get("from")), parseInt64(q.Get("to")), a, b)
		if errors.Is(err, store.ErrNotFound) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if err != nil {
			http.Error(w, "diff query failed", http.StatusInternalServerError)
			return
		}
		writeJSON(w, res)
	}))

	mux.HandleFunc("GET /v2/lists/{sha384}", guard(func(w http.ResponseWriter, r *http.Request) {
		tok, _ := ReadTokenFromContext(r.Context())
		sha := r.PathValue("sha384")
		items, err := st.GetAuthorizedList(tok.GroupGlob, sha)
		if errors.Is(err, store.ErrNotFound) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if err != nil {
			http.Error(w, "list query failed", http.StatusInternalServerError)
			return
		}
		writeJSON(w, items)
	}))

	mux.HandleFunc("POST /v2/mcp", guard(func(w http.ResponseWriter, r *http.Request) {
		tok, _ := ReadTokenFromContext(r.Context())
		cfg.mcpSrv.ServeHTTP(w, r, tok.GroupGlob)
	}))

	// Hardened server-rendered HTML UI (§14.1, §15).
	mux.HandleFunc("GET /{$}", guard(func(w http.ResponseWriter, r *http.Request) {
		tok, _ := ReadTokenFromContext(r.Context())
		now := cfg.clk.Now().Unix()
		sum, err := st.FleetSummary(tok.GroupGlob, now)
		if err != nil {
			http.Error(w, "overview failed", http.StatusInternalServerError)
			return
		}
		assets, err := st.ListAssets(tok.GroupGlob, store.AssetFilter{Limit: 500})
		if err != nil {
			http.Error(w, "overview failed", http.StatusInternalServerError)
			return
		}
		conds, err := st.ListConditions(tok.GroupGlob, "", "", "", 200)
		if err != nil {
			http.Error(w, "overview failed", http.StatusInternalServerError)
			return
		}
		evs, err := st.ListEvents(tok.GroupGlob, store.EventFilter{Limit: 50})
		if err != nil {
			http.Error(w, "overview failed", http.StatusInternalServerError)
			return
		}
		renderOverviewHTML(w, overviewData{
			Summary:    sum,
			Assets:     assets,
			Conditions: conds,
			Events:     evs,
		})
	}))

	mux.HandleFunc("GET /asset", guard(func(w http.ResponseWriter, r *http.Request) {
		tok, _ := ReadTokenFromContext(r.Context())
		id := r.URL.Query().Get("id")
		if id == "" {
			http.Error(w, "missing id parameter", http.StatusBadRequest)
			return
		}
		det, err := st.GetAsset(tok.GroupGlob, id, true, 0, 0)
		if errors.Is(err, store.ErrNotFound) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if err != nil {
			http.Error(w, "asset query failed", http.StatusInternalServerError)
			return
		}
		vq, err := st.QueryVulns(tok.GroupGlob, store.VulnFilter{Asset: id, Limit: 500}, cfg.clk.Now().Unix())
		if err != nil {
			http.Error(w, "vulns query failed", http.StatusInternalServerError)
			return
		}
		renderAssetHTML(w, assetPageData{
			Detail:   det,
			CVEs:     vq.CVEs,
			Findings: vq.Findings,
		})
	}))

	return mux
}
