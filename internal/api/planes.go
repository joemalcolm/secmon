// Package api implements secmon's strictly separated network planes (§7.5):
//   - Reporter ingress plane (write-only mTLS: /v2/enrol, /v2/rotate, /v2/snapshot)
//   - Read & LLM plane (read-only group-scoped tokens: /v2/*, HTML UI, /v2/mcp)
//   - Admin plane (local 0600 Unix domain socket only)
package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/joemalcolm/secmon/internal/auth"
	"github.com/joemalcolm/secmon/internal/canary"
	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/proto"
	"github.com/joemalcolm/secmon/internal/store"
)

type ctxKey int

const readTokenCtxKey ctxKey = 1

// ReadTokenFromContext retrieves the authenticated read-only token from ctx.
func ReadTokenFromContext(ctx context.Context) (store.ReadTokenRecord, bool) {
	rec, ok := ctx.Value(readTokenCtxKey).(store.ReadTokenRecord)
	return rec, ok
}

// SnapshotHandlerFunc handles an authenticated, size-bounded v2 snapshot push.
type SnapshotHandlerFunc func(w http.ResponseWriter, r *http.Request, reporterID string)

// NewSnapshotIngestHandler returns a SnapshotHandlerFunc wired to store.IngestSnapshot
// with per-reporter rate/concurrency gating (§6.5) and exact HTTP status codes.
func NewSnapshotIngestHandler(
	st *store.Store,
	pol *policy.Manager,
	clk clock.Clock,
	gate *ReporterGate,
	onAccepted func(res *store.IngestResult),
) SnapshotHandlerFunc {
	if clk == nil {
		clk = clock.Real{}
	}
	if gate == nil {
		gate = NewReporterGate(clk, 0, 0)
	}
	return func(w http.ResponseWriter, r *http.Request, reporterID string) {
		release, ok := gate.Acquire(reporterID)
		if !ok {
			http.Error(w, "rate limit or concurrency limit exceeded", http.StatusTooManyRequests)
			return
		}
		defer release()

		snap, err := proto.DecodeSnapshot(r.Body)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) || errors.Is(err, proto.ErrTooLarge) {
				http.Error(w, "snapshot too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "invalid snapshot: "+err.Error(), http.StatusBadRequest)
			return
		}

		remote := r.RemoteAddr
		if h, _, err := net.SplitHostPort(remote); err == nil {
			remote = h
		}
		res, err := st.IngestSnapshot(snap, reporterID, remote, pol.Current(), clk.Now())
		if err != nil {
			var missErr *store.MissingListsError
			switch {
			case errors.As(err, &missErr):
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string][]string{"missing_lists": missErr.Missing})
			case errors.Is(err, store.ErrForbidden):
				http.Error(w, "forbidden", http.StatusForbidden)
			case errors.Is(err, store.ErrBadSnapshot):
				http.Error(w, err.Error(), http.StatusBadRequest)
			default:
				http.Error(w, "ingest failed", http.StatusInternalServerError)
			}
			return
		}

		if onAccepted != nil {
			onAccepted(res)
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// NewHTTPServer builds an *http.Server with explicit security timeouts (§15).
func NewHTTPServer(addr string, handler http.Handler, tlsCfg *tls.Config) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}

// NewIngressMux returns the write-only reporter ingress router (§7.5).
// It exposes ONLY POST /v2/enrol, POST /v2/rotate, POST /v2/snapshot,
// and optional authenticated POST /v2/canary (§10).
func NewIngressMux(au *auth.Authenticator, onSnapshot SnapshotHandlerFunc, canaryRec ...*canary.Receiver) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v2/enrol", au.EnrolHandler)
	mux.HandleFunc("POST /v2/rotate", au.RotateHandler)
	if len(canaryRec) > 0 && canaryRec[0] != nil {
		rec := canaryRec[0]
		mux.HandleFunc("POST /v2/canary", func(w http.ResponseWriter, r *http.Request) {
			reporter, _, err := au.AuthenticateReporter(r)
			if err != nil {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			raw, err := io.ReadAll(io.LimitReader(r.Body, 4096+1))
			if err != nil {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			if len(raw) > 4096 {
				http.Error(w, "canary body too large", http.StatusRequestEntityTooLarge)
				return
			}
			if err := proto.ValidateIJSON(raw, 4); err != nil {
				http.Error(w, "invalid JSON", http.StatusBadRequest)
				return
			}
			var req struct {
				Nonce string `json:"nonce"`
				Via   string `json:"via"`
			}
			dec := json.NewDecoder(strings.NewReader(string(raw)))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&req); err != nil || !canary.ValidNonce(req.Nonce) {
				http.Error(w, `want {"nonce":"<32 lowercase hex>"}`, http.StatusBadRequest)
				return
			}
			via := req.Via
			if via == "" {
				via = "http:" + reporter
			}
			if err := rec.Observe(req.Nonce, via); err != nil {
				http.Error(w, "canary record failed", http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})
	}
	mux.HandleFunc("POST /v2/snapshot", func(w http.ResponseWriter, r *http.Request) {
		reporter, _, err := au.AuthenticateReporter(r)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		// Enforce 16 MiB body cap -> 413 (§6.5).
		r.Body = http.MaxBytesReader(w, r.Body, proto.MaxSnapshotBytes)
		if onSnapshot == nil {
			// Default M2 validation-only handler until M3 ingest attaches.
			if _, err := proto.DecodeSnapshot(r.Body); err != nil {
				var maxErr *http.MaxBytesError
				if errors.As(err, &maxErr) || errors.Is(err, proto.ErrTooLarge) {
					http.Error(w, "snapshot too large", http.StatusRequestEntityTooLarge)
					return
				}
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		onSnapshot(w, r, reporter)
	})
	return mux
}

// NewReadMux returns the read-only Read & LLM router (§7.5, §14).
// Reporter mTLS certificates are NEVER accepted here; every endpoint requires
// a valid read-only token (unless allowUnauthLocalhost is explicitly enabled).
func NewReadMux(st *store.Store, pol *policy.Manager) http.Handler {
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

	readStub := func(endpoint string) http.HandlerFunc {
		return guard(func(w http.ResponseWriter, r *http.Request) {
			tok, _ := ReadTokenFromContext(r.Context())
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"endpoint":    endpoint,
				"group_scope": tok.GroupGlob,
				"policy_ok":   pol.Current() != nil,
			})
		})
	}

	mux.HandleFunc("GET /v2/summary", readStub("/v2/summary"))
	mux.HandleFunc("GET /v2/conditions", readStub("/v2/conditions"))
	mux.HandleFunc("GET /v2/assets", readStub("/v2/assets"))
	mux.HandleFunc("GET /v2/events", readStub("/v2/events"))
	mux.HandleFunc("GET /v2/vulns", readStub("/v2/vulns"))
	mux.HandleFunc("GET /v2/diff", readStub("/v2/diff"))
	mux.HandleFunc("GET /v2/openapi.json", readStub("/v2/openapi.json"))
	mux.HandleFunc("POST /v2/mcp", readStub("/v2/mcp"))
	return mux
}
