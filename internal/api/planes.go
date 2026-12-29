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
	"net/http"
	"time"

	"github.com/joemalcolm/secmon/internal/auth"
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
// It exposes ONLY POST /v2/enrol, POST /v2/rotate, and POST /v2/snapshot.
func NewIngressMux(au *auth.Authenticator, onSnapshot SnapshotHandlerFunc) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v2/enrol", au.EnrolHandler)
	mux.HandleFunc("POST /v2/rotate", au.RotateHandler)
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
