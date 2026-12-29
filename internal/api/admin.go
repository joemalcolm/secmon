package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/joemalcolm/secmon/internal/auth"
	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/policy"
	"github.com/joemalcolm/secmon/internal/store"
)

// AdminEnrolTokenReq creates a new enrolment or re-enrolment token (§7.3).
type AdminEnrolTokenReq struct {
	ScopePattern      string                    `json:"scope_pattern"`
	IsReenrol         bool                      `json:"is_reenrol"`
	Attrs             store.ClassificationAttrs `json:"attrs"`
	MaxUses           int                       `json:"max_uses"`
	MaxActiveSubjects int                       `json:"max_active_subjects"`
	TTLSeconds        int64                     `json:"ttl_seconds"`
}

// AdminTokenResp returns a freshly minted raw token once (only its hash is stored).
type AdminTokenResp struct {
	Token     string `json:"token"`
	TokenHash string `json:"token_hash"`
}

// AdminReadTokenReq creates a new read-only API/MCP token (§7.5).
type AdminReadTokenReq struct {
	Name      string `json:"name"`
	GroupGlob string `json:"group_glob"`
}

// AdminRevokePinReq revokes a reporter's pinned SPKI (§7.1).
type AdminRevokePinReq struct {
	Reporter string `json:"reporter"`
}

// AdminReclassifyReq updates server-authoritative classification attributes (§4.6).
type AdminReclassifyReq struct {
	Subject string                    `json:"subject"`
	Attrs   store.ClassificationAttrs `json:"attrs"`
}

// AdminTriageReq attaches an OpenVEX-aligned triage annotation to a finding (§11).
type AdminTriageReq struct {
	Subject       string `json:"subject"`
	VulnID        string `json:"vuln_id"`
	Status        string `json:"status"` // not_affected | accepted | mitigated
	Justification string `json:"justification"`
	ExpiresAt     *int64 `json:"expires_at,omitempty"`
}

// NewAdminMux returns the Admin plane router mounted strictly on a local 0600
// Unix domain socket (D32, §7.5).
func NewAdminMux(st *store.Store, pol *policy.Manager, clk clock.Clock) http.Handler {
	if clk == nil {
		clk = clock.Real{}
	}
	mux := http.NewServeMux()

	mux.HandleFunc("POST /admin/enrol-token", func(w http.ResponseWriter, r *http.Request) {
		var req AdminEnrolTokenReq
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
			http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
			return
		}
		if req.ScopePattern == "" {
			http.Error(w, "scope_pattern required", http.StatusBadRequest)
			return
		}
		if req.MaxUses <= 0 {
			req.MaxUses = 1
		}
		if req.TTLSeconds <= 0 {
			req.TTLSeconds = 3600
		}
		raw, err := auth.GenerateToken()
		if err != nil {
			http.Error(w, "generate token failed", http.StatusInternalServerError)
			return
		}
		now := clk.Now().Unix()
		h := auth.HashToken(raw)
		if err := st.CreateEnrolToken(store.EnrolTokenRecord{
			TokenHash:         h,
			ScopePattern:      req.ScopePattern,
			IsReenrol:         req.IsReenrol,
			Attrs:             req.Attrs,
			MaxUses:           req.MaxUses,
			MaxActiveSubjects: req.MaxActiveSubjects,
			ExpiresAt:         now + req.TTLSeconds,
			CreatedAt:         now,
		}); err != nil {
			http.Error(w, "create token failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusCreated, AdminTokenResp{Token: raw, TokenHash: h})
	})

	mux.HandleFunc("POST /admin/read-token", func(w http.ResponseWriter, r *http.Request) {
		var req AdminReadTokenReq
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if req.Name == "" {
			http.Error(w, "name required", http.StatusBadRequest)
			return
		}
		raw, err := auth.GenerateToken()
		if err != nil {
			http.Error(w, "generate token failed", http.StatusInternalServerError)
			return
		}
		h := auth.HashToken(raw)
		if err := st.CreateReadToken(h, req.Name, req.GroupGlob, clk.Now().Unix()); err != nil {
			http.Error(w, "create read token failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusCreated, AdminTokenResp{Token: raw, TokenHash: h})
	})

	mux.HandleFunc("POST /admin/revoke-pin", func(w http.ResponseWriter, r *http.Request) {
		var req AdminRevokePinReq
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil || req.Reporter == "" {
			http.Error(w, "reporter required", http.StatusBadRequest)
			return
		}
		if err := st.RevokePin(req.Reporter); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				http.Error(w, "pin not found", http.StatusNotFound)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("POST /admin/reclassify", func(w http.ResponseWriter, r *http.Request) {
		var req AdminReclassifyReq
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil || req.Subject == "" {
			http.Error(w, "subject required", http.StatusBadRequest)
			return
		}
		if err := st.ReclassifySubject(req.Subject, req.Attrs, clk.Now().Unix()); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				http.Error(w, "subject not found", http.StatusNotFound)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("POST /admin/reload-policy", func(w http.ResponseWriter, r *http.Request) {
		if err := pol.Reload(); err != nil {
			http.Error(w, "policy reload failed: "+err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("POST /admin/triage", func(w http.ResponseWriter, r *http.Request) {
		var req AdminTriageReq
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil || req.Subject == "" || req.VulnID == "" {
			http.Error(w, "subject, vuln_id, and status required", http.StatusBadRequest)
			return
		}
		if err := st.SetVulnTriage(req.Subject, req.VulnID, req.Status, req.Justification, req.ExpiresAt, clk.Now().Unix()); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	return mux
}

// ListenAdminSocket creates a local 0600 Unix domain socket listener for the admin plane.
func ListenAdminSocket(sockPath string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		return nil, err
	}
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

// AdminCall sends a JSON POST request to the local admin Unix socket.
func AdminCall(ctx context.Context, sockPath, endpoint string, reqBody, respOut any) error {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}

	var body io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://admin"+endpoint, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		var msg bytes.Buffer
		_, _ = msg.ReadFrom(resp.Body)
		return fmt.Errorf("admin %s failed (%s): %s", endpoint, resp.Status, bytes.TrimSpace(msg.Bytes()))
	}
	if respOut != nil {
		return json.NewDecoder(resp.Body).Decode(respOut)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
