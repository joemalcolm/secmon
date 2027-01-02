// Package auth implements secmon v2 reporter authentication (Mode 1 SPKI
// pinning and Mode 2 external CA URI SAN / SPIFFE), enrolment & key rotation
// handlers, and read-only token helpers (§7).
package auth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/proto"
	"github.com/joemalcolm/secmon/internal/store"
)

const (
	// DefaultRotationTTL is the validity window for a pending rotated key (§7.1).
	DefaultRotationTTL = 24 * time.Hour

	// TagURIPrefix is the RFC 4151 URI SAN prefix for Mode 2 certificates (§7.2).
	TagURIPrefix = "tag:uraeus.com,2026:secmon/asset/"
)

// HashToken returns the lowercase 96-hex SHA-384 hash of a raw bearer/enrolment token.
func HashToken(raw string) string {
	sum := sha512.Sum384([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// GenerateToken mints a cryptographically random 32-byte hex token.
func GenerateToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// CertSPKI computes the lowercase 96-hex SHA-384 of cert.RawSubjectPublicKeyInfo.
func CertSPKI(cert *x509.Certificate) string {
	sum := sha512.Sum384(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// IngressCurvePreferences enforces CNSA 2.0-aligned hybrid post-quantum TLS 1.3
// key exchange (P-384 + ML-KEM-1024) on the reporter ingress plane with no
// classical-only or 128-bit curve downgrade (D35, §7.1).
var IngressCurvePreferences = []tls.CurveID{
	tls.SecP384r1MLKEM1024,
}

// IngressTLSConfig builds the server TLS configuration for direct mTLS
// termination (§7.1, §7.2, §7.4, D35): TLS 1.3 only with hybrid post-quantum
// key exchange (SecP384r1MLKEM1024 preferred), requiring a client certificate
// without enforcing a CA chain at handshake time (so Mode 1 self-signed
// certificates and Mode 2 CA-signed certificates are both inspected at the
// application layer).
func IngressTLSConfig(serverCert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: IngressCurvePreferences,
		Certificates:     []tls.Certificate{serverCert},
		ClientAuth:       tls.RequireAnyClientCert,
	}
}

// Mode2Config optionally enables Mode 2 external CA client certificate auth (§7.2).
type Mode2Config struct {
	ClientCAs    *x509.CertPool
	SPIFFEMapper func(spiffeURI string) (assetID string, ok bool)
}

// ValidateClientPublicKey enforces the December 30, 2026 USG/NSA/NIST
// transitional client-key strength floor (D35): ECDSA P-384/P-521 or RSA >= 3072.
// Deprecated 128-bit curves (P-256, Ed25519), DSA, and RSA < 3072 are rejected.
func ValidateClientPublicKey(pub crypto.PublicKey) error {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve == elliptic.P384() || k.Curve == elliptic.P521() {
			return nil
		}
		return fmt.Errorf("client ECDSA curve %s not permitted; require P-384 or P-521", k.Curve.Params().Name)
	case *rsa.PublicKey:
		if k.N.BitLen() >= 3072 {
			return nil
		}
		return fmt.Errorf("client RSA key size %d bits not permitted; require >= 3072 bits", k.N.BitLen())
	case ed25519.PublicKey:
		return errors.New("client Ed25519 key not permitted under strong-key policy; require ECDSA P-384/P-521 or RSA >= 3072")
	default:
		return fmt.Errorf("client public key type %T not permitted; require ECDSA P-384/P-521 or RSA >= 3072", pub)
	}
}

// Authenticator authenticates reporters via Mode 1 (pinned SPKI) or Mode 2
// (external CA URI SAN / SPIFFE) and serves POST /v2/enrol and POST /v2/rotate.
type Authenticator struct {
	Store          *store.Store
	Clock          clock.Clock
	Mode2          *Mode2Config
	RotationTTL    time.Duration
	RejectWeakKeys bool // when true, rejects weak client keys on enrol, Mode 2, and rotation promotion (D35)

	enrolIPRL    *rateLimiter
	enrolTokenRL *rateLimiter
}

// NewAuthenticator creates an Authenticator with sensible rate limits.
func NewAuthenticator(st *store.Store, clk clock.Clock, mode2 *Mode2Config) *Authenticator {
	if clk == nil {
		clk = clock.Real{}
	}
	return &Authenticator{
		Store:        st,
		Clock:        clk,
		Mode2:        mode2,
		RotationTTL:  DefaultRotationTTL,
		enrolIPRL:    newRateLimiter(clk, 10, time.Minute),
		enrolTokenRL: newRateLimiter(clk, 20, time.Minute),
	}
}

// AuthenticateReporter identifies the reporter from the TLS peer certificate.
// Mode 1 (SPKI pin) is checked first; if Mode 2 is configured and the peer
// chain verifies against Mode2.ClientCAs, the URI SAN is extracted (§7.1, §7.2).
func (a *Authenticator) AuthenticateReporter(r *http.Request) (reporterID string, spki string, err error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "", "", errors.New("missing client TLS certificate")
	}
	leaf := r.TLS.PeerCertificates[0]
	spki = CertSPKI(leaf)
	now := a.Clock.Now()

	// Mode 1: pinned SPKI (active or unexpired pending rotation pin).
	// Under RejectWeakKeys, existing legacy active pins still authenticate so
	// they can call POST /v2/rotate to upgrade, but weak pending pins are never promoted.
	keyErr := ValidateClientPublicKey(leaf.PublicKey)
	allowPending := !a.RejectWeakKeys || keyErr == nil
	rep, err := a.Store.AuthenticateSPKIWithPolicy(spki, now.Unix(), allowPending)
	if err == nil {
		return rep, spki, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return "", "", err
	}

	// Mode 2: external CA with RFC 4151 tag URI SAN or mapped SPIFFE ID.
	if a.Mode2 != nil && a.Mode2.ClientCAs != nil {
		if a.RejectWeakKeys && keyErr != nil {
			return "", spki, keyErr
		}
		intermediates := x509.NewCertPool()
		for _, ic := range r.TLS.PeerCertificates[1:] {
			intermediates.AddCert(ic)
		}
		_, vErr := leaf.Verify(x509.VerifyOptions{
			Roots:         a.Mode2.ClientCAs,
			Intermediates: intermediates,
			CurrentTime:   now,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		})
		if vErr == nil {
			if id, ok := a.extractMode2ID(leaf.URIs); ok {
				return id, spki, nil
			}
			return "", spki, errors.New("Mode 2 certificate missing valid secmon URI SAN")
		}
	}

	return "", spki, errors.New("unrecognized client certificate")
}

func (a *Authenticator) extractMode2ID(uris []*url.URL) (string, bool) {
	for _, u := range uris {
		raw := u.String()
		if rest, ok := strings.CutPrefix(raw, TagURIPrefix); ok {
			if proto.ValidAssetID(rest) {
				return rest, true
			}
		}
		if a.Mode2 != nil && a.Mode2.SPIFFEMapper != nil && u.Scheme == "spiffe" {
			if id, ok := a.Mode2.SPIFFEMapper(raw); ok && proto.ValidAssetID(id) {
				return id, true
			}
		}
	}
	return "", false
}

// EnrolHandler handles POST /v2/enrol {"token":"...","asset_id":"..."} over mTLS (§7.1, §7.3).
func (a *Authenticator) EnrolHandler(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		http.Error(w, "client certificate required", http.StatusUnauthorized)
		return
	}
	ip := remoteIP(r.RemoteAddr)
	if !a.enrolIPRL.Allow(ip) {
		http.Error(w, "enrolment rate limit exceeded", http.StatusTooManyRequests)
		return
	}

	raw, err := io.ReadAll(io.LimitReader(r.Body, 4096+1))
	if err != nil {
		http.Error(w, "read body failed", http.StatusBadRequest)
		return
	}
	if len(raw) > 4096 {
		http.Error(w, "enrol body too large", http.StatusRequestEntityTooLarge)
		return
	}
	if err := proto.ValidateIJSON(raw, 4); err != nil {
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}
	var req struct {
		Token   string `json:"token"`
		AssetID string `json:"asset_id"`
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		http.Error(w, "bad enrol request", http.StatusBadRequest)
		return
	}
	if req.Token == "" || !proto.ValidAssetID(req.AssetID) {
		http.Error(w, "token and valid asset_id required", http.StatusBadRequest)
		return
	}

	tokHash := HashToken(req.Token)
	if !a.enrolTokenRL.Allow(tokHash) {
		http.Error(w, "token enrolment rate limit exceeded", http.StatusTooManyRequests)
		return
	}

	if a.RejectWeakKeys {
		if err := ValidateClientPublicKey(r.TLS.PeerCertificates[0].PublicKey); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}

	spki := CertSPKI(r.TLS.PeerCertificates[0])
	_, err = a.Store.EnrolReporter(tokHash, req.AssetID, spki, ip, a.Clock.Now().Unix())
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			http.Error(w, "invalid enrolment token", http.StatusUnauthorized)
		case errors.Is(err, store.ErrConflict):
			http.Error(w, err.Error(), http.StatusForbidden)
		default:
			http.Error(w, "enrolment failed", http.StatusInternalServerError)
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// RotateHandler handles POST /v2/rotate {"new_spki":"..."} authenticated by current key (§7.1).
func (a *Authenticator) RotateHandler(w http.ResponseWriter, r *http.Request) {
	reporter, _, err := a.AuthenticateReporter(r)
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4096+1))
	if err != nil {
		http.Error(w, "read body failed", http.StatusBadRequest)
		return
	}
	if len(raw) > 4096 {
		http.Error(w, "rotate body too large", http.StatusRequestEntityTooLarge)
		return
	}
	if err := proto.ValidateIJSON(raw, 4); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	var req struct {
		NewSPKI string `json:"new_spki"`
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || !proto.ValidHash(req.NewSPKI) {
		http.Error(w, "valid lowercase 96-hex SHA-384 new_spki required", http.StatusBadRequest)
		return
	}

	ttl := a.RotationTTL
	if ttl <= 0 {
		ttl = DefaultRotationTTL
	}
	if err := a.Store.RequestKeyRotation(reporter, req.NewSPKI, a.Clock.Now().Unix(), int64(ttl.Seconds())); err != nil {
		switch {
		case errors.Is(err, store.ErrConflict):
			http.Error(w, err.Error(), http.StatusConflict)
		case errors.Is(err, store.ErrNotFound):
			http.Error(w, "reporter pin not found", http.StatusForbidden)
		default:
			http.Error(w, "rotation failed", http.StatusInternalServerError)
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AuthenticateReadToken extracts and verifies a read-only Bearer token (§7.5).
func AuthenticateReadToken(st *store.Store, r *http.Request) (store.ReadTokenRecord, error) {
	hdr := r.Header.Get("Authorization")
	raw, ok := strings.CutPrefix(hdr, "Bearer ")
	if !ok || raw == "" {
		return store.ReadTokenRecord{}, errors.New("missing bearer token")
	}
	return st.AuthenticateReadToken(HashToken(raw))
}

func remoteIP(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

// simple fixed-window rate limiter keyed by IP or token hash.
type rateLimiter struct {
	mu      sync.Mutex
	clk     clock.Clock
	max     int
	window  time.Duration
	entries map[string]rlWindow
}

type rlWindow struct {
	start time.Time
	count int
}

func newRateLimiter(clk clock.Clock, max int, window time.Duration) *rateLimiter {
	return &rateLimiter{clk: clk, max: max, window: window, entries: make(map[string]rlWindow)}
}

func (rl *rateLimiter) Allow(key string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := rl.clk.Now()
	e, ok := rl.entries[key]
	if !ok || now.Sub(e.start) >= rl.window {
		rl.entries[key] = rlWindow{start: now, count: 1}
		return true
	}
	if e.count >= rl.max {
		return false
	}
	e.count++
	rl.entries[key] = e
	return true
}

// FormatSPKIShort returns a short printable prefix of an SPKI hash.
func FormatSPKIShort(spki string) string {
	if len(spki) > 12 {
		return spki[:12]
	}
	return fmt.Sprintf("%s", spki)
}
