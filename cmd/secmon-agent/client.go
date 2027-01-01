package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/joemalcolm/secmon/internal/proto"
)

// Client pushes protocol v2 snapshots and performs enrolment over mTLS (§6, §7).
type Client struct {
	BaseURL string
	HTTP    *http.Client
	Acked   *AckedListCache
	Sleep   func(ctx context.Context, d time.Duration) error
}

// NewClient builds an mTLS HTTP client enforcing TLS 1.3 with hybrid
// post-quantum key exchange (SecP384r1MLKEM1024 preferred), plus optional
// custom server CA or SPKI pin verification (§7.1, §7.4, D35).
func NewClient(cfg Config, id *AgentIdentity) (*Client, error) {
	tlsCfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
		Certificates:     []tls.Certificate{id.Cert},
	}

	if cfg.ServerCA != "" {
		pemData, err := os.ReadFile(cfg.ServerCA)
		if err != nil {
			return nil, fmt.Errorf("read server_ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, fmt.Errorf("server_ca %s: no valid certificates", cfg.ServerCA)
		}
		tlsCfg.RootCAs = pool
	}

	if cfg.ServerSPKI != "" {
		wantPin := strings.ToLower(strings.TrimSpace(cfg.ServerSPKI))
		if !proto.ValidHash(wantPin) {
			return nil, fmt.Errorf("invalid server_spki %q", cfg.ServerSPKI)
		}
		// When pinned explicitly by SPKI without a CA, skip standard CA chain check
		// and verify the leaf SPKI hash directly.
		if cfg.ServerCA == "" {
			tlsCfg.InsecureSkipVerify = true
		}
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("server presented no certificate")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
			if hex.EncodeToString(sum[:]) != wantPin {
				return fmt.Errorf("server SPKI pin mismatch")
			}
			return nil
		}
	}

	tr := &http.Transport{
		TLSClientConfig:     tlsCfg,
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     60 * time.Second,
	}
	return &Client{
		BaseURL: strings.TrimRight(cfg.Server, "/"),
		HTTP:    &http.Client{Transport: tr, Timeout: 30 * time.Second},
		Acked:   LoadAckedListCache(cfg.PrivateDir),
		Sleep:   defaultSleep,
	}, nil
}

func defaultSleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// EnrolIfNeeded checks for cfg.EnrolTokenFile; if present, it calls
// POST /v2/enrol over mTLS and deletes the token file immediately upon success
// unless cfg.EnrolTokenKeep is true (§7.1).
func (c *Client) EnrolIfNeeded(ctx context.Context, cfg Config, assetID string) error {
	if cfg.EnrolTokenFile == "" {
		return nil
	}
	raw, err := os.ReadFile(cfg.EnrolTokenFile)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read enrol token: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return errors.New("enrol token file is empty")
	}

	payload, err := json.Marshal(map[string]string{
		"token":    token,
		"asset_id": assetID,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v2/enrol", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("enrol request: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("enrol failed: %s", resp.Status)
	}

	if !cfg.EnrolTokenKeep {
		if err := os.Remove(cfg.EnrolTokenFile); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("delete single-use enrol token: %w", err)
		}
	}
	return nil
}

// RequestRotation calls POST /v2/rotate {"new_spki":"..."} authenticated with
// the current client certificate (§7.1).
func (c *Client) RequestRotation(ctx context.Context, newSPKI string) error {
	payload, err := json.Marshal(map[string]string{"new_spki": newSPKI})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v2/rotate", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("rotate request: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("rotate failed: %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	return nil
}

// RotateIdentity performs crash-safe 2-phase Mode 1 key rotation (§7.1, D35):
//  1. Generates (or reuses) a pending ECDSA P-384 keypair in private_dir.
//  2. Registers new_spki on the server via POST /v2/rotate using curClient.
//  3. Atomically commits the new keypair locally and returns a fresh Client
//     so the next snapshot connects with the new key and retires the old pin.
func RotateIdentity(ctx context.Context, cfg Config, curClient *Client, now time.Time) (*AgentIdentity, *Client, error) {
	pending, err := StagePendingIdentity(cfg.PrivateDir, now)
	if err != nil {
		return nil, nil, err
	}
	if err := curClient.RequestRotation(ctx, pending.SPKI); err != nil {
		return nil, nil, err
	}
	committed, err := CommitPendingIdentity(cfg.PrivateDir)
	if err != nil {
		return nil, nil, err
	}
	nextClient, err := NewClient(cfg, committed)
	if err != nil {
		return nil, nil, err
	}
	return committed, nextClient, nil
}

// PushSnapshot sends snap to POST /v2/snapshot, omitting server-acknowledged
// lists (§6.3), resending requested lists on 409, and retrying on 429/5xx/network
// errors with exponential backoff capped at maxBackoff (§6.5).
func (c *Client) PushSnapshot(ctx context.Context, snap *proto.Snapshot, maxBackoff time.Duration) error {
	if maxBackoff <= 0 {
		maxBackoff = 30 * time.Second
	}
	// Start by attaching only lists not yet acknowledged for this reporter.
	toSend := cloneWithFilteredLists(snap, func(h string) bool {
		return c.Acked == nil || !c.Acked.Has(h)
	})

	backoff := time.Second
	resentMissing := false
	for attempt := 0; attempt < 5; attempt++ {
		status, body, err := c.postSnapshotOnce(ctx, toSend)
		if err != nil {
			if attempt == 4 {
				return err
			}
			if sErr := c.Sleep(ctx, backoff); sErr != nil {
				return sErr
			}
			backoff = minDuration(backoff*2, maxBackoff)
			continue
		}

		switch {
		case status == http.StatusNoContent || status/100 == 2:
			if c.Acked != nil && len(snap.Lists) > 0 {
				hashes := make([]string, 0, len(snap.Lists))
				for h := range snap.Lists {
					hashes = append(hashes, h)
				}
				_ = c.Acked.MarkAcked(hashes)
			}
			return nil

		case status == http.StatusConflict && !resentMissing:
			var resp409 struct {
				MissingLists []string `json:"missing_lists"`
			}
			if err := json.Unmarshal(body, &resp409); err != nil || len(resp409.MissingLists) == 0 {
				return fmt.Errorf("server 409 with invalid missing_lists: %s", string(body))
			}
			if c.Acked != nil {
				_ = c.Acked.Forget(resp409.MissingLists)
			}
			want := make(map[string]bool, len(resp409.MissingLists))
			for _, h := range resp409.MissingLists {
				if _, ok := snap.Lists[h]; !ok {
					return fmt.Errorf("server requested unknown missing list %q", h)
				}
				want[h] = true
			}
			toSend = cloneWithFilteredLists(snap, func(h string) bool { return want[h] })
			resentMissing = true
			continue

		case status == http.StatusTooManyRequests || status >= 500:
			if attempt == 4 {
				return fmt.Errorf("server rejected snapshot after retries: HTTP %d", status)
			}
			if sErr := c.Sleep(ctx, backoff); sErr != nil {
				return sErr
			}
			backoff = minDuration(backoff*2, maxBackoff)
			continue

		default:
			// 400, 401, 403, 413: do not retry (§6.5).
			return fmt.Errorf("server rejected snapshot: HTTP %d: %s", status, strings.TrimSpace(string(body)))
		}
	}
	return errors.New("snapshot push retries exhausted")
}

func (c *Client) postSnapshotOnce(ctx context.Context, snap *proto.Snapshot) (int, []byte, error) {
	body, err := json.Marshal(snap)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v2/snapshot", bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return resp.StatusCode, respBody, nil
}

func cloneWithFilteredLists(snap *proto.Snapshot, include func(hash string) bool) *proto.Snapshot {
	cp := *snap
	if len(snap.Lists) == 0 {
		cp.Lists = nil
		return &cp
	}
	filtered := make(map[string][]string)
	for h, items := range snap.Lists {
		if include(h) {
			filtered[h] = items
		}
	}
	if len(filtered) == 0 {
		cp.Lists = nil
	} else {
		cp.Lists = filtered
	}
	return &cp
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
