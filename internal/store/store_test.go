package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func hashStr(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestStore_EnrolRotateRevokeAndReadTokens(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "secmon.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	now := int64(1798490000)
	tokHash := hashStr("tok-1")
	if err := st.CreateEnrolToken(EnrolTokenRecord{
		TokenHash:         tokHash,
		ScopePattern:      "linux:dmi:*",
		Attrs:             ClassificationAttrs{Kind: "vm", Profile: "system", Lifecycle: "long", Group: "web/prod", SupportTier: "esm"},
		MaxUses:           1,
		MaxActiveSubjects: 1,
		ExpiresAt:         now + 3600,
		CreatedAt:         now,
	}); err != nil {
		t.Fatalf("CreateEnrolToken: %v", err)
	}

	spki1 := strings.Repeat("a", 64)
	spki2 := strings.Repeat("b", 64)
	spki3 := strings.Repeat("c", 64)

	// Out-of-scope ID rejected.
	if _, err := st.EnrolReporter(tokHash, "container:docker:123", spki1, "127.0.0.1", now); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected scope conflict, got %v", err)
	}

	// Valid enrolment succeeds and emits reporter_enrolled.
	re, err := st.EnrolReporter(tokHash, "linux:dmi:host1", spki1, "127.0.0.1", now)
	if err != nil || re {
		t.Fatalf("EnrolReporter: re=%v err=%v", re, err)
	}
	if n, _ := st.CountEventsByType("linux:dmi:host1", "reporter_enrolled"); n != 1 {
		t.Fatalf("expected 1 reporter_enrolled event, got %d", n)
	}

	// Authenticate active pin.
	rep, err := st.AuthenticateSPKI(spki1, now)
	if err != nil || rep != "linux:dmi:host1" {
		t.Fatalf("AuthenticateSPKI(spki1) = (%q, %v)", rep, err)
	}

	// Single-use token now exhausted.
	if _, err := st.EnrolReporter(tokHash, "linux:dmi:host2", spki2, "127.0.0.1", now); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected exhausted token conflict, got %v", err)
	}

	// Key rotation: request spki2 (24h TTL), reject concurrent second rotation.
	if err := st.RequestKeyRotation("linux:dmi:host1", spki2, now, 86400); err != nil {
		t.Fatalf("RequestKeyRotation: %v", err)
	}
	if err := st.RequestKeyRotation("linux:dmi:host1", spki3, now+10, 86400); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected concurrent rotation conflict, got %v", err)
	}
	// Old key still authenticates before promotion.
	if rep, err := st.AuthenticateSPKI(spki1, now+100); err != nil || rep != "linux:dmi:host1" {
		t.Fatalf("old key failed before promotion: (%q, %v)", rep, err)
	}
	// First auth with new key promotes it and invalidates old key.
	if rep, err := st.AuthenticateSPKI(spki2, now+200); err != nil || rep != "linux:dmi:host1" {
		t.Fatalf("new key promotion failed: (%q, %v)", rep, err)
	}
	if _, err := st.AuthenticateSPKI(spki1, now+201); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old key should be invalidated after promotion, got %v", err)
	}
	if n, _ := st.CountEventsByType("linux:dmi:host1", "reporter_key_rotated"); n != 2 {
		t.Fatalf("expected 2 reporter_key_rotated events (pending + active), got %d", n)
	}

	// Pending pin expiry past TTL.
	if err := st.RequestKeyRotation("linux:dmi:host1", spki3, now+300, 60); err != nil {
		t.Fatalf("second RequestKeyRotation: %v", err)
	}
	if _, err := st.AuthenticateSPKI(spki3, now+361); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired pending pin should fail auth, got %v", err)
	}

	// Reclassification + pin revocation.
	if err := st.ReclassifySubject("linux:dmi:host1", ClassificationAttrs{Group: "db/prod", SupportTier: "elts"}, now+400); err != nil {
		t.Fatalf("ReclassifySubject: %v", err)
	}
	if err := st.RevokePin("linux:dmi:host1"); err != nil {
		t.Fatalf("RevokePin: %v", err)
	}
	if _, err := st.AuthenticateSPKI(spki2, now+401); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked pin should fail auth, got %v", err)
	}

	// Read-only tokens.
	rHash := hashStr("read-tok")
	if err := st.CreateReadToken(rHash, "dashboard", "web/*", now); err != nil {
		t.Fatalf("CreateReadToken: %v", err)
	}
	rec, err := st.AuthenticateReadToken(rHash)
	if err != nil || rec.GroupGlob != "web/*" || rec.Name != "dashboard" {
		t.Fatalf("AuthenticateReadToken = (%+v, %v)", rec, err)
	}
	if _, err := st.AuthenticateReadToken(hashStr("wrong")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("wrong read token should return ErrNotFound, got %v", err)
	}
}
