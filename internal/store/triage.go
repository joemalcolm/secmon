package store

import (
	"database/sql"
	"fmt"
	"sort"
	"strings"
)

// SetVulnTriage records an OpenVEX-aligned triage annotation (not_affected,
// accepted, mitigated) for (subject, vulnID) with optional expiry (§11).
func (s *Store) SetVulnTriage(subject, vulnID, status, justification string, expiresAt *int64, now int64) error {
	switch status {
	case "not_affected", "accepted", "mitigated":
	default:
		return fmt.Errorf("invalid triage status %q", status)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var exp sql.NullInt64
	if expiresAt != nil {
		exp = sql.NullInt64{Int64: *expiresAt, Valid: true}
	}
	_, err := s.db.Exec(`INSERT INTO vuln_triage(subject, vuln_id, status, justification, expires_at, created_at)
		VALUES(?, ?, ?, ?, ?, ?)
		ON CONFLICT(subject, vuln_id) DO UPDATE SET
			status = excluded.status,
			justification = excluded.justification,
			expires_at = excluded.expires_at,
			created_at = excluded.created_at`,
		subject, vulnID, status, justification, exp, now)
	return err
}

// DeleteVulnTriage removes a triage annotation.
func (s *Store) DeleteVulnTriage(subject, vulnID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`DELETE FROM vuln_triage WHERE subject = ? AND vuln_id = ?`, subject, vulnID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SubjectCVEs returns the sorted, deduplicated set of CVE-* IDs currently open
// for subject from normalized findings + vuln_aliases (§11, §14.1).
func (s *Store) SubjectCVEs(subject string, includeTriaged bool, now int64) ([]string, error) {
	rows, err := s.db.Query(`
		SELECT f.vuln_id, f.kev, COALESCE(va.alias, ''),
		       COALESCE((SELECT t.status FROM vuln_triage t
		                 WHERE t.subject = f.subject
		                   AND (t.vuln_id = f.vuln_id OR t.vuln_id = va.alias)
		                   AND (t.expires_at IS NULL OR t.expires_at > ?)
		                 LIMIT 1), '')
		FROM findings f
		LEFT JOIN vuln_aliases va ON va.vuln_id = f.vuln_id
		WHERE f.subject = ?`, now, subject)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	seen := make(map[string]struct{})
	for rows.Next() {
		var vid, alias, triageStatus string
		var kev int
		if err := rows.Scan(&vid, &kev, &alias, &triageStatus); err != nil {
			return nil, err
		}
		// KEV overrides triage (§11).
		if !includeTriaged && triageStatus != "" && kev == 0 {
			continue
		}
		if u := strings.ToUpper(vid); strings.HasPrefix(u, "CVE-") {
			seen[u] = struct{}{}
		}
		if u := strings.ToUpper(alias); strings.HasPrefix(u, "CVE-") {
			seen[u] = struct{}{}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(seen))
	for c := range seen {
		out = append(out, c)
	}
	sort.Strings(out)
	return out, nil
}
