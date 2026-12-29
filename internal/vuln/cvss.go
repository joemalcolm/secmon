package vuln

import (
	"strings"

	gocvss31 "github.com/pandatix/go-cvss/31"
	gocvss40 "github.com/pandatix/go-cvss/40"
)

// SeverityVector carries an advisory CVSS vector (OSV severity entry, §11).
type SeverityVector struct {
	Type  string `json:"type"`  // CVSS_V4 | CVSS_V3
	Score string `json:"score"` // vector string e.g. CVSS:3.1/AV:N/...
}

// ScoreCVSS computes a CVSS base score using go-cvss (v4.0 preferred over v3.1,
// falling back to NVD vector/score if OSV provides none) (§11).
func ScoreCVSS(vectors []SeverityVector, nvdFallbackScore float64, nvdFallbackVector string) (score float64, vector string) {
	// 1. Prefer CVSS v4.0 if present.
	for _, sv := range vectors {
		if strings.EqualFold(sv.Type, "CVSS_V4") || strings.HasPrefix(sv.Score, "CVSS:4.0/") {
			if c4, err := gocvss40.ParseVector(sv.Score); err == nil {
				return c4.Score(), sv.Score
			}
		}
	}
	// 2. Otherwise try CVSS v3.1.
	for _, sv := range vectors {
		if strings.EqualFold(sv.Type, "CVSS_V3") || strings.HasPrefix(sv.Score, "CVSS:3.1/") {
			if c3, err := gocvss31.ParseVector(sv.Score); err == nil {
				return c3.BaseScore(), sv.Score
			}
		}
	}
	// 3. Fallback to NVD vector or score.
	if nvdFallbackVector != "" {
		if strings.HasPrefix(nvdFallbackVector, "CVSS:4.0/") {
			if c4, err := gocvss40.ParseVector(nvdFallbackVector); err == nil {
				return c4.Score(), nvdFallbackVector
			}
		}
		if strings.HasPrefix(nvdFallbackVector, "CVSS:3.1/") {
			if c3, err := gocvss31.ParseVector(nvdFallbackVector); err == nil {
				return c3.BaseScore(), nvdFallbackVector
			}
		}
	}
	if nvdFallbackScore > 0 {
		return nvdFallbackScore, nvdFallbackVector
	}
	return 0, ""
}

// ClassifySeverity applies §11 prioritization:
//  1. CISA KEV -> "crit"
//  2. CVSS >= cvssWarn (default 7.0) -> "warn"
//  3. Anything else (including unscored) -> "info"
func ClassifySeverity(isKEV bool, cvssScore, cvssWarn float64) string {
	if isKEV {
		return "crit"
	}
	if cvssWarn <= 0 {
		cvssWarn = 7.0
	}
	if cvssScore >= cvssWarn {
		return "warn"
	}
	return "info"
}
