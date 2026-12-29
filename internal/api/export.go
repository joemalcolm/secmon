package api

import (
	"encoding/csv"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/joemalcolm/secmon/internal/store"
)

// SanitizeCSVCell neutralizes spreadsheet formula injection by prefixing cells
// starting with =, +, -, @, \t, or \r with a single quote (§15).
func SanitizeCSVCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	default:
		return s
	}
}

// ParsePURLNameVersion extracts a display name and version from a Package URL
// (pkg:<type>[/<namespace>]/<name>@<version>[?<qualifiers>]).
func ParsePURLNameVersion(purl string) (name, version string) {
	s := strings.TrimPrefix(purl, "pkg:")
	if idx := strings.IndexAny(s, "?#"); idx >= 0 {
		s = s[:idx]
	}
	// Strip type prefix (e.g. "deb/", "npm/", "golang/").
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		s = s[slash+1:]
	}
	if at := strings.LastIndexByte(s, '@'); at >= 0 {
		name = s[:at]
		version = s[at+1:]
	} else {
		name = s
	}
	if dec, err := url.PathUnescape(name); err == nil {
		name = dec
	}
	if dec, err := url.PathUnescape(version); err == nil {
		version = dec
	}
	return name, version
}

func mergeSortedPURLs(pkgPURLs, depPURLs []string) []string {
	seen := make(map[string]struct{}, len(pkgPURLs)+len(depPURLs))
	for _, p := range pkgPURLs {
		if p != "" {
			seen[p] = struct{}{}
		}
	}
	for _, p := range depPURLs {
		if p != "" {
			seen[p] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// BuildCycloneDX constructs a CycloneDX 1.5 JSON SBOM document for an asset (§14.1).
func BuildCycloneDX(detail *store.AssetDetail, pkgPURLs, depPURLs []string, now time.Time) map[string]any {
	purls := mergeSortedPURLs(pkgPURLs, depPURLs)
	compType := "device"
	if detail.Asset.Profile == "service" {
		compType = "application"
	}
	components := make([]map[string]any, 0, len(purls))
	for _, p := range purls {
		name, ver := ParsePURLNameVersion(p)
		c := map[string]any{
			"type":    "library",
			"bom-ref": p,
			"name":    name,
			"purl":    p,
		}
		if ver != "" {
			c["version"] = ver
		}
		components = append(components, c)
	}
	return map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.5",
		"version":     1,
		"metadata": map[string]any{
			"timestamp": now.UTC().Format(time.RFC3339),
			"component": map[string]any{
				"type":    compType,
				"bom-ref": detail.Asset.ID,
				"name":    detail.Asset.ID,
			},
		},
		"components": components,
	}
}

// BuildSPDX constructs an SPDX 2.3 JSON SBOM document for an asset (§14.1).
func BuildSPDX(detail *store.AssetDetail, pkgPURLs, depPURLs []string, now time.Time) map[string]any {
	purls := mergeSortedPURLs(pkgPURLs, depPURLs)
	packages := make([]map[string]any, 0, len(purls))
	for i, p := range purls {
		name, ver := ParsePURLNameVersion(p)
		if ver == "" {
			ver = "NOASSERTION"
		}
		packages = append(packages, map[string]any{
			"SPDXID":           fmt.Sprintf("SPDXRef-Package-%d", i+1),
			"name":             name,
			"versionInfo":      ver,
			"downloadLocation": "NOASSERTION",
			"filesAnalyzed":    false,
			"externalRefs": []map[string]any{
				{
					"referenceCategory": "PACKAGE-MANAGER",
					"referenceType":     "purl",
					"referenceLocator":  p,
				},
			},
		})
	}
	return map[string]any{
		"spdxVersion":       "SPDX-2.3",
		"dataLicense":       "CC0-1.0",
		"SPDXID":            "SPDXRef-DOCUMENT",
		"name":              detail.Asset.ID,
		"documentNamespace": "https://secmon.local/spdx/" + url.PathEscape(detail.Asset.ID) + "/" + strconv.FormatInt(now.Unix(), 10),
		"creationInfo": map[string]any{
			"created":  now.UTC().Format(time.RFC3339),
			"creators": []string{"Tool: secmon-server"},
		},
		"packages": packages,
	}
}

// WriteAssetsCSV writes formula-injection-safe CSV rows for GET /v2/assets?format=csv (§14.1, §15).
func WriteAssetsCSV(w io.Writer, assets []store.AssetView) error {
	cw := csv.NewWriter(w)
	header := []string{
		"id", "group", "kind", "profile", "lifecycle", "support_tier",
		"liveness", "canary", "os_id", "os_version", "os_eol_date", "os_support_status",
		"vuln_crit", "vuln_warn", "vuln_cve_count", "last_seen",
	}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, a := range assets {
		row := []string{
			a.ID,
			a.Group,
			a.Kind,
			a.Profile,
			a.Lifecycle,
			a.SupportTier,
			a.State["srv.liveness"],
			a.State["srv.canary"],
			a.State["os.id"],
			a.State["os.version"],
			a.State["srv.os.eol_date"],
			a.State["srv.os.support_status"],
			a.State["srv.vuln.count.crit"],
			a.State["srv.vuln.count.warn"],
			a.State["srv.vuln.cve_count"],
			strconv.FormatInt(a.LastSeen, 10),
		}
		for i := range row {
			row[i] = SanitizeCSVCell(row[i])
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// WriteVulnsCSV writes formula-injection-safe CSV rows for GET /v2/vulns?format=csv (§14.1, §15).
func WriteVulnsCSV(w io.Writer, findings []store.FindingView) error {
	cw := csv.NewWriter(w)
	header := []string{
		"subject", "group", "vuln_id", "cves", "purl", "fixed",
		"severity", "kev", "kev_added", "cvss", "distro_priority", "triage_status",
	}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, f := range findings {
		row := []string{
			f.Subject,
			f.Group,
			f.ID,
			strings.Join(f.CVEs, ";"),
			f.PURL,
			f.Fixed,
			f.Severity,
			strconv.FormatBool(f.KEV),
			f.KEVAdded,
			strconv.FormatFloat(f.CVSS, 'f', 1, 64),
			f.DistroPriority,
			f.TriageStatus,
		}
		for i := range row {
			row[i] = SanitizeCSVCell(row[i])
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}
