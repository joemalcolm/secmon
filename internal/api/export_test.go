package api

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/joemalcolm/secmon/internal/proto"
)

func TestExport_SBOMCycloneDXAndSPDX(t *testing.T) {
	f := seedReadTestFleet(t)

	// 1. CycloneDX 1.5
	resp, body := doGet(t, f.srv.URL+"/v2/assets/linux:dmi:web01/sbom?format=cyclonedx", f.webToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cyclonedx status = %d", resp.StatusCode)
	}
	var cdx struct {
		BomFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Version     int    `json:"version"`
		Metadata    struct {
			Timestamp string `json:"timestamp"`
			Component struct {
				Type string `json:"type"`
				Name string `json:"name"`
			} `json:"component"`
		} `json:"metadata"`
		Components []struct {
			Type    string `json:"type"`
			Name    string `json:"name"`
			Version string `json:"version"`
			PURL    string `json:"purl"`
		} `json:"components"`
	}
	if err := json.Unmarshal(body, &cdx); err != nil {
		t.Fatalf("invalid cyclonedx json: %v", err)
	}
	if cdx.BomFormat != "CycloneDX" || cdx.SpecVersion != "1.5" || cdx.Version != 1 {
		t.Fatalf("unexpected cyclonedx header: %+v", cdx)
	}
	if cdx.Metadata.Component.Name != "linux:dmi:web01" || len(cdx.Components) != 2 {
		t.Fatalf("unexpected cyclonedx components: %+v", cdx)
	}
	for _, c := range cdx.Components {
		if c.Type != "library" || c.Name == "" || c.Version == "" || !strings.HasPrefix(c.PURL, "pkg:deb/") {
			t.Errorf("invalid cyclonedx component: %+v", c)
		}
	}

	// 2. SPDX 2.3
	resp, body = doGet(t, f.srv.URL+"/v2/assets/linux:dmi:web01/sbom?format=spdx", f.webToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("spdx status = %d", resp.StatusCode)
	}
	var spdx struct {
		SPDXVersion       string `json:"spdxVersion"`
		DataLicense       string `json:"dataLicense"`
		SPDXID            string `json:"SPDXID"`
		Name              string `json:"name"`
		DocumentNamespace string `json:"documentNamespace"`
		CreationInfo      struct {
			Created  string   `json:"created"`
			Creators []string `json:"creators"`
		} `json:"creationInfo"`
		Packages []struct {
			SPDXID       string `json:"SPDXID"`
			Name         string `json:"name"`
			VersionInfo  string `json:"versionInfo"`
			ExternalRefs []struct {
				ReferenceCategory string `json:"referenceCategory"`
				ReferenceType     string `json:"referenceType"`
				ReferenceLocator  string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(body, &spdx); err != nil {
		t.Fatalf("invalid spdx json: %v", err)
	}
	if spdx.SPDXVersion != "SPDX-2.3" || spdx.DataLicense != "CC0-1.0" || spdx.SPDXID != "SPDXRef-DOCUMENT" {
		t.Fatalf("unexpected spdx header: %+v", spdx)
	}
	if len(spdx.Packages) != 2 || len(spdx.Packages[0].ExternalRefs) != 1 || spdx.Packages[0].ExternalRefs[0].ReferenceType != "purl" {
		t.Fatalf("unexpected spdx packages: %+v", spdx.Packages)
	}

	// 3. Out-of-scope SBOM returns 404.
	resp, _ = doGet(t, f.srv.URL+"/v2/assets/linux:dmi:db01/sbom?format=cyclonedx", f.webToken)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("out-of-scope sbom status = %d, want 404", resp.StatusCode)
	}
}

func TestExport_CSVFormulaInjectionNeutralization(t *testing.T) {
	// Unit test all 6 required dangerous leading characters (§15).
	for _, prefix := range []string{"=", "+", "-", "@", "\t", "\r"} {
		in := prefix + "cmd|' /C calc'!A0"
		got := SanitizeCSVCell(in)
		if got != "'"+in {
			t.Errorf("SanitizeCSVCell(%q) = %q, want %q", in, got, "'"+in)
		}
	}
	if got := SanitizeCSVCell("normal-value"); got != "normal-value" {
		t.Errorf("normal value modified: %q", got)
	}

	// Integration test via HTTP GET /v2/assets?format=csv with dangerous OS version value.
	f := seedReadTestFleet(t)
	now := f.clk.Now().Add(time.Minute)
	snap := &proto.Snapshot{
		Proto:       proto.Version,
		Seq:         3,
		CollectedAt: now.Unix(),
		AssetID:     "linux:dmi:web01",
		Collectors: map[string]proto.CollectorResult{
			"00-identity": {Status: "ok", KV: map[string]string{
				"asset.id":       "linux:dmi:web01",
				"host.name":      "web01.example",
				"agent.interval": "300",
			}},
			"20-os": {Status: "ok", KV: map[string]string{
				"os.id":          "=HYPERLINK(\"http://evil\")",
				"os.version":     "+1+1",
				"kernel.release": "6.1.0-21-amd64",
			}},
		},
	}
	if _, err := f.st.IngestSnapshot(snap, "linux:dmi:web01", "10.0.0.1", f.polMgr.Current(), now); err != nil {
		t.Fatal(err)
	}

	resp, body := doGet(t, f.srv.URL+"/v2/assets?format=csv", f.webToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("csv status = %d", resp.StatusCode)
	}
	rows, err := csv.NewReader(strings.NewReader(string(body))).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected 2 csv rows, got %d", len(rows))
	}
	// os_id is col 8, os_version is col 9
	if !strings.HasPrefix(rows[1][8], "'=") {
		t.Errorf("os_id cell not formula-escaped: %q", rows[1][8])
	}
	if !strings.HasPrefix(rows[1][9], "'+") {
		t.Errorf("os_version cell not formula-escaped: %q", rows[1][9])
	}
}
