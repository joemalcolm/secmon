package vuln

import (
	"testing"
)

func TestCompareDpkg(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"1.0~rc1", "1.0", -1},
		{"1.0~beta1", "1.0~rc1", -1},
		{"3.0.15-1~deb12u1", "3.0.15-1+deb12u1", -1},
		{"3.0.15-1+deb12u1", "3.0.15-1+deb12u3", -1},
		{"3.5.5-1ubuntu3.6", "3.5.5-1ubuntu3.7", -1},
		{"1:2.3-1", "9.9-1", 1},
		{"1:2.3-1", "2:0.1-1", -1},
		{"1.2", "1.10", -1},
	}
	for _, tc := range cases {
		if got := CompareDpkg(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareDpkg(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
		if got := CompareDpkg(tc.b, tc.a); got != -tc.want {
			t.Errorf("CompareDpkg(%q, %q) = %d, want %d", tc.b, tc.a, got, -tc.want)
		}
	}
}

func TestCompareFreeBSDPkgAndPkgsrc(t *testing.T) {
	fbCases := []struct {
		a, b string
		want int
	}{
		{"1.2.3", "1.2.3_1", -1},
		{"1.2.3_2", "1.2.3_10", -1},
		{"1.2.3_9", "1.2.3,1", -1},
		{"8.9.0_1", "8.10.0", -1},
		{"1.0rc1", "1.0", -1},
	}
	for _, tc := range fbCases {
		if got := CompareFreeBSDPkg(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareFreeBSDPkg(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}

	psCases := []struct {
		a, b string
		want int
	}{
		{"3.3.2rc1", "3.3.2", -1},
		{"3.3.2", "3.3.2nb1", -1},
		{"3.3.2nb1", "3.3.2nb2", -1},
		{"3.3.1nb5", "3.3.2nb1", -1},
	}
	for _, tc := range psCases {
		if got := ComparePkgsrc(tc.a, tc.b); got != tc.want {
			t.Errorf("ComparePkgsrc(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestCompareSemverAPKAndRPM(t *testing.T) {
	svCases := []struct {
		a, b string
		want int
	}{
		{"v1.2.3", "1.2.3", 0},
		{"v1.2.3-alpha.1", "v1.2.3", -1},
		{"v1.2.3", "v1.2.10", -1},
		{"v0.0.0-20240101000000-aaa", "v0.0.0-20240201000000-bbb", -1},
		{"4.19.0", "4.19.2", -1},
	}
	for _, tc := range svCases {
		if got := CompareSemver(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareSemver(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
	if CompareAPK("3.3.1-r2", "3.3.1-r3") != -1 {
		t.Error("CompareAPK failed")
	}
	if CompareRPM("1:3.0.7-27.el9", "3.0.9-1.el9") != 1 {
		t.Error("CompareRPM epoch failed")
	}
}

func TestParsePURLAndCVSS(t *testing.T) {
	p, err := ParsePURL("pkg:deb/debian/bash@5.2.15-2%2Bb7?arch=amd64&distro=debian-12&upstream=bash")
	if err != nil || p.Type != "deb" || p.Version != "5.2.15-2+b7" || p.Qualifiers["distro"] != "debian-12" {
		t.Fatalf("ParsePURL deb = (%+v, %v)", p, err)
	}
	p2, err := ParsePURL("pkg:npm/%40babel/core@7.24.0")
	if err != nil || p2.Namespace != "@babel" || p2.Name != "core" {
		t.Fatalf("ParsePURL npm scoped = (%+v, %v)", p2, err)
	}

	// CVSS v3.1 high (7.5) and v4.0 preferred when both exist.
	v31 := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" // 7.5
	v40 := "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" // 9.3
	s31, _ := ScoreCVSS([]SeverityVector{{Type: "CVSS_V3", Score: v31}}, 0, "")
	if s31 < 7.4 || s31 > 7.6 {
		t.Fatalf("CVSS 3.1 score = %.1f, want 7.5", s31)
	}
	sPref, vecPref := ScoreCVSS([]SeverityVector{
		{Type: "CVSS_V3", Score: v31},
		{Type: "CVSS_V4", Score: v40},
	}, 0, "")
	if vecPref != v40 || sPref < 9.0 {
		t.Fatalf("expected CVSS v4.0 preferred, got score=%.1f vec=%q", sPref, vecPref)
	}
	// NVD fallback when OSV has no vectors.
	sNVD, _ := ScoreCVSS(nil, 5.3, "")
	if sNVD != 5.3 {
		t.Fatalf("NVD fallback score = %.1f, want 5.3", sNVD)
	}

	// Prioritization: KEV -> crit, >=7.0 -> warn, else -> info.
	if ClassifySeverity(true, 3.1, 7.0) != "crit" {
		t.Fatal("KEV must always be crit")
	}
	if ClassifySeverity(false, 7.0, 7.0) != "warn" {
		t.Fatal("CVSS 7.0 must be warn")
	}
	if ClassifySeverity(false, 6.9, 7.0) != "info" || ClassifySeverity(false, 0, 7.0) != "info" {
		t.Fatal("CVSS < 7.0 or unscored must be info")
	}
}
