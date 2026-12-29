// Package vuln implements secmon v2 asynchronous vulnerability and CVE
// matching across Debian (dpkg/OSV), Node (npm/OSV), Go (golang/OSV),
// FreeBSD (pkg/VuXML), SmartOS (pkgsrc/pkg-vulnerabilities), and CISA KEV (§11, D33).
package vuln

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// ParsedPURL represents a decoded Package URL.
type ParsedPURL struct {
	Raw        string
	Type       string
	Namespace  string
	Name       string
	Version    string
	Qualifiers map[string]string
}

// ParsePURL parses a canonical purl into its unescaped components.
func ParsePURL(raw string) (ParsedPURL, error) {
	rest, ok := strings.CutPrefix(raw, "pkg:")
	if !ok {
		return ParsedPURL{}, fmt.Errorf("missing pkg: scheme in %q", raw)
	}
	rest, _, _ = strings.Cut(rest, "#")
	pathPart, qualPart, _ := strings.Cut(rest, "?")

	slash := strings.IndexByte(pathPart, '/')
	if slash <= 0 {
		return ParsedPURL{}, fmt.Errorf("missing type separator in %q", raw)
	}
	ptype := pathPart[:slash]
	rem := pathPart[slash+1:]

	lastSlash := strings.LastIndexByte(rem, '/')
	nsRaw, nameVer := "", rem
	if lastSlash >= 0 {
		nsRaw = rem[:lastSlash]
		nameVer = rem[lastSlash+1:]
	}
	nameRaw, verRaw, _ := strings.Cut(nameVer, "@")

	ns, err := unescapePath(nsRaw)
	if err != nil {
		return ParsedPURL{}, err
	}
	name, err := url.PathUnescape(nameRaw)
	if err != nil {
		return ParsedPURL{}, err
	}
	ver, err := url.PathUnescape(verRaw)
	if err != nil {
		return ParsedPURL{}, err
	}

	quals := make(map[string]string)
	if qualPart != "" {
		for _, pair := range strings.Split(qualPart, "&") {
			k, v, ok := strings.Cut(pair, "=")
			if !ok {
				continue
			}
			uv, err := url.PathUnescape(v)
			if err != nil {
				uv = v
			}
			quals[k] = uv
		}
	}
	return ParsedPURL{
		Raw:        raw,
		Type:       ptype,
		Namespace:  ns,
		Name:       name,
		Version:    ver,
		Qualifiers: quals,
	}, nil
}

func unescapePath(p string) (string, error) {
	if p == "" {
		return "", nil
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		u, err := url.PathUnescape(s)
		if err != nil {
			return "", err
		}
		segs[i] = u
	}
	return strings.Join(segs, "/"), nil
}

// CompareDpkg compares two Debian/Ubuntu package versions per Debian Policy §5.6.12.
// Returns -1 if a < b, 0 if a == b, +1 if a > b.
func CompareDpkg(a, b string) int {
	ea, ua, ra := splitDpkg(a)
	eb, ub, rb := splitDpkg(b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	if c := cmpDpkgPart(ua, ub); c != 0 {
		return c
	}
	return cmpDpkgPart(ra, rb)
}

func splitDpkg(v string) (epoch int64, upstream, rev string) {
	if eStr, rest, ok := strings.Cut(v, ":"); ok {
		epoch, _ = strconv.ParseInt(eStr, 10, 64)
		v = rest
	}
	if idx := strings.LastIndexByte(v, '-'); idx >= 0 {
		return epoch, v[:idx], v[idx+1:]
	}
	return epoch, v, ""
}

func cmpDpkgPart(a, b string) int {
	ia, ib := 0, 0
	for ia < len(a) || ib < len(b) {
		// 1. Compare non-digit prefix character by character using dpkg ordering.
		for (ia < len(a) && !isDigit(a[ia])) || (ib < len(b) && !isDigit(b[ib])) {
			var ca, cb byte
			if ia < len(a) && !isDigit(a[ia]) {
				ca = a[ia]
				ia++
			}
			if ib < len(b) && !isDigit(b[ib]) {
				cb = b[ib]
				ib++
			}
			oa, ob := dpkgCharOrder(ca), dpkgCharOrder(cb)
			if oa != ob {
				if oa < ob {
					return -1
				}
				return 1
			}
		}
		// 2. Compare numeric segment numerically (ignoring leading zeros).
		daStart, dbStart := ia, ib
		for ia < len(a) && isDigit(a[ia]) {
			ia++
		}
		for ib < len(b) && isDigit(b[ib]) {
			ib++
		}
		if c := cmpDecimal(a[daStart:ia], b[dbStart:ib]); c != 0 {
			return c
		}
	}
	return 0
}

// dpkgCharOrder: '~' sorts before end-of-string (0), letters sort before non-letters.
func dpkgCharOrder(c byte) int {
	if c == '~' {
		return -1
	}
	if c == 0 {
		return 0
	}
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
		return int(c)
	}
	return int(c) + 256
}

// CompareFreeBSDPkg compares two FreeBSD pkg versions (`version[_revision][,epoch]`)
// per FreeBSD pkg-version(8).
func CompareFreeBSDPkg(a, b string) int {
	va, ra, ea := splitFreeBSD(a)
	vb, rb, eb := splitFreeBSD(b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	if c := cmpAlnumPre(va, vb); c != 0 {
		return c
	}
	if ra != rb {
		if ra < rb {
			return -1
		}
		return 1
	}
	return 0
}

func splitFreeBSD(v string) (ver string, rev, epoch int64) {
	if base, eStr, ok := strings.Cut(v, ","); ok {
		epoch, _ = strconv.ParseInt(eStr, 10, 64)
		v = base
	}
	if idx := strings.LastIndexByte(v, '_'); idx >= 0 {
		if r, err := strconv.ParseInt(v[idx+1:], 10, 64); err == nil {
			return v[:idx], r, epoch
		}
	}
	return v, 0, epoch
}

// ComparePkgsrc compares two SmartOS/NetBSD pkgsrc versions (`version[nbN]`)
// per pkgsrc dewey matching rules.
func ComparePkgsrc(a, b string) int {
	va, nba := splitPkgsrc(a)
	vb, nbb := splitPkgsrc(b)
	if c := cmpAlnumPre(va, vb); c != 0 {
		return c
	}
	if nba != nbb {
		if nba < nbb {
			return -1
		}
		return 1
	}
	return 0
}

func splitPkgsrc(v string) (ver string, nb int64) {
	if idx := strings.LastIndex(v, "nb"); idx > 0 {
		if n, err := strconv.ParseInt(v[idx+2:], 10, 64); err == nil {
			return v[:idx], n
		}
	}
	return v, 0
}

// CompareSemver compares two Go or npm SemVer 2.0.0 versions (optional leading 'v').
func CompareSemver(a, b string) int {
	a = strings.TrimPrefix(a, "v")
	b = strings.TrimPrefix(b, "v")
	a, _, _ = strings.Cut(a, "+")
	b, _, _ = strings.Cut(b, "+")

	coreA, preA, hasPreA := strings.Cut(a, "-")
	coreB, preB, hasPreB := strings.Cut(b, "-")

	pa := strings.Split(coreA, ".")
	pb := strings.Split(coreB, ".")
	maxLen := len(pa)
	if len(pb) > maxLen {
		maxLen = len(pb)
	}
	for i := 0; i < maxLen; i++ {
		sa, sb := "0", "0"
		if i < len(pa) {
			sa = pa[i]
		}
		if i < len(pb) {
			sb = pb[i]
		}
		if c := cmpDecimalOrLex(sa, sb); c != 0 {
			return c
		}
	}

	// Pre-release has lower precedence than normal release.
	if !hasPreA && !hasPreB {
		return 0
	}
	if hasPreA && !hasPreB {
		return -1
	}
	if !hasPreA && hasPreB {
		return 1
	}
	idsA := strings.Split(preA, ".")
	idsB := strings.Split(preB, ".")
	for i := 0; i < len(idsA) && i < len(idsB); i++ {
		if c := cmpDecimalOrLex(idsA[i], idsB[i]); c != 0 {
			return c
		}
	}
	if len(idsA) < len(idsB) {
		return -1
	}
	if len(idsA) > len(idsB) {
		return 1
	}
	return 0
}

// CompareAPK compares Alpine apk versions (`version-rN`).
func CompareAPK(a, b string) int {
	va, ra := splitAPK(a)
	vb, rb := splitAPK(b)
	if c := cmpAlnumPre(va, vb); c != 0 {
		return c
	}
	if ra < rb {
		return -1
	}
	if ra > rb {
		return 1
	}
	return 0
}

func splitAPK(v string) (ver string, rev int64) {
	if idx := strings.LastIndex(v, "-r"); idx > 0 {
		if r, err := strconv.ParseInt(v[idx+2:], 10, 64); err == nil {
			return v[:idx], r
		}
	}
	return v, 0
}

// CompareRPM compares RPM versions (`[epoch:]version[-release]`).
func CompareRPM(a, b string) int {
	ea, va, ra := splitDpkg(a)
	eb, vb, rb := splitDpkg(b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	if c := cmpAlnumPre(va, vb); c != 0 {
		return c
	}
	return cmpAlnumPre(ra, rb)
}

// cmpAlnumPre compares dot/alphanumeric version strings with alpha/beta/rc pre-release handling.
func cmpAlnumPre(a, b string) int {
	ta := tokenizeVersion(a)
	tb := tokenizeVersion(b)
	maxLen := len(ta)
	if len(tb) > maxLen {
		maxLen = len(tb)
	}
	for i := 0; i < maxLen; i++ {
		if i >= len(ta) {
			if isPreToken(tb[i]) {
				return 1 // 1.0 > 1.0rc1
			}
			if tb[i] == "0" {
				continue
			}
			return -1
		}
		if i >= len(tb) {
			if isPreToken(ta[i]) {
				return -1 // 1.0rc1 < 1.0
			}
			if ta[i] == "0" {
				continue
			}
			return 1
		}
		pa, pb := preRank(ta[i]), preRank(tb[i])
		if pa != pb {
			if pa < pb {
				return -1
			}
			return 1
		}
		if c := cmpDecimalOrLex(ta[i], tb[i]); c != 0 {
			return c
		}
	}
	return 0
}

func tokenizeVersion(s string) []string {
	var out []string
	i := 0
	for i < len(s) {
		if s[i] == '.' || s[i] == '-' || s[i] == '_' || s[i] == '+' {
			i++
			continue
		}
		start := i
		if isDigit(s[i]) {
			for i < len(s) && isDigit(s[i]) {
				i++
			}
		} else {
			for i < len(s) && !isDigit(s[i]) && s[i] != '.' && s[i] != '-' && s[i] != '_' && s[i] != '+' {
				i++
			}
		}
		out = append(out, strings.ToLower(s[start:i]))
	}
	return out
}

func preRank(tok string) int {
	switch tok {
	case "alpha", "a":
		return -3
	case "beta", "b":
		return -2
	case "rc", "pre":
		return -1
	default:
		return 0
	}
}

func isPreToken(tok string) bool { return preRank(tok) < 0 }

func cmpDecimalOrLex(a, b string) int {
	aNum, bNum := allDigits(a), allDigits(b)
	if aNum && bNum {
		return cmpDecimal(a, b)
	}
	if aNum != bNum {
		if aNum {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

func cmpDecimal(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func allDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return false
		}
	}
	return true
}
