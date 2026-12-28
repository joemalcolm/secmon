package registry

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// MaxPURLBytes is the maximum allowed byte length of a Package URL (§5.5).
const MaxPURLBytes = 512

// ValidatePURL validates a canonical Package URL according to the purl spec
// and secmon §5.5 (<= 512 bytes, lowercase scheme "pkg:", valid type,
// non-empty name, valid qualifiers and percent-encoding, no whitespace/control).
func ValidatePURL(s string) error {
	if len(s) == 0 {
		return errors.New("empty purl")
	}
	if len(s) > MaxPURLBytes {
		return fmt.Errorf("purl exceeds max %d bytes", MaxPURLBytes)
	}
	if !utf8.ValidString(s) {
		return errors.New("invalid UTF-8 in purl")
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] == 0x7f {
			return fmt.Errorf("disallowed whitespace/control byte 0x%02x in purl", s[i])
		}
	}
	if !strings.HasPrefix(s, "pkg:") {
		return errors.New(`purl must start with "pkg:"`)
	}
	rest := s[4:]
	if len(rest) == 0 || rest[0] == '/' {
		return errors.New("missing purl type")
	}

	// Split #subpath from the right.
	var subpath string
	if idx := strings.IndexByte(rest, '#'); idx >= 0 {
		subpath = rest[idx+1:]
		rest = rest[:idx]
		if err := validateSubpath(subpath); err != nil {
			return err
		}
	}

	// Split ?qualifiers from the right.
	if idx := strings.IndexByte(rest, '?'); idx >= 0 {
		quals := rest[idx+1:]
		rest = rest[:idx]
		if err := validateQualifiers(quals); err != nil {
			return err
		}
	}

	// Split type from namespace/name[@version].
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return errors.New("purl missing '/' after type")
	}
	ptype := rest[:slash]
	if err := validatePURLType(ptype); err != nil {
		return err
	}
	pathAndVer := rest[slash+1:]
	if pathAndVer == "" {
		return errors.New("purl missing package name")
	}

	// Split @version from the right (namespace segments may contain '@' in npm scopes like @babel).
	// Specifically, '@' after the last '/' starts the version.
	lastSlash := strings.LastIndexByte(pathAndVer, '/')
	namePart := pathAndVer
	nsPart := ""
	if lastSlash >= 0 {
		nsPart = pathAndVer[:lastSlash]
		namePart = pathAndVer[lastSlash+1:]
	}
	if nsPart != "" {
		for _, seg := range strings.Split(nsPart, "/") {
			if seg == "" {
				return errors.New("empty namespace segment in purl")
			}
			if err := validatePercentEncoding(seg); err != nil {
				return fmt.Errorf("purl namespace: %w", err)
			}
		}
	}

	name := namePart
	if at := strings.IndexByte(namePart, '@'); at >= 0 {
		name = namePart[:at]
		ver := namePart[at+1:]
		if ver == "" {
			return errors.New("empty version after '@' in purl")
		}
		if err := validatePercentEncoding(ver); err != nil {
			return fmt.Errorf("purl version: %w", err)
		}
	}
	if name == "" {
		return errors.New("empty package name in purl")
	}
	if err := validatePercentEncoding(name); err != nil {
		return fmt.Errorf("purl name: %w", err)
	}
	return nil
}

func validatePURLType(t string) error {
	if len(t) == 0 {
		return errors.New("empty purl type")
	}
	if !(t[0] >= 'a' && t[0] <= 'z') {
		return fmt.Errorf("invalid purl type %q: must start with lowercase ASCII letter", t)
	}
	for i := 1; i < len(t); i++ {
		c := t[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '+' || c == '-'
		if !ok {
			return fmt.Errorf("invalid character %q in purl type %q", c, t)
		}
	}
	return nil
}

func validateQualifiers(q string) error {
	if q == "" {
		return errors.New("empty qualifiers after '?'")
	}
	seen := make(map[string]struct{})
	for _, pair := range strings.Split(q, "&") {
		k, v, ok := strings.Cut(pair, "=")
		if !ok || k == "" || v == "" {
			return fmt.Errorf("invalid purl qualifier %q", pair)
		}
		if !(k[0] >= 'a' && k[0] <= 'z') {
			return fmt.Errorf("invalid qualifier key %q", k)
		}
		for i := 1; i < len(k); i++ {
			c := k[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
				return fmt.Errorf("invalid character %q in qualifier key %q", c, k)
			}
		}
		if _, dup := seen[k]; dup {
			return fmt.Errorf("duplicate qualifier key %q", k)
		}
		seen[k] = struct{}{}
		if err := validatePercentEncoding(v); err != nil {
			return fmt.Errorf("qualifier %q: %w", k, err)
		}
	}
	return nil
}

func validateSubpath(sp string) error {
	if sp == "" {
		return errors.New("empty subpath after '#'")
	}
	for _, seg := range strings.Split(sp, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("invalid subpath segment %q", seg)
		}
		if err := validatePercentEncoding(seg); err != nil {
			return fmt.Errorf("subpath: %w", err)
		}
	}
	return nil
}

func validatePercentEncoding(s string) error {
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			if i+2 >= len(s) || !isHex(s[i+1]) || !isHex(s[i+2]) {
				return fmt.Errorf("invalid percent-encoding in %q", s)
			}
			i += 2
		}
	}
	return nil
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}
