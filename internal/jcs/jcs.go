// Package jcs implements the JSON Canonicalization Scheme (RFC 8785) for
// deterministic serialization and content hashing of lists and JSON values.
//
// Unlike Go's encoding/json, JCS never HTML-escapes '<', '>', '&', U+2028, or
// U+2029, rejects invalid UTF-8 and non-finite numbers, formats IEEE 754
// numbers per ECMAScript Number::toString, and sorts object keys by UTF-16
// code units.
package jcs

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// MarshalStringSlice serializes a string slice into canonical RFC 8785 JSON.
// A nil slice serializes as "[]".
func MarshalStringSlice(items []string) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('[')
	for i, s := range items {
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := writeString(&buf, s); err != nil {
			return nil, fmt.Errorf("element %d: %w", i, err)
		}
	}
	buf.WriteByte(']')
	return buf.Bytes(), nil
}

// HashStringSlice computes the lowercase 96-hex SHA-384 digest of the RFC 8785
// canonical JSON serialization of items.
func HashStringSlice(items []string) (string, error) {
	b, err := MarshalStringSlice(items)
	if err != nil {
		return "", err
	}
	sum := sha512.Sum384(b)
	return hex.EncodeToString(sum[:]), nil
}

// Marshal serializes a JSON-compatible Go value (nil, bool, string, int/int64,
// uint64, float64, []string, []any, map[string]string, map[string]any) into
// canonical RFC 8785 JSON.
func Marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeValue(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeValue(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
		return nil
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil
	case string:
		return writeString(buf, x)
	case int:
		return writeNumber(buf, float64(x))
	case int64:
		if x < -(1<<53)+1 || x > (1<<53)-1 {
			return fmt.Errorf("int64 %d exceeds IEEE-754 safe integer range", x)
		}
		buf.WriteString(strconv.FormatInt(x, 10))
		return nil
	case uint64:
		if x > (1<<53)-1 {
			return fmt.Errorf("uint64 %d exceeds IEEE-754 safe integer range", x)
		}
		buf.WriteString(strconv.FormatUint(x, 10))
		return nil
	case float64:
		return writeNumber(buf, x)
	case []string:
		buf.WriteByte('[')
		for i, s := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeString(buf, s); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case []any:
		buf.WriteByte('[')
		for i, elem := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case map[string]string:
		keys := make([]string, 0, len(x))
		for k := range x {
			if !utf8.ValidString(k) {
				return errors.New("invalid UTF-8 in object key")
			}
			keys = append(keys, k)
		}
		sortUTF16(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeString(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := writeString(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			if !utf8.ValidString(k) {
				return errors.New("invalid UTF-8 in object key")
			}
			keys = append(keys, k)
		}
		sortUTF16(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeString(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := writeValue(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	default:
		return fmt.Errorf("unsupported JCS type %T", v)
	}
}

// WriteString appends an RFC 8785 canonical JSON string literal to buf.
func WriteString(buf *bytes.Buffer, s string) error {
	return writeString(buf, s)
}

func writeString(buf *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return errors.New("invalid UTF-8 in string")
	}
	buf.WriteByte('"')
	for i := 0; i < len(s); {
		b := s[i]
		if b < 0x80 {
			switch b {
			case '"':
				buf.WriteString(`\"`)
			case '\\':
				buf.WriteString(`\\`)
			case '\b':
				buf.WriteString(`\b`)
			case '\f':
				buf.WriteString(`\f`)
			case '\n':
				buf.WriteString(`\n`)
			case '\r':
				buf.WriteString(`\r`)
			case '\t':
				buf.WriteString(`\t`)
			default:
				if b < 0x20 {
					const hexDigits = "0123456789abcdef"
					buf.WriteString(`\u00`)
					buf.WriteByte(hexDigits[b>>4])
					buf.WriteByte(hexDigits[b&0x0f])
				} else {
					buf.WriteByte(b)
				}
			}
			i++
			continue
		}
		_, size := utf8.DecodeRuneInString(s[i:])
		buf.WriteString(s[i : i+size])
		i += size
	}
	buf.WriteByte('"')
	return nil
}

// writeNumber formats f per RFC 8785 §3.2.2.3 (ECMAScript Number::toString).
func writeNumber(buf *bytes.Buffer, f float64) error {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return errors.New("non-finite number not allowed in JSON")
	}
	if f == 0 {
		buf.WriteByte('0')
		return nil
	}
	if f < 0 {
		buf.WriteByte('-')
		f = -f
	}

	// Shortest decimal representation in scientific notation: e.g. "1.23e+05" or "5e-07".
	raw := strconv.FormatFloat(f, 'e', -1, 64)
	mant, expStr, _ := strings.Cut(raw, "e")
	exp, err := strconv.Atoi(expStr)
	if err != nil {
		return err
	}
	digits := strings.Replace(mant, ".", "", 1)
	k := len(digits)
	n := exp + 1

	switch {
	case k <= n && n <= 21:
		buf.WriteString(digits)
		for i := 0; i < n-k; i++ {
			buf.WriteByte('0')
		}
	case 0 < n && n <= 21:
		buf.WriteString(digits[:n])
		buf.WriteByte('.')
		buf.WriteString(digits[n:])
	case -6 < n && n <= 0:
		buf.WriteString("0.")
		for i := 0; i < -n; i++ {
			buf.WriteByte('0')
		}
		buf.WriteString(digits)
	default:
		buf.WriteByte(digits[0])
		if k > 1 {
			buf.WriteByte('.')
			buf.WriteString(digits[1:])
		}
		buf.WriteByte('e')
		e := n - 1
		if e > 0 {
			buf.WriteByte('+')
		}
		buf.WriteString(strconv.Itoa(e))
	}
	return nil
}

// sortUTF16 sorts keys by UTF-16 code unit order per RFC 8785 §3.2.3.
func sortUTF16(keys []string) {
	sort.Slice(keys, func(i, j int) bool {
		return compareUTF16(keys[i], keys[j]) < 0
	})
}

func compareUTF16(a, b string) int {
	ai, bi := 0, 0
	var aPending, bPending uint16
	aHasPending, bHasPending := false, false

	nextUnit := func(s string, idx *int, pending *uint16, hasPending *bool) (uint16, bool) {
		if *hasPending {
			*hasPending = false
			return *pending, true
		}
		if *idx >= len(s) {
			return 0, false
		}
		r, sz := utf8.DecodeRuneInString(s[*idx:])
		*idx += sz
		if r <= 0xFFFF {
			return uint16(r), true
		}
		r1, r2 := utf16.EncodeRune(r)
		*pending = uint16(r2)
		*hasPending = true
		return uint16(r1), true
	}

	for {
		ua, oka := nextUnit(a, &ai, &aPending, &aHasPending)
		ub, okb := nextUnit(b, &bi, &bPending, &bHasPending)
		if !oka && !okb {
			return 0
		}
		if !oka {
			return -1
		}
		if !okb {
			return 1
		}
		if ua < ub {
			return -1
		}
		if ua > ub {
			return 1
		}
	}
}
