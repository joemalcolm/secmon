package proto

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// ijsonParser is a strict RFC 8259 / RFC 7493 (I-JSON) parser.
// Unlike encoding/json, it strictly rejects:
//   - invalid UTF-8 anywhere in the input
//   - unpaired UTF-16 surrogate escapes (\uD800..\uDFFF)
//   - NUL characters (raw or \u0000) when forbidNUL is true
//   - duplicate member names within any JSON object
//   - nesting deeper than maxDepth
//   - trailing tokens after the root JSON value
type ijsonParser struct {
	data      []byte
	pos       int
	maxDepth  int
	forbidNUL bool
}

func newIJSONParser(data []byte, maxDepth int, forbidNUL bool) (*ijsonParser, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("invalid UTF-8")
	}
	return &ijsonParser{
		data:      data,
		maxDepth:  maxDepth,
		forbidNUL: forbidNUL,
	}, nil
}

// ValidateIJSON verifies that data is a single strict RFC 7493 JSON value
// with no duplicate keys, no lone surrogates, no invalid UTF-8, no NULs in
// strings, and nesting depth <= maxDepth.
func ValidateIJSON(data []byte, maxDepth int) error {
	p, err := newIJSONParser(data, maxDepth, true)
	if err != nil {
		return err
	}
	p.skipWS()
	if err := p.skipValue(0); err != nil {
		return err
	}
	p.skipWS()
	if p.pos != len(p.data) {
		return fmt.Errorf("trailing data at byte %d", p.pos)
	}
	return nil
}

func (p *ijsonParser) skipWS() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *ijsonParser) skipValue(depth int) error {
	if p.pos >= len(p.data) {
		return errors.New("unexpected end of JSON")
	}
	switch p.data[p.pos] {
	case '{':
		return p.skipObject(depth)
	case '[':
		return p.skipArray(depth)
	case '"':
		_, err := p.parseString()
		return err
	case 't':
		return p.expectLiteral("true")
	case 'f':
		return p.expectLiteral("false")
	case 'n':
		return p.expectLiteral("null")
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		_, err := p.parseNumberRaw()
		return err
	default:
		return fmt.Errorf("unexpected byte %q at offset %d", p.data[p.pos], p.pos)
	}
}

func (p *ijsonParser) expectLiteral(lit string) error {
	if p.pos+len(lit) > len(p.data) || string(p.data[p.pos:p.pos+len(lit)]) != lit {
		return fmt.Errorf("invalid token at offset %d", p.pos)
	}
	p.pos += len(lit)
	return nil
}

func (p *ijsonParser) skipObject(depth int) error {
	if depth+1 > p.maxDepth {
		return fmt.Errorf("JSON nesting exceeds max depth %d", p.maxDepth)
	}
	p.pos++ // '{'
	p.skipWS()
	if p.pos >= len(p.data) {
		return errors.New("unterminated object")
	}
	if p.data[p.pos] == '}' {
		p.pos++
		return nil
	}
	seen := make(map[string]struct{}, 8)
	for {
		if p.pos >= len(p.data) || p.data[p.pos] != '"' {
			return fmt.Errorf("expected object key at offset %d", p.pos)
		}
		k, err := p.parseString()
		if err != nil {
			return err
		}
		if _, dup := seen[k]; dup {
			return fmt.Errorf("duplicate member %q", k)
		}
		seen[k] = struct{}{}
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return fmt.Errorf("expected ':' after key %q at offset %d", k, p.pos)
		}
		p.pos++
		p.skipWS()
		if err := p.skipValue(depth + 1); err != nil {
			return err
		}
		p.skipWS()
		if p.pos >= len(p.data) {
			return errors.New("unterminated object")
		}
		if p.data[p.pos] == '}' {
			p.pos++
			return nil
		}
		if p.data[p.pos] != ',' {
			return fmt.Errorf("expected ',' or '}' at offset %d", p.pos)
		}
		p.pos++
		p.skipWS()
	}
}

func (p *ijsonParser) skipArray(depth int) error {
	if depth+1 > p.maxDepth {
		return fmt.Errorf("JSON nesting exceeds max depth %d", p.maxDepth)
	}
	p.pos++ // '['
	p.skipWS()
	if p.pos >= len(p.data) {
		return errors.New("unterminated array")
	}
	if p.data[p.pos] == ']' {
		p.pos++
		return nil
	}
	for {
		if err := p.skipValue(depth + 1); err != nil {
			return err
		}
		p.skipWS()
		if p.pos >= len(p.data) {
			return errors.New("unterminated array")
		}
		if p.data[p.pos] == ']' {
			p.pos++
			return nil
		}
		if p.data[p.pos] != ',' {
			return fmt.Errorf("expected ',' or ']' at offset %d", p.pos)
		}
		p.pos++
		p.skipWS()
	}
}

func (p *ijsonParser) parseString() (string, error) {
	if p.pos >= len(p.data) || p.data[p.pos] != '"' {
		return "", fmt.Errorf("expected '\"' at offset %d", p.pos)
	}
	p.pos++
	start := p.pos
	// Fast path: ASCII/UTF-8 with no escapes.
	for p.pos < len(p.data) {
		b := p.data[p.pos]
		if b == '"' {
			s := string(p.data[start:p.pos])
			p.pos++
			return s, nil
		}
		if b == '\\' {
			break
		}
		if b < 0x20 {
			return "", fmt.Errorf("unescaped control byte 0x%02x in string at offset %d", b, p.pos)
		}
		p.pos++
	}
	if p.pos >= len(p.data) {
		return "", errors.New("unterminated string")
	}

	var b strings.Builder
	b.Write(p.data[start:p.pos])
	for p.pos < len(p.data) {
		ch := p.data[p.pos]
		if ch == '"' {
			p.pos++
			return b.String(), nil
		}
		if ch < 0x20 {
			return "", fmt.Errorf("unescaped control byte 0x%02x in string at offset %d", ch, p.pos)
		}
		if ch != '\\' {
			b.WriteByte(ch)
			p.pos++
			continue
		}
		p.pos++
		if p.pos >= len(p.data) {
			return "", errors.New("unterminated escape sequence")
		}
		esc := p.data[p.pos]
		p.pos++
		switch esc {
		case '"', '\\', '/':
			b.WriteByte(esc)
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'u':
			u, err := p.parseHex4()
			if err != nil {
				return "", err
			}
			if u == 0 && p.forbidNUL {
				return "", errors.New("NUL character not allowed in string")
			}
			if utf16.IsSurrogate(rune(u)) {
				if u >= 0xDC00 {
					return "", fmt.Errorf("unpaired low surrogate \\u%04x", u)
				}
				if p.pos+2 > len(p.data) || p.data[p.pos] != '\\' || p.data[p.pos+1] != 'u' {
					return "", fmt.Errorf("unpaired high surrogate \\u%04x", u)
				}
				p.pos += 2
				u2, err := p.parseHex4()
				if err != nil {
					return "", err
				}
				if u2 < 0xDC00 || u2 > 0xDFFF {
					return "", fmt.Errorf("invalid low surrogate \\u%04x after \\u%04x", u2, u)
				}
				r := utf16.DecodeRune(rune(u), rune(u2))
				b.WriteRune(r)
			} else {
				b.WriteRune(rune(u))
			}
		default:
			return "", fmt.Errorf("invalid escape \\%c", esc)
		}
	}
	return "", errors.New("unterminated string")
}

func (p *ijsonParser) parseHex4() (uint16, error) {
	if p.pos+4 > len(p.data) {
		return 0, errors.New("truncated \\u escape")
	}
	var v uint16
	for i := 0; i < 4; i++ {
		c := p.data[p.pos+i]
		var d uint16
		switch {
		case c >= '0' && c <= '9':
			d = uint16(c - '0')
		case c >= 'a' && c <= 'f':
			d = uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = uint16(c-'A') + 10
		default:
			return 0, fmt.Errorf("invalid hex byte %q in \\u escape", c)
		}
		v = (v << 4) | d
	}
	p.pos += 4
	return v, nil
}

func (p *ijsonParser) parseNumberRaw() (string, error) {
	start := p.pos
	if p.pos < len(p.data) && p.data[p.pos] == '-' {
		p.pos++
	}
	if p.pos >= len(p.data) {
		return "", errors.New("invalid number")
	}
	if p.data[p.pos] == '0' {
		p.pos++
	} else if p.data[p.pos] >= '1' && p.data[p.pos] <= '9' {
		p.pos++
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	} else {
		return "", fmt.Errorf("invalid number at offset %d", start)
	}
	if p.pos < len(p.data) && p.data[p.pos] == '.' {
		p.pos++
		fracStart := p.pos
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
		if p.pos == fracStart {
			return "", fmt.Errorf("invalid fractional number at offset %d", start)
		}
	}
	if p.pos < len(p.data) && (p.data[p.pos] == 'e' || p.data[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.data) && (p.data[p.pos] == '+' || p.data[p.pos] == '-') {
			p.pos++
		}
		expStart := p.pos
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
		if p.pos == expStart {
			return "", fmt.Errorf("invalid exponent in number at offset %d", start)
		}
	}
	return string(p.data[start:p.pos]), nil
}

func (p *ijsonParser) parseInt64() (int64, error) {
	raw, err := p.parseNumberRaw()
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("expected integer, got %q", raw)
	}
	return n, nil
}

func (p *ijsonParser) parseUint64() (uint64, error) {
	raw, err := p.parseNumberRaw()
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("expected unsigned integer, got %q", raw)
	}
	return n, nil
}

func (p *ijsonParser) parseStringArray(maxElems, maxElemBytes, maxTotalBytes int) ([]string, error) {
	if p.pos >= len(p.data) || p.data[p.pos] != '[' {
		return nil, fmt.Errorf("expected '[' at offset %d", p.pos)
	}
	p.pos++
	p.skipWS()
	if p.pos >= len(p.data) {
		return nil, errors.New("unterminated array")
	}
	if p.data[p.pos] == ']' {
		p.pos++
		return []string{}, nil
	}
	out := make([]string, 0, 16)
	totalBytes := 0
	for {
		if len(out) >= maxElems {
			return nil, fmt.Errorf("list exceeds max %d elements", maxElems)
		}
		s, err := p.parseString()
		if err != nil {
			return nil, err
		}
		if len(s) > maxElemBytes {
			return nil, fmt.Errorf("list element exceeds max %d bytes", maxElemBytes)
		}
		totalBytes += len(s)
		if totalBytes > maxTotalBytes {
			return nil, fmt.Errorf("list exceeds max %d bytes", maxTotalBytes)
		}
		out = append(out, s)
		p.skipWS()
		if p.pos >= len(p.data) {
			return nil, errors.New("unterminated array")
		}
		if p.data[p.pos] == ']' {
			p.pos++
			return out, nil
		}
		if p.data[p.pos] != ',' {
			return nil, fmt.Errorf("expected ',' or ']' at offset %d", p.pos)
		}
		p.pos++
		p.skipWS()
	}
}

func (p *ijsonParser) parseStringMap(maxKeys, maxValBytes int) (map[string]string, error) {
	if p.pos >= len(p.data) || p.data[p.pos] != '{' {
		return nil, fmt.Errorf("expected '{' at offset %d", p.pos)
	}
	p.pos++
	p.skipWS()
	if p.pos >= len(p.data) {
		return nil, errors.New("unterminated object")
	}
	out := make(map[string]string)
	if p.data[p.pos] == '}' {
		p.pos++
		return out, nil
	}
	for {
		if len(out) >= maxKeys {
			return nil, fmt.Errorf("object exceeds max %d keys", maxKeys)
		}
		k, err := p.parseString()
		if err != nil {
			return nil, err
		}
		if _, dup := out[k]; dup {
			return nil, fmt.Errorf("duplicate member %q", k)
		}
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return nil, fmt.Errorf("expected ':' at offset %d", p.pos)
		}
		p.pos++
		p.skipWS()
		v, err := p.parseString()
		if err != nil {
			return nil, err
		}
		if len(v) > maxValBytes {
			return nil, fmt.Errorf("value for %q exceeds max %d bytes", k, maxValBytes)
		}
		out[k] = v
		p.skipWS()
		if p.pos >= len(p.data) {
			return nil, errors.New("unterminated object")
		}
		if p.data[p.pos] == '}' {
			p.pos++
			return out, nil
		}
		if p.data[p.pos] != ',' {
			return nil, fmt.Errorf("expected ',' or '}' at offset %d", p.pos)
		}
		p.pos++
		p.skipWS()
	}
}
