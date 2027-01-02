// Package proto implements secmon protocol v2 types, strict JSON Lines
// collector output parsing (§5), strict I-JSON snapshot decoding (§6),
// asset ID grammar validation (§4.1), and payload limits.
package proto

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/joemalcolm/secmon/internal/jcs"
)

const (
	Version = 2

	MaxAssetIDBytes         = 256
	MaxKeyBytes             = 200
	MaxScalarBytes          = 4096      // 4 KiB
	MaxListElements         = 25000     // §5.2
	MaxListTotalBytes       = 4 << 20   // 4 MiB
	MaxKeysPerCollector     = 500       // §5.2
	MaxCollectors           = 32        // §5.2
	MaxTotalKeys            = 2000      // §5.2
	MaxCollectorOutputBytes = 16 << 20  // 16 MiB
	MaxSnapshotBytes        = 16 << 20  // 16 MiB
	MaxCollectorErrorBytes  = 512       // §6.3
	MaxJSONDepth            = 16
)

// ErrTooLarge is returned when an input exceeds MaxSnapshotBytes or
// MaxCollectorOutputBytes so HTTP handlers can respond with 413.
var ErrTooLarge = errors.New("payload exceeds maximum allowed size")

// Snapshot is the protocol v2 snapshot body sent via POST /v2/snapshot (§6.3).
type Snapshot struct {
	Proto       int                        `json:"proto"`
	AssetID     string                     `json:"asset_id"`
	Seq         uint64                     `json:"seq"`
	CollectedAt int64                      `json:"collected_at"`
	Collectors  map[string]CollectorResult `json:"collectors"`
	Lists       map[string][]string        `json:"lists,omitempty"`
}

// CollectorResult holds one collector's outcome and key-value output in a v2 snapshot.
type CollectorResult struct {
	Status string            `json:"status"`
	Ms     int64             `json:"ms,omitempty"`
	Error  string            `json:"error,omitempty"`
	KV     map[string]string `json:"kv"`
}

// CollectorOutput is the parsed output of a single collector run.
type CollectorOutput struct {
	KV    map[string]string
	Lists map[string][]string // jcs sha384 -> elements
}

// ValidKey reports whether k matches ^[a-z0-9][a-z0-9_.-]*$ and is at most
// MaxKeyBytes bytes (§5.2).
func ValidKey(k string) bool {
	if len(k) == 0 || len(k) > MaxKeyBytes {
		return false
	}
	c0 := k[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= '0' && c0 <= '9')) {
		return false
	}
	for i := 1; i < len(k); i++ {
		c := k[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

// ValidAssetID reports whether id matches the §4.1 ABNF grammar and length cap:
//
//	asset-id = scheme ":" rest
//	scheme   = 1*( %x61-7A / DIGIT )
//	rest     = 1*( ALPHA / DIGIT / "." / "_" / "-" / ":" / "/" / "@" / "+" )
func ValidAssetID(id string) bool {
	if len(id) == 0 || len(id) > MaxAssetIDBytes {
		return false
	}
	colon := strings.IndexByte(id, ':')
	if colon <= 0 || colon == len(id)-1 {
		return false
	}
	for i := 0; i < colon; i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	for i := colon + 1; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || c == ':' || c == '/' || c == '@' || c == '+'
		if !ok {
			return false
		}
	}
	return true
}

// ValidHash reports whether s is 96 lowercase hexadecimal characters (SHA-384).
func ValidHash(s string) bool {
	if len(s) != 96 {
		return false
	}
	for i := 0; i < 96; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// ValidScalar reports whether v satisfies scalar value rules (§5.2): valid
// UTF-8, no NUL bytes, and at most MaxScalarBytes bytes.
func ValidScalar(v string) bool {
	return len(v) <= MaxScalarBytes && utf8.ValidString(v) && strings.IndexByte(v, 0) < 0
}

// ParseCollectorOutput parses strict JSON Lines output from a collector (§5.2).
// Any violation fails closed and returns an error.
func ParseCollectorOutput(r io.Reader) (*CollectorOutput, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxCollectorOutputBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxCollectorOutputBytes {
		return nil, fmt.Errorf("collector output: %w", ErrTooLarge)
	}
	out := &CollectorOutput{
		KV:    make(map[string]string),
		Lists: make(map[string][]string),
	}
	if len(data) == 0 {
		return out, nil
	}
	if data[len(data)-1] != '\n' {
		return nil, errors.New("truncated collector output: missing trailing LF")
	}

	seenRecordKeys := make(map[string]struct{})
	lineNum := 0
	offset := 0
	for offset < len(data) {
		lineNum++
		nl := bytes.IndexByte(data[offset:], '\n')
		line := data[offset : offset+nl]
		offset += nl + 1

		if len(line) == 0 {
			return nil, fmt.Errorf("line %d: blank line not allowed", lineNum)
		}
		if line[len(line)-1] == '\r' {
			return nil, fmt.Errorf("line %d: CRLF line ending not allowed", lineNum)
		}
		if line[0] != '{' {
			return nil, fmt.Errorf("line %d: expected compact JSON object", lineNum)
		}

		k, isList, scalar, list, err := parseCollectorLine(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNum, err)
		}
		if _, dup := seenRecordKeys[k]; dup {
			return nil, fmt.Errorf("line %d: duplicate key %q", lineNum, k)
		}
		if len(seenRecordKeys) >= MaxKeysPerCollector {
			return nil, fmt.Errorf("line %d: collector exceeds max %d keys", lineNum, MaxKeysPerCollector)
		}
		seenRecordKeys[k] = struct{}{}

		if !isList {
			if _, exists := out.KV[k]; exists {
				return nil, fmt.Errorf("line %d: key %q collides with generated list metadata key", lineNum, k)
			}
			out.KV[k] = scalar
			continue
		}

		shaKey := k + ".sha384"
		cntKey := k + ".count"
		if !ValidKey(shaKey) || !ValidKey(cntKey) {
			return nil, fmt.Errorf("line %d: list key %q too long for .sha384/.count suffix", lineNum, k)
		}
		if _, exists := out.KV[shaKey]; exists {
			return nil, fmt.Errorf("line %d: key %q collides with %q", lineNum, k, shaKey)
		}
		if _, exists := out.KV[cntKey]; exists {
			return nil, fmt.Errorf("line %d: key %q collides with %q", lineNum, k, cntKey)
		}
		h, err := jcs.HashStringSlice(list)
		if err != nil {
			return nil, fmt.Errorf("line %d: hash list %q: %w", lineNum, k, err)
		}
		out.KV[shaKey] = h
		out.KV[cntKey] = strconv.Itoa(len(list))
		out.Lists[h] = list
	}
	return out, nil
}

func parseCollectorLine(line []byte) (key string, isList bool, scalar string, list []string, err error) {
	if bytes.IndexByte(line, '\r') >= 0 {
		return "", false, "", nil, errors.New("CR byte not allowed in JSONL record")
	}
	p, err := newIJSONParser(line, 4, true)
	if err != nil {
		return "", false, "", nil, err
	}
	if p.pos >= len(p.data) || p.data[p.pos] != '{' {
		return "", false, "", nil, errors.New("expected '{'")
	}
	p.pos++
	p.skipWS()
	if p.pos >= len(p.data) || p.data[p.pos] == '}' {
		return "", false, "", nil, errors.New("empty record object")
	}

	hasK, hasV, hasList := false, false, false
	for {
		if p.pos >= len(p.data) || p.data[p.pos] != '"' {
			return "", false, "", nil, fmt.Errorf("expected member name at byte %d", p.pos)
		}
		member, err := p.parseString()
		if err != nil {
			return "", false, "", nil, err
		}
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return "", false, "", nil, fmt.Errorf("expected ':' after %q", member)
		}
		p.pos++
		p.skipWS()

		switch member {
		case "k":
			if hasK {
				return "", false, "", nil, errors.New(`duplicate member "k"`)
			}
			key, err = p.parseString()
			if err != nil {
				return "", false, "", nil, fmt.Errorf("member \"k\": %w", err)
			}
			if !ValidKey(key) {
				return "", false, "", nil, fmt.Errorf("invalid key %q", key)
			}
			hasK = true
		case "v":
			if hasV {
				return "", false, "", nil, errors.New(`duplicate member "v"`)
			}
			if hasList {
				return "", false, "", nil, errors.New(`record cannot contain both "v" and "list"`)
			}
			scalar, err = p.parseString()
			if err != nil {
				return "", false, "", nil, fmt.Errorf("member \"v\": %w", err)
			}
			if len(scalar) > MaxScalarBytes {
				return "", false, "", nil, fmt.Errorf("scalar value exceeds max %d bytes", MaxScalarBytes)
			}
			hasV = true
		case "list":
			if hasList {
				return "", false, "", nil, errors.New(`duplicate member "list"`)
			}
			if hasV {
				return "", false, "", nil, errors.New(`record cannot contain both "v" and "list"`)
			}
			list, err = p.parseStringArray(MaxListElements, MaxScalarBytes, MaxListTotalBytes)
			if err != nil {
				return "", false, "", nil, fmt.Errorf("member \"list\": %w", err)
			}
			hasList = true
			isList = true
		default:
			return "", false, "", nil, fmt.Errorf("unexpected member %q", member)
		}

		p.skipWS()
		if p.pos >= len(p.data) {
			return "", false, "", nil, errors.New("unterminated object")
		}
		if p.data[p.pos] == '}' {
			p.pos++
			break
		}
		if p.data[p.pos] != ',' {
			return "", false, "", nil, fmt.Errorf("expected ',' or '}' at byte %d", p.pos)
		}
		p.pos++
		p.skipWS()
	}

	p.skipWS()
	if p.pos != len(p.data) {
		return "", false, "", nil, fmt.Errorf("trailing data at byte %d", p.pos)
	}
	if !hasK || (!hasV && !hasList) {
		return "", false, "", nil, errors.New(`record must contain "k" and either "v" or "list"`)
	}
	return key, isList, scalar, list, nil
}

// EncodeKVRecord encodes a single scalar JSONL record with trailing LF.
func EncodeKVRecord(k, v string) ([]byte, error) {
	if !ValidKey(k) {
		return nil, fmt.Errorf("invalid key %q", k)
	}
	if !ValidScalar(v) {
		return nil, fmt.Errorf("invalid scalar value for %q", k)
	}
	var buf bytes.Buffer
	buf.WriteString(`{"k":`)
	if err := jcs.WriteString(&buf, k); err != nil {
		return nil, err
	}
	buf.WriteString(`,"v":`)
	if err := jcs.WriteString(&buf, v); err != nil {
		return nil, err
	}
	buf.WriteString("}\n")
	return buf.Bytes(), nil
}

// EncodeListRecord encodes a single list JSONL record with trailing LF.
func EncodeListRecord(k string, items []string) ([]byte, error) {
	if !ValidKey(k) {
		return nil, fmt.Errorf("invalid key %q", k)
	}
	if len(items) > MaxListElements {
		return nil, fmt.Errorf("list %q exceeds max %d elements", k, MaxListElements)
	}
	totalBytes := 0
	for i, s := range items {
		if !ValidScalar(s) {
			return nil, fmt.Errorf("list %q element %d invalid", k, i)
		}
		totalBytes += len(s)
		if totalBytes > MaxListTotalBytes {
			return nil, fmt.Errorf("list %q exceeds max %d bytes", k, MaxListTotalBytes)
		}
	}
	var buf bytes.Buffer
	buf.WriteString(`{"k":`)
	if err := jcs.WriteString(&buf, k); err != nil {
		return nil, err
	}
	buf.WriteString(`,"list":`)
	listJSON, err := jcs.MarshalStringSlice(items)
	if err != nil {
		return nil, err
	}
	buf.Write(listJSON)
	buf.WriteString("}\n")
	return buf.Bytes(), nil
}

// DecodeSnapshot strictly parses and validates a protocol v2 snapshot body
// from r according to I-JSON (RFC 7493) and §5.2/§6.3 limits.
func DecodeSnapshot(r io.Reader) (*Snapshot, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxSnapshotBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxSnapshotBytes {
		return nil, fmt.Errorf("snapshot: %w", ErrTooLarge)
	}
	return DecodeSnapshotBytes(data)
}

// DecodeSnapshotBytes strictly parses and validates a protocol v2 snapshot byte slice.
func DecodeSnapshotBytes(data []byte) (*Snapshot, error) {
	if len(data) > MaxSnapshotBytes {
		return nil, fmt.Errorf("snapshot: %w", ErrTooLarge)
	}
	p, err := newIJSONParser(data, MaxJSONDepth, true)
	if err != nil {
		return nil, err
	}
	p.skipWS()
	snap, err := p.parseSnapshot()
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if p.pos != len(p.data) {
		return nil, fmt.Errorf("trailing data at byte %d", p.pos)
	}
	if err := ValidateSnapshot(snap); err != nil {
		return nil, err
	}
	return snap, nil
}

func (p *ijsonParser) parseSnapshot() (*Snapshot, error) {
	if p.pos >= len(p.data) || p.data[p.pos] != '{' {
		return nil, errors.New("snapshot must be a JSON object")
	}
	p.pos++
	p.skipWS()
	if p.pos >= len(p.data) || p.data[p.pos] == '}' {
		return nil, errors.New("empty snapshot object")
	}

	snap := &Snapshot{}
	seen := make(map[string]struct{}, 6)
	for {
		if p.pos >= len(p.data) || p.data[p.pos] != '"' {
			return nil, fmt.Errorf("expected field name at byte %d", p.pos)
		}
		field, err := p.parseString()
		if err != nil {
			return nil, err
		}
		if _, dup := seen[field]; dup {
			return nil, fmt.Errorf("duplicate member %q", field)
		}
		seen[field] = struct{}{}
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return nil, fmt.Errorf("expected ':' after %q", field)
		}
		p.pos++
		p.skipWS()

		switch field {
		case "proto":
			n, err := p.parseInt64()
			if err != nil {
				return nil, fmt.Errorf("proto: %w", err)
			}
			snap.Proto = int(n)
		case "asset_id":
			s, err := p.parseString()
			if err != nil {
				return nil, fmt.Errorf("asset_id: %w", err)
			}
			snap.AssetID = s
		case "seq":
			n, err := p.parseUint64()
			if err != nil {
				return nil, fmt.Errorf("seq: %w", err)
			}
			snap.Seq = n
		case "collected_at":
			n, err := p.parseInt64()
			if err != nil {
				return nil, fmt.Errorf("collected_at: %w", err)
			}
			snap.CollectedAt = n
		case "collectors":
			cols, err := p.parseCollectorsMap()
			if err != nil {
				return nil, fmt.Errorf("collectors: %w", err)
			}
			snap.Collectors = cols
		case "lists":
			lists, err := p.parseListsMap()
			if err != nil {
				return nil, fmt.Errorf("lists: %w", err)
			}
			snap.Lists = lists
		default:
			return nil, fmt.Errorf("unknown snapshot field %q", field)
		}

		p.skipWS()
		if p.pos >= len(p.data) {
			return nil, errors.New("unterminated snapshot object")
		}
		if p.data[p.pos] == '}' {
			p.pos++
			return snap, nil
		}
		if p.data[p.pos] != ',' {
			return nil, fmt.Errorf("expected ',' or '}' at byte %d", p.pos)
		}
		p.pos++
		p.skipWS()
	}
}

func (p *ijsonParser) parseCollectorsMap() (map[string]CollectorResult, error) {
	if p.pos >= len(p.data) || p.data[p.pos] != '{' {
		return nil, errors.New("expected '{'")
	}
	p.pos++
	p.skipWS()
	out := make(map[string]CollectorResult)
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
		return out, nil
	}
	for {
		if len(out) >= MaxCollectors {
			return nil, fmt.Errorf("exceeds max %d collectors", MaxCollectors)
		}
		name, err := p.parseString()
		if err != nil {
			return nil, err
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("duplicate collector %q", name)
		}
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return nil, fmt.Errorf("expected ':' after collector %q", name)
		}
		p.pos++
		p.skipWS()
		res, err := p.parseCollectorResult()
		if err != nil {
			return nil, fmt.Errorf("collector %q: %w", name, err)
		}
		out[name] = res
		p.skipWS()
		if p.pos >= len(p.data) {
			return nil, errors.New("unterminated collectors object")
		}
		if p.data[p.pos] == '}' {
			p.pos++
			return out, nil
		}
		if p.data[p.pos] != ',' {
			return nil, fmt.Errorf("expected ',' or '}' at byte %d", p.pos)
		}
		p.pos++
		p.skipWS()
	}
}

func (p *ijsonParser) parseCollectorResult() (CollectorResult, error) {
	if p.pos >= len(p.data) || p.data[p.pos] != '{' {
		return CollectorResult{}, errors.New("expected '{'")
	}
	p.pos++
	p.skipWS()
	if p.pos >= len(p.data) || p.data[p.pos] == '}' {
		return CollectorResult{}, errors.New("empty collector result")
	}
	var res CollectorResult
	seen := make(map[string]struct{}, 4)
	for {
		field, err := p.parseString()
		if err != nil {
			return CollectorResult{}, err
		}
		if _, dup := seen[field]; dup {
			return CollectorResult{}, fmt.Errorf("duplicate member %q", field)
		}
		seen[field] = struct{}{}
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return CollectorResult{}, fmt.Errorf("expected ':' after %q", field)
		}
		p.pos++
		p.skipWS()
		switch field {
		case "status":
			s, err := p.parseString()
			if err != nil {
				return CollectorResult{}, fmt.Errorf("status: %w", err)
			}
			res.Status = s
		case "ms":
			n, err := p.parseInt64()
			if err != nil {
				return CollectorResult{}, fmt.Errorf("ms: %w", err)
			}
			res.Ms = n
		case "error":
			s, err := p.parseString()
			if err != nil {
				return CollectorResult{}, fmt.Errorf("error: %w", err)
			}
			res.Error = s
		case "kv":
			kv, err := p.parseStringMap(MaxKeysPerCollector, MaxScalarBytes)
			if err != nil {
				return CollectorResult{}, fmt.Errorf("kv: %w", err)
			}
			res.KV = kv
		default:
			return CollectorResult{}, fmt.Errorf("unknown field %q", field)
		}
		p.skipWS()
		if p.pos >= len(p.data) {
			return CollectorResult{}, errors.New("unterminated collector result")
		}
		if p.data[p.pos] == '}' {
			p.pos++
			return res, nil
		}
		if p.data[p.pos] != ',' {
			return CollectorResult{}, fmt.Errorf("expected ',' or '}' at byte %d", p.pos)
		}
		p.pos++
		p.skipWS()
	}
}

func (p *ijsonParser) parseListsMap() (map[string][]string, error) {
	if p.pos >= len(p.data) || p.data[p.pos] != '{' {
		return nil, errors.New("expected '{'")
	}
	p.pos++
	p.skipWS()
	out := make(map[string][]string)
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
		return out, nil
	}
	for {
		if len(out) >= MaxTotalKeys {
			return nil, fmt.Errorf("exceeds max %d lists", MaxTotalKeys)
		}
		h, err := p.parseString()
		if err != nil {
			return nil, err
		}
		if _, dup := out[h]; dup {
			return nil, fmt.Errorf("duplicate list hash %q", h)
		}
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return nil, fmt.Errorf("expected ':' after list hash %q", h)
		}
		p.pos++
		p.skipWS()
		items, err := p.parseStringArray(MaxListElements, MaxScalarBytes, MaxListTotalBytes)
		if err != nil {
			return nil, fmt.Errorf("list %q: %w", h, err)
		}
		out[h] = items
		p.skipWS()
		if p.pos >= len(p.data) {
			return nil, errors.New("unterminated lists object")
		}
		if p.data[p.pos] == '}' {
			p.pos++
			return out, nil
		}
		if p.data[p.pos] != ',' {
			return nil, fmt.Errorf("expected ',' or '}' at byte %d", p.pos)
		}
		p.pos++
		p.skipWS()
	}
}

// ValidateSnapshot checks structural invariants, caps, self-identification,
// and list reference/hash integrity on a decoded Snapshot (§5.2, §6.3).
func ValidateSnapshot(s *Snapshot) error {
	if s == nil {
		return errors.New("nil snapshot")
	}
	if s.Proto != Version {
		return fmt.Errorf("unsupported proto %d (want %d)", s.Proto, Version)
	}
	if !ValidAssetID(s.AssetID) {
		return fmt.Errorf("invalid asset_id %q", s.AssetID)
	}
	if s.Seq == 0 {
		return errors.New("seq must be >= 1")
	}
	if len(s.Collectors) == 0 {
		return errors.New("snapshot must include at least one collector")
	}
	if len(s.Collectors) > MaxCollectors {
		return fmt.Errorf("snapshot exceeds max %d collectors", MaxCollectors)
	}

	totalKeys := 0
	foundSelfID := false
	referencedLists := make(map[string]struct{})

	for name, col := range s.Collectors {
		if !ValidKey(name) {
			return fmt.Errorf("invalid collector name %q", name)
		}
		if col.Ms < 0 {
			return fmt.Errorf("collector %q: negative ms %d", name, col.Ms)
		}
		if len(col.Error) > MaxCollectorErrorBytes || !utf8.ValidString(col.Error) || strings.IndexByte(col.Error, 0) >= 0 {
			return fmt.Errorf("collector %q: invalid error string", name)
		}
		switch col.Status {
		case "ok":
			if len(col.KV) > MaxKeysPerCollector {
				return fmt.Errorf("collector %q exceeds max %d keys", name, MaxKeysPerCollector)
			}
			totalKeys += len(col.KV)
			if totalKeys > MaxTotalKeys {
				return fmt.Errorf("snapshot exceeds max %d total keys", MaxTotalKeys)
			}
			for k, v := range col.KV {
				if !ValidKey(k) {
					return fmt.Errorf("collector %q: invalid key %q", name, k)
				}
				if !ValidScalar(v) {
					return fmt.Errorf("collector %q: invalid value for %q", name, k)
				}
				if k == "asset.id" {
					if v != s.AssetID {
						return fmt.Errorf("collector %q: asset.id %q does not match snapshot asset_id %q", name, v, s.AssetID)
					}
					foundSelfID = true
				}
				if strings.HasSuffix(k, ".sha384") {
					referencedLists[v] = struct{}{}
				}
			}
		case "error":
			if len(col.KV) != 0 {
				return fmt.Errorf("collector %q: failed collector must have empty kv", name)
			}
		default:
			return fmt.Errorf("collector %q: invalid status %q", name, col.Status)
		}
	}
	if !foundSelfID {
		return errors.New("no ok collector emitted asset.id matching asset_id")
	}

	for h, items := range s.Lists {
		if !ValidHash(h) {
			return fmt.Errorf("invalid list hash %q", h)
		}
		if _, ok := referencedLists[h]; !ok {
			return fmt.Errorf("unreferenced list %q", h)
		}
		if len(items) > MaxListElements {
			return fmt.Errorf("list %q exceeds max %d elements", h, MaxListElements)
		}
		totalBytes := 0
		for i, item := range items {
			if !ValidScalar(item) {
				return fmt.Errorf("list %q element %d invalid", h, i)
			}
			totalBytes += len(item)
			if totalBytes > MaxListTotalBytes {
				return fmt.Errorf("list %q exceeds max %d bytes", h, MaxListTotalBytes)
			}
		}
		gotHash, err := jcs.HashStringSlice(items)
		if err != nil {
			return fmt.Errorf("list %q: %w", h, err)
		}
		if gotHash != h {
			return fmt.Errorf("list hash mismatch: declared %s, computed %s", h, gotHash)
		}
	}
	return nil
}
