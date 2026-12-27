// Package proto defines the collector line format and the snapshot an agent
// pushes to the server.
//
// Collector output, one item per line:
//
//	key=value          single-line value
//	key<<DELIM         multi-line value (a "blob"), terminated by a line
//	...                that is exactly DELIM
//	DELIM
//	# comment          ignored, as are blank lines
//
// Blobs are content-addressed: the snapshot carries key.sha256 and key.lines
// as ordinary values, and the blob body travels once in Snapshot.Blobs.
package proto

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

const Version = 1

var keyRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]*$`)

// ValidKey reports whether k is an acceptable key name.
func ValidKey(k string) bool { return len(k) <= 200 && keyRE.MatchString(k) }

type Snapshot struct {
	Proto       int               `json:"proto"`
	AssetID     string            `json:"asset_id"`
	Seq         uint64            `json:"seq"`
	CollectedAt int64             `json:"collected_at"` // unix seconds
	KV          map[string]string `json:"kv"`
	Blobs       map[string]string `json:"blobs,omitempty"` // sha256 -> body
}

// Parse reads collector output into kv and blobs. Malformed lines are
// reported as warnings rather than failing the whole collector.
func Parse(r io.Reader, kv, blobs map[string]string) (warnings []string, err error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
	line := 0
	for sc.Scan() {
		line++
		s := sc.Text()
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if i := strings.Index(s, "<<"); i > 0 && (strings.IndexByte(s, '=') < 0 || strings.IndexByte(s, '=') > i) {
			key, delim := s[:i], s[i+2:]
			if !ValidKey(key) || delim == "" {
				warnings = append(warnings, fmt.Sprintf("line %d: bad blob header %q", line, s))
				continue
			}
			var b strings.Builder
			n, closed := 0, false
			for sc.Scan() {
				line++
				if sc.Text() == delim {
					closed = true
					break
				}
				b.WriteString(sc.Text())
				b.WriteByte('\n')
				n++
			}
			if !closed {
				warnings = append(warnings, fmt.Sprintf("blob %q: missing terminator %q", key, delim))
			}
			sum := sha256.Sum256([]byte(b.String()))
			h := hex.EncodeToString(sum[:])
			blobs[h] = b.String()
			kv[key+".sha256"] = h
			kv[key+".lines"] = strconv.Itoa(n)
			continue
		}
		key, val, ok := strings.Cut(s, "=")
		if !ok || !ValidKey(key) {
			warnings = append(warnings, fmt.Sprintf("line %d: bad line %q", line, s))
			continue
		}
		kv[key] = val
	}
	return warnings, sc.Err()
}
