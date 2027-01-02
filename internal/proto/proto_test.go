package proto

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/joemalcolm/secmon/internal/jcs"
)

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("read fault") }

func TestValidKey(t *testing.T) {
	valid := []string{"a", "0", "os.version", "pkg.inventory.sha384", "sync.cisa-kev.last_success", strings.Repeat("a", MaxKeyBytes)}
	for _, k := range valid {
		if !ValidKey(k) {
			t.Errorf("ValidKey(%q) = false, want true", k)
		}
	}
	invalid := []string{"", "A", "os.Version", "_bad", "-bad", ".bad", "a b", "a/b", "a:b", strings.Repeat("a", MaxKeyBytes+1)}
	for _, k := range invalid {
		if ValidKey(k) {
			t.Errorf("ValidKey(%q) = true, want false", k)
		}
	}
}

func TestValidAssetID(t *testing.T) {
	valid := []string{
		"linux:dmi:4c4c4544-0042-3510-8051-b4c04f4e3732",
		"k8s:default/web-0",
		"svc:vulntools.net/api",
		"svc:vulntools.net@abc+1",
		"c1:A_Z.0-9:/@+",
		"a:" + strings.Repeat("x", MaxAssetIDBytes-2),
	}
	for _, id := range valid {
		if !ValidAssetID(id) {
			t.Errorf("ValidAssetID(%q) = false, want true", id)
		}
	}
	invalid := []string{
		"",
		":rest",
		"scheme:",
		"Linux:dmi:abc",       // uppercase scheme
		"linux-1:dmi:abc",     // hyphen in scheme
		"linux:dmi:abc def",   // whitespace
		"linux:dmi:abc%20def", // percent
		"linux:dmi:abc?x=1",   // query
		"linux:dmi:abc#frag",  // fragment
		`linux:dmi:a"b`,       // quote
		`linux:dmi:a\b`,       // backslash
		"linux:dmi:a\x00b",    // control
		"a:" + strings.Repeat("x", MaxAssetIDBytes-1),
	}
	for _, id := range invalid {
		if ValidAssetID(id) {
			t.Errorf("ValidAssetID(%q) = true, want false", id)
		}
	}
}

func TestParseCollectorOutput_Valid(t *testing.T) {
	rec1, err := EncodeKVRecord("os.version", "12")
	if err != nil {
		t.Fatal(err)
	}
	purls := []string{
		"pkg:deb/debian/adduser@3.134?arch=all&distro=debian-12",
		"pkg:deb/debian/openssl@3.0.15-1~deb12u1?arch=amd64&distro=debian-12",
	}
	rec2, err := EncodeListRecord("pkg.inventory", purls)
	if err != nil {
		t.Fatal(err)
	}
	rec3, err := EncodeKVRecord("os.description", "Debian GNU/Linux 12 (bookworm) <test>&\"ok\"\nline2\U0001f600")
	if err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	buf.Write(rec1)
	buf.Write(rec2)
	buf.Write(rec3)

	out, err := ParseCollectorOutput(&buf)
	if err != nil {
		t.Fatalf("ParseCollectorOutput: %v", err)
	}
	if out.KV["os.version"] != "12" {
		t.Fatalf("os.version = %q", out.KV["os.version"])
	}
	wantHash, _ := jcs.HashStringSlice(purls)
	if out.KV["pkg.inventory.sha384"] != wantHash {
		t.Fatalf("sha384 = %q, want %q", out.KV["pkg.inventory.sha384"], wantHash)
	}
	if out.KV["pkg.inventory.count"] != "2" {
		t.Fatalf("count = %q, want 2", out.KV["pkg.inventory.count"])
	}
	if len(out.Lists[wantHash]) != 2 {
		t.Fatalf("lists len = %d", len(out.Lists[wantHash]))
	}
	if !strings.Contains(out.KV["os.description"], "\U0001f600") {
		t.Fatalf("emoji lost in os.description: %q", out.KV["os.description"])
	}
}

func TestParseCollectorOutput_Empty(t *testing.T) {
	out, err := ParseCollectorOutput(strings.NewReader(""))
	if err != nil {
		t.Fatalf("empty output: %v", err)
	}
	if len(out.KV) != 0 || len(out.Lists) != 0 {
		t.Fatalf("expected empty output, got %+v", out)
	}
}

func TestParseCollectorOutput_Rejections(t *testing.T) {
	cases := []struct {
		name string
		in   string
	}{
		{"missing trailing LF", `{"k":"a","v":"1"}`},
		{"CRLF", "{\"k\":\"a\",\"v\":\"1\"}\r\n"},
		{"blank line", "{\"k\":\"a\",\"v\":\"1\"}\n\n"},
		{"comment line", "# comment\n{\"k\":\"a\",\"v\":\"1\"}\n"},
		{"leading space", " {\"k\":\"a\",\"v\":\"1\"}\n"},
		{"duplicate member k", "{\"k\":\"a\",\"k\":\"b\",\"v\":\"1\"}\n"},
		{"duplicate member v", "{\"k\":\"a\",\"v\":\"1\",\"v\":\"2\"}\n"},
		{"duplicate member list", "{\"k\":\"a\",\"list\":[],\"list\":[]}\n"},
		{"both v and list", "{\"k\":\"a\",\"v\":\"1\",\"list\":[]}\n"},
		{"list then v", "{\"k\":\"a\",\"list\":[],\"v\":\"1\"}\n"},
		{"neither v nor list", "{\"k\":\"a\"}\n"},
		{"missing k", "{\"v\":\"1\"}\n"},
		{"extra member", "{\"k\":\"a\",\"v\":\"1\",\"x\":\"2\"}\n"},
		{"duplicate key across lines", "{\"k\":\"a\",\"v\":\"1\"}\n{\"k\":\"a\",\"v\":\"2\"}\n"},
		{"invalid key", "{\"k\":\"Bad\",\"v\":\"1\"}\n"},
		{"invalid UTF-8", "{\"k\":\"a\",\"v\":\"\xff\"}\n"},
		{"escaped NUL", "{\"k\":\"a\",\"v\":\"x\\u0000y\"}\n"},
		{"raw NUL", "{\"k\":\"a\",\"v\":\"x\x00y\"}\n"},
		{"lone high surrogate", "{\"k\":\"a\",\"v\":\"\\uD800\"}\n"},
		{"lone low surrogate", "{\"k\":\"a\",\"v\":\"\\uDC00\"}\n"},
		{"high surrogate + non-low", "{\"k\":\"a\",\"v\":\"\\uD800\\u0041\"}\n"},
		{"trailing garbage", "{\"k\":\"a\",\"v\":\"1\"} {}\n"},
		{"scalar too long", fmt.Sprintf("{\"k\":\"a\",\"v\":%q}\n", strings.Repeat("x", MaxScalarBytes+1))},
		{"non-string in list", "{\"k\":\"a\",\"list\":[1]}\n"},
		{"collision with sha384", "{\"k\":\"p.sha384\",\"v\":\"x\"}\n{\"k\":\"p\",\"list\":[\"a\"]}\n"},
		{"collision with count", "{\"k\":\"p\",\"list\":[\"a\"]}\n{\"k\":\"p.count\",\"v\":\"1\"}\n"},
		{"unescaped control tab", "{\"k\":\"a\",\"v\":\"x\ty\"}\n"},
		{"bad escape", "{\"k\":\"a\",\"v\":\"\\x20\"}\n"},
		{"empty object", "{}\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseCollectorOutput(strings.NewReader(tc.in)); err == nil {
				t.Errorf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestParseCollectorOutput_Limits(t *testing.T) {
	// >500 keys
	var b strings.Builder
	for i := 0; i <= MaxKeysPerCollector; i++ {
		fmt.Fprintf(&b, "{\"k\":\"k%d\",\"v\":\"1\"}\n", i)
	}
	if _, err := ParseCollectorOutput(strings.NewReader(b.String())); err == nil {
		t.Error("expected error for >500 keys")
	}

	// >25,000 list elements
	var lb strings.Builder
	lb.WriteString(`{"k":"big","list":[`)
	for i := 0; i <= MaxListElements; i++ {
		if i > 0 {
			lb.WriteByte(',')
		}
		lb.WriteString(`"a"`)
	}
	lb.WriteString("]}\n")
	if _, err := ParseCollectorOutput(strings.NewReader(lb.String())); err == nil {
		t.Error("expected error for >25,000 list elements")
	}

	// >4 MiB list bytes
	var mb strings.Builder
	mb.WriteString(`{"k":"big","list":[`)
	chunk := strings.Repeat("x", MaxScalarBytes)
	for i := 0; i < (MaxListTotalBytes/MaxScalarBytes)+1; i++ {
		if i > 0 {
			mb.WriteByte(',')
		}
		fmt.Fprintf(&mb, "%q", chunk)
	}
	mb.WriteString("]}\n")
	if _, err := ParseCollectorOutput(strings.NewReader(mb.String())); err == nil {
		t.Error("expected error for >4 MiB list bytes")
	}

	// >16 MiB collector output
	huge := bytes.NewReader(make([]byte, MaxCollectorOutputBytes+1))
	if _, err := ParseCollectorOutput(huge); !errors.Is(err, ErrTooLarge) {
		t.Errorf("expected ErrTooLarge, got %v", err)
	}
}

func TestValidateIJSON(t *testing.T) {
	valid := []string{
		`{"a":1,"b":[true,false,null,-0.5e+2,"\uD83D\uDE00"]}`,
		`[]`,
		`"hello"`,
	}
	for _, s := range valid {
		if err := ValidateIJSON([]byte(s), MaxJSONDepth); err != nil {
			t.Errorf("ValidateIJSON(%s): %v", s, err)
		}
	}
	invalid := []string{
		`{"a":1,"a":2}`,
		`{"a":{"b":1,"b":2}}`,
		`{"a":"\uD800"}`,
		`{"a":"\u0000"}`,
		`{"a":1} trailing`,
		`{"a":01}`,
		`{"a":1.}`,
		`{"a":1e}`,
		strings.Repeat("[", MaxJSONDepth+1) + strings.Repeat("]", MaxJSONDepth+1),
	}
	for _, s := range invalid {
		if err := ValidateIJSON([]byte(s), MaxJSONDepth); err == nil {
			t.Errorf("expected ValidateIJSON error for %s", s)
		}
	}
}

func TestDecodeSnapshot_ValidAndInvalid(t *testing.T) {
	purls := []string{"pkg:deb/debian/bash@5.2.15-2+b7?arch=amd64&distro=debian-12"}
	h, err := jcs.HashStringSlice(purls)
	if err != nil {
		t.Fatal(err)
	}
	good := fmt.Sprintf(`{
  "proto": 2,
  "asset_id": "linux:dmi:4c4c4544-0042-3510-8051-b4c04f4e3732",
  "seq": 42,
  "collected_at": 1792244539,
  "collectors": {
    "00-identity": { "status": "ok", "ms": 14, "kv": { "asset.id": "linux:dmi:4c4c4544-0042-3510-8051-b4c04f4e3732", "asset.kind": "vm" } },
    "30-packages": { "status": "ok", "ms": 180, "kv": { "pkg.manager": "dpkg", "pkg.inventory.sha384": %q, "pkg.inventory.count": "1" } },
    "40-logging":  { "status": "error", "ms": 900, "error": "timeout", "kv": {} }
  },
  "lists": { %q: [%q] }
}`, h, h, purls[0])

	snap, err := DecodeSnapshot(strings.NewReader(good))
	if err != nil {
		t.Fatalf("DecodeSnapshot(good): %v", err)
	}
	if snap.Proto != 2 || snap.Seq != 42 || len(snap.Lists[h]) != 1 {
		t.Fatalf("unexpected snap: %+v", snap)
	}

	badCases := []struct {
		name string
		body string
	}{
		{"wrong proto", strings.Replace(good, `"proto": 2`, `"proto": 1`, 1)},
		{"seq 0", strings.Replace(good, `"seq": 42`, `"seq": 0`, 1)},
		{"duplicate top-level key", `{"proto":2,"proto":2,"asset_id":"a:b","seq":1,"collected_at":1,"collectors":{}}`},
		{"unknown field", `{"proto":2,"asset_id":"a:b","seq":1,"collected_at":1,"extra":1,"collectors":{}}`},
		{"case-variant field", `{"Proto":2,"asset_id":"a:b","seq":1,"collected_at":1,"collectors":{}}`},
		{"mismatched asset.id", strings.Replace(good, `"asset.id": "linux:dmi:4c4c4544-0042-3510-8051-b4c04f4e3732"`, `"asset.id": "linux:dmi:other"`, 1)},
		{"missing asset.id", `{"proto":2,"asset_id":"linux:dmi:abc","seq":1,"collected_at":1,"collectors":{"00-identity":{"status":"ok","kv":{"asset.kind":"vm"}}}}`},
		{"failed collector with kv", `{"proto":2,"asset_id":"linux:dmi:abc","seq":1,"collected_at":1,"collectors":{"00-identity":{"status":"ok","kv":{"asset.id":"linux:dmi:abc"}},"bad":{"status":"error","error":"boom","kv":{"a":"1"}}}}`},
		{"unreferenced list", fmt.Sprintf(`{"proto":2,"asset_id":"linux:dmi:abc","seq":1,"collected_at":1,"collectors":{"00-identity":{"status":"ok","kv":{"asset.id":"linux:dmi:abc"}}},"lists":{%q:[%q]}}`, h, purls[0])},
		{"hash mismatch", fmt.Sprintf(`{"proto":2,"asset_id":"linux:dmi:abc","seq":1,"collected_at":1,"collectors":{"00-identity":{"status":"ok","kv":{"asset.id":"linux:dmi:abc","pkg.inventory.sha384":%q}}},"lists":{%q:["tampered"]}}`, h, h)},
		{"error string > 512", fmt.Sprintf(`{"proto":2,"asset_id":"linux:dmi:abc","seq":1,"collected_at":1,"collectors":{"00-identity":{"status":"ok","kv":{"asset.id":"linux:dmi:abc"}},"bad":{"status":"error","error":%q,"kv":{}}}}`, strings.Repeat("e", MaxCollectorErrorBytes+1))},
		{"trailing garbage", good + " null"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DecodeSnapshot(strings.NewReader(tc.body)); err == nil {
				t.Errorf("expected error for %s, got nil", tc.name)
			}
		})
	}

	// >16 MiB returns ErrTooLarge.
	if _, err := DecodeSnapshot(bytes.NewReader(make([]byte, MaxSnapshotBytes+1))); !errors.Is(err, ErrTooLarge) {
		t.Errorf("expected ErrTooLarge, got %v", err)
	}
	if _, err := DecodeSnapshotBytes(make([]byte, MaxSnapshotBytes+1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("expected ErrTooLarge from DecodeSnapshotBytes, got %v", err)
	}
}

func TestProto_MalformedAndBoundaryPaths(t *testing.T) {
	// Malformed I-JSON edge cases.
	badIJSON := []string{
		"",
		"tru",
		"fals",
		"nul",
		"{",
		"{}",
		`{1:2}`,
		`{"a"`,
		`{"a":1`,
		`{"a":1 "b":2}`,
		`[`,
		`[1`,
		`[1 2]`,
		`"unterminated`,
		"\"bad\x01ctrl\"",
		`"bad\`,
		`"\u12"`,
		`"\u123G"`,
		`"\uD800\u12"`,
		`-`,
		`1e+`,
		string([]byte{0xff}),
		strings.Repeat("{", MaxJSONDepth+1),
	}
	for _, s := range badIJSON {
		if s == "{}" {
			if err := ValidateIJSON([]byte(s), MaxJSONDepth); err != nil {
				t.Errorf("ValidateIJSON({}) unexpected error: %v", err)
			}
			continue
		}
		if err := ValidateIJSON([]byte(s), MaxJSONDepth); err == nil {
			t.Errorf("ValidateIJSON(%q) = nil, want error", s)
		}
	}

	// Malformed snapshot JSON structure edge cases.
	badSnaps := []string{
		`[]`,
		`{}`,
		`{"proto":"two"}`,
		`{"proto":2,`,
		`{"proto":2 "seq":1}`,
		`{"proto":2,"asset_id":123}`,
		`{"proto":2,"seq":-1}`,
		`{"proto":2,"collected_at":"now"}`,
		`{"proto":2,"collectors":[]}`,
		`{"proto":2,"collectors":{`,
		`{"proto":2,"collectors":{"a":{},"a":{}}}`,
		`{"proto":2,"collectors":{"a":[]}}`,
		`{"proto":2,"collectors":{"a":{}}}`,
		`{"proto":2,"collectors":{"a":{"status":"ok","status":"ok"}}}`,
		`{"proto":2,"collectors":{"a":{"status":1}}}`,
		`{"proto":2,"collectors":{"a":{"ms":"fast"}}}`,
		`{"proto":2,"collectors":{"a":{"error":1}}}`,
		`{"proto":2,"collectors":{"a":{"kv":[]}}}`,
		`{"proto":2,"collectors":{"a":{"kv":{"k":"1","k":"2"}}}}`,
		`{"proto":2,"collectors":{"a":{"kv":{"k":1}}}}`,
		`{"proto":2,"collectors":{"a":{"kv":{`,
		`{"proto":2,"collectors":{"a":{"kv":{"k":"1" "x":"2"}}}}`,
		`{"proto":2,"collectors":{"a":{"unknown":1}}}`,
		`{"proto":2,"collectors":{"a":{"status":"ok" "ms":1}}}`,
		`{"proto":2,"collectors":{"a":{"status":"ok"}} "seq":1}`,
		`{"proto":2,"lists":[]}`,
		`{"proto":2,"lists":{`,
		`{"proto":2,"lists":{"aa":[],"aa":[]}}`,
		`{"proto":2,"lists":{"aa":123}}`,
		`{"proto":2,"lists":{"aa":["x" "y"]}}`,
		`{"proto":2,"lists":{"aa":["x"` + ``,
		`{"proto":2,"lists":{"aa":[] "bb":[]}}`,
		`{"proto":2,"lists":{}}`,
		`{"proto":2,"collectors":{},"lists":{}}`,
		fmt.Sprintf(`{"proto":2,"asset_id":"a:b","seq":1,"collected_at":1,"collectors":{"00":{"status":"ok","kv":{"asset.id":"a:b","k":%q}}}}`, strings.Repeat("v", MaxScalarBytes+1)),
	}
	for _, s := range badSnaps {
		if _, err := DecodeSnapshotBytes([]byte(s)); err == nil {
			t.Errorf("DecodeSnapshotBytes(%s) = nil, want error", s)
		}
	}

	// Exceeding MaxCollectors (>32).
	var cb strings.Builder
	cb.WriteString(`{"proto":2,"asset_id":"a:b","seq":1,"collected_at":1,"collectors":{`)
	for i := 0; i <= MaxCollectors; i++ {
		if i > 0 {
			cb.WriteByte(',')
		}
		fmt.Fprintf(&cb, `"c%d":{"status":"ok","kv":{}}`, i)
	}
	cb.WriteString(`}}`)
	if _, err := DecodeSnapshotBytes([]byte(cb.String())); err == nil {
		t.Error("expected error for >32 collectors")
	}

	// Direct ValidateSnapshot edge cases.
	if err := ValidateSnapshot(nil); err == nil {
		t.Error("expected error for nil snapshot")
	}
	validSnap := func() *Snapshot {
		return &Snapshot{
			Proto:       Version,
			AssetID:     "linux:dmi:abc",
			Seq:         1,
			CollectedAt: 100,
			Collectors: map[string]CollectorResult{
				"00-identity": {Status: "ok", KV: map[string]string{"asset.id": "linux:dmi:abc"}},
			},
		}
	}
	s1 := validSnap()
	s1.AssetID = "BAD"
	if err := ValidateSnapshot(s1); err == nil {
		t.Error("expected invalid asset_id error")
	}
	s2 := validSnap()
	s2.Collectors = map[string]CollectorResult{}
	if err := ValidateSnapshot(s2); err == nil {
		t.Error("expected empty collectors error")
	}
	s3 := validSnap()
	s3.Collectors["BAD_NAME"] = CollectorResult{Status: "ok", KV: map[string]string{}}
	if err := ValidateSnapshot(s3); err == nil {
		t.Error("expected invalid collector name error")
	}
	s4 := validSnap()
	s4.Collectors["00-identity"] = CollectorResult{Status: "ok", Ms: -1, KV: map[string]string{"asset.id": "linux:dmi:abc"}}
	if err := ValidateSnapshot(s4); err == nil {
		t.Error("expected negative ms error")
	}
	s5 := validSnap()
	s5.Collectors["00-identity"] = CollectorResult{Status: "weird", KV: map[string]string{"asset.id": "linux:dmi:abc"}}
	if err := ValidateSnapshot(s5); err == nil {
		t.Error("expected invalid status error")
	}
	s6 := validSnap()
	s6.Collectors["00-identity"].KV["BAD_KEY"] = "1"
	if err := ValidateSnapshot(s6); err == nil {
		t.Error("expected invalid kv key error")
	}
	s7 := validSnap()
	s7.Collectors["00-identity"].KV["ok"] = "has\x00nul"
	if err := ValidateSnapshot(s7); err == nil {
		t.Error("expected invalid kv value error")
	}
	s8 := validSnap()
	s8.Lists = map[string][]string{"not-a-hash": {"a"}}
	if err := ValidateSnapshot(s8); err == nil {
		t.Error("expected invalid list hash error")
	}
	s9 := validSnap()
	s9.Collectors["00-identity"].KV["x.sha384"] = strings.Repeat("a", 96)
	s9.Lists = map[string][]string{strings.Repeat("a", 96): {"has\x00nul"}}
	if err := ValidateSnapshot(s9); err == nil {
		t.Error("expected invalid list element error")
	}
	// Exceeding MaxTotalKeys (>2000) across 5 collectors of 450 keys each.
	s10 := validSnap()
	for c := 0; c < 5; c++ {
		kv := map[string]string{}
		for k := 0; k < 450; k++ {
			kv[fmt.Sprintf("k%d", k)] = "1"
		}
		s10.Collectors[fmt.Sprintf("c%d", c)] = CollectorResult{Status: "ok", KV: kv}
	}
	if err := ValidateSnapshot(s10); err == nil {
		t.Error("expected error for >MaxTotalKeys")
	}

	// ValidHash edge cases.
	if !ValidHash(strings.Repeat("0", 48) + strings.Repeat("f", 48)) {
		t.Error("expected ValidHash true for 96 lowercase hex")
	}
	if ValidHash(strings.Repeat("A", 96)) || ValidHash(strings.Repeat("a", 64)) || ValidHash("short") {
		t.Error("expected ValidHash false for uppercase/short")
	}

	// EncodeKVRecord / EncodeListRecord error paths.
	if _, err := EncodeKVRecord("BAD", "1"); err == nil {
		t.Error("expected error for bad key in EncodeKVRecord")
	}
	if _, err := EncodeKVRecord("ok", "a\x00b"); err == nil {
		t.Error("expected error for NUL in EncodeKVRecord")
	}
	if _, err := EncodeListRecord("BAD", []string{"a"}); err == nil {
		t.Error("expected error for bad key in EncodeListRecord")
	}
	if _, err := EncodeListRecord("ok", []string{"a\x00b"}); err == nil {
		t.Error("expected error for NUL in EncodeListRecord")
	}
	if _, err := EncodeListRecord("ok", make([]string, MaxListElements+1)); err == nil {
		t.Error("expected error for >MaxListElements in EncodeListRecord")
	}

	// Reader fault injection.
	if _, err := ParseCollectorOutput(failReader{}); err == nil {
		t.Error("expected read error in ParseCollectorOutput")
	}
	if _, err := DecodeSnapshot(failReader{}); err == nil {
		t.Error("expected read error in DecodeSnapshot")
	}
}

func TestDecodeSnapshot_DifferentialAgainstStdlibJSON(t *testing.T) {
	items := []string{
		"pkg:deb/debian/openssl@3.0.15-1~deb12u1?arch=amd64&distro=debian-12",
		"pkg:golang/github.com/joemalcolm/secmon@v0.2.0",
	}
	h, err := jcs.HashStringSlice(items)
	if err != nil {
		t.Fatal(err)
	}
	orig := Snapshot{
		Proto:       Version,
		AssetID:     "linux:dmi:4c4c4544-0042-3510-8051-b4c04f4e3732",
		Seq:         7,
		CollectedAt: 1798459200,
		Collectors: map[string]CollectorResult{
			"00-identity": {Status: "ok", Ms: 12, KV: map[string]string{"asset.id": "linux:dmi:4c4c4544-0042-3510-8051-b4c04f4e3732", "host.name": "web-01"}},
			"30-packages": {Status: "ok", Ms: 85, KV: map[string]string{"pkg.inventory.sha384": h, "pkg.inventory.count": "2"}},
			"40-logging":  {Status: "error", Ms: 30000, Error: "timeout <30s>", KV: map[string]string{}},
		},
		Lists: map[string][]string{h: items},
	}
	raw, err := json.Marshal(orig)
	if err != nil {
		t.Fatal(err)
	}
	gotStrict, err := DecodeSnapshotBytes(raw)
	if err != nil {
		t.Fatalf("DecodeSnapshotBytes: %v", err)
	}
	var gotStd Snapshot
	if err := json.Unmarshal(raw, &gotStd); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if !reflect.DeepEqual(*gotStrict, gotStd) {
		t.Fatalf("differential mismatch:\nstrict=%#v\nstdlib=%#v", *gotStrict, gotStd)
	}
}
