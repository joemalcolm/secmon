package jcs

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"math"
	"testing"
	"unicode/utf8"
)

func TestMarshalStringSlice_NoHTMLEscaping(t *testing.T) {
	items := []string{
		"pkg:deb/debian/openssl@3.0.15-1~deb12u1?arch=amd64&distro=debian-12",
		"<tag>&\"quote\"\\slash\u2028\u2029",
		"\b\f\n\r\t\x00\x01\x1f",
		"€😀/ok",
	}
	got, err := MarshalStringSlice(items)
	if err != nil {
		t.Fatalf("MarshalStringSlice: %v", err)
	}
	want := `["pkg:deb/debian/openssl@3.0.15-1~deb12u1?arch=amd64&distro=debian-12","<tag>&\"quote\"\\slash` + "\u2028\u2029" + `","\b\f\n\r\t\u0000\u0001\u001f","€😀/ok"]`
	if string(got) != want {
		t.Fatalf("got:\n%s\nwant:\n%s", string(got), want)
	}

	h, err := HashStringSlice(items)
	if err != nil {
		t.Fatalf("HashStringSlice: %v", err)
	}
	sum := sha512.Sum384([]byte(want))
	if wantH := hex.EncodeToString(sum[:]); h != wantH {
		t.Fatalf("hash = %s, want %s", h, wantH)
	}
	// Cross-checked independently against Python json.dumps(..., ensure_ascii=False, separators=(",", ":")).
	const pythonRefSHA384 = "54447ff3bc6002dcb3060007a972aa2fb25d77905b440e5d76f89d839007e6000b3d4cb3d6519e5583b024c7ae4cea3a"
	if h != pythonRefSHA384 {
		t.Fatalf("hash = %s, want Python reference %s", h, pythonRefSHA384)
	}
}

func TestMarshalStringSlice_NilAndEmpty(t *testing.T) {
	b1, err := MarshalStringSlice(nil)
	if err != nil || string(b1) != "[]" {
		t.Fatalf("nil slice: %q, err=%v", string(b1), err)
	}
	b2, err := MarshalStringSlice([]string{})
	if err != nil || string(b2) != "[]" {
		t.Fatalf("empty slice: %q, err=%v", string(b2), err)
	}
}

func TestRFC8785_KeySortingUTF16(t *testing.T) {
	// Official RFC 8785 §3.2.3 sorting test vector:
	// U+1F600 (😀, UTF-16: D83D DE00) MUST sort BEFORE U+FB33 (דּ, UTF-16: FB33),
	// even though UTF-8 byte order puts U+FB33 first.
	obj := map[string]any{
		"\u20ac":    "Euro Sign",
		"\r":        "Carriage Return",
		"1":         "One",
		"\u0080":    "Control",
		"\U0001f600": "Emoji: Grinning Face",
		"\ufb33":    "Hebrew Letter Dalet With Dagesh",
		"</script>": "Unescaped",
	}
	got, err := Marshal(obj)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	want := `{"\r":"Carriage Return","1":"One","</script>":"Unescaped","\u0080":"Control","€":"Euro Sign","😀":"Emoji: Grinning Face","דּ":"Hebrew Letter Dalet With Dagesh"}`
	// Note: U+0080 is >= 0x20 so in RFC 8785 it is emitted raw UTF-8, not \u0080.
	want = "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"</script>\":\"Unescaped\",\"\u0080\":\"Control\",\"\u20ac\":\"Euro Sign\",\"\U0001f600\":\"Emoji: Grinning Face\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}"
	if string(got) != want {
		t.Fatalf("got:\n%s\nwant:\n%s", string(got), want)
	}
}

func TestRFC8785_Numbers(t *testing.T) {
	// Official RFC 8785 Appendix B number vectors.
	cases := []struct {
		in   float64
		want string
	}{
		{0.0, "0"},
		{math.Copysign(0, -1), "0"},
		{1e0, "1"},
		{1e20, "100000000000000000000"},
		{1e21, "1e+21"},
		{1e-6, "0.000001"},
		{1e-7, "1e-7"},
		{1e-21, "1e-21"},
		{123.456, "123.456"},
		{-0.000005, "-0.000005"},
		{-0.0000005, "-5e-7"},
		{333333333.33333329, "333333333.3333333"},
		{1e30, "1e+30"},
		{4.50, "4.5"},
		{2e-3, "0.002"},
		{0.000000000000000000000000001, "1e-27"},
	}
	for _, tc := range cases {
		got, err := Marshal(tc.in)
		if err != nil {
			t.Errorf("Marshal(%g): %v", tc.in, err)
			continue
		}
		if string(got) != tc.want {
			t.Errorf("Marshal(%g) = %q, want %q", tc.in, string(got), tc.want)
		}
	}
}

func TestMarshal_Errors(t *testing.T) {
	badUTF8 := string([]byte{0xff, 0xfe})
	if _, err := MarshalStringSlice([]string{badUTF8}); err == nil {
		t.Error("expected error for invalid UTF-8 in string slice")
	}
	if _, err := HashStringSlice([]string{badUTF8}); err == nil {
		t.Error("expected error for invalid UTF-8 in HashStringSlice")
	}
	if _, err := Marshal(map[string]string{badUTF8: "ok"}); err == nil {
		t.Error("expected error for invalid UTF-8 key")
	}
	if _, err := Marshal(map[string]any{badUTF8: "ok"}); err == nil {
		t.Error("expected error for invalid UTF-8 map[string]any key")
	}
	if _, err := Marshal(math.NaN()); err == nil {
		t.Error("expected error for NaN")
	}
	if _, err := Marshal(math.Inf(1)); err == nil {
		t.Error("expected error for +Inf")
	}
	if _, err := Marshal(int64(1 << 54)); err == nil {
		t.Error("expected error for unsafe int64")
	}
	if _, err := Marshal(uint64(1 << 54)); err == nil {
		t.Error("expected error for unsafe uint64")
	}
	if _, err := Marshal(struct{}{}); err == nil {
		t.Error("expected error for unsupported type")
	}
}

func TestMarshal_CompositeTypes(t *testing.T) {
	v := map[string]any{
		"b": true,
		"f": false,
		"n": nil,
		"i": int(42),
		"l": int64(-7),
		"u": uint64(9),
		"s": []string{"x", "y"},
		"a": []any{nil, true, "z"},
		"m": map[string]string{"b": "2", "a": "1"},
	}
	got, err := Marshal(v)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	want := `{"a":[null,true,"z"],"b":true,"f":false,"i":42,"l":-7,"m":{"a":"1","b":"2"},"n":null,"s":["x","y"],"u":9}`
	if string(got) != want {
		t.Fatalf("got %s, want %s", got, want)
	}

	// Direct WriteString, UTF-16 prefix/equality/surrogate-tie coverage, and nested invalid UTF-8 errors.
	var buf bytes.Buffer
	if err := WriteString(&buf, "ok<>&"); err != nil || buf.String() != `"ok<>&"` {
		t.Fatalf("WriteString = %q, err=%v", buf.String(), err)
	}
	if compareUTF16("a", "a") != 0 || compareUTF16("a", "ab") >= 0 || compareUTF16("ab", "a") <= 0 {
		t.Fatal("compareUTF16 prefix/equality check failed")
	}
	if compareUTF16("\U0001f600a", "\U0001f600b") >= 0 || compareUTF16("\U0001f600b", "\U0001f600a") <= 0 {
		t.Fatal("compareUTF16 surrogate tie check failed")
	}
	badUTF8 := string([]byte{0xff})
	for _, v := range []any{
		[]string{badUTF8},
		[]any{badUTF8},
		map[string]string{"ok": badUTF8},
		map[string]any{"ok": badUTF8},
	} {
		if _, err := Marshal(v); err == nil {
			t.Errorf("expected error for invalid UTF-8 in %T", v)
		}
	}
}

func FuzzJCSRoundTrip(f *testing.F) {
	f.Add("hello<>&\u2028\u2029", "\b\f\n\r\t\x00\x1f😀")
	f.Add("", "pkg:deb/debian/bash@5.2?arch=amd64&distro=debian-12")
	f.Fuzz(func(t *testing.T, a, b string) {
		items := []string{a, b}
		raw, err := MarshalStringSlice(items)
		if !utf8.ValidString(a) || !utf8.ValidString(b) {
			if err == nil {
				t.Fatalf("expected invalid UTF-8 error for %q %q", a, b)
			}
			return
		}
		if err != nil {
			t.Fatalf("MarshalStringSlice valid UTF-8 failed: %v", err)
		}
		var decoded []string
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatalf("json.Unmarshal failed on JCS output %q: %v", string(raw), err)
		}
		if len(decoded) != 2 || decoded[0] != a || decoded[1] != b {
			t.Fatalf("round-trip mismatch: got %#v, want %#v", decoded, items)
		}
	})
}
