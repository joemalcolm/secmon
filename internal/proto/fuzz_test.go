package proto

import (
	"bytes"
	"testing"
)

func FuzzParseCollectorJSONL(f *testing.F) {
	f.Add([]byte("{\"k\":\"os.version\",\"v\":\"12\"}\n"))
	f.Add([]byte("{\"k\":\"pkg.inventory\",\"list\":[\"pkg:deb/debian/bash@5.2\"]}\n"))
	f.Add([]byte("{\"k\":\"a\",\"k\":\"b\",\"v\":\"1\"}\n"))
	f.Add([]byte("{\"k\":\"a\",\"v\":\"\\uD800\"}\n"))
	f.Add([]byte("{\"k\":\"a\",\"v\":\"1\"}"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		out, err := ParseCollectorOutput(bytes.NewReader(data))
		if err != nil {
			return
		}
		// Invariants on any accepted output.
		if len(out.KV) > MaxKeysPerCollector*2 {
			t.Fatalf("unexpectedly large KV map: %d", len(out.KV))
		}
		for k, v := range out.KV {
			if !ValidKey(k) {
				t.Fatalf("accepted invalid key %q", k)
			}
			if !ValidScalar(v) {
				t.Fatalf("accepted invalid scalar for %q", k)
			}
		}
	})
}

func FuzzDecodeSnapshotIJSON(f *testing.F) {
	f.Add([]byte(`{"proto":2,"asset_id":"linux:dmi:abc","seq":1,"collected_at":1700000000,"collectors":{"00-identity":{"status":"ok","kv":{"asset.id":"linux:dmi:abc"}}}}`))
	f.Add([]byte(`{"proto":2,"proto":2}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"a":"\uD800"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		snap, err := DecodeSnapshotBytes(data)
		if err != nil {
			return
		}
		if snap.Proto != Version || !ValidAssetID(snap.AssetID) {
			t.Fatalf("accepted invalid snapshot: %+v", snap)
		}
	})
}
