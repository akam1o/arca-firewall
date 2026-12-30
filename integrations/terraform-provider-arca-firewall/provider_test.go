package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func TestSemanticJSONEqualAndSetNormalize(t *testing.T) {
	if !semanticJSONEqual(`{"a":1,"b":[2,3]}`, "{\n  \"b\": [2, 3],\n  \"a\": 1\n}") {
		t.Fatal("semantically identical JSON should be equal")
	}
	if semanticJSONEqual(`{"a":1}`, `{"a":2}`) {
		t.Fatal("different JSON should not be equal")
	}
	if normalizeSet("set zone trust\n\n# c\nset policy  a  b\n") != normalizeSet("set zone trust\nset policy a b") {
		t.Fatal("set normalization mismatch")
	}
}

func TestProviderResourceCRUDIdempotentAndInvalid(t *testing.T) {
	var currentHash string
	var revision int
	var lastApply map[string]any
	var applied bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "admin" || p != "pw" {
			http.Error(w, `{"error":"authentication required"}`, http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/v1/config":
			resp := map[string]any{"hash": currentHash, "revision": revision, "config": json.RawMessage(`{"hostname":"fw1","zones":["trust"]}`)}
			_ = json.NewEncoder(w).Encode(resp)
		case r.Method == "PUT" && r.URL.Path == "/api/v1/config":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			lastApply = body
			cfg, _ := body["config"].(map[string]any)
			if cfg != nil && cfg["hostname"] == "invalid" {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "configuration check failed: invalid hostname"})
				return
			}
			changed := !applied || currentHash == ""
			if changed {
				revision++
				currentHash = "hash-1"
				applied = true
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"changed": changed, "hash": currentHash, "revision": revision, "message": "ok"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	client, err := newClient(srv.URL, "admin", "pw", true, "")
	if err != nil {
		t.Fatal(err)
	}
	res := resourceFirewallConfig()
	d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"format": "json", "configuration": `{"hostname":"fw1","zones":["trust"]}`, "comment": "test",
	})
	if diags := res.CreateContext(context.Background(), d, client); diags.HasError() {
		t.Fatalf("create: %v", diags)
	}
	if d.Id() != "hash-1" || d.Get("hash") != "hash-1" || d.Get("revision").(int) != 1 {
		t.Fatalf("unexpected state after create: id=%q hash=%v rev=%v", d.Id(), d.Get("hash"), d.Get("revision"))
	}
	if lastApply["format"] != "json" || lastApply["comment"] != "test" {
		t.Fatalf("unexpected apply body: %+v", lastApply)
	}
	if diags := res.ReadContext(context.Background(), d, client); diags.HasError() {
		t.Fatalf("read: %v", diags)
	}
	// Invalid update must return an error and not update the state hash.
	bad := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"format": "json", "configuration": `{"hostname":"invalid"}`, "comment": "bad",
	})
	if diags := res.UpdateContext(context.Background(), bad, client); !diags.HasError() {
		t.Fatal("invalid update should fail")
	}
	if currentHash != "hash-1" || revision != 1 {
		t.Fatalf("invalid update changed server state: %q rev=%d", currentHash, revision)
	}
	// Delete retains server configuration.
	if diags := res.DeleteContext(context.Background(), d, client); diags.HasError() || currentHash != "hash-1" {
		t.Fatalf("delete should be a no-op on server: %v %q", diags, currentHash)
	}
	// Data source reads configuration.
	ds := dataSourceFirewallConfig()
	dd := schema.TestResourceDataRaw(t, ds.Schema, map[string]interface{}{"format": "json"})
	if diags := ds.ReadContext(context.Background(), dd, client); diags.HasError() {
		t.Fatalf("data source read: %v", diags)
	}
	if dd.Get("hash") != "hash-1" || dd.Get("configuration") == "" {
		t.Fatalf("unexpected data source state: %+v", dd.State())
	}
}
