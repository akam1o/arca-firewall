package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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

func TestProviderIndividualZoneAndPolicyResources(t *testing.T) {
	zones := map[string]bool{"trust": true, "untrust": true}
	policies := map[string]map[string]any{}
	hash := "hash-1"
	revision := 1
	applyCalls := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "admin" || p != "pw" {
			http.Error(w, `{"error":"authentication required"}`, http.StatusUnauthorized)
			return
		}
		path := strings.TrimPrefix(r.URL.Path, "/api/v1/config/")
		var body map[string]any
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&body)
		}
		expected, _ := body["expected_hash"].(string)
		if expected != "" && expected != hash {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "configuration conflict: stale hash"})
			return
		}
		switch {
		case strings.HasPrefix(path, "zones/"):
			name := strings.TrimPrefix(path, "zones/")
			switch r.Method {
			case "GET":
				_ = json.NewEncoder(w).Encode(map[string]any{"name": name, "exists": zones[name], "hash": hash, "revision": revision})
			case "PUT":
				changed := !zones[name]
				if changed {
					zones[name] = true
					revision++
					hash = "hash-" + string(rune('0'+revision))
					applyCalls++
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"changed": changed, "hash": hash, "revision": revision})
			case "DELETE":
				changed := zones[name]
				delete(zones, name)
				if changed {
					revision++
					hash = "hash-" + string(rune('0'+revision))
					applyCalls++
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"changed": changed, "hash": hash, "revision": revision})
			}
		case strings.HasPrefix(path, "policies/"):
			parts := strings.Split(strings.TrimPrefix(path, "policies/"), "/")
			if len(parts) != 3 {
				http.NotFound(w, r)
				return
			}
			key := parts[0] + "/" + parts[1] + "/" + parts[2]
			switch r.Method {
			case "GET":
				p, ok := policies[key]
				resp := map[string]any{"from_zone": parts[0], "to_zone": parts[1], "name": parts[2], "exists": ok, "hash": hash, "revision": revision}
				if ok {
					resp["policy"] = p
				}
				_ = json.NewEncoder(w).Encode(resp)
			case "PUT":
				changed := true
				if old, ok := policies[key]; ok {
					if ob, _ := json.Marshal(old); string(ob) == string(mustJSON(body)) {
						changed = false
					}
				}
				if changed {
					delete(body, "comment")
					delete(body, "expected_hash")
					body["name"], body["from_zone"], body["to_zone"] = parts[2], parts[0], parts[1]
					policies[key] = body
					revision++
					hash = "hash-" + string(rune('0'+revision))
					applyCalls++
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"changed": changed, "hash": hash, "revision": revision})
			case "DELETE":
				_, ok := policies[key]
				delete(policies, key)
				if ok {
					revision++
					hash = "hash-" + string(rune('0'+revision))
					applyCalls++
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"changed": ok, "hash": hash, "revision": revision})
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	client, err := newClient(srv.URL, "admin", "pw", true, "")
	if err != nil {
		t.Fatal(err)
	}
	// Zone CRUD.
	zr := resourceFirewallZone()
	zd := schema.TestResourceDataRaw(t, zr.Schema, map[string]interface{}{"name": "dmz", "comment": "tf zone"})
	if diags := zr.CreateContext(context.Background(), zd, client); diags.HasError() {
		t.Fatalf("zone create: %v", diags)
	}
	if zd.Id() != "dmz" || !zones["dmz"] || zd.Get("hash") != hash {
		t.Fatalf("zone create state: id=%q zones=%v hash=%v", zd.Id(), zones, zd.Get("hash"))
	}
	if diags := zr.ReadContext(context.Background(), zd, client); diags.HasError() || zd.Id() != "dmz" {
		t.Fatalf("zone read: %v id=%q", diags, zd.Id())
	}
	// Idempotent update: no server apply.
	calls := applyCalls
	if diags := zr.UpdateContext(context.Background(), zd, client); diags.HasError() || applyCalls != calls {
		t.Fatalf("zone idempotent update: %v calls %d->%d", diags, calls, applyCalls)
	}
	// Stale expected_hash rejects with conflict.
	conflictData := schema.TestResourceDataRaw(t, zr.Schema, map[string]interface{}{"name": "conflict", "expected_hash": "stale"})
	if diags := zr.CreateContext(context.Background(), conflictData, client); !diags.HasError() || !strings.Contains(diags[0].Summary, "conflict") {
		t.Fatalf("expected conflict error: %v", diags)
	}
	// Policy CRUD.
	pr := resourceFirewallPolicy()
	pd := schema.TestResourceDataRaw(t, pr.Schema, map[string]interface{}{
		"name": "allow-https", "from_zone": "trust", "to_zone": "dmz",
		"protocol": "tcp", "destination_port": 443, "source_address": "192.0.2.0/24",
		"action": "permit", "inspect": true, "comment": "tf policy",
	})
	if diags := pr.CreateContext(context.Background(), pd, client); diags.HasError() {
		t.Fatalf("policy create: %v", diags)
	}
	if pd.Id() != "trust/dmz/allow-https" {
		t.Fatalf("policy id = %q", pd.Id())
	}
	key := "trust/dmz/allow-https"
	if policies[key] == nil || policies[key]["destination_port"].(float64) != 443 || policies[key]["inspect"] != true {
		t.Fatalf("policy not stored: %+v", policies[key])
	}
	if diags := pr.ReadContext(context.Background(), pd, client); diags.HasError() {
		t.Fatalf("policy read: %v", diags)
	}
	if pd.Get("protocol") != "tcp" || pd.Get("destination_port").(int) != 443 || pd.Get("inspect").(bool) != true || pd.Get("action") != "permit" {
		t.Fatalf("policy read fields: protocol=%v port=%v inspect=%v action=%v", pd.Get("protocol"), pd.Get("destination_port"), pd.Get("inspect"), pd.Get("action"))
	}
	if diags := pr.DeleteContext(context.Background(), pd, client); diags.HasError() {
		t.Fatalf("policy delete: %v", diags)
	}
	if policies[key] != nil {
		t.Fatalf("policy not deleted: %+v", policies)
	}
	// A policy on the identified application carries the list both ways.
	ad := schema.TestResourceDataRaw(t, pr.Schema, map[string]interface{}{
		"name": "web", "from_zone": "trust", "to_zone": "dmz",
		"dynamic_applications": []interface{}{"junos:HTTP", "junos:SSL"}, "action": "permit",
	})
	if diags := pr.CreateContext(context.Background(), ad, client); diags.HasError() {
		t.Fatalf("policy with dynamic applications: %v", diags)
	}
	stored, _ := policies["trust/dmz/web"]["dynamic_applications"].([]any)
	if len(stored) != 2 || stored[0] != "junos:HTTP" || stored[1] != "junos:SSL" {
		t.Fatalf("dynamic applications sent: %+v", policies["trust/dmz/web"])
	}
	_ = ad.Set("dynamic_applications", []interface{}{})
	if diags := pr.ReadContext(context.Background(), ad, client); diags.HasError() {
		t.Fatalf("policy read: %v", diags)
	}
	if got := stringList(ad.Get("dynamic_applications")); len(got) != 2 || got[0] != "junos:HTTP" || got[1] != "junos:SSL" {
		t.Fatalf("dynamic applications read: %v", got)
	}
	if diags := pr.DeleteContext(context.Background(), ad, client); diags.HasError() {
		t.Fatalf("policy delete: %v", diags)
	}
	if diags := zr.DeleteContext(context.Background(), zd, client); diags.HasError() {
		t.Fatalf("zone delete: %v", diags)
	}
	if zones["dmz"] {
		t.Fatal("zone not deleted")
	}
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
