package webui

import (
	"encoding/json"
	"io"
	"log"
	"strings"
	"testing"
)

func TestWebUISessionShowsTheApplication(t *testing.T) {
	snap := testSnapshot("read-only", true)
	snap.Sessions = append(snap.Sessions,
		Session{ID: "app1", Protocol: "tcp", Src: "192.0.2.40", SrcPort: "40100", Dst: "198.51.100.40", DstPort: "443",
			FromZone: "trust", ToZone: "untrust", Rule: "trust/untrust/web", Application: "junos:SSL",
			PolicyAction: "permit", PolicyMatch: "dynamic-application [junos:HTTP junos:SSL]", Expires: 100, Packets: 5, Bytes: 500},
		Session{ID: "app2", Protocol: "tcp", Src: "192.0.2.41", SrcPort: "40101", Dst: "198.51.100.40", DstPort: "443",
			FromZone: "trust", ToZone: "untrust", Rule: "pre-id-default-policy", Application: "junos:UNKNOWN",
			Reason: "application not identified yet", Expires: 20, Packets: 2, Bytes: 120},
	)
	eng := &fakeEngine{snap: snap}
	srv := NewServer("127.0.0.1:0", "", "", map[string]string{"alice": "secret"}, eng, log.New(io.Discard, "", 0))
	client, ts := newTLSClient(t, srv)
	defer ts.Close()
	get := func(path string) string {
		t.Helper()
		resp := authReq(t, client, "GET", ts.URL+path, "alice", "secret", nil, "")
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 {
			t.Fatalf("%s: status %d: %s", path, resp.StatusCode, b)
		}
		return string(b)
	}
	page := get("/sessions?source=192.0.2.40&selected=app1")
	for _, want := range []string{"<strong>Application:</strong> junos:SSL", "trust/untrust/web (permit)", "View Policy"} {
		if !strings.Contains(page, want) {
			t.Errorf("identified session lacks %q", want)
		}
	}
	// A session being identified is under no configured policy, so there is
	// none to link to.
	page = get("/sessions?source=192.0.2.41&selected=app2")
	for _, want := range []string{"<strong>Application:</strong> junos:UNKNOWN", "<strong>Policy:</strong> pre-id-default-policy</p>", "application not identified yet", "Trace this flow"} {
		if !strings.Contains(page, want) {
			t.Errorf("session being identified lacks %q", want)
		}
	}
	if strings.Contains(page, "View Policy") {
		t.Error("a session being identified links to a policy")
	}
	// A session without an application has no such line.
	if page = get("/sessions?source=192.0.2.10&selected=s1"); strings.Contains(page, "Application:") {
		t.Error("a session without an application shows one")
	}
	var rows []map[string]any
	body := get("/api/sessions")
	if err := json.Unmarshal([]byte(body), &rows); err != nil {
		var wrapped struct {
			Sessions []map[string]any `json:"sessions"`
		}
		if err := json.Unmarshal([]byte(body), &wrapped); err != nil {
			t.Fatalf("%v: %s", err, body)
		}
		rows = wrapped.Sessions
	}
	seen := map[string]any{}
	for _, row := range rows {
		id, _ := row["id"].(string)
		app, ok := row["application"]
		if ok {
			seen[id] = app
		}
	}
	if seen["app1"] != "junos:SSL" || seen["app2"] != "junos:UNKNOWN" || len(seen) != 2 {
		t.Fatalf("applications in /api/sessions: %v\n%s", seen, body)
	}
}
