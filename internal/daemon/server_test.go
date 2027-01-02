package daemon

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func sendRequest(t *testing.T, conn net.Conn, req Request) Response {
	t.Helper()
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		t.Fatal(err)
	}
	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestServerReleasesLockOnDisconnect(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	dir, err := os.MkdirTemp("/tmp", "arca-sock-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ln, err := Serve(filepath.Join(dir, "test.sock"), e)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := filepath.Join(dir, "test.sock")
	conn1, err := net.Dial("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	if resp := sendRequest(t, conn1, Request{Line: "configure"}); !resp.OK {
		t.Fatalf("configure: %+v", resp)
	}
	conn2, err := net.Dial("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	resp := sendRequest(t, conn2, Request{Line: "set zone trust", Mode: "configure"})
	if resp.OK || !strings.Contains(resp.Error, "locked by cli-") {
		t.Fatalf("expected lock error, got %+v", resp)
	}
	_ = conn1.Close()
	// Wait for the server to observe EOF and release the lock.
	deadline := 0
	for e.LockHolder() != "" && deadline < 100 {
		deadline++
		sendRequest(t, conn2, Request{Line: "help"})
	}
	if e.LockHolder() != "" {
		t.Fatalf("lock not released after disconnect: %q", e.LockHolder())
	}
	resp = sendRequest(t, conn2, Request{Line: "set zone trust", Mode: "configure"})
	if !resp.OK {
		t.Fatalf("set after release failed: %+v", resp)
	}
}

func TestServerRejectsTokenAuthor(t *testing.T) {
	dp := &fakeDP{}
	e := setupWebRBACEngine(t, dp)
	defer e.Close()
	for _, line := range []string{"set system auth api-token ci token ci-token-secret-123 role admin", "commit"} {
		if _, err := e.ExecuteForAuthorContext("test", "admin", line, "configure", nil); err != nil {
			t.Fatal(err)
		}
	}
	dir, err := os.MkdirTemp("/tmp", "arca-sock-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	addr := filepath.Join(dir, "test.sock")
	ln, err := Serve(addr, e)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conn, err := net.Dial("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	applyCalls, audit := dp.applyCalls, len(e.AuditLog)

	// Naming the admin token does not grant its role on the CLI socket.
	for _, author := range []string{"token:ci", " token:ci", "token:missing"} {
		for _, req := range []Request{
			{Line: "set zone forged", Mode: "configure"},
			{Line: "commit", Mode: "configure"},
			{Line: "show configuration", Mode: "operational"},
			{Line: "load override", Content: "set zone forged"},
			{Line: "restore", Content: "{}"},
		} {
			req.Author = author
			resp := sendRequest(t, conn, req)
			if resp.OK || !strings.Contains(resp.Error, "reserved for API tokens") {
				t.Fatalf("author %q %q: %+v", author, req.Line, resp)
			}
		}
	}
	e.mu.Lock()
	changed := dp.applyCalls != applyCalls || len(e.AuditLog) != audit || len(e.Candidate.Zones) != len(e.Committed.Zones)
	e.mu.Unlock()
	if changed {
		t.Fatal("request with a token author reached the engine")
	}

	// RBAC users keep working on the same connection.
	if resp := sendRequest(t, conn, Request{Author: "viewer", Line: "set zone forged", Mode: "configure"}); resp.OK || !strings.Contains(resp.Error, "permission denied") {
		t.Fatalf("viewer set: %+v", resp)
	}
	if resp := sendRequest(t, conn, Request{Author: "admin", Line: "set zone socket-zone", Mode: "configure"}); !resp.OK {
		t.Fatalf("admin set: %+v", resp)
	}
}

func TestSocketAuthorFollowsPeerAccount(t *testing.T) {
	self := uint32(os.Geteuid())
	if got := peerAccount(0, true); got != "" {
		t.Fatalf("root peer bound to %q", got)
	}
	if got := peerAccount(self, true); got != "" {
		t.Fatalf("daemon account peer bound to %q", got)
	}
	// Without peer credentials the socket permissions are the only control.
	const unknownUID = 4000000001
	if got := peerAccount(unknownUID, false); got != "" {
		t.Fatalf("peer without credentials bound to %q", got)
	}
	account := peerAccount(unknownUID, true)
	if account != "uid-"+strconv.Itoa(unknownUID) {
		t.Fatalf("other peer bound to %q", account)
	}

	cases := []struct {
		claimed, account, want string
		denied                 bool
	}{
		{"admin", "", "admin", false},
		{"", "", "cli-7", false},
		{"  ", "", "cli-7", false},
		{"admin", account, account, false},
		{"", account, account, false},
		{"token:ci", account, account, false},
		{"token:ci", "", "", true},
		{"\ttoken:ci ", "", "", true},
		{"admin", "token:ci", "", true},
	}
	for _, tc := range cases {
		got, err := socketAuthor(tc.claimed, "cli-7", tc.account)
		if (err != nil) != tc.denied || got != tc.want {
			t.Errorf("socketAuthor(%q, account %q) = %q, %v; want %q denied=%v", tc.claimed, tc.account, got, err, tc.want, tc.denied)
		}
	}
}
