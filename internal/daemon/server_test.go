package daemon

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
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
