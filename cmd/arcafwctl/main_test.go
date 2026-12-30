package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/akam1o/arca-firewall/internal/daemon"
)

func TestShellContextAndLoad(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "test.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var got []daemon.Request
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		dec := json.NewDecoder(conn)
		enc := json.NewEncoder(conn)
		for {
			var req daemon.Request
			if err := dec.Decode(&req); err != nil {
				return
			}
			got = append(got, req)
			out := ""
			if req.Line == "show configuration | display set" {
				out = "set security zones security-zone trust\nset security policies from-zone trust to-zone untrust policy p1 match protocol tcp destination-port 443\nset security policies from-zone trust to-zone untrust policy p1 then permit\n"
			}
			if err := enc.Encode(daemon.Response{OK: true, Output: out}); err != nil {
				return
			}
		}
	}()
	c := &client{socket: sock}
	if err := c.connect(); err != nil {
		t.Fatal(err)
	}
	defer c.close()
	s := newShell(c)
	if ok, _ := s.runLine("configure"); !ok || s.mode != "configure" {
		t.Fatalf("configure failed: ok=%v mode=%s", ok, s.mode)
	}
	ctxLine := "edit security policies from-zone trust to-zone untrust policy p1"
	if ok, _ := s.runLine(ctxLine); !ok || len(s.ctx) != 8 {
		t.Fatalf("edit failed: ok=%v ctx=%v", ok, s.ctx)
	}
	if ok, _ := s.runLine("set match protocol tcp destination-port 443"); !ok {
		t.Fatal("relative set failed")
	}
	if ok, _ := s.runLine("delete then"); !ok {
		t.Fatal("relative delete failed")
	}
	if ok, _ := s.runLine("run show security policies"); !ok {
		t.Fatal("run show failed")
	}
	// Completion under context uses candidate config names.
	if start, cands := s.complete("set then "); start < 0 || len(cands) != 2 {
		t.Fatalf("completion under context: start=%d cands=%v", start, cands)
	}
	if ok, _ := s.runLine("up"); !ok || len(s.ctx) != 7 {
		t.Fatalf("up failed: %v", s.ctx)
	}
	if ok, _ := s.runLine("top"); !ok || len(s.ctx) != 0 {
		t.Fatalf("top failed: %v", s.ctx)
	}
	file := filepath.Join(dir, "set.conf")
	if err := os.WriteFile(file, []byte("set security zones security-zone trust\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.runLine("load merge " + file); !ok {
		t.Fatal("load failed")
	}
	if ok, _ := s.runLine("exit"); !ok || s.mode != "operational" {
		t.Fatalf("exit failed: ok=%v mode=%s", ok, s.mode)
	}
	c.close()
	<-done
	wantLines := []string{
		"configure",
		"set security policies from-zone trust to-zone untrust policy p1 match protocol tcp destination-port 443",
		"delete security policies from-zone trust to-zone untrust policy p1 then",
		"run show security policies",
		"show configuration | display set",
		"load merge",
		"exit",
	}
	// show configuration requests may be interleaved with completion; check
	// required lines exist in order, ignoring completion queries.
	idx := 0
	for _, req := range got {
		if idx < len(wantLines) && req.Line == wantLines[idx] {
			idx++
		}
	}
	if idx != len(wantLines) {
		t.Fatalf("missing expected commands: matched %d/%d; got %+v", idx, len(wantLines), got)
	}
	var loadReq *daemon.Request
	for i := range got {
		if got[i].Line == "load merge" {
			loadReq = &got[i]
		}
	}
	if loadReq == nil || loadReq.Content == "" {
		t.Fatalf("load content not sent: %+v", got)
	}
}
