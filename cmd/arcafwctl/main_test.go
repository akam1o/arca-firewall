package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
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
	if start, cands := s.complete("set then "); start < 0 || len(cands) != 4 {
		t.Fatalf("completion under context: start=%d cands=%v", start, cands)
	}
	if ok, _ := s.runLine("up"); !ok || len(s.ctx) != 6 {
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
	saveFile := filepath.Join(dir, "saved.set")
	if ok, _ := s.runLine("save " + saveFile); !ok {
		t.Fatal("save failed")
	}
	if data, err := os.ReadFile(saveFile); err != nil || !strings.Contains(string(data), "set security zones security-zone trust") {
		t.Fatalf("saved config invalid: %v %q", err, string(data))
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

func TestShellEditAndCommitQuit(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "test.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var got []daemon.Request
	var failCommit bool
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
			resp := daemon.Response{OK: true}
			if failCommit && req.Line == "commit and-quit" {
				resp = daemon.Response{OK: false, Error: "configuration check failed"}
			}
			if err := enc.Encode(resp); err != nil {
				return
			}
		}
	}()
	c := &client{socket: sock}
	if err := c.connect(); err != nil {
		t.Fatal(err)
	}
	s := newShell(c)
	if ok, _ := s.runLine("configure"); !ok || s.mode != "configure" {
		t.Fatalf("configure failed: %v %s", ok, s.mode)
	}
	if ok, _ := s.runLine("edit security policies from-zone trust to-zone untrust policy p1"); !ok || len(s.ctx) != 8 {
		t.Fatalf("edit failed: %v", s.ctx)
	}
	if ok, _ := s.runLine("up"); !ok || len(s.ctx) != 6 {
		t.Fatalf("up did not remove policy level: %v", s.ctx)
	}
	if !strings.Contains(s.contextLine(), "[edit security policies from-zone trust to-zone untrust]") {
		t.Fatalf("unexpected context line: %q", s.contextLine())
	}
	if ok, _ := s.runLine("edit policy allow-web"); !ok || len(s.ctx) != 8 {
		t.Fatalf("relative edit failed: %v", s.ctx)
	}
	if ok, _ := s.runLine("show configuration | display set"); !ok {
		t.Fatal("scoped show failed")
	}
	if last := got[len(got)-1]; last.Context == nil || len(last.Context) != 8 || last.Line != "show configuration | display set" {
		t.Fatalf("show did not carry context: %+v", last)
	}
	// load set terminal reads commands until EOF and transforms them relative
	// to the current context.
	inFile := filepath.Join(dir, "terminal.txt")
	if err := os.WriteFile(inFile, []byte("set match protocol tcp\nset then permit\nEOF\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(inFile)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s.editor.In = f
	if ok, _ := s.runLine("load set terminal"); !ok {
		t.Fatal("load set terminal failed")
	}
	var loadReq *daemon.Request
	for i := range got {
		if got[i].Line == "load set" {
			loadReq = &got[i]
		}
	}
	if loadReq == nil {
		t.Fatal("load set request not sent")
	}
	wantContent := "set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp\nset security policies from-zone trust to-zone untrust policy allow-web then permit\n"
	if loadReq.Content != wantContent {
		t.Fatalf("unexpected terminal load content:\nwant: %q\ngot:  %q", wantContent, loadReq.Content)
	}
	// Failed commit and-quit must remain in configuration mode.
	failCommit = true
	if ok, _ := s.runLine("commit and-quit"); ok || s.mode != "configure" {
		t.Fatalf("failed commit and-quit should keep configure mode: ok=%v mode=%s", ok, s.mode)
	}
	failCommit = false
	if ok, _ := s.runLine("commit and-quit"); !ok || s.mode != "operational" || s.ctx != nil {
		t.Fatalf("successful commit and-quit did not exit: ok=%v mode=%s ctx=%v", ok, s.mode, s.ctx)
	}
	// Unambiguous command abbreviation and ambiguous rejection.
	if ok, _ := s.runLine("sh system status"); !ok {
		t.Fatal("unambiguous show abbreviation failed")
	}
	if ok, _ := s.runLine("s system status"); ok {
		t.Fatal("ambiguous command abbreviation should fail")
	}
	c.close()
	<-done
}

// A load inside an edit level sends the curly-brace format as it is, with the
// edit level for the daemon to place it at, and places set commands itself.
func TestShellLoadAtAnEditLevel(t *testing.T) {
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
			if err := enc.Encode(daemon.Response{OK: true}); err != nil {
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
	if ok, _ := s.runLine("configure"); !ok {
		t.Fatal("configure failed")
	}
	if ok, _ := s.runLine("edit security zones"); !ok || len(s.ctx) != 2 {
		t.Fatalf("edit failed: %v", s.ctx)
	}
	brace := "security-zone dmz {\n    interfaces eth3;\n}\n"
	braceFile := filepath.Join(dir, "zones.conf")
	setFile := filepath.Join(dir, "zones.set")
	if err := os.WriteFile(braceFile, []byte(brace), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(setFile, []byte("set security-zone lab interfaces eth4\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		"load merge " + braceFile,
		"load override " + braceFile + " relative",
		"load set " + setFile,
		"load merge " + setFile + " rel",
	} {
		if ok, _ := s.runLine(line); !ok {
			t.Fatalf("%s failed", line)
		}
	}
	for _, line := range []string{"load merge " + braceFile + " absolute", "load merge", "load merge " + braceFile + " relative extra"} {
		if ok, _ := s.runLine(line); ok {
			t.Fatalf("%s was accepted", line)
		}
	}
	c.close()
	<-done
	var loads []daemon.Request
	for _, req := range got {
		if strings.HasPrefix(req.Line, "load ") {
			loads = append(loads, req)
		}
	}
	if len(loads) != 4 {
		t.Fatalf("%d load requests: %+v", len(loads), loads)
	}
	want := []struct{ line, content string }{
		{"load merge", brace},
		{"load override", brace},
		{"load set", "set security zones security-zone lab interfaces eth4\n"},
		{"load merge", "set security zones security-zone lab interfaces eth4\n"},
	}
	for i, w := range want {
		if loads[i].Line != w.line || loads[i].Content != w.content || strings.Join(loads[i].Context, " ") != "security zones" || loads[i].Mode != "configure" {
			t.Errorf("load %d: %+v, want %q with %q", i, loads[i], w.line, w.content)
		}
	}
}

// configure private and configure exclusive reach the daemon as typed, and
// the shell is in configuration mode after them.
func TestShellConfigureModes(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "test.sock")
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
			resp := daemon.Response{OK: true}
			if req.Line == "configure shared" {
				resp = daemon.Response{OK: false, Error: "usage: configure [private|exclusive]"}
			}
			if err := enc.Encode(resp); err != nil {
				return
			}
		}
	}()
	c := &client{socket: sock}
	if err := c.connect(); err != nil {
		t.Fatal(err)
	}
	s := newShell(c)
	if ok, _ := s.runLine("configure shared"); ok || s.mode != "operational" {
		t.Fatalf("a refused configure entered configuration mode: ok=%v mode=%s", ok, s.mode)
	}
	// In a command list, what follows a refused configure is not run: it
	// would edit the shared candidate instead.
	sent := len(got)
	if s.runCommands("show system status; configure shared; set system host-name fw1; commit") {
		t.Fatal("a command list with a refused configure succeeded")
	}
	if len(got) != sent+2 || got[len(got)-1].Line != "configure shared" {
		t.Fatalf("commands ran after the refused configure: %+v", got[sent:])
	}
	if !s.runCommands("configure private; set system host-name fw1; commit and-quit") || s.mode != "operational" {
		t.Fatalf("command list in a private session: mode=%s", s.mode)
	}
	if last := got[len(got)-1]; last.Line != "commit and-quit" || last.Mode != "configure" || len(got) != sent+5 {
		t.Fatalf("command list sent %+v", got[sent:])
	}
	for _, line := range []string{"configure private", "configure exclusive"} {
		if ok, _ := s.runLine(line); !ok || s.mode != "configure" {
			t.Fatalf("%s: ok=%v mode=%s", line, ok, s.mode)
		}
		if last := got[len(got)-1]; last.Line != line || last.Mode != "operational" {
			t.Fatalf("%s sent %+v", line, last)
		}
		if ok, _ := s.runLine("edit security zones"); !ok {
			t.Fatal("edit failed")
		}
		if ok, _ := s.runLine("update"); !ok {
			t.Fatal("update failed")
		}
		if last := got[len(got)-1]; last.Line != "update" || last.Mode != "configure" {
			t.Fatalf("update sent %+v", last)
		}
		if ok, _ := s.runLine("exit"); !ok || s.mode != "operational" {
			t.Fatalf("exit: ok=%v mode=%s", ok, s.mode)
		}
	}
	c.close()
	<-done
}
