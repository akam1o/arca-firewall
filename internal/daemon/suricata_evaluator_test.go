package daemon

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/suricata"
)

func writeVerdictScript(t *testing.T, dir, body string) string {
	t.Helper()
	path := filepath.Join(dir, "verdict.sh")
	if err := os.WriteFile(path, []byte("#!/bin/sh\ncat >/dev/null\n"+body+"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCommitCheckDetectsMissingEvaluatorAndCommandVerdicts(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "arca-eval-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	for _, cmd := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set interfaces eth1 zone trust",
		"set interfaces eth2 zone untrust",
		"set suricata enabled true",
		"set suricata eve-log /var/log/suricata/eve.json",
		"set suricata mode inline",
		"set suricata failure-policy drop",
		"set suricata inspection-timeout 60000",
		"set suricata verdict-socket " + filepath.Join(dir, "v.sock"),
		"set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit inspect",
	} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	// Missing verdict-command is rejected at commit check.
	if out, err := e.Execute("commit check", "configure"); err == nil || !strings.Contains(err.Error(), "missing IPS evaluator") {
		t.Fatalf("commit check without evaluator should fail: %q %v", out, err)
	}
	// Configured but nonexistent executable is also detected at commit check.
	if _, err := e.Execute("set suricata verdict-command /nonexistent/arca-verdict", "configure"); err != nil {
		t.Fatal(err)
	}
	if out, err := e.Execute("commit check", "configure"); err == nil || !strings.Contains(err.Error(), "missing") || !strings.Contains(err.Error(), "evaluator") {
		t.Fatalf("commit check with missing executable should fail: %q %v", out, err)
	}
	// Non-executable file is rejected too.
	nonExec := filepath.Join(dir, "not-exec.sh")
	if err := os.WriteFile(nonExec, []byte("#!/bin/sh\necho allow\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("set suricata verdict-command "+nonExec, "configure"); err != nil {
		t.Fatal(err)
	}
	if out, err := e.Execute("commit check", "configure"); err == nil || !strings.Contains(err.Error(), "not executable") {
		t.Fatalf("commit check with non-executable evaluator should fail: %q %v", out, err)
	}
	// Real command evaluator: allow/drop verdicts via the live Unix verdict socket.
	script := writeVerdictScript(t, dir, "echo drop")
	if _, err := e.Execute("set suricata verdict-command "+script, "configure"); err != nil {
		t.Fatal(err)
	}
	if out, err := e.Execute("commit check", "configure"); err != nil {
		t.Fatalf("commit check with evaluator: %q %v", out, err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "v.sock")
	req := suricata.VerdictRequest{Family: 4, Proto: "tcp", Src: "192.0.2.10", SrcPort: 12345, Dst: "198.51.100.10", DstPort: 443, FromZone: "trust", ToZone: "untrust", Rule: "trust|untrust|allow-web"}
	if got := verdictClient(t, sock, req); got != "DROP\n" {
		t.Fatalf("command drop verdict: %q", got)
	}
	writeVerdictScript(t, dir, "echo allow")
	if got := verdictClient(t, sock, req); got != "ALLOW\n" {
		t.Fatalf("command allow verdict: %q", got)
	}
	out, err := e.Execute("show security suricata", "operational")
	if err != nil || !strings.Contains(out, "Evaluator: command "+script) {
		t.Fatalf("show suricata evaluator: %q %v", out, err)
	}
	// Command timeout applies failure-policy drop and increments timeout counter.
	// The helper never answers and its sleep child holds the output pipe, so
	// verdictClient only gets a reply before its own deadline if the
	// inspection timeout is enforced.
	writeVerdictScript(t, dir, "sleep 3600")
	commitInspectionTimeout := func(cmds ...string) {
		t.Helper()
		for _, cmd := range append(cmds, "set suricata inspection-timeout 50", "commit") {
			if _, err := e.Execute(cmd, "configure"); err != nil {
				t.Fatalf("%s: %v", cmd, err)
			}
		}
	}
	commitInspectionTimeout()
	if got := verdictClient(t, sock, req); got != "DROP\n" {
		t.Fatalf("command timeout drop policy verdict: %q", got)
	}
	out, err = e.Execute("show security suricata", "operational")
	if err != nil || !strings.Contains(out, "requests=3 allow=1 drop=2 failures=1 timeouts=1") {
		t.Fatalf("timeout counters:\n%s\n%v", out, err)
	}
	// failure-policy pass allows on command timeout.
	commitInspectionTimeout("set suricata failure-policy pass")
	if got := verdictClient(t, sock, req); got != "ALLOW\n" {
		t.Fatalf("command timeout pass policy verdict: %q", got)
	}
	out, err = e.Execute("show security suricata", "operational")
	if err != nil || !strings.Contains(out, "requests=4 allow=2 drop=2 failures=2 timeouts=2") {
		t.Fatalf("timeout counters:\n%s\n%v", out, err)
	}
}
