package daemon

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/suricata"
)

type inlineTestEvaluator struct {
	verdict suricata.Verdict
	err     error
	delay   time.Duration
	calls   int
	reqs    []suricata.VerdictRequest
}

func (v *inlineTestEvaluator) Evaluate(ctx context.Context, req suricata.VerdictRequest) (suricata.Verdict, error) {
	v.calls++
	v.reqs = append(v.reqs, req)
	if v.delay > 0 {
		select {
		case <-time.After(v.delay):
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	return v.verdict, v.err
}

func newInlineTestEngine(t *testing.T) (*Engine, *fakeDP, string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "arca-inline-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	return e, dp, dir
}

// helper to build config commands with a short Unix socket path
func inlineTestConfig(dir, failure, timeout string) []string {
	// /bin/sh is a symbolic link on most Linux systems and not a valid verdict-command.
	command := filepath.Join(dir, "verdict")
	if err := os.WriteFile(command, []byte("#!/bin/sh\n"), 0755); err != nil {
		panic(err)
	}
	return []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set interfaces eth1 zone trust",
		"set interfaces eth2 zone untrust",
		"set suricata enabled true",
		"set suricata eve-log /var/log/suricata/eve.json",
		"set suricata mode inline",
		"set suricata failure-policy " + failure,
		"set suricata inspection-timeout " + timeout,
		"set suricata verdict-socket " + filepath.Join(dir, "v.sock"),
		"set suricata verdict-command " + command,
		"set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit inspect",
		"set security policies from-zone trust to-zone untrust policy allow-dns match protocol udp destination-port 53",
		"set security policies from-zone trust to-zone untrust policy allow-dns then permit",
	}
}

func verdictClient(t *testing.T, sock string, req suricata.VerdictRequest) string {
	t.Helper()
	conn, err := net.DialTimeout("unix", sock, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte(suricata.FormatVerdictRequest(req))); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 32)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return string(buf[:n])
}

func TestSynchronousInlineIPSPerPolicyVerdictsAndMetrics(t *testing.T) {
	e, _, dir := newInlineTestEngine(t)
	for _, cmd := range inlineTestConfig(dir, "drop", "750") {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "v.sock")
	ev := &inlineTestEvaluator{verdict: suricata.VerdictDrop}
	e.VerdictEvaluator = ev
	req := suricata.VerdictRequest{Family: 4, Proto: "tcp", Src: "192.0.2.10", SrcPort: 12345, Dst: "198.51.100.10", DstPort: 443, FromZone: "trust", ToZone: "untrust", Rule: "trust|untrust|allow-web"}
	if got := verdictClient(t, sock, req); got != "DROP\n" {
		t.Fatalf("inspected policy verdict: %q", got)
	}
	if ev.calls != 1 || len(ev.reqs) != 1 || ev.reqs[0].Rule != req.Rule {
		t.Fatalf("evaluator calls: %d %+v", ev.calls, ev.reqs)
	}
	// Non-inspected policy bypasses the evaluator and is allowed.
	req2 := req
	req2.DstPort = 53
	req2.Proto = "udp"
	req2.Rule = "trust|untrust|allow-dns"
	if got := verdictClient(t, sock, req2); got != "ALLOW\n" {
		t.Fatalf("non-inspected policy verdict: %q", got)
	}
	if ev.calls != 1 {
		t.Fatalf("non-inspected policy must not call evaluator, calls=%d", ev.calls)
	}
	// Evaluator allow and drop verdicts.
	ev.verdict = suricata.VerdictAllow
	if got := verdictClient(t, sock, req); got != "ALLOW\n" {
		t.Fatalf("allow verdict: %q", got)
	}
	ev.verdict = suricata.VerdictDrop
	if got := verdictClient(t, sock, req); got != "DROP\n" {
		t.Fatalf("drop verdict: %q", got)
	}
	out, err := e.Execute("show security suricata", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Mode: inline",
		"Inline verdict socket: " + sock + " (listening)",
		"Inspection timeout: 750ms",
		"Inspected policies: 1",
		"Inline verdicts: requests=3 allow=1 drop=2 failures=0 timeouts=0",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("show security suricata missing %q:\n%s", want, out)
		}
	}
	metrics, err := e.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`arca_firewall_suricata_mode{mode="inline"} 1`,
		"arca_firewall_suricata_verdict_requests_total 3",
		"arca_firewall_suricata_verdict_allows_total 1",
		"arca_firewall_suricata_verdict_drops_total 2",
		"arca_firewall_suricata_verdict_failures_total 0",
		"arca_firewall_suricata_verdict_timeouts_total 0",
		"arca_firewall_suricata_verdict_server_up 1",
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics missing %q:\n%s", want, metrics)
		}
	}
	// Disabling inline mode stops the verdict server.
	for _, cmd := range []string{"set suricata mode ips"} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		t.Fatalf("verdict socket should be removed after leaving inline mode: %v", err)
	}
}

func TestSynchronousInlineIPSTimeoutAndFailurePolicy(t *testing.T) {
	e, dp, dir := newInlineTestEngine(t)
	for _, cmd := range inlineTestConfig(dir, "drop", "50") {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "v.sock")
	req := suricata.VerdictRequest{Family: 4, Proto: "tcp", Src: "192.0.2.10", SrcPort: 12345, Dst: "198.51.100.10", DstPort: 443, FromZone: "trust", ToZone: "untrust", Rule: "trust|untrust|allow-web"}
	// Timeout with failure-policy drop must drop.
	e.VerdictEvaluator = &inlineTestEvaluator{verdict: suricata.VerdictAllow, delay: time.Hour}
	if got := verdictClient(t, sock, req); got != "DROP\n" {
		t.Fatalf("timeout failure-policy drop verdict: %q", got)
	}
	// Evaluator error with failure-policy drop must drop.
	e.VerdictEvaluator = &inlineTestEvaluator{err: errors.New("inspection failed")}
	if got := verdictClient(t, sock, req); got != "DROP\n" {
		t.Fatalf("error failure-policy drop verdict: %q", got)
	}
	out, err := e.Execute("show security suricata", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "requests=2 allow=0 drop=2 failures=2 timeouts=1") {
		t.Fatalf("inline failure counters:\n%s", out)
	}
	// Failure-policy pass allows on timeout/error.
	for _, cmd := range []string{"set suricata failure-policy pass", "set suricata inspection-timeout 50"} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	e.VerdictEvaluator = &inlineTestEvaluator{verdict: suricata.VerdictDrop, delay: time.Hour}
	if got := verdictClient(t, sock, req); got != "ALLOW\n" {
		t.Fatalf("timeout failure-policy pass verdict: %q", got)
	}
	e.VerdictEvaluator = &inlineTestEvaluator{err: errors.New("inspection failed")}
	if got := verdictClient(t, sock, req); got != "ALLOW\n" {
		t.Fatalf("error failure-policy pass verdict: %q", got)
	}
	// Inspection health failure with failure-policy drop enables the global drop gate.
	for _, cmd := range []string{"set suricata failure-policy drop"} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	e.SetSuricataInspectionHealth(false, "eve log not found")
	if !dp.inspectionDrop {
		t.Fatal("inline mode failure-policy drop should enable inspection drop gate")
	}
	e.SetSuricataInspectionHealth(true, "ok")
	if dp.inspectionDrop {
		t.Fatal("inspection recovery should clear drop gate")
	}
}
