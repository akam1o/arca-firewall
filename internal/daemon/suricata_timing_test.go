package daemon

import (
	"context"
	"errors"
	"io"
	"log"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/suricata"
)

type slowVerdictEvaluator struct {
	delay   time.Duration
	verdict suricata.Verdict
	err     error
}

func (s slowVerdictEvaluator) Evaluate(ctx context.Context, req suricata.VerdictRequest) (suricata.Verdict, error) {
	if s.delay > 0 {
		select {
		case <-time.After(s.delay):
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	return s.verdict, s.err
}

func TestSuricataBlockingAndVerdictTimingMetrics(t *testing.T) {
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	e.Now = func() time.Time { return now }
	for _, cmd := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set interfaces eth1 zone trust",
		"set interfaces eth2 zone untrust",
		"set suricata enabled true",
		"set suricata eve-log " + filepath.Join(dir, "eve.json"),
		"set suricata mode ips",
		"set suricata failure-policy drop",
		"set suricata block-timeout 60",
		"set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit",
	} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	alert := suricata.Alert{
		Timestamp: now.Add(-150 * time.Millisecond).Format(time.RFC3339Nano),
		EventType: "alert", SrcIP: "192.0.2.10", SrcPort: 40000,
		DstIP: "198.51.100.10", DstPort: 443, Proto: "tcp",
		Signature: "ARCA TIMING", SignatureID: 4500001, Severity: 1, Action: "allowed",
	}
	if err := e.HandleSuricataAlert(alert); err != nil {
		t.Fatal(err)
	}
	if e.SuricataBlockLatencyCount != 1 || e.SuricataBlockLatencyLastMs < 100 || e.SuricataBlockLatencyMaxMs < 100 {
		t.Fatalf("block latency: last=%.3f max=%.3f count=%d", e.SuricataBlockLatencyLastMs, e.SuricataBlockLatencyMaxMs, e.SuricataBlockLatencyCount)
	}
	out, err := e.Execute("show security suricata", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Reactive blocking latency: last=") || !strings.Contains(out, "count=1") {
		t.Fatalf("show reactive latency:\n%s", out)
	}
	metrics, err := e.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"arca_firewall_suricata_block_latency_count_total 1",
		"arca_firewall_suricata_block_latency_last_ms",
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics missing %q", want)
		}
	}
	alert.Timestamp = "2026-12-30T08:59:59.750000+0900"
	if err := e.HandleSuricataAlert(alert); err != nil {
		t.Fatal(err)
	}
	if e.SuricataBlockLatencyCount != 2 || e.SuricataBlockLatencyLastMs != 250 {
		t.Fatalf("EVE offset: last=%.3f count=%d", e.SuricataBlockLatencyLastMs, e.SuricataBlockLatencyCount)
	}
	// Failure policy drop makes inspection health failure visible and applies drop gate.
	e.SetSuricataInspectionHealth(false, "eve log not found")
	if !e.SuricataInspectionOK && !e.suricataPolicyDrop {
		t.Fatal("failure policy drop did not apply inspection drop gate")
	}

	// Synchronous inline verdict timing and failure behavior.
	for _, cmd := range []string{
		"set suricata mode inline",
		"set suricata inspection-timeout 60000",
		"set suricata verdict-socket " + filepath.Join(dir, "verdict.sock"),
		"set suricata verdict-command /bin/sh",
		"set security policies from-zone trust to-zone untrust policy allow-web then inspect",
	} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	e.VerdictEvaluator = slowVerdictEvaluator{delay: 15 * time.Millisecond, verdict: suricata.VerdictAllow}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	req := suricata.VerdictRequest{Family: 4, Proto: "tcp", Src: "192.0.2.10", SrcPort: 40000, Dst: "198.51.100.10", DstPort: 443, FromZone: "trust", ToZone: "untrust", Rule: "trust|untrust|allow-web"}
	if got := e.handleInlineVerdict(context.Background(), req); got != suricata.VerdictAllow {
		t.Fatalf("inline allow verdict: %s", got)
	}
	if e.SuricataVerdictLatencyLastMs < 10 || e.SuricataVerdictRequests != 1 {
		t.Fatalf("inline latency: last=%.3f requests=%d", e.SuricataVerdictLatencyLastMs, e.SuricataVerdictRequests)
	}
	// Failure policy drop with evaluator error.
	e.VerdictEvaluator = slowVerdictEvaluator{delay: 10 * time.Millisecond, err: errors.New("evaluator failed")}
	if got := e.handleInlineVerdict(context.Background(), req); got != suricata.VerdictDrop {
		t.Fatalf("inline failure policy drop verdict: %s", got)
	}
	out, err = e.Execute("show security suricata", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Inline verdict latency: last=",
		"Inline verdicts: requests=2 allow=1 drop=1 failures=1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("show inline timing missing %q:\n%s", want, out)
		}
	}
	metrics, err = e.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"arca_firewall_suricata_verdict_latency_last_ms",
		"arca_firewall_suricata_verdict_latency_max_ms",
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics missing %q", want)
		}
	}
}
