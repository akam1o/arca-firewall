package daemon

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/suricata"
)

func TestInlineIPSWithoutFailurePolicyDropsWhenInspectionFails(t *testing.T) {
	e, dp, dir := newInlineTestEngine(t)
	var cmds []string
	for _, cmd := range inlineTestConfig(dir, "drop", "50") {
		if !strings.HasPrefix(cmd, "set suricata failure-policy ") {
			cmds = append(cmds, cmd)
		}
	}
	executeAll(t, e, append(cmds, "commit")...)
	out, err := e.Execute("show security suricata", "operational")
	if err != nil || !strings.Contains(out, "Failure policy: drop\n") {
		t.Fatalf("show security suricata: %q %v", out, err)
	}
	sock := filepath.Join(dir, "v.sock")
	req := suricata.VerdictRequest{Family: 4, Proto: "tcp", Src: "192.0.2.10", SrcPort: 12345, Dst: "198.51.100.10", DstPort: 443, FromZone: "trust", ToZone: "untrust", Rule: "trust|untrust|allow-web"}
	e.VerdictEvaluator = &inlineTestEvaluator{err: errors.New("inspection failed")}
	if got := verdictClient(t, sock, req); got != "DROP\n" {
		t.Fatalf("evaluator error verdict: %q", got)
	}
	e.VerdictEvaluator = &inlineTestEvaluator{verdict: suricata.VerdictAllow, delay: 200 * time.Millisecond}
	if got := verdictClient(t, sock, req); got != "DROP\n" {
		t.Fatalf("evaluator timeout verdict: %q", got)
	}
	e.SetSuricataInspectionHealth(false, "eve log not found")
	if !dp.inspectionDrop {
		t.Fatal("inspection outage did not close the data plane gate")
	}

	executeAll(t, e, "set suricata failure-policy pass", "commit")
	out, err = e.Execute("show security suricata", "operational")
	if err != nil || !strings.Contains(out, "Failure policy: pass\n") {
		t.Fatalf("show security suricata after pass: %q %v", out, err)
	}
	e.VerdictEvaluator = &inlineTestEvaluator{err: errors.New("inspection failed")}
	if got := verdictClient(t, sock, req); got != "ALLOW\n" {
		t.Fatalf("evaluator error verdict with pass: %q", got)
	}
	if dp.inspectionDrop {
		t.Fatal("failure-policy pass left the data plane gate closed")
	}

	executeAll(t, e, "delete suricata failure-policy", "commit")
	if got := verdictClient(t, sock, req); got != "DROP\n" {
		t.Fatalf("verdict after deleting failure-policy: %q", got)
	}
}
