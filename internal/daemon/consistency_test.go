package daemon

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/dataplane"
)

func TestConsistencyViewer(t *testing.T) {
	e := setupWebRBACEngine(t, &fakeDP{})
	defer e.Close()
	d := dataplane.NewVPPDataPlane()
	defer d.Close()
	e.DP = d
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(dataplane.RenderVPPConfig(e.activeConfigLocked()))))
	var row string
	d.Runner = func(name string, args ...string) ([]byte, error) {
		if strings.Join(args, " ") != "arca-fw show consistency" {
			t.Fatalf("unexpected operation: %v", args)
		}
		return []byte(row), nil
	}
	e.HASyncState = func() string { return "stale" }
	cmd := func(line string) string {
		t.Helper()
		out, err := e.ExecuteForAuthorContext("lab", "viewer", line, "operational", nil)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, tc := range []struct {
		value    int
		severity string
	}{{79, ""}, {80, "WARNING"}, {94, "WARNING"}, {95, "CRITICAL"}, {100, "CRITICAL"}, {0, ""}} {
		row = fmt.Sprintf("CONSISTENCY 7 %s 0 0 0 %d %d 100 %d 100 %d 100 %d 100", hash, tc.value, tc.value, tc.value, tc.value, tc.value)
		out := cmd("show system alarms")
		if tc.severity == "" {
			if !strings.Contains(out, "No active resource alarms") {
				t.Fatal(out)
			}
		} else {
			for _, resource := range []string{"sessions", "nat-ports", "ips-buffers", "ips-queue"} {
				if !strings.Contains(out, tc.severity+" "+resource+" ") {
					t.Fatal(out)
				}
			}
		}
	}
	if out := cmd("show security dataplane consistency"); !strings.Contains(out, "7 (in-sync)") || !strings.Contains(out, "HA sync: stale") {
		t.Fatal(out)
	}
	row = "CONSISTENCY 8 " + strings.Repeat("0", 64) + " 1 2 3 0 0 10 0 10 0 64 0 64"
	if out := cmd("show security data cons"); !strings.Contains(out, "8 (drift)") || strings.Count(out, "inconsistent") != 3 {
		t.Fatal(out)
	}
	for _, bad := range []string{"", row + " extra", strings.Replace(row, "10", "-1", 1), row[:len(row)-2] + "0", strings.Replace(row, "0000", "zzzz", 1)} {
		row = bad
		if out, err := e.Execute("show system alarms", "operational"); err == nil {
			t.Fatalf("accepted malformed snapshot %q: %s", row, out)
		}
	}
	for _, line := range []string{"show system alarms reset", "show security dataplane", "show security dataplane consistency clear"} {
		if _, err := e.Execute(line, "operational"); err == nil {
			t.Fatal(line)
		}
	}
}

func liveConsistencyDP(t *testing.T, dir string) *dataplane.VPPDataPlane {
	d := dataplane.NewVPPDataPlane()
	t.Cleanup(func() { d.Close() })
	d.Runner = func(name string, args ...string) ([]byte, error) {
		return exec.Command(name, append([]string{"-s", dir + "/cli.sock"}, args...)...).CombinedOutput()
	}
	return d
}

// Only runs inside the private VPP lab. Never touch the host's default socket.
func TestResourceAlarmsLive(t *testing.T) {
	e, dir := qosLabEngine(t)
	d := liveConsistencyDP(t, dir)
	e.DP = d
	ctl := func(args ...string) {
		t.Helper()
		out, err := d.Runner("vppctl", append([]string{"arca-fw"}, args...)...)
		if err != nil || strings.TrimSpace(string(out)) != "OK" {
			t.Fatalf("%v: %s %v", args, out, err)
		}
	}
	write := func(text string) string {
		path := dir + "/alarm-input"
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	show := func(line string) string {
		t.Helper()
		out, err := e.Execute(line, "operational")
		if err != nil {
			t.Fatal(err)
		}
		t.Log(out)
		return out
	}
	ctl("load", write("FLOW 20 3600 30 30 30\nSNAT demo trust untrust udp 0 any any 192.0.2.3 1000 1019\n"))
	const check = "show security dataplane consistency"
	for _, n := range []int{16, 19, 0} {
		ctl("clear", "sessions")
		var data strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&data, "SYNC udp 192.0.2.1 %d 192.0.2.2 53 192.0.2.3 %d 192.0.2.2 53 demo 300 0\n", 1000+i, 1000+i)
		}
		if n > 0 {
			ctl("import", "sessions", write(data.String()))
		}
		out := show(check)
		if !strings.Contains(out, fmt.Sprintf("Sessions: %d/20", n)) || !strings.Contains(out, fmt.Sprintf("NAT claims: %d ", n)) || strings.Count(out, "ok errors=0") != 3 || !strings.Contains(out, "(drift)") {
			t.Fatal(out)
		}
		alarms := show("show system alarms")
		if n == 0 {
			if !strings.Contains(alarms, "No active resource alarms") {
				t.Fatal(alarms)
			}
		} else {
			for _, resource := range []string{"sessions", "nat-ports"} {
				if !strings.Contains(alarms, fmt.Sprintf("%s %s %d/20", map[int]string{16: "WARNING", 19: "CRITICAL"}[n], resource, n)) {
					t.Fatal(alarms)
				}
			}
		}
	}
	// Conflicting translations exercise actual index and ownership errors.
	ctl("import", "sessions", write("SYNC udp 192.0.2.1 1000 192.0.2.2 53 192.0.2.3 1000 192.0.2.2 53 demo 300 0\nSYNC udp 192.0.2.1 1001 192.0.2.2 53 192.0.2.3 1000 192.0.2.2 53 demo 300 0\n"))
	out := show(check)
	if !strings.Contains(out, "Session index: inconsistent") || !strings.Contains(out, "NAT port ownership: inconsistent") {
		t.Fatal(out)
	}
	ctl("clear", "sessions")
}

func TestIPSAlarmsLive(t *testing.T) {
	e, dir := qosLabEngine(t)
	e.DP = liveConsistencyDP(t, dir)
	want := os.Getenv("ARCA_IPS_ALARM")
	count, ok := map[string]int{"WARNING": 52, "CRITICAL": 64, "clear": 0}[want]
	if !ok {
		t.Fatal("invalid IPS alarm phase")
	}
	c, err := e.Execute("show security dataplane consistency", "operational")
	if err != nil || !strings.Contains(c, "IPS queue: ok errors=0") || !strings.Contains(c, fmt.Sprintf("buffers=%d/64 queue=%d/64", count, count)) {
		t.Fatalf("%s %v", c, err)
	}
	out, err := e.Execute("show system alarms", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if count == 0 {
		if !strings.Contains(out, "No active resource alarms") {
			t.Fatal(out)
		}
	} else {
		for _, name := range []string{"ips-buffers", "ips-queue"} {
			if !strings.Contains(out, fmt.Sprintf("%s %s %d/64", want, name, count)) {
				t.Fatal(out)
			}
		}
	}
	t.Logf("IPS_ALARM %s buffers=%d/64 queue=%d/64", want, count, count)
}
