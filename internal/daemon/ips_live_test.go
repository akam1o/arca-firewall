package daemon

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestIPSEngineConfigRoundTrip(t *testing.T) {
	t.Setenv("VPP_TEST_IPS_SENSOR", "0")
	t.Setenv("VPP_TEST_IPS_ENGINE", "1")
	t.Setenv("VPP_TEST_VLAN", "0")
	t.Setenv("VPP_TEST_BRIDGE", "0")
	// Leave room for the socket name in sockaddr_un on macOS.
	dir, err := os.MkdirTemp("", "ips-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.WriteFile(dir+"/verdict", []byte("#!/bin/sh\necho drop\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if !t.Run("commit", func(t *testing.T) { writeTrafficConfig(t, newTrafficEngine(t, dir), dir) }) {
		return
	}
	e := newTrafficEngine(t, dir)
	verifyTrafficConfig(t, e, dir)
	raw, err := os.ReadFile(dir + "/fw.conf")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"INLINE_SOCKET " + dir + "/verdict.sock", "INLINE_TIMEOUT_MS 150",
		"INLINE_FAILURE drop", "INSPECT_RULE trust|untrust|ips"} {
		if !strings.Contains(string(raw), line+"\n") {
			t.Fatalf("missing %q after reload:\n%s", line, raw)
		}
	}
}

// The config writer has exited. Exercise the restarted engine's production
// verdict server and command evaluator, leaving host management mocked.
func TestIPSEngineLive(t *testing.T) {
	if os.Getenv("VPP_TEST_IPS_ENGINE") != "1" {
		t.Skip("requires private IPS engine lab")
	}
	e, dir := qosLabEngine(t)
	verifyTrafficConfig(t, e, dir)
	if e.SuricataVerdictServer == nil {
		t.Fatal("verdict server missing after reload")
	}
	run := func(helper string, args []string, want string) {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), "python3", append([]string{os.Getenv(helper)}, args...)...).CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != want {
			t.Fatalf("%v: %s want %s: %v", args, out, want, err)
		}
		t.Logf("%v: %s", args, out)
	}
	check := func(requests, allows, drops, failures, timeouts int) {
		t.Helper()
		out, err := e.Execute("show security suricata", "operational")
		want := fmt.Sprintf("Inline verdicts: requests=%d allow=%d drop=%d failures=%d timeouts=%d\n", requests, allows, drops, failures, timeouts)
		if err != nil || !strings.Contains(out, want) || !strings.Contains(out, "Inspected policies: 1\n") ||
			!strings.Contains(out, "Evaluator: command "+dir+"/verdict\n") {
			t.Fatalf("want %s got %s: %v", want, out, err)
		}
		t.Log(strings.TrimSpace(want))
	}
	var allows, drops, failures, timeouts int
	check(0, 0, 0, 0, 0)
	for _, pair := range [][2]string{{"192.0.1.2", "192.0.2.2"}, {"2001:db8:1::2", "2001:db8:2::2"}} {
		src, dst := pair[0], pair[1]
		run("ARCA_TEST_UDP_HELPER", []string{src, dst, "41000", "uninspected"}, "1")
		check(allows+drops, allows, drops, failures, timeouts)
		for _, port := range []string{"41300", "41301", "41302", "41303"} {
			want := "0"
			switch port {
			case "41300":
				want = "1"
				allows += 2
			case "41301":
				drops += 2
			case "41302", "41303":
				drops += 2
				failures += 2
				if port == "41303" {
					timeouts += 2
				}
			}
			run("ARCA_TEST_UDP_HELPER", []string{src, dst, port, "inline"}, want)
			run("ARCA_TEST_TCP_HELPER", []string{src, dst, want, "silent", "42500", src, "42500", port},
				"sent=1 received="+want+" accepted="+want)
			check(allows+drops, allows, drops, failures, timeouts)
		}
	}
}
