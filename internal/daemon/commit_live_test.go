package daemon

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/dataplane"
)

type commitLabDP struct {
	*fakeDP
	vpp *dataplane.VPPDataPlane
}

func (d *commitLabDP) Apply(next, previous config.Config) error {
	return d.vpp.Apply(next, previous)
}

func TestCommitTrafficLive(t *testing.T) {
	if os.Getenv("VPP_TEST_COMMIT") != "1" {
		t.Skip("requires isolated commit lab")
	}
	e, dir := qosLabEngine(t)
	dp := dataplane.NewVPPDataPlane()
	defer dp.Close()
	dp.ConfigPath = dir + "/fw.conf"
	var loads, updates int
	dp.Runner = func(name string, args ...string) ([]byte, error) {
		// Keep host management and routing isolated from the lab.
		if name != dp.VppctlPath || len(args) != 3 || args[0] != "arca-fw" || args[2] != dp.ConfigPath {
			return nil, nil
		}
		switch args[1] {
		case "load":
			loads++
		case "update":
			updates++
		default:
			return nil, fmt.Errorf("unexpected operation %v", args)
		}
		return exec.CommandContext(t.Context(), name, append([]string{"-s", dir + "/cli.sock"}, args...)...).CombinedOutput()
	}
	e.DP = &commitLabDP{&fakeDP{}, dp}
	run := func(cmd string) {
		t.Helper()
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	const policy = "set security policies from-zone trust to-zone untrust policy "
	run("set security zones security-zone trust")
	run("set security zones security-zone untrust")
	run("set security zones security-zone trust interface host-edge1")
	run("set security zones security-zone untrust interface host-edge2")
	run(policy + "probe match protocol udp destination-port 41000")
	run(policy + "probe then permit")
	for i := 0; i < 511; i++ {
		p := policy + fmt.Sprintf("filler%d", i)
		run(p + fmt.Sprintf(" match protocol udp destination-port %d", 10000+i))
		run(p + " then permit")
	}
	for _, nat := range [][3]string{{"translate", "41000", "45000"}, {"other", "11000", "45001"}} {
		run("set security nat snat " + nat[0] + " from-zone trust to-zone untrust protocol udp destination-port " + nat[1] + " translate source 192.0.2.1 port-range " + nat[2] + "-" + nat[2])
	}
	run("commit check")
	run("commit")
	if loads != 1 || updates != 0 {
		t.Fatalf("initial load=%d updates=%d", loads, updates)
	}
	fmt.Println("COMMIT_READY")
	input := bufio.NewScanner(os.Stdin)
	for i := 0; i < 20; i++ {
		if !input.Scan() || input.Text() != "commit" {
			t.Fatalf("missing trigger %d", i)
		}
		if i == 0 {
			run(policy + "filler510 match protocol udp destination-port 10511")
		}
		action := []string{"permit", "deny"}[i%2]
		run(policy + "filler510 then " + action)
		start := time.Now()
		run("commit")
		duration := time.Since(start)
		if loads != 1 || updates != i+1 {
			t.Fatalf("load=%d updates=%d", loads, updates)
		}
		verifyTrafficConfig(t, e, dir)
		if !strings.Contains(dataplane.RenderVPPConfig(e.Committed), "trust|untrust|filler510 "+action+" udp 10511 ") {
			t.Fatal("expected changed rule")
		}
		fmt.Println("COMMITTED", duration.Nanoseconds())
	}
}

func TestCommitTrafficSavedLive(t *testing.T) {
	if os.Getenv("VPP_TEST_COMMIT") != "1" {
		t.Skip("requires isolated commit lab")
	}
	e, dir := qosLabEngine(t)
	verifyTrafficConfig(t, e, dir)
	if !strings.Contains(dataplane.RenderVPPConfig(e.Committed), "trust|untrust|filler510 deny udp 10511 ") {
		t.Fatal("last commit missing after restart")
	}
}
