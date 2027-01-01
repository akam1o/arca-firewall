package daemon

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	fw "github.com/akam1o/arca-firewall/internal/binapi/arca_fw"
	"github.com/akam1o/arca-firewall/internal/dataplane"
	"github.com/akam1o/arca-firewall/internal/suricata"
	"go.fd.io/govpp"
)

type retryBlocksDP struct {
	*fakeDP
	sources, flows int
}

func (d *retryBlocksDP) SetBlockedSources(s []string) error {
	d.sources++
	if d.sources == 1 || d.sources == 3 {
		return errors.New("source write failed")
	}
	return d.fakeDP.SetBlockedSources(s)
}

func (d *retryBlocksDP) SetFlowBlocks(b []dataplane.FlowBlock) error {
	d.flows++
	if d.flows == 2 {
		return errors.New("flow clear failed")
	}
	return d.fakeDP.SetFlowBlocks(b)
}

func TestBlockRetry(t *testing.T) {
	d := &retryBlocksDP{fakeDP: &fakeDP{}}
	e, _ := newTestEngine(t, d.fakeDP)
	defer e.Close()
	for _, cmd := range []string{"set suricata enabled true", "set suricata mode ips", "set suricata block-alerts true", "commit"} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatal(err)
		}
	}
	e.DP = d
	now := time.Now()
	e.Now = func() time.Time { return now }
	if err := e.HandleSuricataAlert(suricata.Alert{Proto: "UDP", SrcIP: "192.0.2.1", DstIP: "192.0.2.2", SrcPort: 1234, DstPort: 5678}); err == nil || len(d.flowBlocks) != 1 {
		t.Fatal("source failure must not suppress flow write")
	}
	e.ExpireSuricataBlocks()
	if d.sources != 2 || d.flows != 1 || e.sourceSyncPending {
		t.Fatal("expected only source retry")
	}
	now = now.Add(25 * time.Hour)
	e.ExpireSuricataBlocks()
	status, err := e.Execute("show security suricata", "operational")
	if err != nil || !strings.Contains(status, "Block sync pending: sources=true flows=true") {
		t.Fatalf("%s: %v", status, err)
	}
	e.ExpireSuricataBlocks()
	e.ExpireSuricataBlocks()
	if d.sources != 4 || d.flows != 3 || len(d.flowBlocks) != 0 || e.sourceSyncPending || e.flowSyncPending {
		t.Fatal("expected one retry of both clears")
	}
}

type sensorDP struct {
	*dataplane.VPPDataPlane
	replace func([]dataplane.FlowBlock) error
}

func (d *sensorDP) SetFlowBlocks(b []dataplane.FlowBlock) error { return d.replace(b) }

func TestIPSSensorLive(t *testing.T) {
	if os.Getenv("VPP_TEST_IPS_SENSOR") != "1" {
		t.Skip("requires --sensor")
	}
	e, dir := qosLabEngine(t)
	verifyTrafficConfig(t, e, dir)
	dp := dataplane.NewVPPDataPlane()
	defer dp.Close()
	ctl := func(args ...string) ([]byte, error) {
		return exec.CommandContext(t.Context(), "vppctl", append([]string{"-s", dir + "/cli.sock"}, args...)...).CombinedOutput()
	}
	retry := os.Getenv("VPP_TEST_BLOCK_RETRY") == "1"
	dp.Runner = func(_ string, args ...string) ([]byte, error) {
		if len(args) < 2 || args[1] != "inspection" {
			t.Fatalf("unexpected CLI fallback %v", args)
		}
		return ctl(args...)
	}
	e.DP = dp
	if retry {
		c, err := govpp.Connect(dir + "/api.sock")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Disconnect()
		failed := map[int]bool{}
		e.DP = &sensorDP{dp, func(b []dataplane.FlowBlock) error {
			if len(b) == 1 || failed[len(b)] {
				return dp.SetFlowBlocks(b)
			}
			failed[len(b)] = true
			var reply fw.ArcaFwReplaceFlowsReply
			req := &fw.ArcaFwReplaceFlows{Count: 2, Flows: []fw.ArcaFwFlowBlock{{Family: 4, Proto: 17, Sport: 1}, {Family: 7}}}
			if err := c.Invoke(t.Context(), req, &reply); err != nil || reply.Retval >= 0 || reply.Applied != 0 {
				t.Fatalf("invalid replacement: %+v %v", reply, err)
			}
			return errors.New("VPP rejected invalid replacement")
		}}
	}
	w := suricata.NewWatcher(e, nil)
	w.PollOnce()
	if !e.SuricataInspectionOK {
		t.Fatal("EVE unavailable before capture")
	}
	pairs := [][2]string{{"192.0.1.2", "192.0.2.2"}, {"2001:db8:1::2", "2001:db8:2::2"}}
	send := func(port, payload, want string) {
		t.Helper()
		for _, pair := range pairs {
			out, err := exec.CommandContext(t.Context(), "python3", os.Getenv("ARCA_TEST_UDP_HELPER"), pair[0], pair[1], port, payload).CombinedOutput()
			if err != nil || strings.TrimSpace(string(out)) != want {
				t.Fatalf("%v:%s received %s want %s: %v", pair, port, out, want, err)
			}
		}
		t.Logf("IPv4/IPv6 %s port=%s sent=1 received=%s each", payload, port, want)
	}
	send("41000", "arca-live", "1")
	for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); {
		w.PollOnce()
		if len(e.SuricataAlerts) >= 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	checkPending := func() {
		t.Helper()
		out, err := ctl("arca-fw", "show", "flow-blocks")
		if err != nil || !e.flowSyncPending || !strings.Contains(string(out), " 42000 ") || strings.Contains(string(out), " 1 ") {
			t.Fatalf("pending=%v VPP=%s err=%v", e.flowSyncPending, out, err)
		}
		t.Logf("before retry: %s", out)
		for _, pair := range pairs {
			if !strings.Contains(string(out), "FLOW udp "+pair[0]+" 42000 "+pair[1]+" 41000") {
				continue
			}
			got, err := exec.CommandContext(t.Context(), "python3", os.Getenv("ARCA_TEST_UDP_HELPER"), pair[0], pair[1], "41000", "pending").CombinedOutput()
			if err != nil || strings.TrimSpace(string(got)) != "0" {
				t.Fatalf("old block lost before retry: %s %v", got, err)
			}
			t.Logf("pending %s sent=1 received=0", pair[0])
			break
		}
		e.ExpireSuricataBlocks()
		if e.flowSyncPending {
			t.Fatal("retry failed")
		}
	}
	wantLatencyCount := 2
	if retry {
		checkPending()
		wantLatencyCount = 1
	}
	out, err := ctl("arca-fw", "show", "flow-blocks")
	if err != nil || len(e.SuricataAlerts) != 2 || len(e.SuricataFlowBlocks) != 2 || len(e.SuricataBlocked) != 0 {
		t.Fatalf("alerts=%+v blocks=%s: %v", e.SuricataAlerts, out, err)
	}
	for _, pair := range pairs {
		if !strings.Contains(string(out), "FLOW udp "+pair[0]+" 42000 "+pair[1]+" 41000") {
			t.Fatalf("missing flow: %s", out)
		}
	}
	t.Logf("VPP: %s", out)
	send("41000", "blocked", "0")
	send("41001", "control", "1")
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) && len(e.SuricataFlowBlocks) != 0; {
		e.ExpireSuricataBlocks()
		time.Sleep(50 * time.Millisecond)
	}
	if retry {
		checkPending()
	}
	out, err = ctl("arca-fw", "show", "flow-blocks")
	if err != nil || strings.TrimSpace(string(out)) != "END" {
		t.Fatalf("after expiry: %s %v", out, err)
	}
	send("41000", "expired", "1")
	out, err = ctl("arca-fw", "show", "datapath")
	wantDrops := " flow_block_drops=2 "
	if retry {
		wantDrops = " flow_block_drops=4 "
	}
	if err != nil || !strings.Contains(" "+strings.Join(strings.Fields(string(out)), " ")+" ", wantDrops) {
		t.Fatalf("expected %s: %s %v", wantDrops, out, err)
	}
	t.Logf("VPP: %s", out)
	w.PollOnce()
	status, err := e.Execute("show security suricata", "operational")
	if err != nil || !strings.Contains(status, "Blocked flows: 0") || len(e.SuricataAlerts) != 2 || int(e.SuricataBlockLatencyCount) != wantLatencyCount ||
		e.SuricataAlerts[0].SignatureID != 9900002 || e.SuricataAlerts[1].SignatureID != 9900002 {
		t.Fatalf("status: %s %v", status, err)
	}
	t.Log(status)
}

type retryInspectionDP struct {
	*fakeDP
	calls int
}

func (d *retryInspectionDP) SetInspectionPolicy(drop bool) error {
	d.calls++
	d.inspectionDrop = drop
	if d.calls%2 == 1 {
		return errors.New("lost acknowledgment")
	}
	return nil
}

func TestInspectionRetry(t *testing.T) {
	dp := &retryInspectionDP{fakeDP: &fakeDP{}}
	e, _ := newTestEngine(t, dp.fakeDP)
	defer e.Close()
	for _, cmd := range []string{"set suricata enabled true", "set suricata mode ips", "set suricata failure-policy drop", "commit"} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatal(err)
		}
	}
	e.DP = dp
	for i, healthy := range []bool{false, false, false, true, false} {
		e.SetSuricataInspectionHealth(healthy, "test")
		if dp.calls != []int{1, 2, 2, 3, 4}[i] || dp.inspectionDrop == healthy {
			t.Fatalf("step %d calls=%d drop=%v", i, dp.calls, dp.inspectionDrop)
		}
	}
	if e.SuricataInspectionFailures != 2 {
		t.Fatalf("failure transitions: %d", e.SuricataInspectionFailures)
	}
}

func TestIPSEVELive(t *testing.T) {
	bin := os.Getenv("VPP_TEST_SURICATA")
	if bin == "" || os.Getenv("VPP_TEST_IPS_ENGINE") != "1" {
		t.Skip("requires --engine and VPP_TEST_SURICATA")
	}
	e, dir := qosLabEngine(t)
	verifyTrafficConfig(t, e, dir)
	path := dir + "/eve.json"
	if e.Committed.Suricata.EveLog != path {
		t.Fatal("unexpected EVE path")
	}
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(dir+"/"+name, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cli := func(args ...string) ([]byte, error) {
		return exec.CommandContext(t.Context(), "vppctl", append([]string{"-s", dir + "/cli.sock"}, args...)...).CombinedOutput()
	}
	dp := dataplane.NewVPPDataPlane()
	defer dp.Close()
	attempts := 0
	dp.Runner = func(_ string, args ...string) ([]byte, error) {
		if len(args) != 3 || args[0] != "arca-fw" || args[1] != "inspection" {
			t.Fatalf("unexpected control operation %v", args)
		}
		attempts++
		if attempts == 1 {
			return nil, errors.New("injected inspection write failure")
		}
		return cli(args...)
	}
	e.DP = dp
	w := suricata.NewWatcher(e, nil)
	check := func(policy, want string, capture bool) {
		t.Helper()
		out, err := cli("arca-fw", "show", "inspection")
		if err != nil || strings.TrimSpace(string(out)) != "INSPECTION "+policy {
			t.Fatalf("want %s: %s %v", policy, out, err)
		}
		for _, pair := range [][2]string{{"192.0.1.2", "192.0.2.2"}, {"2001:db8:1::2", "2001:db8:2::2"}} {
			cmd := exec.CommandContext(t.Context(), "python3", os.Getenv("ARCA_TEST_UDP_HELPER"), pair[0], pair[1], "41000", "arca-eve")
			if capture && pair[0] == "192.0.1.2" {
				cmd.Env = append(os.Environ(), "ARCA_TEST_EVE_PCAP="+dir+"/probe.pcap")
			}
			got, err := cmd.CombinedOutput()
			if err != nil || strings.TrimSpace(string(got)) != want {
				t.Fatalf("%v: %s want %s: %v", pair, got, want, err)
			}
		}
		t.Logf("inspection=%s IPv4/IPv6 received=%s each", policy, want)
	}
	write("eve.json", "")
	w.PollOnce()
	check("pass", "1", true)
	write("eve.json", `{"partial":`)
	w.PollOnce()
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	w.PollOnce()
	w.PollOnce()
	check("drop", "0", false)
	write("probe.rules", `alert udp any any -> any 41000 (msg:"ARCA EVE probe"; content:"arca-eve"; sid:9900001; rev:1;)`+"\n")
	write("probe.yaml", "%YAML 1.1\n---\noutputs:\n  - eve-log:\n      enabled: yes\n      filename: eve.json\n      types:\n        - alert\n")
	cmd := exec.CommandContext(t.Context(), bin, "-c", dir+"/probe.yaml", "-S", dir+"/probe.rules", "-l", dir, "-r", dir+"/probe.pcap", "--runmode", "single")
	if lib := os.Getenv("VPP_TEST_SURICATA_LIB"); lib != "" {
		cmd.Env = append(os.Environ(), "LD_LIBRARY_PATH="+lib)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("suricata: %v %s", err, out)
	}
	w.PollOnce()
	w.PollOnce()
	check("pass", "1", false)
	out, err := e.Execute("show security suricata", "operational")
	if err != nil || attempts != 3 || !strings.Contains(out, "Inspection: available (failures=1)") ||
		!strings.Contains(out, "ARCA EVE probe") || len(e.SuricataAlerts) != 1 {
		t.Fatalf("attempts=%d: %v %s", attempts, err, out)
	}
	a := e.SuricataAlerts[0]
	if a.SignatureID != 9900001 || a.SrcIP != "192.0.1.2" || a.DstIP != "192.0.2.2" || a.SrcPort != 42000 || a.DstPort != 41000 {
		t.Fatalf("unexpected alert %+v", a)
	}
	t.Logf("EVE sid=%d alerts=1 writes=%d failures=1", a.SignatureID, attempts)
}
