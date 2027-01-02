package daemon

import (
	"io"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/dataplane"
	"github.com/akam1o/arca-firewall/internal/qos"
)

func TestQoSOperationalCounters(t *testing.T) {
	e, _ := newTestEngine(t, &fakeDP{})
	defer e.Close()
	run := func(cmd, mode string) string {
		t.Helper()
		out, err := e.ExecuteFor("owner", cmd, mode)
		if err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
		return out
	}
	run("configure", "operational")
	run("set class-of-service forwarding-class voice queue 1 priority 7", "configure")
	if out := run("run show security qos", "configure"); out != "Class of service: disabled\n" {
		t.Fatal(out)
	}
	run("commit check", "configure")
	run("commit", "configure")
	run("set class-of-service forwarding-class pending queue 2 priority 3", "configure")
	original := e.DP
	response := "QOS_LINE 1000\nQOS voice 3 490 1\nQOS best-effort 2 128 0\nEND\n"
	e.DP = &dataplane.VPPDataPlane{Runner: func(_ string, args ...string) ([]byte, error) {
		if !e.mu.TryLock() {
			t.Fatal("engine lock held during counter read")
		}
		e.mu.Unlock()
		if strings.Join(args, " ") != "arca-fw show qos" {
			t.Fatalf("unexpected command %v", args)
		}
		return []byte(response), nil
	}}
	out := run("show class-of-service", "operational")
	if strings.Contains(out, "pending") || !strings.Contains(out, "VPP class counters:\n    best-effort packets=2 bytes=128 drops=0\n    voice packets=3 bytes=490 drops=1\n") {
		t.Fatal(out)
	}
	if alias := run("run show security qos", "configure"); alias != out {
		t.Fatal(alias)
	}
	if _, err := e.ExecuteFor("other", "configure", "operational"); err == nil {
		t.Fatal("lost configuration lock")
	}
	response = "QOS_LINE 0\nEND\n"
	if got := run("show security qos", "operational"); !strings.Contains(got, "no installed classes") {
		t.Fatal(got)
	}
	response = "QOS_LINE 1000\nQOS voice 3 490 1\n"
	if got := run("show security qos", "operational"); !strings.Contains(got, "unavailable") || !strings.Contains(got, "voice queue=1") || strings.Contains(got, "packets=") {
		t.Fatal(got)
	}
	e.DP = original
	if !strings.Contains(run("show configuration | display set", "configure"), "pending") {
		t.Fatal("candidate changed")
	}
	run("rollback 0", "configure")
	if strings.Contains(run("show configuration | display set", "configure"), "pending") {
		t.Fatal("rollback failed")
	}
}

// Keep host interface management mocked. The lab loads the rendered config
// into VPP and starts a second test process to read back the saved config.
func qosLabEngine(t *testing.T) (*Engine, string) {
	t.Helper()
	dir := os.Getenv("ARCA_TEST_TRAFFIC_DIR")
	if dir != "/run/arca-traffic" {
		t.Skip("requires scripts/vpp-api-traffic.sh")
	}
	return newTrafficEngine(t, dir), dir
}

func newTrafficEngine(t *testing.T, dir string) *Engine {
	t.Helper()
	e, err := NewEngine(dir+"/config.json", dir+"/state.json", dir+"/hooks", &fakeDP{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	return e
}

func TestQoSConfigLive(t *testing.T) {
	e, dir := qosLabEngine(t)
	writeTrafficConfig(t, e, dir)
}

func TestTrafficConfigRoundTrip(t *testing.T) {
	t.Setenv("VPP_TEST_IPS_SENSOR", "0")
	t.Setenv("VPP_TEST_IPS_ENGINE", "0")
	for _, mode := range []string{"0", "1", "vlan"} {
		t.Run("bridge="+mode, func(t *testing.T) {
			t.Setenv("VPP_TEST_BRIDGE", mode)
			t.Setenv("VPP_TEST_VLAN", "0")
			if mode == "vlan" {
				t.Setenv("VPP_TEST_BRIDGE", "1")
				t.Setenv("VPP_TEST_VLAN", "1")
			}
			dir := t.TempDir()
			t.Run("commit", func(t *testing.T) { writeTrafficConfig(t, newTrafficEngine(t, dir), dir) })
			e := newTrafficEngine(t, dir)
			verifyTrafficConfig(t, e, dir)
			if mode == "vlan" {
				rendered := dataplane.RenderVPPConfig(e.Committed)
				for _, rule := range []string{
					"RULE trust untrust trust|untrust|vlan100-tcp permit tcp 41000 any any",
					"RULE inside outside inside|outside|vlan200-tcp permit tcp 41001 any any",
				} {
					if !strings.Contains(rendered, rule+"\n") {
						t.Fatalf("missing %q after reload:\n%s", rule, rendered)
					}
				}
			}
		})
	}
}

func writeTrafficConfig(t *testing.T, e *Engine, dir string) {
	cmds := []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set class-of-service forwarding-class gold queue 0 priority 0",
		"set class-of-service default-forwarding-class gold",
	}
	if os.Getenv("VPP_TEST_VLAN") == "1" {
		for _, vid := range []string{"100", "200"} {
			from, to, port := "trust", "untrust", "41000"
			if vid == "200" {
				from, to, port = "inside", "outside", "41001"
				cmds = append(cmds, "set security zones security-zone inside", "set security zones security-zone outside")
			}
			policy := "set security policies from-zone " + from + " to-zone " + to + " policy vlan" + vid
			cmds = append(cmds,
				"set interfaces host-edge1 unit "+vid+" vlan-id "+vid+" zone "+from,
				"set interfaces host-edge2 unit "+vid+" vlan-id "+vid+" zone "+to,
				"set bridge-domain vlan"+vid+" domain-id "+vid+" interface host-edge1."+vid+" host-edge2."+vid,
				policy+" match protocol udp destination-port "+port, policy+" then permit",
				policy+"-tcp match protocol tcp destination-port "+port, policy+"-tcp then permit")
		}
	} else {
		cmds = append(cmds,
			"set security zones security-zone trust interface host-edge1",
			"set security zones security-zone untrust interface host-edge2",
			"set security policies from-zone trust to-zone untrust policy probe match protocol udp destination-port 41000",
			"set security policies from-zone trust to-zone untrust policy probe then permit",
		)
	}
	if os.Getenv("VPP_TEST_BRIDGE") == "1" && os.Getenv("VPP_TEST_VLAN") != "1" {
		cmds = append(cmds, "set bridge-domain lab domain-id 100 interface host-edge1 host-edge2",
			"set security policies from-zone trust to-zone untrust policy stream match protocol tcp destination-port 41002",
			"set security policies from-zone trust to-zone untrust policy stream then permit")
	} else if os.Getenv("VPP_TEST_BRIDGE") != "1" {
		for _, proto := range []string{"tcp", "udp"} {
			for _, kind := range []string{"dnat", "snat"} {
				name := kind + "-" + proto
				policy := "set security policies from-zone trust to-zone untrust policy " + name
				nat := "set security nat " + kind + " " + name + " from-zone trust to-zone untrust protocol " + proto
				port := "41005"
				if kind == "dnat" {
					nat += " destination-port 41004 destination-address 198.51.100.40 translate destination 192.0.2.2 translate-port 41005"
				} else {
					port = "41006"
					nat += " destination-port 41006 destination-address 192.0.2.2 translate source 192.0.1.9"
				}
				cmds = append(cmds, nat, policy+" match protocol "+proto+" destination-port "+port+" destination-address 192.0.2.2", policy+" then permit")
			}
		}
	}
	if os.Getenv("VPP_TEST_IPS_SENSOR") == "1" {
		cmds = append(cmds, "set suricata enabled true", "set suricata mode ips",
			"set suricata eve-log "+dir+"/eve.json", "set suricata block-alerts false",
			"set suricata failure-policy drop", "set suricata block-timeout 3",
			"set security policies from-zone trust to-zone untrust policy control match protocol udp destination-port 41001",
			"set security policies from-zone trust to-zone untrust policy control then permit")
	} else if os.Getenv("VPP_TEST_IPS_ENGINE") == "1" {
		cmds = append(cmds, "set suricata enabled true", "set suricata mode inline",
			"set suricata eve-log "+dir+"/eve.json", "set suricata block-alerts false",
			"set suricata failure-policy drop", "set suricata inspection-timeout 150",
			"set suricata verdict-socket "+dir+"/verdict.sock",
			"set suricata verdict-command "+dir+"/verdict",
			"set security policies from-zone trust to-zone untrust policy ips match protocol any",
			"set security policies from-zone trust to-zone untrust policy ips then permit inspect")
	}
	for _, cmd := range append(cmds, "commit check", "commit") {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	if err := os.WriteFile(dir+"/fw.conf", []byte(dataplane.RenderVPPConfig(e.Committed)), 0600); err != nil {
		t.Fatal(err)
	}
}

func verifyTrafficConfig(t *testing.T, e *Engine, dir string) {
	loaded, err := os.ReadFile(dir + "/fw.conf")
	if err != nil {
		t.Fatal(err)
	}
	if got := dataplane.RenderVPPConfig(e.Committed); string(loaded) != got {
		t.Fatalf("saved and reloaded configurations differ:\n%s\nreloaded:\n%s", loaded, got)
	}
}

func TestQoSCommandLive(t *testing.T) {
	e, dir := qosLabEngine(t)
	verifyTrafficConfig(t, e, dir)
	e.DP = liveConsistencyDP(t, dir)
	out, err := e.Execute("show security dataplane consistency", "operational")
	if err != nil || !strings.Contains(out, "(in-sync)") || strings.Count(out, "ok errors=0") != 3 || !strings.Contains(out, "Sessions: 2/") {
		t.Fatalf("consistency: %s %v", out, err)
	}
	t.Log(out)
	dp := dataplane.NewVPPDataPlane()
	defer dp.Close()
	dp.Runner = func(name string, args ...string) ([]byte, error) {
		t.Fatalf("unexpected CLI fallback: %s %v", name, args)
		return nil, nil
	}
	e.DP = dp
	for _, cmd := range []string{"show class-of-service", "show security qos"} {
		out, err := e.Execute(cmd, "operational")
		if err != nil || !strings.Contains(out, "default-forwarding-class: gold\n") || !strings.Contains(out, "gold packets=16 bytes=736 drops=0\n") {
			t.Fatalf("%s: %s %v", cmd, out, err)
		}
		t.Logf("%s:\n%s", cmd, out)
	}
}

func TestDaemonClassOfServiceStatusAndSimulation(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	for _, cmd := range []string{
		"set class-of-service line-rate 1000",
		"set class-of-service default-forwarding-class best-effort",
		"set class-of-service forwarding-class best-effort queue 0 priority 0 dscp 10 rate 200 burst 8000 queue-limit 6000",
		"set class-of-service forwarding-class voice queue 1 priority 7 dscp 46",
		"set class-of-service classifier bulk-tcp protocol tcp destination-port 443 forwarding-class best-effort",
		"set class-of-service classifier voice-udp protocol udp destination-port 5060 forwarding-class voice",
	} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	out, err := e.Execute("show class-of-service", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Class of service:",
		"line-rate: 1000 kbps",
		"default-forwarding-class: best-effort",
		"forwarding classes: 2",
		"best-effort queue=0 priority=0 dscp=10 rate=200kbps burst=8000 queue-limit=6000",
		"voice queue=1 priority=7 dscp=46 queue-limit=65536",
		"classifiers: 2",
		"bulk-tcp protocol=tcp destination-port=443 forwarding-class=best-effort",
		"voice-udp protocol=udp destination-port=5060 forwarding-class=voice",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("show class-of-service missing %q:\n%s", want, out)
		}
	}
	alias, err := e.Execute("show security qos", "operational")
	if err != nil || alias != out {
		t.Fatalf("show security qos alias: %v\n%s", err, alias)
	}
	base := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	var packets []qos.Packet
	for i := 0; i < 10; i++ {
		packets = append(packets, qos.Packet{
			Length: 1500, DSCP: 0, Protocol: "tcp", DstPort: 443, Arrival: base,
		})
	}
	packets = append(packets, qos.Packet{
		Length: 200, DSCP: 0, Protocol: "udp", DstPort: 5060, Arrival: base.Add(50 * time.Millisecond),
	})
	rep, err := e.RunQoSSimulation(packets)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Classes["best-effort"].PacketsOut != 4 || rep.Classes["best-effort"].QueueDrops != 6 {
		t.Fatalf("bulk result: %+v", rep.Classes["best-effort"])
	}
	if rep.Classes["voice"].PacketsOut != 1 || rep.Classes["voice"].DSCPCounts[46] != 1 {
		t.Fatalf("voice result: %+v", rep.Classes["voice"])
	}
	if rep.Classes["best-effort"].DSCPCounts[10] != 4 {
		t.Fatalf("bulk DSCP result: %+v", rep.Classes["best-effort"])
	}
	// Removing QoS config disables the service and clears status.
	if _, err := e.Execute("delete class-of-service classifier bulk-tcp", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("delete class-of-service classifier voice-udp", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("delete class-of-service forwarding-class best-effort", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("delete class-of-service forwarding-class voice", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("delete class-of-service default-forwarding-class", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("delete class-of-service line-rate", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	out, err = e.Execute("show class-of-service", "operational")
	if err != nil || out != "Class of service: disabled\n" {
		t.Fatalf("disabled QoS status: %q %v", out, err)
	}
}
