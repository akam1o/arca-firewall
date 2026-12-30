package dataplane

import (
	"os"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func transparentBridgeConfig(t *testing.T) config.Config {
	t.Helper()
	c := config.NewDefault()
	for _, line := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit",
		"set interfaces host-eth1 unit 0 zone trust",
		"set interfaces host-eth2 unit 0 zone untrust",
		"set bridge-domain trunk domain-id 100 interface host-eth1 host-eth2",
	} {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestTransparentBridgeVPPProvisioningAndRender(t *testing.T) {
	c := transparentBridgeConfig(t)
	out := RenderVPPConfig(c)
	for _, want := range []string{
		"IFACE host-eth1 trust",
		"IFACE host-eth2 untrust",
	} {
		if want == "IFACE host-eth2 untrust" && !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "BRIDGE trunk 100 host-eth1,host-eth2") {
		t.Fatalf("missing bridge directive:\n%s", out)
	}
	var calls []string
	d := &VPPDataPlane{
		VppctlPath: "vppctl",
		Runner: func(name string, args ...string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			return []byte(""), nil
		},
	}
	if err := d.reconcileInterfaces(c); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	for _, want := range []string{
		"vppctl set interface l2 bridge host-eth1 100",
		"vppctl set interface l2 bridge host-eth2 100",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing VPP bridge call %q in:\n%s", want, joined)
		}
	}
}

func TestTransparentBridgeVLANIsolationAndDetach(t *testing.T) {
	c := config.NewDefault()
	for _, line := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit",
		"set interfaces host-eth1 unit 100 vlan-id 100 zone trust",
		"set interfaces host-eth2 unit 100 vlan-id 100 zone untrust",
		"set interfaces host-eth1 unit 200 vlan-id 200 zone trust",
		"set interfaces host-eth2 unit 200 vlan-id 200 zone untrust",
		"set bridge-domain vlan100 domain-id 100 interface host-eth1.100 host-eth2.100",
		"set bridge-domain vlan200 domain-id 200 interface host-eth1.200 host-eth2.200",
	} {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	out := RenderVPPConfig(c)
	if !strings.Contains(out, "BRIDGE vlan100 100 host-eth1.100,host-eth2.100") ||
		!strings.Contains(out, "BRIDGE vlan200 200 host-eth1.200,host-eth2.200") {
		t.Fatalf("VLAN bridge directives not isolated:\n%s", out)
	}
	var calls []string
	d := &VPPDataPlane{
		VppctlPath: "vppctl",
		Runner: func(name string, args ...string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			return []byte(""), nil
		},
	}
	if err := d.reconcileInterfaces(c); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	for _, want := range []string{
		"vppctl set interface l2 bridge host-eth1.100 100",
		"vppctl set interface l2 bridge host-eth2.100 100",
		"vppctl set interface l2 bridge host-eth1.200 200",
		"vppctl set interface l2 bridge host-eth2.200 200",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing VLAN bridge call %q in:\n%s", want, joined)
		}
	}
	// Removing a member detaches it from L2 bridge mode on the next apply.
	prev := c.Clone()
	if err := c.ApplyConfigLine("delete bridge-domain vlan200 interface host-eth2.200"); err != nil {
		t.Fatal(err)
	}
	c.Normalize()
	calls = nil
	if err := d.reconcileInterfacesWithPrevious(c, prev); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(calls, "\n"), "vppctl set interface l3 host-eth2.200") {
		t.Fatalf("removed bridge member was not detached: %v", calls)
	}
}

func TestTransparentBridgeConfigWrittenByRecover(t *testing.T) {
	c := transparentBridgeConfig(t)
	dir := t.TempDir()
	cfgPath := dir + "/vpp.conf"
	live := []string{}
	loaded := false
	d := &VPPDataPlane{
		VppctlPath: "vppctl",
		ConfigPath: cfgPath,
		Runner: func(name string, args ...string) ([]byte, error) {
			call := name + " " + strings.Join(args, " ")
			switch {
			case strings.HasPrefix(call, "vppctl show interface"):
				return []byte(strings.Join(live, "\n")), nil
			case strings.HasPrefix(call, "vppctl arca-fw show rules"):
				if loaded {
					return []byte("STATS 0 0 0 0 100000\n"), nil
				}
				return nil, nil
			case strings.HasPrefix(call, "vppctl arca-fw load"):
				loaded = true
				return []byte("OK\n"), nil
			case strings.HasPrefix(call, "vppctl create host-interface"):
				live = append(live, "host-eth1 1 up", "host-eth2 2 up")
			}
			return []byte(""), nil
		},
	}
	if err := d.RecoverInterfaces(c); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "BRIDGE trunk 100 host-eth1,host-eth2") {
		t.Fatalf("recovered config missing bridge directive:\n%s", data)
	}
}

func TestTransparentBridgePluginHasL2Hooks(t *testing.T) {
	data, err := os.ReadFile("../../vpp-plugin/arca_fw.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, want := range []string{
		`"l2-output-ip4"`,
		`"l2-output-ip6"`,
		`"l2-output-feat-arc-end"`,
		`icmp_type >= 133 && icmp_type <= 136`,
		`"BRIDGE"`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("vpp-plugin/arca_fw.c missing %q", want)
		}
	}
}
