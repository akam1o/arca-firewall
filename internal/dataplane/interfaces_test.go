package dataplane

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestHostInterfacePacketVersion(t *testing.T) {
	for mode, want := range map[string]string{
		"":        "create host-interface v2 name eth1 qdisc-bypass-disable",
		"v2":      "create host-interface v2 name eth1 qdisc-bypass-disable",
		"default": "create host-interface name eth1 qdisc-bypass-disable",
	} {
		t.Setenv("ARCA_VPP_AF_PACKET", mode)
		if got := strings.Join(HostInterfaceArgs("eth1"), " "); got != want {
			t.Fatalf("mode %q: %s", mode, got)
		}
	}
}

func integratedConfig(t *testing.T) config.Config {
	t.Helper()
	c := config.NewDefault()
	for _, line := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security policies from-zone trust to-zone untrust policy allow-any match protocol any",
		"set security policies from-zone trust to-zone untrust policy allow-any then permit",
		"set interfaces host-eth1 mtu 9000",
		"set interfaces host-eth1 unit 0 family inet address 192.0.2.1/24",
		"set interfaces host-eth1 unit 0 family inet6 address 2001:db8:1::1/64",
		"set interfaces host-eth1 unit 0 zone trust",
		"set interfaces host-eth1 unit 7 vlan-id 20",
		"set interfaces host-eth1 unit 7 family inet address 198.51.100.1/24",
		"set interfaces host-eth1 unit 7 zone untrust",
		"set interfaces ens19 ether-options 802.3ad ae0",
		"set interfaces ens20 ether-options 802.3ad ae0",
		"set interfaces ae0 aggregated-ether-options lacp passive",
		"set interfaces ae0 mtu 9216",
		"set interfaces ae0 unit 7 vlan-id 20",
		"set interfaces ae0 unit 7 family inet address 198.51.100.10/24",
		"set interfaces ae0 unit 7 zone trust",
		"set interfaces st0 tunnel source 192.0.2.1 destination 198.51.100.2",
		"set interfaces st0 mtu 1400",
		"set interfaces st0 unit 0 family inet address 10.20.0.1/30",
		"set interfaces st0 unit 0 zone untrust",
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

func TestReconcileInterfacesCommands(t *testing.T) {
	t.Setenv("ARCA_VPP_AF_PACKET", "")
	c := integratedConfig(t)
	var calls []string
	tunnelCreated := false
	d := &VPPDataPlane{
		VppctlPath: "vppctl",
		Runner: func(name string, args ...string) ([]byte, error) {
			call := name + " " + strings.Join(args, " ")
			calls = append(calls, call)
			switch {
			case strings.HasPrefix(call, "vppctl show interface"):
				if tunnelCreated {
					return []byte("ipip0 5 down\n"), nil
				}
				return []byte(""), nil
			case strings.HasPrefix(call, "vppctl show ipip tunnel"):
				if tunnelCreated {
					return []byte("[0] instance 0 src 192.0.2.1 dst 198.51.100.2 table-ID 0 sw-if-idx 5 flags [none] dscp CS0\n"), nil
				}
				return []byte(""), nil
			case strings.HasPrefix(call, "vppctl create ipip tunnel"):
				tunnelCreated = true
				return []byte(""), nil
			}
			return []byte(""), nil
		},
	}
	if err := d.reconcileInterfaces(c); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	for _, want := range []string{
		"ip link set eth1 up",
		"vppctl create host-interface v2 name eth1 qdisc-bypass-disable",
		"vppctl create host-interface v2 name ens19 qdisc-bypass-disable",
		"vppctl create host-interface v2 name ens20 qdisc-bypass-disable",
		"vppctl create bond mode lacp id 0",
		"vppctl set interface name BondEthernet0 ae0",
		"vppctl create ipip tunnel src 192.0.2.1 dst 198.51.100.2",
		"vppctl set interface name ipip0 st0",
		"vppctl bond add ae0 ens19",
		"vppctl bond add ae0 ens20",
		"vppctl set interface mtu packet 9000 host-eth1",
		"vppctl set interface mtu packet 9216 ae0",
		"vppctl set interface mtu packet 1400 st0",
		"vppctl set interface ip address host-eth1 192.0.2.1/24",
		"vppctl set interface ip address host-eth1 2001:db8:1::1/64",
		"vppctl create sub-interfaces host-eth1 7 dot1q 20 exact-match",
		"vppctl set interface ip address host-eth1.7 198.51.100.1/24",
		"vppctl create sub-interfaces ae0 7 dot1q 20 exact-match",
		"vppctl set interface ip address ae0.7 198.51.100.10/24",
		"vppctl set interface ip address st0 10.20.0.1/30",
		"vppctl set interface state host-eth1 up",
		"vppctl set interface state host-eth1.7 up",
		"vppctl set interface state ae0 up",
		"vppctl set interface state ae0.7 up",
		"vppctl set interface state st0 up",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing call %q in:\n%s", want, joined)
		}
	}
}

func TestRecoverInterfacesRestoresAfterVPPRestart(t *testing.T) {
	t.Setenv("ARCA_VPP_AF_PACKET", "")
	c := integratedConfig(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "vpp.conf")
	var calls []string
	live := []string{"host-eth1 1 up", "host-eth1.7 2 up", "ae0 3 up", "ae0.7 4 up", "st0 5 up", "ens19 6 up", "ens20 7 up"}
	pluginLoaded := true
	d := &VPPDataPlane{
		VppctlPath: "vppctl",
		ConfigPath: cfgPath,
		Runner: func(name string, args ...string) ([]byte, error) {
			call := name + " " + strings.Join(args, " ")
			calls = append(calls, call)
			switch {
			case strings.HasPrefix(call, "vppctl show interface"):
				return []byte(strings.Join(live, "\n") + "\n"), nil
			case strings.HasPrefix(call, "vppctl arca-fw show rules"):
				if pluginLoaded {
					return []byte("STATS 0 0 0 0 100000\n"), nil
				}
				return nil, nil
			case strings.HasPrefix(call, "vppctl arca-fw load"):
				return []byte("OK\n"), nil
			case strings.HasPrefix(call, "vppctl create host-interface"):
				live = append(live, "host-eth1 1 up")
			case strings.HasPrefix(call, "vppctl create sub-interfaces"):
				live = append(live, "host-eth1.7 2 up")
			}
			return []byte(""), nil
		},
	}
	// Healthy state: no restore commands.
	calls = nil
	if err := d.RecoverInterfaces(c); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	if strings.Contains(joined, "create host-interface") || strings.Contains(joined, "arca-fw load") {
		t.Fatalf("healthy VPP should not restore: %v", calls)
	}
	// Simulate VPP restart: interfaces and plugin configuration are gone.
	calls = nil
	live = []string{}
	pluginLoaded = false
	if err := d.RecoverInterfaces(c); err != nil {
		t.Fatal(err)
	}
	joined = strings.Join(calls, "\n")
	for _, want := range []string{
		"vppctl create host-interface v2 name eth1 qdisc-bypass-disable",
		"vppctl create bond mode lacp id 0",
		"vppctl create sub-interfaces host-eth1 7 dot1q 20 exact-match",
		"vppctl arca-fw load " + cfgPath,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("recovery missing %q in:\n%s", want, joined)
		}
	}
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{"IFACE host-eth1 trust", "IFACE host-eth1.7 untrust", "IFACE ae0.7 trust", "IFACE st0 untrust"} {
		if !strings.Contains(text, want) {
			t.Errorf("recovered VPP config missing %q:\n%s", want, text)
		}
	}
}

func TestReconcileLegacyVLANSubinterface(t *testing.T) {
	t.Setenv("ARCA_VPP_AF_PACKET", "default")
	c := config.NewDefault()
	for _, line := range []string{
		"set security zones security-zone trust",
		"set interfaces host-eth1 vlan 100 zone trust",
	} {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatal(err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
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
		"vppctl create host-interface name eth1 qdisc-bypass-disable",
		"vppctl create sub-interfaces host-eth1 100",
		"vppctl set interface state host-eth1.100 up",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing call %q in:\n%s", want, joined)
		}
	}
}

func TestAddressAlreadySet(t *testing.T) {
	for _, tc := range []struct {
		out, name, addr string
		want            bool
	}{
		{"set interface ip address: failed to add 10.0.0.1/24 on host-eth1.100 which conflicts with 10.0.0.1/24 for interface host-eth1.100", "host-eth1.100", "10.0.0.1/24", true},
		{"set interface ip address: failed to add 2001:db8:10::1/64 which conflicts with 2001:db8:10::1/64 for interface host-eth1\n", "host-eth1", "2001:db8:10:0::1/64", true},
		{"set interface ip address: failed to add 10.0.0.2/24 on host-eth1 which conflicts with 10.0.0.1/24 for interface host-eth1", "host-eth1", "10.0.0.2/24", false},
		{"set interface ip address: failed to add 10.0.0.1/24 on host-eth2 which conflicts with 10.0.0.1/24 for interface host-eth1", "host-eth2", "10.0.0.1/24", false},
		{"set interface ip address: failed to add 10.0.0.1/24 on host-eth1 which conflicts with 10.0.0.1/16 for interface host-eth1", "host-eth1", "10.0.0.1/24", false},
		{"", "host-eth1", "10.0.0.1/24", false},
	} {
		if got := addressAlreadySet(tc.out, tc.name, tc.addr); got != tc.want {
			t.Errorf("addressAlreadySet(%q, %s, %s) = %v, want %v", tc.out, tc.name, tc.addr, got, tc.want)
		}
	}
}
