package ha

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseIfacesConf(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "vpp-ifaces.conf")
	data := `# comment
ens19 host-ens19 10.10.1.1/24 2001:db8:1::1/64
ens20 host-ens20 mac 02:00:00:00:00:20 rx-queues 2 10.10.2.1/24
`
	if err := os.WriteFile(p, []byte(data), 0644); err != nil {
		t.Fatal(err)
	}
	specs, err := ParseIfacesConf(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(specs) != 2 {
		t.Fatalf("got %d specs", len(specs))
	}
	if specs[0].LinuxIf != "ens19" || specs[0].VPPIf != "host-ens19" || len(specs[0].Addrs) != 2 {
		t.Fatalf("unexpected spec 0: %+v", specs[0])
	}
	if specs[1].MAC != "02:00:00:00:00:20" || specs[1].RxQueues != 2 || len(specs[1].Addrs) != 1 || specs[1].Addrs[0] != "10.10.2.1/24" {
		t.Fatalf("unexpected spec 1: %+v", specs[1])
	}
}

func TestVPPInterfaceControllerPromoteDemote(t *testing.T) {
	t.Setenv("ARCA_VPP_AF_PACKET", "")
	dir := t.TempDir()
	p := filepath.Join(dir, "vpp-ifaces.conf")
	if err := os.WriteFile(p, []byte("ens19 host-ens19 10.0.0.1/24\n"), 0644); err != nil {
		t.Fatal(err)
	}
	var calls []string
	c := &VPPInterfaceController{
		ConfPath: p,
		Runner: func(name string, args ...string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			return []byte("ok"), nil
		},
	}
	if err := c.Promote(); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	for _, want := range []string{
		"vppctl create host-interface v2 name ens19 qdisc-bypass-disable",
		"vppctl set interface state host-ens19 up",
		"vppctl set interface ip address host-ens19 10.0.0.1/24",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing call %q in:\n%s", want, joined)
		}
	}
	calls = nil
	if err := c.Demote(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(calls, "\n"), "vppctl set interface state host-ens19 down") {
		t.Fatalf("demote did not set interface down: %v", calls)
	}
}

func TestParseIfacesConfVLANAndBond(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "vpp-ifaces.conf")
	data := `ens19 host-ens19 bond bond0
ens20 host-ens20 bond bond0
bond bond0 mode active 10.0.0.1/24
ens21 host-ens21 vlan 100 10.0.100.1/24
`
	if err := os.WriteFile(p, []byte(data), 0644); err != nil {
		t.Fatal(err)
	}
	specs, err := ParseIfacesConf(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(specs) != 4 {
		t.Fatalf("got %d specs", len(specs))
	}
	if !specs[2].IsBond || specs[2].VPPIf != "bond0" || specs[2].Mode != "active" || len(specs[2].Addrs) != 1 {
		t.Fatalf("unexpected bond spec: %+v", specs[2])
	}
	if specs[0].Bond != "bond0" || specs[3].VLAN != 100 || len(specs[3].Addrs) != 1 {
		t.Fatalf("unexpected member/vlan spec: %+v %+v", specs[0], specs[3])
	}
	var calls []string
	c := &VPPInterfaceController{
		ConfPath: p,
		Runner: func(name string, args ...string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			return []byte("ok"), nil
		},
	}
	if err := c.Promote(); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	for _, want := range []string{
		"vppctl create bond mode lacp id 0",
		"vppctl set interface name BondEthernet0 bond0",
		"vppctl bond add bond0 host-ens19",
		"vppctl set interface state bond0 up",
		"vppctl set interface ip address bond0 10.0.0.1/24",
		"vppctl create sub-interfaces host-ens21 100",
		"vppctl set interface state host-ens21.100 up",
		"vppctl set interface ip address host-ens21.100 10.0.100.1/24",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing call %q in:\n%s", want, joined)
		}
	}
	calls = nil
	if err := c.Demote(); err != nil {
		t.Fatal(err)
	}
	joined = strings.Join(calls, "\n")
	for _, want := range []string{
		"vppctl set interface state bond0 down",
		"vppctl set interface state host-ens21.100 down",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing demote call %q in:\n%s", want, joined)
		}
	}
}

func TestVirtualMACInIfacesAndPromote(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "vpp-ifaces.conf")
	data := `ens19 host-ens19 mac 02:00:00:00:00:19 virtual-mac 02:00:00:00:aa:19 10.0.0.1/24
`
	if err := os.WriteFile(p, []byte(data), 0644); err != nil {
		t.Fatal(err)
	}
	specs, err := ParseIfacesConf(p)
	if err != nil {
		t.Fatal(err)
	}
	if specs[0].MAC != "02:00:00:00:00:19" || specs[0].VirtualMAC != "02:00:00:00:aa:19" {
		t.Fatalf("unexpected spec: %+v", specs[0])
	}
	var calls []string
	c := &VPPInterfaceController{
		ConfPath: p,
		Runner: func(name string, args ...string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			return []byte("ok"), nil
		},
	}
	if err := c.Promote(); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	if !strings.Contains(joined, "vppctl set interface mac address host-ens19 02:00:00:00:aa:19") {
		t.Fatalf("virtual MAC not applied:\n%s", joined)
	}
	if strings.Contains(joined, "02:00:00:00:00:19") {
		t.Fatalf("base MAC used instead of virtual MAC:\n%s", joined)
	}
}

func TestPromoteCreatesBondsAsTheBootScriptDoes(t *testing.T) {
	p := filepath.Join(t.TempDir(), "vpp-ifaces.conf")
	data := `ens19 wan0 bond uplink07
bond uplink07 mode passive 10.0.0.1/24
ens20 host-ens20 bond bond1
bond bond1 10.0.1.1/24
`
	if err := os.WriteFile(p, []byte(data), 0644); err != nil {
		t.Fatal(err)
	}
	var calls []string
	c := &VPPInterfaceController{
		ConfPath: p,
		Runner: func(name string, args ...string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			return []byte("ok"), nil
		},
	}
	if err := c.Promote(); err != nil {
		t.Fatal(err)
	}
	joined := "\n" + strings.Join(calls, "\n") + "\n"
	for _, want := range []string{
		"vppctl create bond mode lacp id 7",
		"vppctl set interface name BondEthernet7 uplink07",
		"vppctl set interface name host-ens19 wan0",
		"vppctl bond add uplink07 wan0 passive",
		"vppctl create bond mode lacp id 1",
		"vppctl set interface name BondEthernet1 bond1",
		"vppctl bond add bond1 host-ens20",
	} {
		if !strings.Contains(joined, "\n"+want+"\n") {
			t.Errorf("missing call %q in:%s", want, joined)
		}
	}
	for _, unwanted := range []string{"create bond mode passive", "create bond mode active", "set interface name host-ens20"} {
		if strings.Contains(joined, unwanted) {
			t.Errorf("unexpected call %q in:%s", unwanted, joined)
		}
	}
}
