package config

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/cli"
)

func TestIntegratedInterfaceConfigAndRoundTrip(t *testing.T) {
	c := NewDefault()
	applyLines(t, &c,
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set interfaces host-eth1 mtu 9000",
		"set interfaces host-eth1 description uplink to core",
		"set interfaces host-eth1 unit 0 family inet address 192.0.2.1/24",
		"set interfaces host-eth1 unit 0 family inet6 address 2001:db8:1::1/64",
		"set interfaces host-eth1 unit 0 zone trust",
		"set interfaces host-eth1 unit 7 vlan-id 20",
		"set interfaces host-eth1 unit 7 family inet address 198.51.100.1/24",
		"set interfaces host-eth1 unit 7 zone untrust",
	)
	// Fix the intentionally invalid zone from the next test line below; this
	// test uses only defined zones.
	c = NewDefault()
	applyLines(t, &c,
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set interfaces host-eth1 mtu 9000",
		"set interfaces host-eth1 description uplink to core",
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
	)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if c.InterfaceConfigs["host-eth1"].MTU != 9000 || c.InterfaceConfigs["host-eth1"].Description != "uplink to core" {
		t.Fatalf("host-eth1 config: %+v", c.InterfaceConfigs["host-eth1"])
	}
	u7 := c.InterfaceConfigs["host-eth1"].Units[7]
	if u7 == nil || u7.VLANID != 20 || len(u7.Families["inet"]) != 1 || c.VLANs["host-eth1.7"].ID != 20 || c.Interfaces["host-eth1.7"] != "untrust" {
		t.Fatalf("unit 7 config: %+v vlan=%+v zone=%q", u7, c.VLANs["host-eth1.7"], c.Interfaces["host-eth1.7"])
	}
	if c.Bonds["ae0"].Mode != "passive" || strings.Join(c.Bonds["ae0"].Members, ",") != "ens19,ens20" || !c.Bonds["ae0"].Junos {
		t.Fatalf("ae0 bond: %+v", c.Bonds["ae0"])
	}
	if c.InterfaceConfigs["ens19"].Aggregate != "ae0" || c.InterfaceConfigs["ens20"].Aggregate != "ae0" {
		t.Fatalf("aggregate members: %+v %+v", c.InterfaceConfigs["ens19"], c.InterfaceConfigs["ens20"])
	}
	if c.InterfaceConfigs["st0"].Tunnel == nil || c.InterfaceConfigs["st0"].Tunnel.Source != "192.0.2.1" || c.InterfaceConfigs["st0"].MTU != 1400 {
		t.Fatalf("st0 tunnel: %+v", c.InterfaceConfigs["st0"])
	}
	text := c.RenderSet()
	for _, want := range []string{
		"set interfaces host-eth1 mtu 9000",
		"set interfaces host-eth1 description uplink to core",
		"set interfaces host-eth1 unit 0 family inet address 192.0.2.1/24",
		"set interfaces host-eth1 unit 0 family inet6 address 2001:db8:1::1/64",
		"set interfaces host-eth1 unit 0 zone trust",
		"set interfaces host-eth1 unit 7 vlan-id 20",
		"set interfaces host-eth1 unit 7 family inet address 198.51.100.1/24",
		"set interfaces ens19 ether-options 802.3ad ae0",
		"set interfaces ae0 aggregated-ether-options lacp passive",
		"set interfaces st0 tunnel source 192.0.2.1 destination 198.51.100.2",
		"set interfaces st0 unit 0 family inet address 10.20.0.1/30",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("RenderSet missing %q:\n%s", want, text)
		}
	}
	loaded := NewDefault()
	applyLines(t, &loaded, strings.Split(strings.TrimSpace(text), "\n")...)
	loaded.Normalize()
	if err := loaded.Validate(); err != nil {
		t.Fatalf("round-trip validate: %v\n%s", err, text)
	}
	if loaded.RenderSet() != text {
		t.Fatalf("round-trip changed RenderSet:\noriginal:\n%s\nloaded:\n%s", text, loaded.RenderSet())
	}
	// Scoped show and relative reapply for unit/tunnel/aggregate contexts.
	for _, ctx := range [][]string{
		{"interfaces", "host-eth1"},
		{"interfaces", "host-eth1", "unit", "0"},
		{"interfaces", "host-eth1", "unit", "0", "family", "inet"},
		{"interfaces", "ae0", "unit", "7"},
		{"interfaces", "st0", "tunnel"},
		{"interfaces", "ens19", "ether-options"},
	} {
		if !cli.ValidContext(ctx) {
			t.Errorf("ValidContext(%v) false", ctx)
			continue
		}
		if out := c.RenderSubtree(ctx); strings.TrimSpace(out) == "" {
			t.Errorf("RenderSubtree(%v) empty", ctx)
		}
		rel := c.RenderSetSubtree(ctx)
		if strings.TrimSpace(rel) == "" {
			t.Errorf("RenderSetSubtree(%v) empty", ctx)
		}
		next := c.Clone()
		for _, line := range strings.Split(strings.TrimSpace(rel), "\n") {
			full := cli.ApplyContext(line, ctx)
			if err := next.ApplyConfigLine(full); err != nil {
				t.Errorf("ctx %v reapply %q: %v", ctx, full, err)
			}
		}
		next.Normalize()
		if next.RenderSet() != text {
			t.Errorf("ctx %v reapply changed config:\n%s", ctx, rel)
		}
	}
}

func TestIntegratedInterfaceValidationAndDelete(t *testing.T) {
	c := NewDefault()
	applyLines(t, &c,
		"set security zones security-zone trust",
		"set interfaces ge-0/0/0 host-interface eth1",
		"set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24",
		"set interfaces ge-0/0/0 unit 0 zone trust",
		"set interfaces ge-0/0/1 ether-options 802.3ad ae0",
		"set interfaces ge-0/0/2 ether-options 802.3ad ae0",
		"set interfaces ae0 aggregated-ether-options lacp active",
		"set interfaces ae0 unit 7 vlan-id 20",
		"set interfaces ae0 unit 7 family inet6 address 2001:db8:7::1/64",
	)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if err := c.Delete([]string{"interfaces", "ge-0/0/0", "unit", "0", "family", "inet", "address", "192.0.2.1/24"}); err != nil {
		t.Fatal(err)
	}
	if len(c.InterfaceConfigs["ge-0/0/0"].Units[0].Families["inet"]) != 0 {
		t.Fatalf("address not deleted: %+v", c.InterfaceConfigs["ge-0/0/0"].Units[0])
	}
	if err := c.Delete([]string{"interfaces", "ae0", "unit", "7"}); err != nil {
		t.Fatal(err)
	}
	if c.InterfaceConfigs["ae0"].Units[7] != nil || c.VLANs["ae0.7"].ID != 0 {
		t.Fatalf("unit not deleted: %+v %+v", c.InterfaceConfigs["ae0"].Units, c.VLANs)
	}
	if err := c.Delete([]string{"interfaces", "ge-0/0/1", "ether-options"}); err != nil {
		t.Fatal(err)
	}
	if (c.InterfaceConfigs["ge-0/0/1"] != nil && c.InterfaceConfigs["ge-0/0/1"].Aggregate != "") || strings.Join(c.Bonds["ae0"].Members, ",") != "ge-0/0/2" {
		t.Fatalf("aggregate member not removed: %+v %+v", c.InterfaceConfigs["ge-0/0/1"], c.Bonds["ae0"])
	}
	if err := c.Delete([]string{"interfaces", "ge-0/0/0"}); err != nil {
		t.Fatal(err)
	}
	if c.InterfaceConfigs["ge-0/0/0"] != nil || c.Interfaces["ge-0/0/0"] != "" {
		t.Fatalf("interface not deleted: %+v %+v", c.InterfaceConfigs["ge-0/0/0"], c.Interfaces)
	}
	// Validation failures.
	bad := NewDefault()
	bad.Zones = []string{"trust"}
	bad.InterfaceConfigs = map[string]*InterfaceConfig{
		"ge-0/0/0": {MTU: 10},
	}
	if err := bad.Validate(); err == nil {
		t.Fatal("invalid MTU accepted")
	}
	bad = NewDefault()
	bad.Zones = []string{"trust"}
	bad.InterfaceConfigs = map[string]*InterfaceConfig{
		"ge-0/0/0": {Units: map[int]*InterfaceUnit{0: {Families: map[string][]string{"inet": {"2001:db8::1/64"}}}}},
	}
	if err := bad.Validate(); err == nil {
		t.Fatal("family/address mismatch accepted")
	}
	bad = NewDefault()
	bad.Zones = []string{"trust"}
	bad.InterfaceConfigs = map[string]*InterfaceConfig{
		"st0": {Tunnel: &TunnelSpec{Source: "192.0.2.1", Destination: "192.0.2.1"}},
	}
	if err := bad.Validate(); err == nil {
		t.Fatal("tunnel same endpoints accepted")
	}
}
