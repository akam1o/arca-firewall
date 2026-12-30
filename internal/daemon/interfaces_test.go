package daemon

import (
	"strings"
	"testing"
)

func TestShowInterfacesTerse(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	base := strings.Join([]string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security policies from-zone trust to-zone untrust policy allow-any match protocol any",
		"set security policies from-zone trust to-zone untrust policy allow-any then permit",
		"set interfaces host-eth1 mtu 9000",
		"set interfaces host-eth1 description uplink to core",
		"set interfaces host-eth1 unit 0 family inet address 192.0.2.1/24",
		"set interfaces host-eth1 unit 0 family inet6 address 2001:db8:1::1/64",
		"set interfaces host-eth1 unit 0 zone trust",
		"set interfaces host-eth1 unit 7 vlan-id 20",
		"set interfaces host-eth1 unit 7 family inet address 198.51.100.1/24",
		"set interfaces host-eth1 unit 7 zone untrust",
	}, "\n")
	if _, err := e.LoadFor("", "load set", base); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	out, err := e.Execute("show interfaces terse", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Interface", "host-eth1", "9000", "192.0.2.1/24", "2001:db8:1::1/64", "host-eth1.7", "vlan 20", "untrust"} {
		if !strings.Contains(out, want) {
			t.Errorf("show interfaces terse missing %q:\n%s", want, out)
		}
	}
	out, err = e.Execute("show interfaces host-eth1.7", "operational")
	if err != nil || !strings.Contains(out, "host-eth1.7") || strings.Contains(out, "host-eth1 ") {
		t.Fatalf("show interfaces filter unexpected: %q %v", out, err)
	}
}
