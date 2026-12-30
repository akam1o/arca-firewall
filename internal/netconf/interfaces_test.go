package netconf

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestInterfaceConfigXMLRoundTrip(t *testing.T) {
	c := config.NewDefault()
	for _, line := range []string{
		"set security zones security-zone trust",
		"set interfaces ge-0/0/0 host-interface eth1",
		"set interfaces ge-0/0/0 mtu 9000",
		"set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24",
		"set interfaces ge-0/0/0 unit 0 zone trust",
		"set interfaces ge-0/0/1 ether-options 802.3ad ae0",
		"set interfaces ae0 aggregated-ether-options lacp active",
		"set interfaces ae0 unit 7 vlan-id 20",
		"set interfaces ae0 unit 7 family inet6 address 2001:db8:7::1/64",
		"set interfaces st0 tunnel source 192.0.2.1 destination 198.51.100.2",
		"set interfaces st0 unit 0 family inet address 10.20.0.1/30",
	} {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatal(err)
		}
	}
	c.Normalize()
	x := ConfigToXML(c)
	back := ConfigFromXML(x)
	back.Normalize()
	if err := back.Validate(); err != nil {
		t.Fatalf("round-trip validate: %v", err)
	}
	if back.RenderSet() != c.RenderSet() {
		t.Fatalf("XML round-trip changed config:\nwant:\n%s\ngot:\n%s", c.RenderSet(), back.RenderSet())
	}
	if !strings.Contains(back.RenderSet(), "set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24") {
		t.Fatalf("missing interface unit in XML round-trip:\n%s", back.RenderSet())
	}
}
