package netconf

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestBridgeDomainXMLRoundTrip(t *testing.T) {
	c := config.NewDefault()
	for _, line := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set interfaces host-eth1 unit 0 zone trust",
		"set interfaces host-eth2 unit 0 zone untrust",
		"set bridge-domain trunk domain-id 100 interface host-eth1 host-eth2",
	} {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatal(err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	got := ConfigFromXML(ConfigToXML(c))
	got.Normalize()
	if err := got.Validate(); err != nil {
		t.Fatal(err)
	}
	bd := got.BridgeDomains["trunk"]
	if bd == nil || bd.DomainID != 100 || strings.Join(bd.Members, ",") != "host-eth1,host-eth2" {
		t.Fatalf("bridge domain XML round-trip: %+v\n%s", bd, got.RenderSet())
	}
	if got.RenderSet() != c.RenderSet() {
		t.Fatalf("XML round-trip changed config:\nwant:\n%s\ngot:\n%s", c.RenderSet(), got.RenderSet())
	}
}
