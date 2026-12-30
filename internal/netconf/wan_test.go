package netconf

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestWANConfigXMLRoundTrip(t *testing.T) {
	c := config.NewDefault()
	for _, line := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set interfaces host-eth1 unit 0 zone trust",
		"set interfaces host-eth2 unit 0 zone untrust",
		"set routing-options wan-link wan1 interface host-eth2 gateway 198.51.100.1 probe 192.0.2.254 interval 2 failure-threshold 3 success-threshold 2 priority 10 table 1001",
		"set routing-options policy-based-route web from-zone trust source-address 192.0.2.0/24 destination-address 203.0.113.0/24 protocol tcp destination-port 443 then wan-link wan1",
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
	if got.RenderSet() != c.RenderSet() {
		t.Fatalf("XML round-trip changed config:\nwant:\n%s\ngot:\n%s", c.RenderSet(), got.RenderSet())
	}
	if !strings.Contains(got.RenderSet(), "set routing-options policy-based-route web") {
		t.Fatalf("missing PBR in round-trip:\n%s", got.RenderSet())
	}
}
