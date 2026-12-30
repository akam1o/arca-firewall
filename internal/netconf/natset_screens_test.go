package netconf

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestNATRuleSetScreenAndHostInboundXMLRoundTrip(t *testing.T) {
	c := config.NewDefault()
	for _, line := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone mgmt",
		"set security nat source pool web-pool address 198.51.100.1",
		"set security nat source rule-set rs1 from zone trust",
		"set security nat source rule-set rs1 to zone untrust",
		"set security nat source rule-set rs1 rule r1 match source-address 192.0.2.0/24 protocol tcp destination-port 443",
		"set security nat source rule-set rs1 rule r1 then source-nat pool web-pool",
		"set security nat destination pool in-pool address 192.0.2.20",
		"set security nat destination rule-set ds1 from zone untrust",
		"set security nat destination rule-set ds1 to zone trust",
		"set security nat destination rule-set ds1 rule d1 match destination-address 198.51.100.10 destination-port 443",
		"set security nat destination rule-set ds1 rule d1 then destination-nat pool in-pool",
		"set security nat static rule-set ss1 from zone untrust",
		"set security nat static rule-set ss1 to zone trust",
		"set security nat static rule-set ss1 rule s1 match destination-address 203.0.113.10",
		"set security nat static rule-set ss1 rule s1 then static-nat prefix 192.0.2.40",
		"set security screen ids-option edge tcp syn-flood attack-threshold 100",
		"set security screen ids-option edge icmp ping-of-death",
		"set security zones security-zone trust screen edge",
		"set security zones security-zone untrust screen edge",
		"set security zones security-zone mgmt host-inbound-traffic system-services ssh",
		"set security zones security-zone mgmt host-inbound-traffic protocols tcp",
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
	if !strings.Contains(back.RenderSet(), "set security nat source rule-set rs1 rule r1 then source-nat pool web-pool") {
		t.Fatalf("missing rule-set in XML round-trip:\n%s", back.RenderSet())
	}
}
