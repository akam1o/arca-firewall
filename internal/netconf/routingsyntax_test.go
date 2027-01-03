package netconf

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestRoutingSyntaxXMLRoundTrip(t *testing.T) {
	c := config.NewDefault()
	for _, line := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set interfaces host-eth1 unit 0 family inet address 192.0.2.1/24",
		"set interfaces host-eth1 unit 0 zone trust",
		"set interfaces host-eth2 unit 0 family inet address 198.51.100.1/24",
		"set interfaces host-eth2 unit 0 zone untrust",
		"set routing frr enabled true",
		"set routing-options autonomous-system 65001",
		"set routing-options router-id 192.0.2.1",
		"set routing-options static route 203.0.113.0/24 next-hop 192.0.2.2 distance 10",
		"set routing-options static route 203.0.113.0/24 next-hop 192.0.2.3",
		"set protocols bgp group EBGP type external",
		"set protocols bgp group EBGP import IMPORT",
		"set protocols bgp group EBGP export EXPORT",
		"set protocols bgp group EBGP neighbor 192.0.2.2 peer-as 65002 description uplink local-address 192.0.2.1 bfd",
		"set protocols bgp network 203.0.113.0/24 route-map EXPORT",
		"set protocols ospf router-id 192.0.2.1",
		"set protocols ospf area 0.0.0.0 interface host-eth1 passive metric 10 priority 5 bfd",
		"set protocols bfd profile arca receive-interval 200 transmit-interval 250 detect-multiplier 4",
		"set policy-options prefix-list PL 203.0.113.0/24",
		"set policy-options policy-statement IMPORT term 10 from prefix-list PL",
		"set policy-options policy-statement IMPORT term 10 then accept",
		"set policy-options policy-statement EXPORT term 10 from prefix-list PL",
		"set policy-options policy-statement EXPORT term 10 then accept",
		"set routing-instances BLUE instance-type vrf",
		"set routing-instances BLUE route-distinguisher 65001:100",
		"set routing-instances BLUE vrf-target target:65001:100",
		"set routing-instances BLUE vrf-import IMPORT",
		"set routing-instances BLUE interface host-eth2",
		"set routing-instances BLUE routing-options static route 172.16.0.0/16 next-hop 198.51.100.2 distance 20",
		"set routing-instances BLUE routing-options static route 172.16.0.0/16 next-hop 198.51.100.3",
		"set routing-instances BLUE routing-options static route 0.0.0.0/0 next-table inet.0",
		"set routing-options static route 198.51.100.0/24 next-table BLUE.inet.0",
	} {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	back := ConfigFromXML(ConfigToXML(c))
	back.Normalize()
	if err := back.Validate(); err != nil {
		t.Fatalf("round-trip validate: %v", err)
	}
	if back.RenderSet() != c.RenderSet() {
		t.Fatalf("XML round-trip changed config:\nwant:\n%s\ngot:\n%s", c.RenderSet(), back.RenderSet())
	}
	if !strings.Contains(back.RenderSet(), "set protocols bgp group EBGP neighbor 192.0.2.2 peer-as 65002") {
		t.Fatalf("missing BGP group neighbor:\n%s", back.RenderSet())
	}
	for _, want := range []string{
		"set routing-instances BLUE routing-options static route 172.16.0.0/16 next-hop 198.51.100.3 distance 20\n",
		"set routing-instances BLUE routing-options static route 0.0.0.0/0 next-table inet.0\n",
		"set routing-options static route 198.51.100.0/24 next-table BLUE.inet.0\n",
	} {
		if !strings.Contains(back.RenderSet(), want) {
			t.Errorf("XML round-trip lost %q:\n%s", want, back.RenderSet())
		}
	}
}
