package routing

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestRenderFRRConfigSharedRoutingSyntax(t *testing.T) {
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
		"set routing-options static route 2001:db8:100::/64 next-hop 2001:db8:1::2",
		"set protocols bgp group EBGP type external",
		"set protocols bgp group EBGP import IMPORT",
		"set protocols bgp group EBGP export EXPORT",
		"set protocols bgp group EBGP neighbor 192.0.2.2 peer-as 65002 description uplink local-address 192.0.2.1 bfd",
		"set protocols bgp network 203.0.113.0/24 route-map EXPORT",
		"set protocols ospf area 0.0.0.0 interface host-eth1 passive metric 10 priority 5 bfd",
		"set protocols bfd profile arca receive-interval 200 transmit-interval 250 detect-multiplier 4",
		"set policy-options prefix-list PL 203.0.113.0/24",
		"set policy-options prefix-list PL 198.51.100.0/24",
		"set policy-options policy-statement IMPORT term 10 from prefix-list PL",
		"set policy-options policy-statement IMPORT term 10 then accept",
		"set policy-options policy-statement IMPORT term 20 from protocol bgp",
		"set policy-options policy-statement IMPORT term 20 then local-preference 200",
		"set policy-options policy-statement EXPORT term 10 from prefix-list PL",
		"set policy-options policy-statement EXPORT term 10 then accept",
		"set routing-instances BLUE instance-type vrf",
		"set routing-instances BLUE interface host-eth1",
	} {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	c.Hostname = "fw1"
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	out := RenderFRRConfig(c)
	for _, want := range []string{
		"vrf BLUE",
		"exit-vrf",
		"ip route 203.0.113.0/24 192.0.2.2 10",
		"ip route 203.0.113.0/24 192.0.2.3",
		"ipv6 route 2001:db8:100::/64 2001:db8:1::2",
		"router bgp 65001",
		"bgp router-id 192.0.2.1",
		"neighbor 192.0.2.2 remote-as 65002",
		"neighbor 192.0.2.2 description uplink",
		"neighbor 192.0.2.2 update-source 192.0.2.1",
		"neighbor 192.0.2.2 bfd profile arca",
		"neighbor 192.0.2.2 route-map IMPORT in",
		"neighbor 192.0.2.2 route-map EXPORT out",
		"network 203.0.113.0/24 route-map EXPORT",
		"router ospf",
		"passive-interface host-eth1",
		"ip ospf area 0.0.0.0",
		"ip ospf cost 10",
		"ip ospf priority 5",
		"ip ospf bfd",
		"bfd",
		"profile arca",
		"transmit-interval 250",
		"receive-interval 200",
		"detect-multiplier 4",
		"ip prefix-list PL seq 10 permit 198.51.100.0/24",
		"ip prefix-list PL seq 20 permit 203.0.113.0/24",
		"route-map IMPORT permit 10",
		"match ip address prefix-list PL",
		"route-map IMPORT permit 20",
		"match source-protocol bgp",
		"set local-preference 200",
		"route-map EXPORT permit 10",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("FRR config missing %q:\n%s", want, out)
		}
	}
}
