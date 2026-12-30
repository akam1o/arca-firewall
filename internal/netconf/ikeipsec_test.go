package netconf

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestIKEIPsecHierarchyXMLRoundTrip(t *testing.T) {
	c := config.NewDefault()
	for _, line := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set interfaces host-eth1 unit 0 zone trust",
		"set interfaces host-eth2 unit 0 zone untrust",
		"set interfaces st0 tunnel source 192.0.2.1 destination 198.51.100.2",
		"set interfaces st0 unit 0 zone untrust",
		"set security ike proposal ike_prop encryption-algorithm aes-256-cbc hash-algorithm sha-384 dh-group group15 lifetime-seconds 28800",
		"set security ike policy ike_pol proposals ike_prop pre-shared-key test-psk-12345",
		"set security ike gateway site_b_gw ike-policy ike_pol local-interface host-eth2 local-address 192.0.2.1 remote-address 198.51.100.2 initiator",
		"set security ipsec proposal esp_prop protocol esp encryption-algorithm aes-gcm-256 authentication-algorithm none lifetime-seconds 3600",
		"set security ipsec policy ipsec_pol proposals esp_prop perfect-forward-secrecy keys group15",
		"set security ipsec vpn site_b bind-interface st0.0 ike gateway site_b_gw ike ipsec-policy ipsec_pol traffic-selector local 192.0.2.0/24 remote 198.51.100.0/24 initiate",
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
	if !strings.Contains(back.RenderSet(), "set security ipsec vpn site_b bind-interface st0.0 ike gateway site_b_gw ike ipsec-policy ipsec_pol") {
		t.Fatalf("missing VPN in round-trip:\n%s", back.RenderSet())
	}
	if len(back.EffectiveIPsecProfiles()) != 1 || back.EffectiveIPsecProfiles()[0].TunnelInterface() != "st0" {
		t.Fatalf("effective profile after XML round-trip: %+v", back.EffectiveIPsecProfiles())
	}
}
