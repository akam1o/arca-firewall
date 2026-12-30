package netconf

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestVPNConfigXMLRoundTrip(t *testing.T) {
	c := config.NewDefault()
	for _, line := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone vpn",
		"set interfaces host-eth1 unit 0 zone trust",
		"set interfaces host-eth2 unit 0 zone untrust",
		"set security wireguard interface wg0 listen-port 51820 private-key AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE= source-address 198.51.100.1 address 10.8.0.1/24 zone vpn mtu 1420",
		"set security wireguard peer wg0 client1 public-key AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI= endpoint 192.0.2.10 port 51820 allowed-ip 10.8.0.2/32 keepalive 25 revoked",
		"set security ike proposal ike_prop encryption-algorithm aes-256-cbc hash-algorithm sha-256 dh-group group14 lifetime-seconds 28800",
		"set security ike policy ike_pol proposals ike_prop pre-shared-key shared-secret-123",
		"set security ike gateway ra_gw ike-policy ike_pol local-interface host-eth2 local-address 198.51.100.1",
		"set security ipsec proposal esp_prop protocol esp encryption-algorithm aes-256-gcm authentication-algorithm none lifetime-seconds 3600",
		"set security ipsec policy esp_pol proposals esp_prop",
		"set security ike remote-access client1 gateway ra_gw ipsec-policy esp_pol remote-address 192.0.2.50 client-id client1.example.com client-address 10.9.0.2/32 local-subnet 10.10.0.0/24 zone vpn revoked",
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
	if !strings.Contains(got.RenderSet(), "set security wireguard interface wg0") || !strings.Contains(got.RenderSet(), "set security ike remote-access client1") {
		t.Fatalf("missing VPN config in round-trip:\n%s", got.RenderSet())
	}
}
