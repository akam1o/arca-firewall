package netconf

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestConfigXMLServicesRoundTrip(t *testing.T) {
	c := config.NewDefault()
	for _, cmd := range []string{
		"set system services dhcp server lan interface eth1 pool 192.0.2.100-192.0.2.200 gateway 192.0.2.1 dns 192.0.2.53 lease-time 3600",
		"set system services dhcp relay branch interface eth2 server 192.0.2.10 address 192.0.2.2 option82 off",
		"set system services dhcp client uplink interface eth0 hostname wan0 renew-time 1800",
		"set system services dhcpv6-pd client wan-pd interface eth0 prefix-length 56 renew-time 1800",
		"set system services router-advertisement eth1 pd-client wan-pd valid-lifetime 3600 preferred-lifetime 1800 managed other-config",
	} {
		if err := c.Set(strings.Fields(cmd)[1:]); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	x := ConfigToXML(c)
	if x.Services == nil || len(x.Services.DHCPServers) != 1 || len(x.Services.DHCPRelays) != 1 || len(x.Services.DHCPClients) != 1 || len(x.Services.DHCPv6PDClients) != 1 || len(x.Services.RouterAdvertisements) != 1 {
		t.Fatalf("services XML: %+v", x.Services)
	}
	back := ConfigFromXML(x)
	back.Normalize()
	if err := back.Validate(); err != nil {
		t.Fatal(err)
	}
	if s := back.Services; s == nil || s.DHCPServers["lan"] == nil || s.DHCPServers["lan"].LeaseTime != 3600 || s.DHCPRelays["branch"].Option82 || s.RouterAdvertisements["eth1"].PDClient != "wan-pd" || !s.RouterAdvertisements["eth1"].Managed {
		t.Fatalf("round-tripped services: %+v", s)
	}
}
