package config

import (
	"strings"
	"testing"
)

func TestServicesDHCPConfigParseRenderAndValidate(t *testing.T) {
	c := NewDefault()
	c.EnsureDefaults()
	cmds := []string{
		"set system services dhcp server lan interface eth1 pool 192.0.2.100-192.0.2.200 gateway 192.0.2.1 dns 192.0.2.53 lease-time 3600 server-id 192.0.2.1",
		"set system services dhcp relay branch interface eth2 server 192.0.2.10 address 192.0.2.2 option82 off",
		"set system services dhcp client uplink interface eth0 hostname wan0 renew-time 1800",
		"set system services dhcpv6-pd client wan-pd interface eth0 prefix-length 56 renew-time 1800",
		"set system services router-advertisement eth1 pd-client wan-pd prefix-length 64 lifetime 1800 valid-lifetime 3600 preferred-lifetime 1800 managed other-config",
	}
	for _, cmd := range cmds {
		if err := c.Set(strings.Fields(cmd)[1:]); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	s := c.Services
	if s == nil || len(s.DHCPServers) != 1 || len(s.DHCPRelays) != 1 || len(s.DHCPClients) != 1 || len(s.DHCPv6PDClients) != 1 || len(s.RouterAdvertisements) != 1 {
		t.Fatalf("services config: %+v", s)
	}
	if srv := s.DHCPServers["lan"]; srv.LeaseTime != 3600 || srv.PoolStart != "192.0.2.100" || srv.PoolEnd != "192.0.2.200" || srv.DNS != "192.0.2.53" {
		t.Fatalf("server config: %+v", srv)
	}
	if relay := s.DHCPRelays["branch"]; relay.Option82 || relay.Address != "192.0.2.2" || relay.Server != "192.0.2.10" {
		t.Fatalf("relay config: %+v", relay)
	}
	if ra := s.RouterAdvertisements["eth1"]; !ra.Managed || !ra.OtherConfig || ra.PDClient != "wan-pd" || ra.PreferredLifetime != 1800 {
		t.Fatalf("RA config: %+v", ra)
	}
	set := c.RenderSet()
	for _, want := range []string{
		"set system services dhcp server lan interface eth1 pool 192.0.2.100-192.0.2.200 gateway 192.0.2.1 dns 192.0.2.53 lease-time 3600 server-id 192.0.2.1",
		"set system services dhcp relay branch interface eth2 server 192.0.2.10 address 192.0.2.2 option82 off",
		"set system services dhcp client uplink interface eth0 hostname wan0 renew-time 1800",
		"set system services dhcpv6-pd client wan-pd interface eth0 prefix-length 56 renew-time 1800",
		"set system services router-advertisement eth1 pd-client wan-pd valid-lifetime 3600 preferred-lifetime 1800 managed other-config",
	} {
		if !strings.Contains(set, want) {
			t.Errorf("RenderSet missing %q:\n%s", want, set)
		}
	}
	human := c.Render()
	for _, want := range []string{
		"services {",
		"server lan {",
		"interface eth1 pool 192.0.2.100-192.0.2.200 gateway 192.0.2.1",
		"dhcpv6-pd {",
		"router-advertisement eth1 {",
		"pd-client wan-pd valid-lifetime 3600",
	} {
		if !strings.Contains(human, want) {
			t.Errorf("Render missing %q:\n%s", want, human)
		}
	}
	// Round-trip RenderSet into a fresh config.
	c2 := NewDefault()
	c2.EnsureDefaults()
	for _, line := range strings.Split(strings.TrimSpace(set), "\n") {
		if !strings.HasPrefix(line, "set system services ") {
			continue
		}
		if err := c2.Set(strings.Fields(line)[1:]); err != nil {
			t.Fatalf("replay %q: %v", line, err)
		}
	}
	c2.Normalize()
	if err := c2.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := c2.Services.DHCPServers["lan"]; got == nil || got.PoolEnd != "192.0.2.200" || got.LeaseTime != 3600 {
		t.Fatalf("round-tripped server: %+v", got)
	}
	if got := c2.Services.RouterAdvertisements["eth1"]; got == nil || !got.Managed || got.PDClient != "wan-pd" {
		t.Fatalf("round-tripped RA: %+v", got)
	}
	// Delete and empty cleanup.
	for _, args := range [][]string{
		{"system", "services", "dhcp", "server", "lan"},
		{"system", "services", "dhcp", "relay", "branch"},
		{"system", "services", "dhcp", "client", "uplink"},
		{"system", "services", "dhcpv6-pd", "client", "wan-pd"},
		{"system", "services", "router-advertisement", "eth1"},
	} {
		if err := c2.Delete(args); err != nil {
			t.Fatalf("delete %v: %v", args, err)
		}
	}
	if c2.Services != nil {
		t.Fatalf("empty services should be nil: %+v", c2.Services)
	}
	// Validation errors.
	bad := c.Clone()
	bad.Services.DHCPServers["lan"].PoolEnd = "198.51.100.20"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "same subnet") {
		t.Fatalf("subnet validation: %v", err)
	}
	bad = c.Clone()
	bad.Services.DHCPServers["lan"].PoolStart = "192.0.2.200"
	bad.Services.DHCPServers["lan"].PoolEnd = "192.0.2.100"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "after end") {
		t.Fatalf("pool order validation: %v", err)
	}
	bad = c.Clone()
	bad.Services.RouterAdvertisements["eth1"].PDClient = "missing"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "undefined pd-client") {
		t.Fatalf("pd-client validation: %v", err)
	}
	bad = c.Clone()
	bad.Services.RouterAdvertisements["eth1"].PreferredLifetime = 4000
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "preferred-lifetime") {
		t.Fatalf("RA lifetime validation: %v", err)
	}
	bad = c.Clone()
	bad.Services.DHCPRelays["branch"].Server = "not-an-ip"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "invalid server") {
		t.Fatalf("relay server validation: %v", err)
	}
}
