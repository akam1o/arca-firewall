package dhcp

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestDHCPv6PDDelegationRenewalAndRouterAdvertisement(t *testing.T) {
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	cfg := config.NewDefault()
	for _, cmd := range []string{
		"set system services dhcpv6-pd client wan-pd interface eth0 prefix-length 56 renew-time 1800",
		"set system services router-advertisement eth1 pd-client wan-pd prefix-length 64 lifetime 1800 valid-lifetime 3600 preferred-lifetime 1800 managed other-config",
	} {
		if err := cfg.Set(strings.Fields(cmd)[1:]); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	rt := NewRuntime()
	rt.SetClock(clock)
	rt.Apply(cfg)

	_, pool, _ := net.ParseCIDR("2001:db8:100::/48")
	server := NewPDServer(*pool, 56, 3600)
	server.DUID = []byte("upstream-pd")

	// Solicit -> Advertise -> Request -> Reply.
	solicit, err := rt.SolicitPD("wan-pd")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := solicit.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseDHCPv6Message(raw)
	if err != nil {
		t.Fatal(err)
	}
	adv, err := server.Handle(parsed)
	if err != nil {
		t.Fatal(err)
	}
	req, err := rt.HandlePDClient("wan-pd", *adv)
	if err != nil || req == nil || req.Type != DHCPv6Request {
		t.Fatalf("PD request: %+v %v", req, err)
	}
	reply, err := server.Handle(*req)
	if err != nil {
		t.Fatal(err)
	}
	if next, err := rt.HandlePDClient("wan-pd", *reply); err != nil || next != nil {
		t.Fatalf("PD reply handling: %+v %v", next, err)
	}
	status, err := rt.PDClientStatus("wan-pd")
	if err != nil || len(status.Prefixes) != 1 {
		t.Fatalf("PD status: %+v %v", status, err)
	}
	firstPrefix := status.Prefixes[0].Prefix.String()
	if !strings.HasPrefix(firstPrefix, "2001:db8:100:") {
		t.Fatalf("delegated prefix: %s", firstPrefix)
	}

	// LAN RA reflects the delegated prefix with a /64 LAN prefix.
	ra, err := rt.RouterAdvertisement("eth1")
	if err != nil {
		t.Fatal(err)
	}
	if len(ra.Prefixes) != 1 || ra.Prefixes[0].PrefixLen != 64 {
		t.Fatalf("RA prefixes: %+v", ra.Prefixes)
	}
	firstRA := ra.Prefixes[0].Prefix.String()
	if !strings.HasPrefix(firstRA, "2001:db8:100:") || !strings.HasSuffix(firstRA, "::") {
		t.Fatalf("first RA prefix: %s", firstRA)
	}
	if !ra.Managed || !ra.OtherConfig || ra.RouterLifetime != 1800 || ra.Prefixes[0].ValidLifetime != 3600 || ra.Prefixes[0].PreferredLifetime != 1800 {
		t.Fatalf("RA options: %+v", ra)
	}
	wire, err := ra.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	parsedRA, err := ParseRouterAdvertisement(wire)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsedRA.Prefixes) != 1 || !parsedRA.Prefixes[0].Prefix.Equal(ra.Prefixes[0].Prefix) || !parsedRA.Prefixes[0].OnLink || !parsedRA.Prefixes[0].Autonomous {
		t.Fatalf("parsed RA: %+v", parsedRA)
	}

	// Upstream re-delegates a new /56; renewal updates the client and LAN RA.
	second := Prefix{
		Prefix: net.ParseIP("2001:db8:200::"), PrefixLen: 56,
		Preferred: 2400, Valid: 4800,
	}
	clientDUID := []byte("arca-firewall-wan-pd")
	server.Delegate(clientDUID, 1, second)
	now = now.Add(1800 * time.Second)
	renew, err := rt.RenewPD("wan-pd")
	if err != nil || renew.Type != DHCPv6Renew {
		t.Fatalf("PD renew: %+v %v", renew, err)
	}
	renewReply, err := server.Handle(renew)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.HandlePDClient("wan-pd", *renewReply); err != nil {
		t.Fatal(err)
	}
	status, err = rt.PDClientStatus("wan-pd")
	if err != nil || len(status.Prefixes) != 1 || status.Prefixes[0].Prefix.String() != "2001:db8:200::" || status.Renewals != 1 {
		t.Fatalf("updated PD status: %+v %v", status, err)
	}
	ra2, err := rt.RouterAdvertisement("eth1")
	if err != nil {
		t.Fatal(err)
	}
	if len(ra2.Prefixes) != 1 || ra2.Prefixes[0].Prefix.String() == firstRA || !strings.HasPrefix(ra2.Prefixes[0].Prefix.String(), "2001:db8:200:") {
		t.Fatalf("RA did not reflect new delegated prefix: old=%s new=%+v", firstRA, ra2.Prefixes)
	}
	// The RA payload changes with the prefix.
	wire2, err := ra2.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	parsedRA2, err := ParseRouterAdvertisement(wire2)
	if err != nil || !parsedRA2.Prefixes[0].Prefix.Equal(ra2.Prefixes[0].Prefix) {
		t.Fatalf("second RA parse: %+v %v", parsedRA2, err)
	}
}

func TestDeriveRAPrefixErrors(t *testing.T) {
	if _, err := DeriveRAPrefix(Prefix{Prefix: net.ParseIP("2001:db8::"), PrefixLen: 64}, 56); err == nil {
		t.Fatal("shorter LAN prefix than delegation should fail")
	}
	if _, err := DeriveRAPrefix(Prefix{Prefix: net.ParseIP("2001:db8::"), PrefixLen: 48}, 64); err != nil {
		t.Fatal(err)
	}
	ip, err := DeriveRAPrefix(Prefix{Prefix: net.ParseIP("2001:db8:abcd:1200::"), PrefixLen: 56}, 64)
	if err != nil {
		t.Fatal(err)
	}
	if ip.String() != "2001:db8:abcd:1200::" {
		t.Fatalf("derived prefix: %s", ip)
	}
}
