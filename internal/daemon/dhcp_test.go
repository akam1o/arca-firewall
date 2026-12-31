package daemon

import (
	"io"
	"log"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/dhcp"
)

func TestDaemonDHCPStatusAndRouterAdvertisementFromPD(t *testing.T) {
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	e.Now = func() time.Time { return now }
	for _, cmd := range []string{
		"set security zones security-zone trust",
		"set interfaces eth1 zone trust",
		"set system services dhcp server lan interface eth1 pool 192.0.2.100-192.0.2.110 gateway 192.0.2.1 dns 192.0.2.53 lease-time 100",
		"set system services dhcp relay branch interface eth1 server 192.0.2.1 address 192.0.2.2",
		"set system services dhcp client uplink interface eth0 hostname wan0 renew-time 1800",
		"set system services dhcpv6-pd client wan-pd interface eth0 prefix-length 56 renew-time 1800",
		"set system services router-advertisement eth1 pd-client wan-pd prefix-length 64 lifetime 1800 valid-lifetime 3600 preferred-lifetime 1800 managed other-config",
	} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}

	// DHCPv4 allocation through server and relay, then renewal.
	client := dhcp.NewClient(dhcp.ClientConfig{
		Name: "pc", Interface: "eth1", MAC: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x30}, Hostname: "pc",
	}, func() time.Time { return now })
	discover := client.Discover()
	fwd, err := e.ForwardDHCPv4Relay("branch", discover)
	if err != nil {
		t.Fatal(err)
	}
	offer, err := e.HandleDHCPv4Server("lan", fwd)
	if err != nil || offer == nil || offer.MessageType() != dhcp.MessageOffer {
		t.Fatalf("offer: %+v %v", offer, err)
	}
	delivered, err := e.DeliverDHCPv4Relay("branch", *offer)
	if err != nil {
		t.Fatal(err)
	}
	req, err := client.Handle(delivered)
	if err != nil || req == nil {
		t.Fatalf("request: %+v %v", req, err)
	}
	fwdReq, err := e.ForwardDHCPv4Relay("branch", *req)
	if err != nil {
		t.Fatal(err)
	}
	ack, err := e.HandleDHCPv4Server("lan", fwdReq)
	if err != nil || ack == nil || ack.MessageType() != dhcp.MessageACK {
		t.Fatalf("ack: %+v %v", ack, err)
	}
	deliveredAck, err := e.DeliverDHCPv4Relay("branch", *ack)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Handle(deliveredAck); err != nil {
		t.Fatal(err)
	}
	if client.Lease().IP.String() != "192.0.2.100" {
		t.Fatalf("client lease: %+v", client.Lease())
	}
	now = now.Add(50 * time.Second)
	renew, err := client.Renew()
	if err != nil {
		t.Fatal(err)
	}
	fwdRenew, err := e.ForwardDHCPv4Relay("branch", *renew)
	if err != nil {
		t.Fatal(err)
	}
	renewAck, err := e.HandleDHCPv4Server("lan", fwdRenew)
	if err != nil || renewAck == nil {
		t.Fatalf("renew ack: %+v %v", renewAck, err)
	}
	deliveredRenew, err := e.DeliverDHCPv4Relay("branch", *renewAck)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Handle(deliveredRenew); err != nil {
		t.Fatal(err)
	}
	if client.Lease().Renewals != 1 {
		t.Fatalf("renewals: %+v", client.Lease())
	}
	out, err := e.Execute("show system dhcp", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"DHCPv4 servers: 1",
		"lan interface=eth1 pool=192.0.2.100-192.0.2.110 gateway=192.0.2.1 dns=192.0.2.53 lease-time=100s allocations=1 renewals=1",
		"lease ip=192.0.2.100",
		"DHCPv4 relays: 1",
		"branch interface=eth1 server=192.0.2.1 address=192.0.2.2 option82=true",
		"DHCPv4 clients: 1",
		"DHCPv6-PD clients: 1",
		"wan-pd interface=eth0 prefix-length=56 renewals=0",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("show system dhcp missing %q:\n%s", want, out)
		}
	}

	// Before PD delegation, RA has no prefix.
	out, err = e.Execute("show system router-advertisement", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "eth1 pd-client=wan-pd") || !strings.Contains(out, "prefixes=0") {
		t.Fatalf("initial RA status:\n%s", out)
	}

	// DHCPv6-PD Solicit/Request/Reply delegates a /56; RA shows a /64 prefix.
	_, pool, _ := net.ParseCIDR("2001:db8:100::/48")
	server := dhcp.NewPDServer(*pool, 56, 3600)
	solicit, err := e.SolicitDHCPv6PD("wan-pd")
	if err != nil {
		t.Fatal(err)
	}
	adv, err := server.Handle(solicit)
	if err != nil {
		t.Fatal(err)
	}
	pdReq, err := e.HandleDHCPv6PD("wan-pd", *adv)
	if err != nil || pdReq == nil || pdReq.Type != dhcp.DHCPv6Request {
		t.Fatalf("PD request: %+v %v", pdReq, err)
	}
	reply, err := server.Handle(*pdReq)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.HandleDHCPv6PD("wan-pd", *reply); err != nil {
		t.Fatal(err)
	}
	ra, err := e.RouterAdvertisement("eth1")
	if err != nil {
		t.Fatal(err)
	}
	if len(ra.Prefixes) != 1 || ra.Prefixes[0].PrefixLen != 64 {
		t.Fatalf("RA after PD: %+v", ra.Prefixes)
	}
	firstPrefix := ra.Prefixes[0].Prefix.String()
	out, err = e.Execute("show system router-advertisement", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"eth1 pd-client=wan-pd prefix-length=64 lifetime=1800 valid-lifetime=3600 preferred-lifetime=1800 managed=true other-config=true prefixes=1",
		"prefix " + firstPrefix + "/64 valid=3600 preferred=1800 on-link=true autonomous=true",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("show RA missing %q:\n%s", want, out)
		}
	}
	out, err = e.Execute("show system dhcp", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "wan-pd interface=eth0 prefix-length=56 renewals=0") || !strings.Contains(out, "prefix 2001:db8:100:") {
		t.Fatalf("show dhcp PD prefix:\n%s", out)
	}

	// Renewal with a newly delegated /56 changes the LAN RA prefix.
	now = now.Add(1800 * time.Second)
	server.Delegate([]byte("arca-firewall-wan-pd"), 1, dhcp.Prefix{
		Prefix: net.ParseIP("2001:db8:200::"), PrefixLen: 56, Preferred: 2400, Valid: 4800,
	})
	renewPD, err := e.RenewDHCPv6PD("wan-pd")
	if err != nil {
		t.Fatal(err)
	}
	renewReply, err := server.Handle(renewPD)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.HandleDHCPv6PD("wan-pd", *renewReply); err != nil {
		t.Fatal(err)
	}
	ra2, err := e.RouterAdvertisement("eth1")
	if err != nil {
		t.Fatal(err)
	}
	if len(ra2.Prefixes) != 1 || ra2.Prefixes[0].Prefix.String() == firstPrefix || !strings.HasPrefix(ra2.Prefixes[0].Prefix.String(), "2001:db8:200:") {
		t.Fatalf("RA did not reflect renewed PD prefix: %s -> %+v", firstPrefix, ra2.Prefixes)
	}
}
