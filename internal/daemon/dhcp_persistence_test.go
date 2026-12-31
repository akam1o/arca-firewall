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

func TestDHCPLeaseAndPersistenceAcrossEngineRestart(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	e.Now = func() time.Time { return now }
	for _, cmd := range []string{
		"set system services dhcp server lan interface eth1 pool 192.0.2.100-192.0.2.110 gateway 192.0.2.1 lease-time 100",
		"set system services dhcpv6-pd client wan-pd interface eth0 prefix-length 56 renew-time 1800",
		"set system services router-advertisement eth1 pd-client wan-pd prefix-length 64 lifetime 1800 valid-lifetime 3600 preferred-lifetime 1800",
	} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	client := dhcp.NewClient(dhcp.ClientConfig{
		Name: "pc", Interface: "eth1", MAC: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x50}, Hostname: "pc",
	}, func() time.Time { return now })
	discover := client.Discover()
	offer, err := e.HandleDHCPv4Server("lan", discover)
	if err != nil || offer == nil {
		t.Fatalf("offer: %+v %v", offer, err)
	}
	req, err := client.Handle(*offer)
	if err != nil {
		t.Fatal(err)
	}
	ack, err := e.HandleDHCPv4Server("lan", *req)
	if err != nil || ack == nil || ack.MessageType() != dhcp.MessageACK {
		t.Fatalf("ack: %+v %v", ack, err)
	}
	if _, err := client.Handle(*ack); err != nil {
		t.Fatal(err)
	}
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
	if err != nil {
		t.Fatal(err)
	}
	reply, err := server.Handle(*pdReq)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.HandleDHCPv6PD("wan-pd", *reply); err != nil {
		t.Fatal(err)
	}
	ra, err := e.RouterAdvertisement("eth1")
	if err != nil || len(ra.Prefixes) != 1 {
		t.Fatalf("RA before restart: %+v %v", ra, err)
	}
	prefixBefore := ra.Prefixes[0].Prefix.String()

	// Restart engine 60 seconds later using the same persisted config/state.
	now = now.Add(60 * time.Second)
	dp2 := &fakeDP{}
	e2, err := NewEngine(e.ConfigPath, e.StatePath, e.HookDir, dp2, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	e2.Logger = log.New(io.Discard, "", 0)
	e2.Now = func() time.Time { return now }
	out, err := e2.Execute("show system dhcp", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"lease ip=192.0.2.100",
		"hostname=pc",
		"wan-pd interface=eth0 prefix-length=56 renewals=0",
		"prefix 2001:db8:100:",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("show system dhcp after restart missing %q:\n%s", want, out)
		}
	}
	ra2, err := e2.RouterAdvertisement("eth1")
	if err != nil || len(ra2.Prefixes) != 1 || ra2.Prefixes[0].Prefix.String() != prefixBefore {
		t.Fatalf("RA after restart: %+v %v (want %s)", ra2, err, prefixBefore)
	}
	// Renewal after restart reuses the persisted lease.
	renew, err := client.Renew()
	if err != nil {
		t.Fatal(err)
	}
	renewAck, err := e2.HandleDHCPv4Server("lan", *renew)
	if err != nil || renewAck == nil || renewAck.MessageType() != dhcp.MessageACK {
		t.Fatalf("renew after restart: %+v %v", renewAck, err)
	}
	if _, err := client.Handle(*renewAck); err != nil {
		t.Fatal(err)
	}
	if lease := client.Lease(); lease.IP.String() != "192.0.2.100" || lease.Renewals != 1 {
		t.Fatalf("renewed lease after restart: %+v", lease)
	}
}
