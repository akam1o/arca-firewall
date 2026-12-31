package dhcp

import (
	"net"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestRuntimeSnapshotRestoreLeasesAndDelegatedPrefixes(t *testing.T) {
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	cfg := config.NewDefault()
	for _, cmd := range []string{
		"set system services dhcp server lan interface eth1 pool 192.0.2.100-192.0.2.110 gateway 192.0.2.1 lease-time 100",
		"set system services dhcpv6-pd client wan-pd interface eth0 prefix-length 56 renew-time 1800",
		"set system services router-advertisement eth1 pd-client wan-pd prefix-length 64 lifetime 1800 valid-lifetime 3600 preferred-lifetime 1800",
	} {
		if err := cfg.Set(splitFields(cmd)); err != nil {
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
	// Allocate a DHCPv4 lease.
	mac := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x41}
	client := NewClient(ClientConfig{Name: "pc", MAC: mac, Hostname: "pc"}, clock)
	discover := client.Discover()
	offer, err := rt.HandleServer("lan", discover)
	if err != nil {
		t.Fatal(err)
	}
	req, err := client.Handle(*offer)
	if err != nil {
		t.Fatal(err)
	}
	ack, err := rt.HandleServer("lan", *req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Handle(*ack); err != nil {
		t.Fatal(err)
	}
	// Delegate a DHCPv6-PD prefix.
	_, pool, _ := net.ParseCIDR("2001:db8:100::/48")
	server := NewPDServer(*pool, 56, 3600)
	solicit, err := rt.SolicitPD("wan-pd")
	if err != nil {
		t.Fatal(err)
	}
	adv, err := server.Handle(solicit)
	if err != nil {
		t.Fatal(err)
	}
	pdReq, err := rt.HandlePDClient("wan-pd", *adv)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := server.Handle(*pdReq)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.HandlePDClient("wan-pd", *reply); err != nil {
		t.Fatal(err)
	}
	snap := rt.Snapshot()
	if len(snap.ServerLeases["lan"]) != 1 || len(snap.PDPrefixes["wan-pd"]) != 1 {
		t.Fatalf("snapshot: %+v", snap)
	}
	// Simulate restart 60 seconds later: lease still valid, renewal works and
	// delegated prefix + RA survive.
	now = now.Add(60 * time.Second)
	rt2 := NewRuntime()
	rt2.SetClock(clock)
	rt2.Apply(cfg)
	rt2.Restore(snap)
	leases, err := rt2.ServerLeases("lan")
	if err != nil || len(leases) != 1 || leases[0].IP.String() != "192.0.2.100" {
		t.Fatalf("restored leases: %+v %v", leases, err)
	}
	status, err := rt2.PDClientStatus("wan-pd")
	if err != nil || len(status.Prefixes) != 1 {
		t.Fatalf("restored PD: %+v %v", status, err)
	}
	ra, err := rt2.RouterAdvertisement("eth1")
	if err != nil || len(ra.Prefixes) != 1 {
		t.Fatalf("restored RA: %+v %v", ra, err)
	}
	renew, err := client.Renew()
	if err != nil {
		t.Fatal(err)
	}
	renewAck, err := rt2.HandleServer("lan", *renew)
	if err != nil || renewAck == nil || renewAck.MessageType() != MessageACK {
		t.Fatalf("renewal after restore: %+v %v", renewAck, err)
	}
	if _, err := client.Handle(*renewAck); err != nil {
		t.Fatal(err)
	}
	if client.Lease().IP.String() != "192.0.2.100" || client.Lease().Renewals != 1 {
		t.Fatalf("lease after restore renewal: %+v", client.Lease())
	}
	// Expired leases are not restored.
	now = now.Add(200 * time.Second)
	rt3 := NewRuntime()
	rt3.SetClock(clock)
	rt3.Apply(cfg)
	rt3.Restore(snap)
	if leases, _ := rt3.ServerLeases("lan"); len(leases) != 0 {
		t.Fatalf("expired lease restored: %+v", leases)
	}
}

func splitFields(s string) []string {
	var out []string
	cur := ""
	for _, r := range s {
		if r == ' ' {
			if cur != "" {
				out = append(out, cur)
				cur = ""
			}
		} else {
			cur += string(r)
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	if len(out) > 0 && out[0] == "set" {
		out = out[1:]
	}
	return out
}
