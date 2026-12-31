package dhcp

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func testServerConfig() ServerConfig {
	return ServerConfig{
		Name: "lan", Interface: "eth1",
		PoolStart: net.ParseIP("192.0.2.100"), PoolEnd: net.ParseIP("192.0.2.102"),
		Gateway: net.ParseIP("192.0.2.1"), DNS: net.ParseIP("192.0.2.53"),
		Netmask:  net.IPv4Mask(255, 255, 255, 0),
		ServerIP: net.ParseIP("192.0.2.1"), LeaseTime: 100 * time.Second,
	}
}

func TestDHCPv4AllocationRenewalAndRelease(t *testing.T) {
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	server := NewServer(testServerConfig(), clock)
	mac := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x10}
	client := NewClient(ClientConfig{Name: "pc1", Interface: "eth1", MAC: mac, Hostname: "pc1"}, clock)

	// Initial DISCOVER/OFFER/REQUEST/ACK allocation.
	discover := client.Discover()
	raw, err := discover.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	offer, err := server.Handle(parsed)
	if err != nil || offer == nil || offer.MessageType() != MessageOffer {
		t.Fatalf("offer: %+v %v", offer, err)
	}
	if got := offer.YIAddr.String(); got != "192.0.2.100" {
		t.Fatalf("offered address %s", got)
	}
	if got := offer.Option(OptionRouter); net.IP(got).String() != "192.0.2.1" {
		t.Fatalf("router option %v", got)
	}
	req, err := client.Handle(*offer)
	if err != nil || req == nil || req.MessageType() != MessageRequest {
		t.Fatalf("request: %+v %v", req, err)
	}
	if got := net.IP(req.Option(OptionRequestedIP)).String(); got != "192.0.2.100" {
		t.Fatalf("requested ip %s", got)
	}
	ack, err := server.Handle(*req)
	if err != nil || ack == nil || ack.MessageType() != MessageACK {
		t.Fatalf("ack: %+v %v", ack, err)
	}
	if next, err := client.Handle(*ack); err != nil || next != nil {
		t.Fatalf("client ack handling: %+v %v", next, err)
	}
	lease := client.Lease()
	if lease.IP.String() != "192.0.2.100" || lease.Renewals != 0 || !lease.Expires.Equal(now.Add(100*time.Second)) {
		t.Fatalf("initial lease: %+v", lease)
	}
	if !lease.RenewAt.Equal(now.Add(50 * time.Second)) {
		t.Fatalf("renew at: %v", lease.RenewAt)
	}
	leases, err := server.Leases(), error(nil)
	if err != nil || len(leases) != 1 || leases[0].Hostname != "pc1" {
		t.Fatalf("server leases: %+v %v", leases, err)
	}
	if alloc, renew, acks, naks, _, _ := server.Stats(); alloc != 1 || renew != 0 || acks != 1 || naks != 0 {
		t.Fatalf("stats after allocation: alloc=%d renew=%d acks=%d naks=%d", alloc, renew, acks, naks)
	}

	// Advance to renewal time; renewal must extend the same lease.
	now = now.Add(50 * time.Second)
	if !client.DueForRenewal() {
		t.Fatal("client should be due for renewal")
	}
	renewReq, err := client.Renew()
	if err != nil {
		t.Fatal(err)
	}
	if renewReq.CIAddr.String() != "192.0.2.100" || renewReq.Option(OptionRequestedIP) != nil {
		t.Fatalf("renew request malformed: ciaddr=%v requested=%v", renewReq.CIAddr, renewReq.Option(OptionRequestedIP))
	}
	renewAck, err := server.Handle(*renewReq)
	if err != nil || renewAck == nil || renewAck.MessageType() != MessageACK {
		t.Fatalf("renew ack: %+v %v", renewAck, err)
	}
	if _, err := client.Handle(*renewAck); err != nil {
		t.Fatal(err)
	}
	lease = client.Lease()
	if lease.IP.String() != "192.0.2.100" || lease.Renewals != 1 || !lease.Expires.Equal(now.Add(100*time.Second)) {
		t.Fatalf("renewed lease: %+v", lease)
	}
	serverLeases := server.Leases()
	if len(serverLeases) != 1 || serverLeases[0].Renewals != 1 || !serverLeases[0].ExpiresAt.Equal(now.Add(100*time.Second)) {
		t.Fatalf("server renewed lease: %+v", serverLeases)
	}
	if alloc, renew, acks, naks, _, _ := server.Stats(); alloc != 1 || renew != 1 || acks != 2 || naks != 0 {
		t.Fatalf("stats after renewal: alloc=%d renew=%d acks=%d naks=%d", alloc, renew, acks, naks)
	}

	// Release removes the lease.
	rel, err := client.Release()
	if err != nil {
		t.Fatal(err)
	}
	if reply, err := server.Handle(*rel); err != nil || reply != nil {
		t.Fatalf("release: %+v %v", reply, err)
	}
	if len(server.Leases()) != 0 {
		t.Fatalf("lease not released: %+v", server.Leases())
	}

	// Request for an address outside the pool is NAKed.
	mac2 := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x11}
	other := NewClient(ClientConfig{Name: "pc2", MAC: mac2}, clock)
	bad := other.base(MessageRequest)
	bad.XID = other.xid
	bad.SetOption(OptionRequestedIP, net.ParseIP("198.51.100.10").To4())
	if nak, err := server.Handle(bad); err != nil || nak == nil || nak.MessageType() != MessageNAK {
		t.Fatalf("expected NAK: %+v %v", nak, err)
	}
}

func TestDHCPv4RelayServerClientFlow(t *testing.T) {
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	server := NewServer(testServerConfig(), clock)
	relay := NewRelay(RelayConfig{
		Name: "branch-relay", Interface: "eth1",
		Address: net.ParseIP("192.0.2.2"), Server: net.ParseIP("192.0.2.1"), Option82: true,
	})
	client := NewClient(ClientConfig{
		Name: "branch-pc", Interface: "eth1",
		MAC: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x20}, Hostname: "branch-pc",
	}, clock)

	// Client DISCOVER -> relay Forward -> server OFFER -> relay Deliver -> client.
	discover := client.Discover()
	fwd, err := relay.Forward(discover)
	if err != nil {
		t.Fatal(err)
	}
	if fwd.GIAddr.String() != "192.0.2.2" || fwd.Hops != 1 {
		t.Fatalf("relay forwarding: giaddr=%v hops=%d", fwd.GIAddr, fwd.Hops)
	}
	info, err := ParseRelayInfo(fwd.Option(OptionRelayAgent))
	if err != nil || string(info.CircuitID) != "eth1" || len(info.RemoteID) != 6 {
		t.Fatalf("relay option 82: %+v %v", info, err)
	}
	offer, err := server.Handle(fwd)
	if err != nil || offer == nil || offer.MessageType() != MessageOffer {
		t.Fatalf("server offer via relay: %+v %v", offer, err)
	}
	if offer.GIAddr.String() != "192.0.2.2" {
		t.Fatalf("server reply must target relay giaddr: %v", offer.GIAddr)
	}
	// A relay with a different address must reject the reply.
	wrong := NewRelay(RelayConfig{Name: "wrong", Address: net.ParseIP("192.0.2.99")})
	if _, err := wrong.Deliver(*offer); err == nil {
		t.Fatal("relay with mismatched giaddr should reject reply")
	}
	delivered, err := relay.Deliver(*offer)
	if err != nil {
		t.Fatal(err)
	}
	if delivered.Option(OptionRelayAgent) != nil {
		t.Fatal("relay did not strip option 82")
	}
	req, err := client.Handle(delivered)
	if err != nil || req == nil {
		t.Fatalf("client request: %+v %v", req, err)
	}
	fwdReq, err := relay.Forward(*req)
	if err != nil {
		t.Fatal(err)
	}
	if fwdReq.Hops != 1 {
		t.Fatalf("request hops: %d", fwdReq.Hops)
	}
	ack, err := server.Handle(fwdReq)
	if err != nil || ack == nil || ack.MessageType() != MessageACK {
		t.Fatalf("server ack via relay: %+v %v", ack, err)
	}
	ackDelivered, err := relay.Deliver(*ack)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Handle(ackDelivered); err != nil {
		t.Fatal(err)
	}
	if lease := client.Lease(); lease.IP.String() != "192.0.2.100" {
		t.Fatalf("client lease via relay: %+v", lease)
	}
	// Renewal also flows through the relay and extends the lease.
	now = now.Add(60 * time.Second)
	renew, err := client.Renew()
	if err != nil {
		t.Fatal(err)
	}
	fwdRenew, err := relay.Forward(*renew)
	if err != nil {
		t.Fatal(err)
	}
	renewAck, err := server.Handle(fwdRenew)
	if err != nil || renewAck == nil || renewAck.MessageType() != MessageACK {
		t.Fatalf("renew ack via relay: %+v %v", renewAck, err)
	}
	renewDelivered, err := relay.Deliver(*renewAck)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Handle(renewDelivered); err != nil {
		t.Fatal(err)
	}
	lease := client.Lease()
	if lease.Renewals != 1 || !lease.Expires.Equal(now.Add(100*time.Second)) {
		t.Fatalf("renewed lease via relay: %+v", lease)
	}
}

func TestDHCPv4ServerPoolExhaustion(t *testing.T) {
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	server := NewServer(testServerConfig(), func() time.Time { return now })
	for i := 0; i < 3; i++ {
		mac := net.HardwareAddr{0x02, 0, 0, 0, 1, byte(i + 1)}
		discover := NewMessage(MessageDiscover, mac)
		discover.XID = uint32(i + 1)
		offer, err := server.Handle(discover)
		if err != nil {
			t.Fatalf("offer %d: %v", i, err)
		}
		req := NewMessage(MessageRequest, mac)
		req.XID = discover.XID
		req.SetOption(OptionRequestedIP, optionIP(offer.YIAddr))
		req.SetOption(OptionServerID, optionIP(net.ParseIP("192.0.2.1")))
		ack, err := server.Handle(req)
		if err != nil || ack == nil || ack.MessageType() != MessageACK {
			t.Fatalf("ack %d: %+v %v", i, ack, err)
		}
	}
	if len(server.Leases()) != 3 {
		t.Fatalf("expected 3 leases, got %d", len(server.Leases()))
	}
	extra := NewMessage(MessageDiscover, net.HardwareAddr{0x02, 0, 0, 0, 1, 0xff})
	extra.XID = 99
	if _, err := server.Handle(extra); err == nil {
		t.Fatal("expected pool exhaustion error")
	}
	// Expire all leases and confirm reallocation.
	now = now.Add(101 * time.Second)
	offer, err := server.Handle(extra)
	if err != nil || offer == nil || offer.YIAddr.String() != "192.0.2.100" {
		t.Fatalf("offer after expiry: %+v %v", offer, err)
	}
	_ = binary.BigEndian
}
