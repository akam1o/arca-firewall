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

func udpServer(t *testing.T, handler func(dhcp.Message) (*dhcp.Message, error)) (*dhcp.UDP4Responder, *net.UDPAddr) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	resp := dhcp.StartUDP4Responder(pc, handler)
	addr := pc.LocalAddr().(*net.UDPAddr)
	return resp, addr
}

func TestDHCPv4EndToEndUDPDirectRelayRenewal(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	e.Now = func() time.Time { return now }
	for _, cmd := range []string{
		"set system services dhcp server lan interface eth1 pool 192.0.2.100-192.0.2.105 gateway 192.0.2.1 lease-time 100",
		"set system services dhcp relay branch interface eth2 server 192.0.2.10 address 192.0.2.2",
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
	// arca-firewall itself responds as DHCPv4 server over a real UDP socket.
	server, serverAddr := udpServer(t, func(msg dhcp.Message) (*dhcp.Message, error) {
		return e.HandleDHCPv4Server("lan", msg)
	})
	defer server.Close()
	// Relay responder: receives client request, forwards to server UDP socket,
	// delivers the reply through the engine relay logic.
	relay, relayAddr := udpServer(t, func(msg dhcp.Message) (*dhcp.Message, error) {
		fwd, err := e.ForwardDHCPv4Relay("branch", msg)
		if err != nil {
			return nil, err
		}
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		reply, err := dhcp.ExchangeUDP4(conn, serverAddr, fwd, time.Second)
		if err != nil {
			return nil, err
		}
		delivered, err := e.DeliverDHCPv4Relay("branch", *reply)
		if err != nil {
			return nil, err
		}
		return &delivered, nil
	})
	defer relay.Close()

	clientConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()
	client := dhcp.NewClient(dhcp.ClientConfig{
		Name: "separate-client", Interface: "eth2", MAC: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x61}, Hostname: "e2e",
	}, func() time.Time { return now })
	// Direct acquisition against arca-firewall server.
	offer, err := dhcp.ExchangeUDP4(clientConn, serverAddr, client.Discover(), time.Second)
	if err != nil || offer.MessageType() != dhcp.MessageOffer {
		t.Fatalf("direct offer over UDP: %+v %v", offer, err)
	}
	req, err := client.Handle(*offer)
	if err != nil {
		t.Fatal(err)
	}
	ack, err := dhcp.ExchangeUDP4(clientConn, serverAddr, *req, time.Second)
	if err != nil || ack.MessageType() != dhcp.MessageACK {
		t.Fatalf("direct ack over UDP: %+v %v", ack, err)
	}
	if _, err := client.Handle(*ack); err != nil {
		t.Fatal(err)
	}
	if lease := client.Lease(); lease.IP.String() != "192.0.2.100" {
		t.Fatalf("direct lease: %+v", lease)
	}
	// Relayed acquisition/renewal from another client over UDP.
	client2 := dhcp.NewClient(dhcp.ClientConfig{
		Name: "relayed-client", Interface: "eth2", MAC: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x62}, Hostname: "relayed",
	}, func() time.Time { return now })
	offer2, err := dhcp.ExchangeUDP4(clientConn, relayAddr, client2.Discover(), time.Second)
	if err != nil || offer2.MessageType() != dhcp.MessageOffer {
		t.Fatalf("relayed offer over UDP: %+v %v", offer2, err)
	}
	req2, err := client2.Handle(*offer2)
	if err != nil {
		t.Fatal(err)
	}
	ack2, err := dhcp.ExchangeUDP4(clientConn, relayAddr, *req2, time.Second)
	if err != nil || ack2.MessageType() != dhcp.MessageACK {
		t.Fatalf("relayed ack over UDP: %+v %v", ack2, err)
	}
	if _, err := client2.Handle(*ack2); err != nil {
		t.Fatal(err)
	}
	if lease := client2.Lease(); lease.IP.String() != "192.0.2.101" {
		t.Fatalf("relayed lease: %+v", lease)
	}
	now = now.Add(60 * time.Second)
	renew, err := client.Renew()
	if err != nil {
		t.Fatal(err)
	}
	renewAck, err := dhcp.ExchangeUDP4(clientConn, serverAddr, *renew, time.Second)
	if err != nil || renewAck.MessageType() != dhcp.MessageACK {
		t.Fatalf("renewal over UDP: %+v %v", renewAck, err)
	}
	if _, err := client.Handle(*renewAck); err != nil {
		t.Fatal(err)
	}
	if lease := client.Lease(); lease.IP.String() != "192.0.2.100" || lease.Renewals != 1 {
		t.Fatalf("renewed lease over UDP: %+v", lease)
	}
	// DHCPv6-PD change reflected in LAN RA (same engine runtime).
	_, pool, _ := net.ParseCIDR("2001:db8:100::/48")
	pdServer := dhcp.NewPDServer(*pool, 56, 3600)
	solicit, err := e.SolicitDHCPv6PD("wan-pd")
	if err != nil {
		t.Fatal(err)
	}
	adv, err := pdServer.Handle(solicit)
	if err != nil {
		t.Fatal(err)
	}
	pdReq, err := e.HandleDHCPv6PD("wan-pd", *adv)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := pdServer.Handle(*pdReq)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.HandleDHCPv6PD("wan-pd", *reply); err != nil {
		t.Fatal(err)
	}
	ra, err := e.RouterAdvertisement("eth1")
	if err != nil || len(ra.Prefixes) != 1 || !strings.HasPrefix(ra.Prefixes[0].Prefix.String(), "2001:db8:100:") {
		t.Fatalf("RA after PD change: %+v %v", ra, err)
	}
	// Persisted leases remain after engine restart.
	now = now.Add(time.Second)
	e2, err := NewEngine(e.ConfigPath, e.StatePath, e.HookDir, &fakeDP{}, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	e2.Logger = log.New(io.Discard, "", 0)
	e2.Now = func() time.Time { return now }
	out, err := e2.Execute("show system dhcp", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "lease ip=192.0.2.100") || !strings.Contains(out, "lease ip=192.0.2.101") {
		t.Fatalf("leases not persisted across restart:\n%s", out)
	}
}
