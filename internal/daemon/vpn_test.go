package daemon

import (
	"strings"
	"testing"
)

func TestVPNDaemonStatusAndRevocation(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	base := strings.Join([]string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone vpn",
		"set interfaces host-eth1 unit 0 zone trust",
		"set interfaces host-eth2 unit 0 zone untrust",
		"set security policies from-zone vpn to-zone trust policy allow-client1 match source-address 10.8.0.2/32 protocol tcp destination-port 443",
		"set security policies from-zone vpn to-zone trust policy allow-client1 then permit",
		"set security wireguard interface wg0 listen-port 51820 private-key AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE= source-address 198.51.100.1 address 10.8.0.1/24 zone vpn mtu 1420",
		"set security wireguard peer wg0 client1 public-key AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI= endpoint 192.0.2.10 port 51820 allowed-ip 10.8.0.2/32 keepalive 25",
		"set security wireguard peer wg0 client2 public-key AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM= endpoint 192.0.2.11 port 51820 allowed-ip 10.8.0.3/32",
		"set security ike proposal ike_prop encryption-algorithm aes-256-cbc hash-algorithm sha-256 dh-group group14 lifetime-seconds 28800",
		"set security ike policy ike_pol proposals ike_prop pre-shared-key shared-secret-123",
		"set security ike gateway ra_gw ike-policy ike_pol local-interface host-eth2 local-address 198.51.100.1",
		"set security ipsec proposal esp_prop protocol esp encryption-algorithm aes-256-gcm authentication-algorithm none lifetime-seconds 3600",
		"set security ipsec policy esp_pol proposals esp_prop",
		"set security ike remote-access client1 gateway ra_gw ipsec-policy esp_pol remote-address 192.0.2.50 client-id client1.example.com client-address 10.9.0.2/32 local-subnet 10.10.0.0/24 zone vpn",
		"set security ike remote-access client2 gateway ra_gw ipsec-policy esp_pol remote-address 192.0.2.51 client-id client2.example.com client-address 10.9.0.3/32 local-subnet 0.0.0.0/0 zone vpn",
	}, "\n")
	if _, err := e.LoadFor("", "load set", base); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	out, err := e.Execute("show security wireguard", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"WireGuard interface wg0", "zone=vpn", "peers=2", "client1", "client2", "WireGuard active: interfaces=1 peers=2"} {
		if !strings.Contains(out, want) {
			t.Errorf("show security wireguard missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=") {
		t.Fatalf("show security wireguard leaked private key:\n%s", out)
	}
	out, err = e.Execute("show security ike remote-access", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"CLIENT", "client1", "client2", "10.9.0.2/32", "10.10.0.0/24", "0.0.0.0/0", "ipsec-ra_client1"} {
		if !strings.Contains(out, want) {
			t.Errorf("show security ike remote-access missing %q:\n%s", want, out)
		}
	}
	out, err = e.Execute("show security ipsec", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "ra_client1") || !strings.Contains(out, "ra_client2") || !strings.Contains(out, "ipsec-ra_client1") {
		t.Fatalf("show security ipsec missing remote-access profiles:\n%s", out)
	}
	metrics, err := e.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"arca_firewall_wireguard_interfaces 1",
		"arca_firewall_wireguard_peers 2",
		"arca_firewall_ike_remote_access_clients 2",
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics missing %q:\n%s", want, metrics)
		}
	}
	// Revoke client2 on both WireGuard and IKEv2 remote access.
	for _, line := range []string{
		"set security wireguard peer wg0 client2 public-key AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM= endpoint 192.0.2.11 port 51820 allowed-ip 10.8.0.3/32 revoked",
		"set security ike remote-access client2 gateway ra_gw ipsec-policy esp_pol remote-address 192.0.2.51 client-id client2.example.com client-address 10.9.0.3/32 local-subnet 0.0.0.0/0 zone vpn revoked",
	} {
		if _, err := e.Execute(line, "configure"); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	out, _ = e.Execute("show security wireguard", "operational")
	if !strings.Contains(out, "client2") || !strings.Contains(out, "revoked") || !strings.Contains(out, "WireGuard active: interfaces=1 peers=1") {
		t.Fatalf("revocation not shown in wireguard status:\n%s", out)
	}
	out, _ = e.Execute("show security ike remote-access", "operational")
	if !strings.Contains(out, "client2") || !strings.Contains(out, "revoked") {
		t.Fatalf("revocation not shown in remote-access status:\n%s", out)
	}
	metrics, _ = e.Metrics()
	for _, want := range []string{
		"arca_firewall_wireguard_peers 1",
		"arca_firewall_ike_remote_access_clients 1",
		"arca_firewall_ipsec_profiles 1",
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("post-revocation metrics missing %q:\n%s", want, metrics)
		}
	}
}
