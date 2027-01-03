package config

import (
	"encoding/json"
	"strings"
	"testing"
)

const (
	testWGKey1 = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
	testWGKey2 = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
	testWGKey3 = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="
	testWGKey4 = "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ="
	testWGKey5 = "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU="
)

func vpnTestConfig(t *testing.T) Config {
	t.Helper()
	c := NewDefault()
	for _, line := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone vpn",
		"set interfaces host-eth1 unit 0 zone trust",
		"set interfaces host-eth2 unit 0 zone untrust",
		"set security policies from-zone vpn to-zone trust policy allow-client1 match source-address 10.8.0.2/32 protocol tcp destination-port 443",
		"set security policies from-zone vpn to-zone trust policy allow-client1 then permit",
		"set security policies from-zone vpn to-zone trust policy deny-client2 match source-address 10.8.0.3/32 protocol tcp destination-port 443",
		"set security policies from-zone vpn to-zone trust policy deny-client2 then deny",
		"set security wireguard interface wg0 listen-port 51820 private-key " + testWGKey1 + " source-address 198.51.100.1 address 10.8.0.0/24 zone vpn mtu 1420",
		"set security wireguard peer wg0 client1 public-key " + testWGKey2 + " endpoint 192.0.2.10 port 51820 allowed-ip 10.8.0.2/32 preshared-key " + testWGKey5 + " keepalive 25",
		"set security wireguard peer wg0 client2 public-key " + testWGKey3 + " endpoint 192.0.2.11 port 51820 allowed-ip 10.8.0.3/32",
		"set security ike proposal ike_prop encryption-algorithm aes-256-cbc hash-algorithm sha-256 dh-group group14 lifetime-seconds 28800",
		"set security ike policy ike_pol proposals ike_prop pre-shared-key shared-secret-123",
		"set security ike gateway ra_gw ike-policy ike_pol local-interface host-eth2 local-address 198.51.100.1",
		"set security ipsec proposal esp_prop protocol esp encryption-algorithm aes-256-gcm authentication-algorithm none lifetime-seconds 3600",
		"set security ipsec policy esp_pol proposals esp_prop",
		"set security ike remote-access client1 gateway ra_gw ipsec-policy esp_pol remote-address 192.0.2.50 client-id client1.example.com client-address 10.9.0.2/32 local-subnet 10.10.0.0/24 zone vpn",
		"set security ike remote-access client2 gateway ra_gw ipsec-policy esp_pol remote-address 192.0.2.51 client-id client2.example.com client-address 10.9.0.3/32 local-subnet 0.0.0.0/0 zone vpn pre-shared-key client2-secret-123",
	} {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestWireGuardConfigPerClientPoliciesSplitFullAndRoundTrip(t *testing.T) {
	c := vpnTestConfig(t)
	active := c.ActiveWireGuardInterfaces()
	if len(active) != 1 || active[0].Name != "wg0" || len(active[0].ActivePeers()) != 2 {
		t.Fatalf("active wireguard: %+v", active)
	}
	// Per-client access controls use the WireGuard interface zone and the
	// client's inner source address.
	permit, err := c.TraceFlow(TraceQuery{FromZone: "vpn", ToZone: "trust", Protocol: "tcp", Source: "10.8.0.2", Destination: "10.10.0.10", DestinationPort: 443})
	if err != nil || permit.Action != "permit" {
		t.Fatalf("client1 access: %+v %v", permit, err)
	}
	deny, err := c.TraceFlow(TraceQuery{FromZone: "vpn", ToZone: "trust", Protocol: "tcp", Source: "10.8.0.3", Destination: "10.10.0.10", DestinationPort: 443})
	if err != nil || deny.Action != "deny" {
		t.Fatalf("client2 access: %+v %v", deny, err)
	}
	// IKEv2 remote access supports split (local-subnet 10.10.0.0/24) and full
	// (local-subnet 0.0.0.0/0) traffic selectors.
	profiles := c.EffectiveIPsecProfiles()
	byName := map[string]IPsecProfile{}
	for _, p := range profiles {
		byName[p.Name] = p
	}
	c1, ok1 := byName["ra_client1"]
	c2, ok2 := byName["ra_client2"]
	if !ok1 || !ok2 {
		t.Fatalf("remote access profiles: %+v", profiles)
	}
	if c1.TunnelInterface() != "ipsec-ra_client1" || c1.RemoteID != "client1.example.com" || c1.Selectors()[0].Local != "10.10.0.0/24" || c1.Selectors()[0].Remote != "10.9.0.2/32" || c1.PreSharedKey != "shared-secret-123" {
		t.Fatalf("split remote profile: %+v", c1)
	}
	if c2.Selectors()[0].Local != "0.0.0.0/0" || c2.PreSharedKey != "client2-secret-123" {
		t.Fatalf("full remote profile: %+v", c2)
	}
	set := c.RenderSet()
	for _, want := range []string{
		"set security wireguard interface wg0 listen-port 51820 private-key " + testWGKey1 + " source-address 198.51.100.1 address 10.8.0.0/24 zone vpn mtu 1420",
		"set security wireguard peer wg0 client1 public-key " + testWGKey2 + " endpoint 192.0.2.10 port 51820 preshared-key " + testWGKey5 + " keepalive 25 allowed-ip 10.8.0.2/32",
		"set security ike remote-access client1 gateway ra_gw ipsec-policy esp_pol remote-address 192.0.2.50 client-id client1.example.com client-address 10.9.0.2/32 local-subnet 10.10.0.0/24 zone vpn",
		"set security ike remote-access client2 gateway ra_gw ipsec-policy esp_pol remote-address 192.0.2.51 client-id client2.example.com client-address 10.9.0.3/32 local-subnet 0.0.0.0/0 zone vpn pre-shared-key client2-secret-123",
	} {
		if !strings.Contains(set, want) {
			t.Errorf("RenderSet missing %q:\n%s", want, set)
		}
	}
	human := c.Render()
	for _, want := range []string{"wireguard {", "interface wg0 {", "peer wg0 {", "client1 {", "remote-access client1 {"} {
		if !strings.Contains(human, want) {
			t.Errorf("human render missing %q:\n%s", want, human)
		}
	}
	for _, secret := range []string{testWGKey1, testWGKey5, "shared-secret-123", "client2-secret-123"} {
		if strings.Contains(human, secret) {
			t.Fatalf("human render leaked %q:\n%s", secret, human)
		}
	}
	loaded := NewDefault()
	applyLines(t, &loaded, strings.Split(strings.TrimSpace(set), "\n")...)
	loaded.Normalize()
	if err := loaded.Validate(); err != nil {
		t.Fatalf("round-trip validate: %v\n%s", err, set)
	}
	if loaded.RenderSet() != set {
		t.Fatalf("round-trip changed RenderSet:\nwant:\n%s\ngot:\n%s", set, loaded.RenderSet())
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Config
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.WireGuardInterfaces) != 1 || len(decoded.IKERemoteAccesses) != 2 {
		t.Fatalf("JSON round-trip lost VPN config: %s", raw)
	}
	cloned := c.Clone()
	cloned.WireGuardInterfaces["wg0"].Peers["client1"].AllowedIPs[0] = "10.8.0.99/32"
	cloned.IKERemoteAccesses["client1"].ClientAddress = "10.9.0.99/32"
	if c.WireGuardInterfaces["wg0"].Peers["client1"].AllowedIPs[0] != "10.8.0.2/32" || c.IKERemoteAccesses["client1"].ClientAddress != "10.9.0.2/32" {
		t.Fatal("Clone did not deep-copy WireGuard/remote-access config")
	}
}

func TestWireGuardAndIKERevocationExcludesEffectiveConfig(t *testing.T) {
	c := vpnTestConfig(t)
	for _, line := range []string{
		"set security wireguard peer wg0 client2 public-key " + testWGKey3 + " endpoint 192.0.2.11 port 51820 allowed-ip 10.8.0.3/32 revoked",
		"set security ike remote-access client2 gateway ra_gw ipsec-policy esp_pol remote-address 192.0.2.51 client-id client2.example.com client-address 10.9.0.3/32 local-subnet 0.0.0.0/0 zone vpn revoked",
	} {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatal(err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	wg := c.ActiveWireGuardInterfaces()[0]
	peers := wg.ActivePeers()
	if len(peers) != 1 || peers[0].Name != "client1" {
		t.Fatalf("revoked peer still active: %+v", peers)
	}
	if !c.WireGuardInterfaces["wg0"].Peers["client2"].Revoked {
		t.Fatal("revoked flag lost from config")
	}
	profiles := c.EffectiveIPsecProfiles()
	if len(profiles) != 1 || profiles[0].Name != "ra_client1" {
		t.Fatalf("revoked remote access still effective: %+v", profiles)
	}
	if !c.IKERemoteAccesses["client2"].Revoked {
		t.Fatal("revoked remote-access flag lost")
	}
	set := c.RenderSet()
	if !strings.Contains(set, "set security wireguard peer wg0 client2 ") || !strings.Contains(set, " revoked") {
		t.Fatalf("revoked peer not rendered:\n%s", set)
	}
	if !strings.Contains(set, "set security ike remote-access client2 ") || !strings.Contains(set, " revoked") {
		t.Fatalf("revoked remote-access not rendered:\n%s", set)
	}
	// Delete operations remove retained entries.
	if err := c.ApplyConfigLine("delete security wireguard peer wg0 client2"); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.WireGuardInterfaces["wg0"].Peers["client2"]; ok {
		t.Fatal("wireguard peer not deleted")
	}
	if err := c.ApplyConfigLine("delete security ike remote-access client2"); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.IKERemoteAccesses["client2"]; ok {
		t.Fatal("remote-access client not deleted")
	}
}

func TestWireGuardAndRemoteAccessValidation(t *testing.T) {
	bad := vpnTestConfig(t)
	bad.WireGuardInterfaces["wg0"].PrivateKey = "invalid"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "private-key") {
		t.Fatalf("invalid private key: %v", err)
	}
	bad = vpnTestConfig(t)
	bad.WireGuardInterfaces["wg0"].Peers["client2"].AllowedIPs = []string{"10.8.0.2/32"}
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("duplicate allowed-ip: %v", err)
	}
	bad = vpnTestConfig(t)
	bad.WireGuardInterfaces["wg0"].Peers["client1"].Endpoint = "2001:db8::1"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "endpoint") {
		t.Fatalf("IPv6 wireguard endpoint: %v", err)
	}
	bad = vpnTestConfig(t)
	bad.WireGuardInterfaces["wg0"].Zone = "missing"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "zone") {
		t.Fatalf("missing wireguard zone: %v", err)
	}
	bad = vpnTestConfig(t)
	bad.IKERemoteAccesses["client1"].Gateway = "missing"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "undefined ike gateway") {
		t.Fatalf("missing remote gateway: %v", err)
	}
	bad = vpnTestConfigWithFamilyMismatch(t)
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "same address family") {
		t.Fatalf("remote selector family mismatch: %v", err)
	}
}

func vpnTestConfigWithFamilyMismatch(t *testing.T) Config {
	t.Helper()
	c := vpnTestConfig(t)
	c.IKERemoteAccesses["client1"].ClientAddress = "2001:db8::2/128"
	return c
}

func TestWireGuardAddressKeepsItsHostPart(t *testing.T) {
	c := NewDefault()
	applyLines(t, &c,
		"set security zones security-zone vpn",
		"set security wireguard interface wg0 listen-port 51820 private-key "+testWGKey1+" source-address 198.51.100.1 address 10.8.0.1/24 zone vpn",
	)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := c.WireGuardInterfaces["wg0"].Address; got != "10.8.0.1/24" {
		t.Fatalf("address = %q, want 10.8.0.1/24", got)
	}
}
