package config

import (
	"strings"
	"testing"
)

func TestRedactedCloneClearsSecretsAndPreservesStructure(t *testing.T) {
	c := NewDefault()
	for _, line := range []string{
		"set zone trust", "set zone untrust",
		"set interface eth1 zone trust", "set interface eth2 zone untrust",
		"set security ike proposal p1 encryption-algorithm aes-256-cbc hash-algorithm sha-256 dh-group group14",
		"set security ike policy pol1 proposals p1 pre-shared-key ike-secret-123",
		"set security ike gateway gw1 ike-policy pol1 local-interface eth2 local-address 198.51.100.1",
		"set security ipsec proposal ipsp1 protocol esp encryption-algorithm aes-256-gcm authentication-algorithm none",
		"set security ipsec policy ipsp1 proposals ipsp1",
		"set security ike remote-access ra1 gateway gw1 ipsec-policy ipsp1 remote-address 192.0.2.10 client-address 10.9.0.2/32 local-subnet 0.0.0.0/0 zone trust pre-shared-key ra-secret-123",
		"set security wireguard interface wg0 listen-port 51820 private-key " + testWGKey1 + " source-address 198.51.100.1 address 10.8.0.0/24 zone trust",
		"set security wireguard peer wg0 p1 public-key " + testWGKey2 + " endpoint 192.0.2.20 port 51820 allowed-ip 10.8.0.2/32 preshared-key " + testWGKey5 + "",
		"set security ipsec profile site_b zone untrust interface eth2 local-address 198.51.100.1 remote-address 203.0.113.2 local-subnet 10.1.0.0/24 remote-subnet 10.2.0.0/24 pre-shared-key profile-psk-123",
		"set routing bgp local-as 65001",
		"set routing bgp router-id 192.0.2.1",
		"set routing bgp neighbor 203.0.113.2 remote-as 65002 password bgp-secret-123",
		"set system auth radius server 192.0.2.10 secret rad-secret-123",
		"set system auth oidc provider corp issuer https://idp.example.com client-id fw client-secret oidc-secret-123 jwks-url https://idp.example.com/jwks",
		"set system auth api-token ci token api-token-secret-123 role admin",
		"set system snmp v3 user monitor auth-protocol SHA auth-password snmp-auth-123 priv-protocol AES priv-password snmp-priv-123 security-level authPriv",
	} {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	red := c.RedactedClone()
	// Original secrets must remain untouched.
	if c.IPsecProfiles[0].PreSharedKey == "" || c.Auth.APITokens["ci"].Token == "" || c.SNMP.Users["monitor"].AuthPassword == "" {
		t.Fatal("RedactedClone mutated original config")
	}
	for _, secret := range []string{
		"ike-secret-123", "ra-secret-123", "wg-psk-123", "profile-psk-123",
		"bgp-secret-123", "rad-secret-123", "oidc-secret-123", "api-token-secret-123",
		"snmp-auth-123", "snmp-priv-123", testWGKey1, testWGKey5,
	} {
		data, _ := red.Marshal()
		if strings.Contains(string(data), secret) {
			t.Errorf("redacted config JSON leaked %q:\n%s", secret, data)
		}
	}
	if red.IPsecProfiles[0].PreSharedKey != "" || red.IKEPolicies["pol1"].PreSharedKey != "" || red.WireGuardInterfaces["wg0"].PrivateKey != "" ||
		red.WireGuardInterfaces["wg0"].Peers["p1"].PreSharedKey != "" || red.Routing.BGP.Neighbors[0].Password != "" ||
		red.Auth.RADIUS.Servers[0].Secret != "" || red.Auth.OIDC.Providers["corp"].ClientSecret != "" ||
		red.Auth.APITokens["ci"].Token != "" || red.SNMP.Users["monitor"].AuthPassword != "" || red.SNMP.Users["monitor"].PrivPassword != "" {
		t.Fatal("redacted config still has secret field")
	}
	if red.IPsecProfiles[0].Name != "site_b" || len(red.Policies) != len(c.Policies) || len(red.Zones) != len(c.Zones) {
		t.Fatal("RedactedClone lost non-secret structure")
	}
}
