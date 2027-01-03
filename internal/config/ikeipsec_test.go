package config

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/cli"
)

func ikeVPNTestConfig(t *testing.T) Config {
	t.Helper()
	c := NewDefault()
	applyLines(t, &c,
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set interfaces host-eth1 unit 0 zone trust",
		"set interfaces host-eth2 unit 0 zone untrust",
		"set interfaces st0 tunnel source 192.0.2.1 destination 198.51.100.2",
		"set interfaces st0 unit 0 family inet address 10.20.0.1/30",
		"set interfaces st0 unit 0 zone untrust",
		"set interfaces st1 tunnel source 192.0.2.1 destination 203.0.113.2",
		"set interfaces st1 unit 0 zone untrust",
		"set security ike proposal ike_prop encryption-algorithm aes-256-cbc hash-algorithm sha-384 dh-group group15 lifetime-seconds 28800",
		"set security ike policy ike_pol proposals ike_prop pre-shared-key ascii-text test-psk-12345",
		"set security ike gateway site_b_gw ike-policy ike_pol local-interface host-eth2 local-address 192.0.2.1 remote-address 198.51.100.2 initiator",
		"set security ike gateway site_c_gw ike-policy ike_pol local-interface host-eth2 local-address 192.0.2.1 remote-address 203.0.113.2",
		"set security ipsec proposal esp_prop protocol esp encryption-algorithm aes-gcm-256 authentication-algorithm none lifetime-seconds 3600",
		"set security ipsec policy ipsec_pol proposals esp_prop perfect-forward-secrecy keys group15",
		"set security ipsec vpn site_b bind-interface st0.0 ike gateway site_b_gw ike ipsec-policy ipsec_pol traffic-selector local 192.0.2.0/24 remote 198.51.100.0/24 initiate",
		"set security ipsec vpn site_c bind-interface st1.0 ike gateway site_c_gw ike ipsec-policy ipsec_pol traffic-selector local 192.0.2.0/24 remote 203.0.113.0/24",
	)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	return c
}

func TestIKEIPsecHierarchyReuseBindingAndRoundTrip(t *testing.T) {
	c := ikeVPNTestConfig(t)
	if len(c.IKEProposals) != 1 || len(c.IKEPolicies) != 1 || len(c.IKEGateways) != 2 || len(c.IPsecProposals) != 1 || len(c.IPsecPolicies) != 1 || len(c.IPsecVPNs) != 2 {
		t.Fatalf("unexpected hierarchy counts: ike p=%d pol=%d gw=%d ipsec p=%d pol=%d vpn=%d",
			len(c.IKEProposals), len(c.IKEPolicies), len(c.IKEGateways), len(c.IPsecProposals), len(c.IPsecPolicies), len(c.IPsecVPNs))
	}
	if len(c.IKEGateways) != 2 || c.IKEGateways["site_b_gw"].Policy != "ike_pol" || c.IKEGateways["site_c_gw"].Policy != "ike_pol" {
		t.Fatalf("IKE policy reuse not represented: %+v", c.IKEGateways)
	}
	profiles := c.EffectiveIPsecProfiles()
	if len(profiles) != 2 {
		t.Fatalf("expected 2 effective profiles, got %d", len(profiles))
	}
	var b, cProf IPsecProfile
	for _, p := range profiles {
		switch p.Name {
		case "site_b":
			b = p
		case "site_c":
			cProf = p
		}
	}
	if b.TunnelInterface() != "st0" || b.Zone != "untrust" || b.LocalAddress != "192.0.2.1" || b.RemoteAddress != "198.51.100.2" || !b.Initiator {
		t.Fatalf("site_b effective profile: %+v", b)
	}
	if b.IKEEncryption != "aes-256-cbc" || b.IKEIntegrity != "hmac-sha2-384-192" || b.IKEDHGroup != "group15" || b.ESPEncryption != "aes-256-gcm" || b.ESPIntegrity != "none" {
		t.Fatalf("site_b transforms: %+v", b)
	}
	if len(b.Selectors()) != 1 || b.Selectors()[0].Local != "192.0.2.0/24" || b.Selectors()[0].Remote != "198.51.100.0/24" {
		t.Fatalf("site_b selectors: %+v", b.Selectors())
	}
	if cProf.TunnelInterface() != "st1" || cProf.Zone != "untrust" || cProf.Initiator {
		t.Fatalf("site_c effective profile: %+v", cProf)
	}
	// Human rendering masks the PSK and exposes the hierarchy.
	human := c.Render()
	for _, want := range []string{"ike {", "proposal ike_prop {", "policy ike_pol {", "gateway site_b_gw {", "vpn site_b {", "bind-interface st0.0 ike gateway site_b_gw ike ipsec-policy ipsec_pol traffic-selector local 192.0.2.0/24 remote 198.51.100.0/24 initiate;"} {
		if !strings.Contains(human, want) {
			t.Errorf("human render missing %q:\n%s", want, human)
		}
	}
	if strings.Contains(human, "test-psk-12345") {
		t.Fatalf("human render leaked PSK:\n%s", human)
	}
	set := c.RenderSet()
	for _, want := range []string{
		"set security ike proposal ike_prop encryption-algorithm aes-256-cbc hash-algorithm hmac-sha2-384-192 dh-group group15 lifetime-seconds 28800",
		"set security ike policy ike_pol proposals ike_prop auth-method psk pre-shared-key test-psk-12345",
		"set security ike gateway site_b_gw ike-policy ike_pol local-interface host-eth2 local-address 192.0.2.1 remote-address 198.51.100.2 initiator",
		"set security ipsec proposal esp_prop protocol esp encryption-algorithm aes-256-gcm authentication-algorithm none lifetime-seconds 3600",
		"set security ipsec policy ipsec_pol proposals esp_prop perfect-forward-secrecy keys group15",
		"set security ipsec vpn site_b bind-interface st0.0 ike gateway site_b_gw ike ipsec-policy ipsec_pol traffic-selector local 192.0.2.0/24 remote 198.51.100.0/24 initiate",
	} {
		if !strings.Contains(set, want) {
			t.Errorf("RenderSet missing %q:\n%s", want, set)
		}
	}
	loaded := NewDefault()
	applyLines(t, &loaded, strings.Split(strings.TrimSpace(set), "\n")...)
	loaded.Normalize()
	if err := loaded.Validate(); err != nil {
		t.Fatalf("round-trip validate: %v\n%s", err, set)
	}
	if loaded.RenderSet() != set {
		t.Fatalf("round-trip changed RenderSet:\noriginal:\n%s\nloaded:\n%s", set, loaded.RenderSet())
	}
	// PSK-only change must still produce a diff.
	other := c.Clone()
	other.IKEPolicies["ike_pol"].PreSharedKey = "another-psk-12345"
	if Diff(c, other) == "" {
		t.Fatal("PSK-only change produced empty diff")
	}
	// Scoped show and shared CLI contexts.
	for _, ctx := range [][]string{
		{"security", "ike"},
		{"security", "ike", "proposal", "ike_prop"},
		{"security", "ike", "policy", "ike_pol"},
		{"security", "ike", "gateway", "site_b_gw"},
		{"security", "ipsec", "proposal", "esp_prop"},
		{"security", "ipsec", "policy", "ipsec_pol"},
		{"security", "ipsec", "vpn", "site_b"},
		{"security", "ipsec", "vpn", "site_b", "bind-interface"},
	} {
		if !cli.ValidContext(ctx) {
			t.Errorf("ValidContext(%v) false", ctx)
		}
		if strings.TrimSpace(c.RenderSubtree(ctx)) == "" {
			t.Errorf("RenderSubtree(%v) empty", ctx)
		}
		if strings.TrimSpace(c.RenderSetSubtree(ctx)) == "" {
			t.Errorf("RenderSetSubtree(%v) empty", ctx)
		}
	}
	// Delete individual fields and objects.
	if err := c.Delete([]string{"security", "ipsec", "vpn", "site_b", "ike", "gateway"}); err != nil {
		t.Fatal(err)
	}
	if c.IPsecVPNs["site_b"].Gateway != "" || c.IPsecVPNs["site_b"].IPsecPolicy != "ipsec_pol" {
		t.Fatalf("delete vpn ike gateway failed: %+v", c.IPsecVPNs["site_b"])
	}
	if err := c.Delete([]string{"security", "ipsec", "vpn", "site_c", "ike", "ipsec-policy"}); err != nil {
		t.Fatal(err)
	}
	if c.IPsecVPNs["site_c"].IPsecPolicy != "" || c.IPsecVPNs["site_c"].Gateway != "site_c_gw" {
		t.Fatalf("delete vpn ike ipsec-policy failed: %+v", c.IPsecVPNs["site_c"])
	}
	if err := c.Delete([]string{"security", "ike", "gateway", "site_b_gw", "remote-address"}); err != nil {
		t.Fatal(err)
	}
	if c.IKEGateways["site_b_gw"].RemoteAddress != "" {
		t.Fatalf("delete gateway remote-address failed: %+v", c.IKEGateways["site_b_gw"])
	}
	if err := c.Delete([]string{"security", "ike", "policy", "ike_pol"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.IKEPolicies["ike_pol"]; ok {
		t.Fatal("delete ike policy failed")
	}
}

func TestIKEIPsecHierarchyValidationFailures(t *testing.T) {
	base := ikeVPNTestConfig(t)
	cases := []struct {
		name string
		edit func(*Config)
	}{
		{"undefined ike proposal", func(c *Config) { c.IKEPolicies["ike_pol"].Proposals = []string{"missing"} }},
		{"undefined ike policy", func(c *Config) { c.IKEGateways["site_b_gw"].Policy = "missing" }},
		{"undefined ipsec proposal", func(c *Config) { c.IPsecPolicies["ipsec_pol"].Proposals = []string{"missing"} }},
		{"undefined ipsec policy", func(c *Config) { c.IPsecVPNs["site_b"].IPsecPolicy = "missing" }},
		{"undefined gateway", func(c *Config) { c.IPsecVPNs["site_b"].Gateway = "missing" }},
		{"bad bind interface", func(c *Config) { c.IPsecVPNs["site_b"].BindInterface = "eth0" }},
		{"duplicate bind interface", func(c *Config) { c.IPsecVPNs["site_b"].BindInterface = "st1.0" }},
		{"legacy name conflict", func(c *Config) { c.IPsecProfiles = append(c.IPsecProfiles, IPsecProfile{Name: "site_b"}) }},
		{"tunnel endpoint mismatch", func(c *Config) { c.IKEGateways["site_b_gw"].RemoteAddress = "203.0.113.2" }},
		{"missing zone", func(c *Config) {
			delete(c.Interfaces, "st0")
			c.IPsecVPNZoneClearForTest("site_b")
		}},
		{"bad encryption", func(c *Config) { c.IKEProposals["ike_prop"].EncryptionAlgorithm = "des" }},
		{"bad dh group", func(c *Config) { c.IKEProposals["ike_prop"].DHGroup = "group99" }},
		{"short psk", func(c *Config) { c.IKEPolicies["ike_pol"].PreSharedKey = "short" }},
		{"rsa without local key", func(c *Config) {
			c.IKEPolicies["ike_pol"].AuthMethod = "rsa-sig"
			c.IKEPolicies["ike_pol"].CertificateFile = "/etc/arca/peer.pem"
			c.IPsecLocalKey = ""
		}},
		{"bad selector family", func(c *Config) { c.IPsecVPNs["site_b"].TrafficSelectors[0].Remote = "2001:db8::/64" }},
		{"bad protocol", func(c *Config) { c.IPsecVPNs["site_b"].Protocol = "gre" }},
		{"bad port range", func(c *Config) {
			c.IPsecVPNs["site_b"].Protocol = "tcp"
			c.IPsecVPNs["site_b"].PortRangeStart = 100
			c.IPsecVPNs["site_b"].PortRangeEnd = 50
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base.Clone()
			tc.edit(&c)
			if err := c.Validate(); err == nil {
				t.Fatalf("expected validation failure")
			}
		})
	}
}

// IPsecVPNZoneClearForTest is a helper to clear the VPN zone in a cloned config.
func (c *Config) IPsecVPNZoneClearForTest(name string) {
	if v := c.IPsecVPNs[name]; v != nil {
		v.Zone = ""
	}
}
