package daemon

import (
	"strings"
	"testing"
)

func TestIKEIPsecHierarchyShowAndMetrics(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	for _, cmd := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set interfaces host-eth1 unit 0 zone trust",
		"set interfaces host-eth2 unit 0 zone untrust",
		"set interfaces st0 tunnel source 192.0.2.1 destination 198.51.100.2",
		"set interfaces st0 unit 0 zone untrust",
		"set security ike proposal ike_prop encryption-algorithm aes-256-cbc hash-algorithm sha-384 dh-group group15 lifetime-seconds 28800",
		"set security ike policy ike_pol proposals ike_prop pre-shared-key test-psk-12345",
		"set security ike gateway site_b_gw ike-policy ike_pol local-interface host-eth2 local-address 192.0.2.1 remote-address 198.51.100.2 initiator",
		"set security ipsec proposal esp_prop protocol esp encryption-algorithm aes-gcm-256 authentication-algorithm none lifetime-seconds 3600",
		"set security ipsec policy ipsec_pol proposals esp_prop perfect-forward-secrecy keys group15",
		"set security ipsec vpn site_b bind-interface st0.0 ike gateway site_b_gw ike ipsec-policy ipsec_pol traffic-selector local 192.0.2.0/24 remote 198.51.100.0/24 initiate",
	} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	out, err := e.Execute("show security ike", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"IKE-PROPOSAL", "ike_prop", "hmac-sha2-384-192", "group15", "IKE-POLICY", "ike_pol", "psk", "IKE-GATEWAY", "site_b_gw", "host-eth2", "198.51.100.2", "initiator"} {
		if !strings.Contains(out, want) {
			t.Errorf("show security ike missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "test-psk-12345") {
		t.Fatalf("show security ike leaked PSK:\n%s", out)
	}
	out, err = e.Execute("show security ike gateways", "operational")
	if err != nil || !strings.Contains(out, "IKE-GATEWAY") || strings.Contains(out, "IKE-PROPOSAL") {
		t.Fatalf("show security ike gateways: %q %v", out, err)
	}
	out, err = e.Execute("show security ipsec", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"PROFILE", "site_b", "untrust", "host-eth2", "192.0.2.1", "198.51.100.2", "192.0.2.0/24", "198.51.100.0/24", "st0", "initiator"} {
		if !strings.Contains(out, want) {
			t.Errorf("show security ipsec missing %q:\n%s", want, out)
		}
	}
	metrics, err := e.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(metrics, "arca_firewall_ipsec_profiles 1") {
		t.Fatalf("metrics missing effective IPsec profile count:\n%s", metrics)
	}
}
