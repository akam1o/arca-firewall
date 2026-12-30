package dataplane

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func ikeVPNDataplaneConfig(t *testing.T) config.Config {
	t.Helper()
	c := config.NewDefault()
	for _, line := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set interfaces host-eth1 unit 0 zone trust",
		"set interfaces host-eth2 unit 0 zone untrust",
		"set interfaces st0 tunnel source 192.0.2.1 destination 198.51.100.2",
		"set interfaces st0 unit 0 zone untrust",
		"set security ike proposal ike_prop encryption-algorithm aes-256-cbc hash-algorithm sha-384 dh-group group15 lifetime-seconds 28800",
		"set security ike policy ike_pol proposals ike_prop pre-shared-key test-psk-12345",
		"set security ike gateway site_b_gw ike-policy ike_pol local-interface host-eth2 local-address 192.0.2.1 remote-address 198.51.100.2 nat-traversal false udp-encapsulation initiator",
		"set security ipsec proposal esp_prop protocol esp encryption-algorithm aes-256-gcm authentication-algorithm none lifetime-seconds 3600",
		"set security ipsec policy ipsec_pol proposals esp_prop perfect-forward-secrecy keys group15",
		"set security ipsec vpn site_b bind-interface st0.0 ike gateway site_b_gw ike ipsec-policy ipsec_pol traffic-selector local 192.0.2.0/24 remote 198.51.100.0/24 initiate",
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

func TestRenderVPPConfigIPsecVPNBoundToSt0(t *testing.T) {
	c := ikeVPNDataplaneConfig(t)
	out := RenderVPPConfig(c)
	if strings.Count(out, "IFACE st0 untrust\n") != 1 {
		t.Fatalf("expected exactly one IFACE st0 line:\n%s", out)
	}
	if !strings.Contains(out, "IPSEC_LOCAL 192.0.2.1 198.51.100.2\n") {
		t.Fatalf("missing IPSEC_LOCAL endpoint pair:\n%s", out)
	}
}

func TestIPsecReconcileVPNBoundToSt0AndWithdraw(t *testing.T) {
	c := ikeVPNDataplaneConfig(t)
	var calls []string
	existing := ""
	d := &VPPDataPlane{
		VppctlPath: "vppctl",
		Runner: func(name string, args ...string) ([]byte, error) {
			call := name + " " + strings.Join(args, " ")
			calls = append(calls, call)
			switch {
			case strings.HasPrefix(call, "vppctl show ikev2 profile"):
				return []byte(existing), nil
			case strings.HasPrefix(call, "vppctl show interface"):
				return []byte("host-eth1 1 up\nhost-eth2 2 up\nst0 3 up\n"), nil
			}
			return []byte(""), nil
		},
	}
	if err := d.reconcileIPsec(c, config.NewDefault()); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	for _, want := range []string{
		"vppctl set interface ip address st0 ",
		"vppctl ikev2 profile add site_b",
		"vppctl ikev2 profile set site_b auth shared-key-mic string test-psk-12345",
		"vppctl ikev2 profile set site_b responder host-eth2 198.51.100.2",
		"vppctl ikev2 profile set site_b tunnel st0",
		"vppctl ikev2 profile set site_b ike-crypto-alg aes-cbc 256 ike-integ-alg hmac-sha2-384-192 ike-dh modp-3072",
		"vppctl ikev2 profile set site_b esp-crypto-alg aes-gcm 256 esp-integ-alg none",
		"vppctl ikev2 profile set site_b disable natt",
		"vppctl ikev2 profile set site_b udp-encap",
		"vppctl ikev2 initiate sa-init site_b",
		"vppctl ip route add 198.51.100.0/24 via st0",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("reconcile missing %q:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "ip route add 198.51.100.0/24 via host-eth2") {
		t.Fatalf("protected route leaked to WAN interface:\n%s", joined)
	}
	// Withdraw the VPN: remove profile and tunnel route, but do not delete the
	// interfaces-managed st0 tunnel interface.
	cfg2 := c.Clone()
	if err := cfg2.Delete([]string{"security", "ipsec", "vpn", "site_b"}); err != nil {
		t.Fatal(err)
	}
	existing = "profile site_b\n"
	calls = nil
	if err := d.reconcileIPsec(cfg2, c); err != nil {
		t.Fatal(err)
	}
	joined = strings.Join(calls, "\n")
	for _, want := range []string{
		"vppctl ikev2 profile del site_b",
		"vppctl ip route del 198.51.100.0/24 via st0",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("withdraw missing %q:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "delete ipip tunnel") {
		t.Fatalf("withdraw must not delete interfaces-managed st0 tunnel:\n%s", joined)
	}
}
