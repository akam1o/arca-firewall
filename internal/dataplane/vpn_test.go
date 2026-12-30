package dataplane

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

const (
	dpWGKey1 = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
	dpWGKey2 = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
	dpWGKey3 = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="
	dpWGKey4 = "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ="
)

func vpnDataplaneConfig(t *testing.T) config.Config {
	t.Helper()
	c := config.NewDefault()
	for _, line := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone vpn",
		"set interfaces host-eth1 unit 0 zone trust",
		"set interfaces host-eth2 unit 0 zone untrust",
		"set security policies from-zone vpn to-zone trust policy allow-client1 match source-address 10.8.0.2/32 protocol tcp destination-port 443",
		"set security policies from-zone vpn to-zone trust policy allow-client1 then permit",
		"set security wireguard interface wg0 listen-port 51820 private-key " + dpWGKey1 + " source-address 198.51.100.1 address 10.8.0.1/24 zone vpn mtu 1420",
		"set security wireguard peer wg0 client1 public-key " + dpWGKey2 + " endpoint 192.0.2.10 port 51820 allowed-ip 10.8.0.2/32 keepalive 25",
		"set security wireguard peer wg0 client2 public-key " + dpWGKey3 + " endpoint 192.0.2.11 port 51820 allowed-ip 10.8.0.3/32",
		"set security ike proposal ike_prop encryption-algorithm aes-256-cbc hash-algorithm sha-256 dh-group group14 lifetime-seconds 28800",
		"set security ike policy ike_pol proposals ike_prop pre-shared-key shared-secret-123",
		"set security ike gateway ra_gw ike-policy ike_pol local-interface host-eth2 local-address 198.51.100.1",
		"set security ipsec proposal esp_prop protocol esp encryption-algorithm aes-256-gcm authentication-algorithm none lifetime-seconds 3600",
		"set security ipsec policy esp_pol proposals esp_prop",
		"set security ike remote-access client1 gateway ra_gw ipsec-policy esp_pol remote-address 192.0.2.50 client-id client1.example.com client-address 10.9.0.2/32 local-subnet 10.10.0.0/24 zone vpn",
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

func TestWireGuardReconcilePeerRevocationAndWithdraw(t *testing.T) {
	c := vpnDataplaneConfig(t)
	var calls []string
	live := map[string]bool{}
	d := &VPPDataPlane{
		VppctlPath: "vppctl",
		Runner: func(name string, args ...string) ([]byte, error) {
			call := name + " " + strings.Join(args, " ")
			calls = append(calls, call)
			switch {
			case strings.HasPrefix(call, "vppctl show interface"):
				if live["wg0"] {
					return []byte("wg0 10 up\n"), nil
				}
				return []byte(""), nil
			case strings.HasPrefix(call, "vppctl wireguard create"):
				live["wg0"] = true
				return []byte("wg0\n"), nil
			case strings.HasPrefix(call, "vppctl wireguard delete"):
				delete(live, "wg0")
				return []byte(""), nil
			}
			return []byte(""), nil
		},
	}
	if err := d.reconcileWireGuard(c, config.NewDefault()); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	for _, want := range []string{
		"vppctl wireguard create listen-port 51820 private-key " + dpWGKey1 + " src 198.51.100.1",
		"vppctl set interface mtu packet 1420 wg0",
		"vppctl set interface ip address wg0 10.8.0.0/24",
		"vppctl set interface state wg0 up",
		"vppctl wireguard peer add wg0 public-key " + dpWGKey2 + " endpoint 192.0.2.10 allowed-ip 10.8.0.2/32 dst-port 51820 persistent-keepalive 25",
		"vppctl wireguard peer add wg0 public-key " + dpWGKey3 + " endpoint 192.0.2.11 allowed-ip 10.8.0.3/32 dst-port 51820",
		"vppctl ip route add 10.8.0.2/32 via wg0",
		"vppctl ip route add 10.8.0.3/32 via wg0",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("wireguard create missing %q in:\n%s", want, joined)
		}
	}
	// Unchanged config and existing interface: no commands.
	calls = nil
	if err := d.reconcileWireGuard(c, c); err != nil {
		t.Fatal(err)
	}
	for _, call := range calls {
		if !strings.HasPrefix(call, "vppctl show interface") {
			t.Fatalf("unchanged wireguard should not mutate VPP: %v", calls)
		}
	}
	// Revoke client2: interface is recreated without the revoked peer and its
	// route; client1 remains active.
	c2 := c.Clone()
	c2.WireGuardInterfaces["wg0"].Peers["client2"].Revoked = true
	c2.Normalize()
	if err := c2.Validate(); err != nil {
		t.Fatal(err)
	}
	calls = nil
	if err := d.reconcileWireGuard(c2, c); err != nil {
		t.Fatal(err)
	}
	joined = strings.Join(calls, "\n")
	for _, want := range []string{
		"vppctl ip route del 10.8.0.2/32 via wg0",
		"vppctl ip route del 10.8.0.3/32 via wg0",
		"vppctl wireguard delete wg0",
		"vppctl wireguard peer add wg0 public-key " + dpWGKey2,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("revocation missing %q in:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "vppctl wireguard peer add wg0 public-key "+dpWGKey3) {
		t.Fatalf("revoked peer was added:\n%s", joined)
	}
	if strings.Contains(joined, "ip route add 10.8.0.3/32") {
		t.Fatalf("revoked peer route was added:\n%s", joined)
	}
	// Withdraw the interface entirely.
	c3 := c2.Clone()
	if err := c3.Delete([]string{"security", "wireguard", "interface", "wg0"}); err != nil {
		t.Fatal(err)
	}
	calls = nil
	if err := d.reconcileWireGuard(c3, c2); err != nil {
		t.Fatal(err)
	}
	joined = strings.Join(calls, "\n")
	if !strings.Contains(joined, "vppctl wireguard delete wg0") || !strings.Contains(joined, "vppctl ip route del 10.8.0.2/32 via wg0") {
		t.Fatalf("wireguard withdraw incomplete:\n%s", joined)
	}
	if strings.Contains(joined, "wireguard create") {
		t.Fatalf("withdraw recreated interface:\n%s", joined)
	}
}

func TestWireGuardRenderInterfaceZone(t *testing.T) {
	c := config.NewDefault()
	for _, line := range []string{
		"set security zones security-zone vpn",
		"set security wireguard interface wg0 listen-port 51820 private-key " + dpWGKey1 + " source-address 198.51.100.1 address 10.8.0.1/24 zone vpn",
		"set security wireguard peer wg0 client1 public-key " + dpWGKey2 + " endpoint 192.0.2.10 port 51820 allowed-ip 10.8.0.2/32",
	} {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatal(err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	out := RenderVPPConfig(c)
	if !strings.Contains(out, "IFACE wg0 vpn\n") {
		t.Fatalf("VPP config missing WireGuard interface zone:\n%s", out)
	}
}

func TestIKERemoteAccessReconcileAndRevoke(t *testing.T) {
	c := vpnDataplaneConfig(t)
	var calls []string
	profiles := map[string]bool{}
	tunnelCreated := false
	tunnelName := ""
	d := &VPPDataPlane{
		VppctlPath: "vppctl",
		Runner: func(name string, args ...string) ([]byte, error) {
			call := name + " " + strings.Join(args, " ")
			calls = append(calls, call)
			switch {
			case strings.HasPrefix(call, "vppctl show ikev2 profile"):
				var b strings.Builder
				for p := range profiles {
					b.WriteString("profile " + p + "\n")
				}
				return []byte(b.String()), nil
			case strings.HasPrefix(call, "vppctl show interface"):
				if tunnelCreated {
					return []byte("host-eth1 1 up\nhost-eth2 2 up\n" + tunnelName + " 3 down\n"), nil
				}
				return []byte("host-eth1 1 up\nhost-eth2 2 up\n"), nil
			case strings.HasPrefix(call, "vppctl show ipip tunnel"):
				if tunnelCreated {
					return []byte("[0] instance 0 src 198.51.100.1 dst 192.0.2.50 table-ID 0 sw-if-idx 3 flags [none] dscp CS0\n"), nil
				}
				return []byte(""), nil
			case strings.HasPrefix(call, "vppctl create ipip tunnel"):
				tunnelCreated = true
				tunnelName = "ipip0"
				return []byte(""), nil
			case strings.HasPrefix(call, "vppctl set interface name ipip0 "):
				tunnelName = args[len(args)-1]
				return []byte(""), nil
			case strings.HasPrefix(call, "vppctl ikev2 profile add "):
				profiles[args[len(args)-1]] = true
				return []byte(""), nil
			case strings.HasPrefix(call, "vppctl ikev2 profile del "):
				delete(profiles, args[len(args)-1])
				return []byte(""), nil
			}
			return []byte(""), nil
		},
	}
	if err := d.reconcileIPsec(c, config.NewDefault()); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	for _, want := range []string{
		"vppctl create ipip tunnel src 198.51.100.1 dst 192.0.2.50",
		"vppctl ikev2 profile add ra_client1",
		"vppctl ikev2 profile set ra_client1 auth shared-key-mic string shared-secret-123",
		"vppctl ikev2 profile set ra_client1 id local ip4-addr 198.51.100.1",
		"vppctl ikev2 profile set ra_client1 id remote fqdn client1.example.com",
		"vppctl ikev2 profile set ra_client1 traffic-selector local ip-range 10.10.0.0 - 10.10.0.255 port-range 0 - 65535 protocol 0",
		"vppctl ikev2 profile set ra_client1 traffic-selector remote ip-range 10.9.0.2 - 10.9.0.2 port-range 0 - 65535 protocol 0",
		"vppctl ikev2 profile set ra_client1 responder host-eth2 192.0.2.50",
		"vppctl ikev2 profile set ra_client1 tunnel ipsec-ra_client1",
		"vppctl ip route add 10.9.0.2/32 via ipsec-ra_client1",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("remote-access reconcile missing %q in:\n%s", want, joined)
		}
	}
	// Revoke the client: remove profile, route and tunnel (which tears down SAs).
	c2 := c.Clone()
	c2.IKERemoteAccesses["client1"].Revoked = true
	c2.Normalize()
	if err := c2.Validate(); err != nil {
		t.Fatal(err)
	}
	calls = nil
	if err := d.reconcileIPsec(c2, c); err != nil {
		t.Fatal(err)
	}
	joined = strings.Join(calls, "\n")
	for _, want := range []string{
		"vppctl ikev2 profile del ra_client1",
		"vppctl ip route del 10.9.0.2/32 via ipsec-ra_client1",
		"vppctl delete ipip tunnel sw_if_index 3",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("remote-access revoke missing %q in:\n%s", want, joined)
		}
	}
	if len(profiles) != 0 {
		t.Fatalf("revoked profile still present: %v", profiles)
	}
}
