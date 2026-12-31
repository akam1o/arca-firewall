package dataplane

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/routing"
)

func wanDataplaneConfig(t *testing.T) config.Config {
	t.Helper()
	c := config.NewDefault()
	for _, line := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set interfaces host-eth1 unit 0 zone trust",
		"set interfaces host-eth2 unit 0 zone untrust",
		"set interfaces host-eth3 unit 0 zone untrust",
		"set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit",
		"set routing-options wan-link wan1 interface host-eth2 gateway 198.51.100.1 probe 192.0.2.254 table 1001",
		"set routing-options wan-link wan2 interface host-eth3 gateway 203.0.113.1 probe 198.51.100.254 table 1002",
		"set routing-options policy-based-route web from-zone trust source-address 192.0.2.0/24 destination-address 203.0.113.0/24 protocol tcp destination-port 443 then wan-link wan1",
	} {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatal(err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRenderVPPConfigWANPolicyRoutes(t *testing.T) {
	c := wanDataplaneConfig(t)
	out := RenderVPPConfig(c)
	want := "PBR trust 192.0.2.0/24 203.0.113.0/24 tcp 443 1001"
	if !strings.Contains(out, want) {
		t.Fatalf("VPP config missing %q:\n%s", want, out)
	}
	failover := RenderVPPConfigWithPolicyRoutes(c, []routing.PolicyRoute{{
		Name: "web", FromZone: "trust", Sources: []string{"192.0.2.0/24"},
		Destinations: []string{"203.0.113.0/24"}, Protocol: "tcp", DestinationPort: 443, Table: 1002,
	}})
	if !strings.Contains(failover, "PBR trust 192.0.2.0/24 203.0.113.0/24 tcp 443 1002") {
		t.Fatalf("failover PBR not rendered:\n%s", failover)
	}
	if strings.Contains(failover, "443 1001") {
		t.Fatalf("old PBR table remained:\n%s", failover)
	}
}

func TestSyncPolicyRoutesReloadsAppliedConfig(t *testing.T) {
	c := wanDataplaneConfig(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "vpp.conf")
	var calls []string
	d := &VPPDataPlane{
		VppctlPath:    "vppctl",
		ConfigPath:    cfgPath,
		appliedConfig: c,
		hasApplied:    true,
		Runner: func(name string, args ...string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			if strings.HasPrefix(name+" "+strings.Join(args, " "), "vppctl arca-fw update") {
				return []byte("OK\n"), nil
			}
			return []byte(""), nil
		},
	}
	routes := []routing.PolicyRoute{{
		Name: "web", FromZone: "trust", Sources: []string{"192.0.2.0/24"},
		Destinations: []string{"203.0.113.0/24"}, Protocol: "tcp", DestinationPort: 443,
		Table: 1002, WANLink: "wan2",
	}}
	if err := d.SyncPolicyRoutes(routes); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || !strings.Contains(calls[0], "vppctl arca-fw update "+cfgPath) {
		t.Fatalf("expected plugin reload, calls=%v", calls)
	}
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, "PBR trust 192.0.2.0/24 203.0.113.0/24 tcp 443 1002") {
		t.Fatalf("reloaded VPP config missing effective PBR:\n%s", text)
	}
	if !strings.Contains(text, "IFACE host-eth2 untrust") {
		t.Fatalf("reloaded VPP config missing interfaces:\n%s", text)
	}
}
