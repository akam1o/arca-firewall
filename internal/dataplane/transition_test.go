package dataplane

import (
	"os"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func transitionDataplaneConfig(t *testing.T) config.Config {
	t.Helper()
	c := config.NewDefault()
	for _, line := range []string{
		"set security zones security-zone inside",
		"set security zones security-zone outside",
		"set security zones security-zone v6",
		"set interfaces host-eth1 unit 0 zone inside",
		"set interfaces host-eth2 unit 0 zone outside",
		"set interfaces host-eth3 unit 0 zone v6",
		"set security nat64 prefix 64:ff9b::/96",
		"set security nat64 pool 203.0.113.10-203.0.113.12",
		"set security nat64 inside-interface host-eth1",
		"set security nat64 outside-interface host-eth2",
		"set security nat64 static-bib web ipv6 2001:db8:64::10 ipv6-port 80 ipv4 192.0.2.10 ipv4-port 8080 protocol tcp",
		"set security nat64 dns64",
		"set security nptv6 binding site interface host-eth3 internal fd00:1::/48 external 2001:db8:1::/48",
		"set security cgnat rule cgn1 inside-prefix 10.0.0.0/30 outside-pool 203.0.113.10-203.0.113.11 block-size 64 from-zone inside to-zone outside",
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

func TestRenderVPPConfigCGNAT(t *testing.T) {
	c := transitionDataplaneConfig(t)
	out := RenderVPPConfig(c)
	want := "CGNAT cgn1 inside outside 10.0.0.0 10.0.0.3 203.0.113.10 203.0.113.11 64"
	if !strings.Contains(out, want) {
		t.Fatalf("VPP config missing %q:\n%s", want, out)
	}
}

func TestNAT64NPTv6ReconcileAndWithdraw(t *testing.T) {
	c := transitionDataplaneConfig(t)
	var calls []string
	d := &VPPDataPlane{
		VppctlPath: "vppctl",
		Runner: func(name string, args ...string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			return []byte(""), nil
		},
	}
	if err := d.reconcileNAT64(c, config.NewDefault()); err != nil {
		t.Fatal(err)
	}
	if err := d.reconcileNPTv6(c, config.NewDefault()); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	for _, want := range []string{
		"vppctl nat64 add prefix 64:ff9b::/96",
		"vppctl nat64 add pool address 203.0.113.10 - 203.0.113.12",
		"vppctl nat64 add static bib 2001:db8:64::10 80 192.0.2.10 8080 tcp",
		"vppctl set interface nat64 in host-eth1 out host-eth2",
		"vppctl set npt66 binding interface host-eth3 internal fd00:1::/48 external 2001:db8:1::/48",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("reconcile missing %q in:\n%s", want, joined)
		}
	}
	// Unchanged config is a no-op once applied.
	calls = nil
	if err := d.reconcileNAT64(c, c); err != nil {
		t.Fatal(err)
	}
	if err := d.reconcileNPTv6(c, c); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 0 {
		t.Fatalf("unchanged NAT64/NPTv6 should be no-op: %v", calls)
	}
	// Withdraw both configurations.
	c2 := c.Clone()
	c2.NAT64 = nil
	c2.NPTv6Bindings = map[string]*config.NPTv6Binding{}
	calls = nil
	if err := d.reconcileNAT64(c2, c); err != nil {
		t.Fatal(err)
	}
	if err := d.reconcileNPTv6(c2, c); err != nil {
		t.Fatal(err)
	}
	joined = strings.Join(calls, "\n")
	for _, want := range []string{
		"vppctl nat64 add static bib 2001:db8:64::10 80 192.0.2.10 8080 tcp del",
		"vppctl nat64 add pool address 203.0.113.10 - 203.0.113.12 del",
		"vppctl nat64 add prefix 64:ff9b::/96 del",
		"vppctl set interface nat64 in host-eth1 out host-eth2 del",
		"vppctl set npt66 binding interface host-eth3 internal fd00:1::/48 external 2001:db8:1::/48 del",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("withdraw missing %q in:\n%s", want, joined)
		}
	}
}

func TestCGNATPluginHooks(t *testing.T) {
	data, err := os.ReadFile("../../vpp-plugin/arca_fw.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, want := range []string{
		`strcmp (toks[0], "CGNAT") == 0 && nt == 9`,
		"apply_cgnat_rules",
		"total_blocks",
		"sh->nat_failures++",
		"nat_port_claim (out_ip, proto",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("vpp-plugin/arca_fw.c missing %q", want)
		}
	}
}
