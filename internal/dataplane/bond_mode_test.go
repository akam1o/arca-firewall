package dataplane

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func bondConfig(t *testing.T, mode string) config.Config {
	t.Helper()
	c := config.NewDefault()
	lines := []string{
		"set security zones security-zone trust",
		"set interfaces ens19 ether-options 802.3ad ae0",
		"set interfaces ens20 ether-options 802.3ad ae0",
		"set interfaces ae0 unit 0 family inet address 198.51.100.10/24",
		"set interfaces ae0 unit 0 zone trust",
		"set interfaces ae0 unit 7 vlan-id 20",
		"set interfaces ae0 unit 7 family inet address 203.0.113.10/24",
		"set interfaces ae0 unit 7 zone trust",
	}
	if mode != "" {
		lines = append(lines, "set interfaces ae0 aggregated-ether-options lacp "+mode)
	}
	for _, line := range lines {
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

// bondRunner records vppctl bond commands and reports the given interfaces as
// already present in VPP until "delete bond" removes the aggregate.
func bondRunner(calls *[]string, live ...string) func(string, ...string) ([]byte, error) {
	return func(name string, args ...string) ([]byte, error) {
		call := name + " " + strings.Join(args, " ")
		if strings.HasPrefix(call, "vppctl show interface") {
			return []byte(strings.Join(live, " 1 up\n") + " 1 up\n"), nil
		}
		if strings.Contains(call, " bond ") {
			*calls = append(*calls, call)
		}
		if strings.HasPrefix(call, "vppctl create sub-interfaces") {
			*calls = append(*calls, call)
		}
		return nil, nil
	}
}

func TestBondModeSelectsVPPBondModeAndMemberOption(t *testing.T) {
	t.Setenv("ARCA_VPP_AF_PACKET", "")
	for _, tc := range []struct {
		mode string
		want []string
	}{
		{"", []string{"vppctl create bond mode lacp id 0", "vppctl bond add ae0 ens19", "vppctl bond add ae0 ens20"}},
		{"active", []string{"vppctl create bond mode lacp id 0", "vppctl bond add ae0 ens19", "vppctl bond add ae0 ens20"}},
		{"passive", []string{"vppctl create bond mode lacp id 0", "vppctl bond add ae0 ens19 passive", "vppctl bond add ae0 ens20 passive"}},
		{"on", []string{"vppctl create bond mode xor id 0", "vppctl bond add ae0 ens19", "vppctl bond add ae0 ens20"}},
	} {
		var calls []string
		d := &VPPDataPlane{VppctlPath: "vppctl", Runner: bondRunner(&calls)}
		if err := d.reconcileInterfaces(bondConfig(t, tc.mode)); err != nil {
			t.Fatalf("mode %q: %v", tc.mode, err)
		}
		var got []string
		for _, c := range calls {
			if !strings.HasPrefix(c, "vppctl create sub-interfaces") {
				got = append(got, c)
			}
		}
		if strings.Join(got, "\n") != strings.Join(tc.want, "\n") {
			t.Errorf("mode %q emitted\n%s\nwant\n%s", tc.mode, strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
		}
	}
}

func TestBondModeWithoutVPPEquivalentIsRejected(t *testing.T) {
	t.Setenv("ARCA_VPP_AF_PACKET", "")
	c := bondConfig(t, "active")
	b := c.Bonds["ae0"]
	b.Mode = "balance-tlb"
	c.Bonds["ae0"] = b
	var calls []string
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: bondRunner(&calls)}
	err := d.reconcileInterfaces(c)
	if err == nil || !strings.Contains(err.Error(), `bond ae0: lacp mode "balance-tlb" has no VPP bond mode`) {
		t.Fatalf("unmappable mode was not rejected: %v", err)
	}
	if len(calls) != 0 {
		t.Fatalf("bond commands emitted for an unmappable mode: %v", calls)
	}
}

func TestBondModeChangeBetweenActiveAndPassiveReaddsMembers(t *testing.T) {
	t.Setenv("ARCA_VPP_AF_PACKET", "")
	var calls []string
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: bondRunner(&calls, "ae0", "ae0.7", "ens19", "ens20")}
	if err := d.reconcileInterfacesWithPrevious(bondConfig(t, "passive"), bondConfig(t, "active")); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"vppctl bond del ens19",
		"vppctl bond del ens20",
		"vppctl bond add ae0 ens19 passive",
		"vppctl bond add ae0 ens20 passive",
	}
	if strings.Join(calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("emitted\n%s\nwant\n%s", strings.Join(calls, "\n"), strings.Join(want, "\n"))
	}
}

func TestBondModeChangeBetweenLACPAndStaticRecreatesBond(t *testing.T) {
	t.Setenv("ARCA_VPP_AF_PACKET", "")
	var calls []string
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: bondRunner(&calls, "ae0", "ae0.7", "ens19", "ens20")}
	if err := d.reconcileInterfacesWithPrevious(bondConfig(t, "on"), bondConfig(t, "active")); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"vppctl delete bond ae0",
		"vppctl create bond mode xor id 0",
		"vppctl bond add ae0 ens19",
		"vppctl bond add ae0 ens20",
		"vppctl create sub-interfaces ae0 7 dot1q 20 exact-match",
	}
	if strings.Join(calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("emitted\n%s\nwant\n%s", strings.Join(calls, "\n"), strings.Join(want, "\n"))
	}
}

func TestBondModeUnchangedLeavesExistingBondAlone(t *testing.T) {
	t.Setenv("ARCA_VPP_AF_PACKET", "")
	var calls []string
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: bondRunner(&calls, "ae0", "ae0.7", "ens19", "ens20")}
	if err := d.reconcileInterfacesWithPrevious(bondConfig(t, "passive"), bondConfig(t, "passive")); err != nil {
		t.Fatal(err)
	}
	for _, c := range calls {
		if strings.Contains(c, "delete bond") || strings.Contains(c, "bond del") || strings.Contains(c, "create bond") {
			t.Fatalf("unchanged mode touched the bond: %v", calls)
		}
	}
}

func TestBondRecreateFailureIsReported(t *testing.T) {
	t.Setenv("ARCA_VPP_AF_PACKET", "")
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: func(name string, args ...string) ([]byte, error) {
		call := name + " " + strings.Join(args, " ")
		switch {
		case strings.HasPrefix(call, "vppctl show interface"):
			return []byte("ae0 1 up\n"), nil
		case call == "vppctl delete bond ae0":
			return []byte("delete bond: unknown input `ae0'"), nil
		}
		return nil, nil
	}}
	err := d.reconcileInterfacesWithPrevious(bondConfig(t, "on"), bondConfig(t, "active"))
	if err == nil || !strings.Contains(err.Error(), "recreate bond ae0 for lacp mode on") {
		t.Fatalf("failed bond delete was not reported: %v", err)
	}
}
