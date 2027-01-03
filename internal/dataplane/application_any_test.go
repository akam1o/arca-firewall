package dataplane

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

// A policy with "match application any" must hand the data plane the rules
// that the same policy without an application hands it.
func TestApplicationAnyRendersTheRulesOfAPolicyWithoutApplication(t *testing.T) {
	build := func(match ...string) config.Config {
		t.Helper()
		c := config.NewDefault()
		lines := []string{
			"set security zones security-zone trust interfaces host-eth1",
			"set security zones security-zone untrust interfaces host-eth2",
			"set security zones security-zone mgmt interfaces eth0",
			"set security policies from-zone trust to-zone untrust policy out then permit",
			"set security policies from-zone mgmt to-zone local policy in then permit",
			"set security nat source rule-set snat from zone trust",
			"set security nat source rule-set snat to zone untrust",
			"set security nat source rule-set snat rule r1 match source-address 192.0.2.0/24",
			"set security nat source rule-set snat rule r1 then source-nat address 203.0.113.1",
		}
		lines = append(lines, match...)
		for _, line := range lines {
			if err := c.ApplyConfigLine(line); err != nil {
				t.Fatalf("%s: %v", line, err)
			}
		}
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		return c
	}
	omitted := build()
	withAny := build(
		"set security policies from-zone trust to-zone untrust policy out match application any",
		"set security policies from-zone mgmt to-zone local policy in match application any",
		"set security nat source rule-set snat rule r1 match application any",
	)
	if withAny.Policies[0].Application != "any" || withAny.Policies[1].Application != "any" || withAny.NATRules[0].Application != "any" {
		t.Fatalf("application any is not configured: %+v %+v", withAny.Policies, withAny.NATRules)
	}
	if got, want := RenderVPPConfig(withAny), RenderVPPConfig(omitted); got != want {
		t.Fatalf("VPP configuration differs:\n%s\nwant:\n%s", got, want)
	}
	if got, want := RenderLocalRuleset(withAny), RenderLocalRuleset(omitted); got != want {
		t.Fatalf("local ruleset differs:\n%s\nwant:\n%s", got, want)
	}
	if out := RenderVPPConfig(withAny); !strings.Contains(out, "RULE trust untrust trust|untrust|out permit any 0 any any\n") {
		t.Fatalf("the rule is not protocol any:\n%s", out)
	}
}
