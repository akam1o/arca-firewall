package dataplane

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func sampleConfig(t *testing.T) config.Config {
	t.Helper()
	c := config.NewDefault()
	for _, args := range [][]string{
		{"zone", "trust"}, {"zone", "untrust"}, {"zone", "mgmt"},
		{"interface", "host-eth1", "zone", "trust"},
		{"interface", "host-eth2", "zone", "untrust"},
		{"interface", "eth0", "zone", "mgmt"},
		{"policy", "trust", "untrust", "allow-https", "match", "protocol", "tcp", "destination-port", "443", "then", "permit"},
		{"policy", "mgmt", "local", "allow-ssh", "match", "protocol", "tcp", "destination-port", "22", "then", "permit"},
	} {
		if err := c.Set(args); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRenderVPPConfig(t *testing.T) {
	out := RenderVPPConfig(sampleConfig(t))
	for _, want := range []string{
		"FLOW 100000 3600 30 30 30",
		"IFACE host-eth1 trust",
		"IFACE host-eth2 untrust",
		"RULE trust untrust trust|untrust|allow-https permit tcp 443 any any",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("vpp config missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "IFACE eth0") || strings.Contains(out, "allow-ssh") {
		t.Errorf("management plane data must not be sent to VPP:\n%s", out)
	}
}

func TestParseVPPShowRulesAndSessions(t *testing.T) {
	output := "RULE trust|untrust|allow-https 7\nSTATS 4 5 0 2 100000\n"
	counters, st, ok := parseVPPShowRules(output)
	if !ok || counters[RuleCommentPrefix+"trust|untrust|allow-https"] != 7 || counters[DenyCommentPrefix+"trust|untrust|allow-https"] != 7 {
		t.Fatalf("unexpected counters: %#v", counters)
	}
	if st.DefaultDrops != 4 || st.SessionLimitDrops != 5 || st.ActiveSessions != 2 || st.SessionLimit != 100000 {
		t.Fatalf("unexpected stats: %+v", st)
	}
	sessions := parseVPPSessions("SESSION tcp 192.0.2.10:40000 198.51.100.10:443 192.0.2.10:40000 198.51.100.10:443 trust|untrust|allow-https 60\nEND\n")
	if len(sessions) != 1 || sessions[0].Rule != "trust/untrust/allow-https" || sessions[0].DstPort != "443" || sessions[0].Expires != 60 {
		t.Fatalf("unexpected sessions: %+v", sessions)
	}
}

func TestLocalManagementRulesetAndCounters(t *testing.T) {
	out := RenderLocalRuleset(sampleConfig(t))
	for _, want := range []string{
		"table inet arca_fw_local",
		`set zone_mgmt { type ifname; elements = { "eth0" } }`,
		"iifname @zone_mgmt meta l4proto tcp th dport 22 ct state new counter ct mark set",
		`comment "arca-rule:mgmt|local|allow-ssh"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("local ruleset missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "allow-https") {
		t.Errorf("transit policy must not be in local ruleset:\n%s", out)
	}
	raw := `{"nftables":[{"rule":{"comment":"arca-input-default-drop","expr":[{"counter":{"packets":2}}]}}]}`
	got, err := ParseCounters([]byte(raw))
	if err != nil || got["arca-input-default-drop"] != 2 {
		t.Fatalf("unexpected counters: %#v %v", got, err)
	}
}
