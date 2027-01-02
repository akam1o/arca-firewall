package dataplane

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestRenderVPPConfigNATRuleSetsAndScreens(t *testing.T) {
	c := config.NewDefault()
	for _, line := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security nat source pool web-pool address 198.51.100.1",
		"set security nat destination pool in-pool address 192.0.2.20",
		"set security nat source rule-set rs1 from zone trust",
		"set security nat source rule-set rs1 to zone untrust",
		"set security nat source rule-set rs1 rule broad match source-address 192.0.2.0/24 protocol tcp destination-port 443",
		"set security nat source rule-set rs1 rule broad then source-nat pool web-pool",
		"set security nat source rule-set rs1 rule narrow match source-address 192.0.2.10/32 protocol tcp destination-port 443",
		"set security nat source rule-set rs1 rule narrow then source-nat address 198.51.100.9",
		"set security nat destination rule-set ds1 from zone untrust",
		"set security nat destination rule-set ds1 to zone trust",
		"set security nat destination rule-set ds1 rule first match destination-address 198.51.100.10 destination-port 443",
		"set security nat destination rule-set ds1 rule first then destination-nat pool in-pool",
		"set security nat destination rule-set ds1 rule second match destination-address 198.51.100.10 destination-port 443",
		"set security nat destination rule-set ds1 rule second then destination-nat address 192.0.2.30 port 8443",
		"set security nat static rule-set ss1 from zone untrust",
		"set security nat static rule-set ss1 to zone trust",
		"set security nat static rule-set ss1 rule first match destination-address 203.0.113.10",
		"set security nat static rule-set ss1 rule first then static-nat prefix 192.0.2.40",
		"set security nat static rule-set ss1 rule second match destination-address 203.0.113.10",
		"set security nat static rule-set ss1 rule second then static-nat prefix 192.0.2.41",
		"set security screen ids-option edge-screen tcp syn-flood attack-threshold 100",
		"set security screen ids-option edge-screen icmp ping-of-death",
		"set security zones security-zone trust screen edge-screen",
		"set security zones security-zone untrust screen edge-screen",
	} {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	out := RenderVPPConfig(c)
	for _, want := range []string{
		"SNAT_POOL broad trust untrust tcp 443 192.0.2.0/24 any 198.51.100.1 1024 65535",
		"SNAT narrow trust untrust tcp 443 192.0.2.10/32 any 198.51.100.9 1024 65535",
		"DNAT first untrust trust any 443 any 198.51.100.10/32 192.0.2.20 0",
		"DNAT second untrust trust any 443 any 198.51.100.10/32 192.0.2.30 8443",
		"STATIC first trust untrust 192.0.2.40 203.0.113.10",
		"STATIC second trust untrust 192.0.2.41 203.0.113.10",
		"SCREEN trust edge-screen 100 0 0 8 1",
		"SCREEN untrust edge-screen 100 0 0 8 1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("VPP config missing %q:\n%s", want, out)
		}
	}
	if strings.Index(out, "SNAT_POOL broad") > strings.Index(out, "SNAT narrow") {
		t.Errorf("source NAT rule-set order not preserved:\n%s", out)
	}
	if strings.Index(out, "DNAT first") > strings.Index(out, "DNAT second") {
		t.Errorf("destination NAT rule-set order not preserved:\n%s", out)
	}
	if strings.Index(out, "STATIC first") > strings.Index(out, "STATIC second") {
		t.Errorf("static NAT rule-set order not preserved:\n%s", out)
	}
}

func TestHostInboundIntersectsToZoneLocalPolicies(t *testing.T) {
	makeCfg := func(hostLines ...string) config.Config {
		c := config.NewDefault()
		lines := []string{
			"set security zones security-zone mgmt",
			"set interfaces eth0 zone mgmt",
			"set security policies from-zone mgmt to-zone local policy allow-ssh match protocol tcp destination-port 22",
			"set security policies from-zone mgmt to-zone local policy allow-ssh then permit",
			"set security policies from-zone mgmt to-zone local policy allow-ping match protocol icmp",
			"set security policies from-zone mgmt to-zone local policy allow-ping then permit",
			"set security policies from-zone mgmt to-zone local policy allow-https match protocol tcp destination-port 443",
			"set security policies from-zone mgmt to-zone local policy allow-https then permit",
		}
		lines = append(lines, hostLines...)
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
	// Only SSH and ping are permitted by host-inbound-traffic; HTTPS must be
	// omitted even though a to-zone local policy permits it.
	c := makeCfg(
		"set security zones security-zone mgmt host-inbound-traffic system-services ssh",
		"set security zones security-zone mgmt host-inbound-traffic system-services ping",
	)
	out := RenderLocalRuleset(c)
	for _, want := range []string{
		"iifname @zone_mgmt meta l4proto tcp th dport 22 ct state new counter ct mark set",
		"iifname @zone_mgmt meta l4proto icmp ct state new counter ct mark set",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("local ruleset missing allowed host-inbound rule %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "th dport 443 ct state new counter ct mark set") {
		t.Errorf("host-inbound-traffic did not restrict HTTPS local policy:\n%s", out)
	}
	// Protocol permission: protocols tcp allows SSH/HTTPS but not ICMP.
	c = makeCfg("set security zones security-zone mgmt host-inbound-traffic protocols tcp")
	out = RenderLocalRuleset(c)
	if !strings.Contains(out, "th dport 22 ct state new counter ct mark set") || !strings.Contains(out, "th dport 443 ct state new counter ct mark set") {
		t.Errorf("protocol tcp should allow TCP local services:\n%s", out)
	}
	if strings.Contains(out, "meta l4proto icmp ct state new counter ct mark set") {
		t.Errorf("protocol tcp should not allow ICMP local policy:\n%s", out)
	}
	// Protocol ospf does not allow SSH/HTTPS/ICMP local services.
	c = makeCfg("set security zones security-zone mgmt host-inbound-traffic protocols ospf")
	out = RenderLocalRuleset(c)
	for _, forbidden := range []string{"th dport 22 ct state new counter ct mark set", "th dport 443 ct state new counter ct mark set", "meta l4proto icmp ct state new counter ct mark set"} {
		if strings.Contains(out, forbidden) {
			t.Errorf("protocol ospf should not allow %q:\n%s", forbidden, out)
		}
	}
	// system-services all keeps all matching to-zone local policies.
	c = makeCfg("set security zones security-zone mgmt host-inbound-traffic system-services all")
	out = RenderLocalRuleset(c)
	if !strings.Contains(out, "th dport 22 ct state new counter ct mark set") || !strings.Contains(out, "th dport 443 ct state new counter ct mark set") || !strings.Contains(out, "meta l4proto icmp ct state new counter ct mark set") {
		t.Errorf("system-services all should allow all local policies:\n%s", out)
	}
}
