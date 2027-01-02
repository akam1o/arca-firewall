package dataplane

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/routing"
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
	c := sampleConfig(t)
	out := RenderVPPConfig(c)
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
	if strings.Contains(out, "IFACE eth0") {
		t.Errorf("management interface must not be sent to VPP:\n%s", out)
	}
	if strings.Contains(out, "mgmt|local|allow-ssh") {
		t.Errorf("to-zone local policy must not be sent to VPP:\n%s", out)
	}
}

func TestRenderVPPConfigAddressBookAppSetAndNAT(t *testing.T) {
	c := sampleConfig(t)
	for _, args := range [][]string{
		{"address-book", "corp-nets", "address", "192.0.2.0/24"},
		{"address-book", "corp-nets", "address", "192.0.2.10"},
		{"address-book", "server-net", "address", "198.51.100.10"},
		{"application", "https", "protocol", "tcp", "destination-port", "443"},
		{"application", "http", "protocol", "tcp", "destination-port", "80"},
		{"application-set", "web", "application", "https"},
		{"application-set", "web", "application", "http"},
		{"policy", "trust", "untrust", "allow-web", "match", "application-set", "web", "source-address-book", "corp-nets", "destination-address-book", "server-net", "then", "permit"},
		{"nat", "snat", "snat-udp", "from-zone", "trust", "to-zone", "untrust", "protocol", "udp", "destination-port", "5000", "translate", "source", "198.51.100.1", "port-range", "40000-40001"},
		{"nat", "dnat", "dnat-web", "from-zone", "untrust", "to-zone", "trust", "protocol", "tcp", "destination-port", "8080", "destination-address", "192.0.2.10", "translate", "destination", "192.0.2.20", "translate-port", "80"},
		{"nat", "static", "static-1", "internal-zone", "trust", "external-zone", "untrust", "internal-address", "192.0.2.30", "external-address", "198.51.100.30"},
	} {
		if err := c.Set(args); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	out := RenderVPPConfig(c)
	for _, want := range []string{
		"RULE trust untrust trust|untrust|allow-web permit tcp 443 192.0.2.0/24,192.0.2.10/32 198.51.100.10/32",
		"RULE trust untrust trust|untrust|allow-web permit tcp 80 192.0.2.0/24,192.0.2.10/32 198.51.100.10/32",
		"SNAT snat-udp trust untrust udp 5000 any any 198.51.100.1 40000 40001",
		"DNAT dnat-web untrust trust tcp 8080 any 192.0.2.10/32 192.0.2.20 80",
		"STATIC static-1 trust untrust 192.0.2.30 198.51.100.30",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("vpp config missing %q:\n%s", want, out)
		}
	}
}

func TestParseVPPShowRulesAndSessions(t *testing.T) {
	output := `RULE trust|untrust|allow-https 7
RULE trust|untrust|deny-http 2
NAT snat-udp 3
STATS 4 5 6 2 100000
`
	counters, st, ok := parseVPPShowRules(output)
	if !ok {
		t.Fatal("missing stats")
	}
	if counters[RuleCommentPrefix+"trust|untrust|allow-https"] != 7 || counters[DenyCommentPrefix+"trust|untrust|allow-https"] != 7 {
		t.Fatalf("unexpected rule counters: %#v", counters)
	}
	if counters[NATCommentPrefix+"snat-udp"] != 3 || counters[DefaultDropComment] != 4 {
		t.Fatalf("unexpected counters: %#v", counters)
	}
	if st.DefaultDrops != 4 || st.SessionLimitDrops != 5 || st.NATFailures != 6 || st.ActiveSessions != 2 || st.SessionLimit != 100000 {
		t.Fatalf("unexpected stats: %+v", st)
	}
	stats := ConntrackStats{Count: st.ActiveSessions, Max: st.SessionLimit, InsertFailed: st.NATFailures, Drop: st.SessionLimitDrops + st.NATFailures}
	if stats.TableFullDrops() != 5 || stats.TranslationFailures() != 6 {
		t.Fatalf("unexpected derived stats: full=%d nat=%d", stats.TableFullDrops(), stats.TranslationFailures())
	}

	sessions := parseVPPSessions(`SESSION udp 192.0.2.10 40001 198.51.100.10 5000 198.51.100.1 40000 198.51.100.10 5000 trust|untrust|allow-udp 60
SESSION tcp 198.51.100.10 50000 192.0.2.10 8080 198.51.100.10 50000 192.0.2.20 80 untrust|trust|allow-web-in 3599
SESSION icmp 192.0.2.10 - 198.51.100.10 - 192.0.2.10 - 198.51.100.10 - trust|untrust|allow-icmp 29
SESSION icmpv6 2001:db8:1::10 - 2001:db8:2::10 - 2001:db8:1::10 - 2001:db8:2::10 - trust|untrust|allow-icmpv6 29
END
`)
	if len(sessions) != 4 {
		t.Fatalf("want 4 sessions, got %d", len(sessions))
	}
	s := sessions[0]
	if s.Protocol != "udp" || s.Src != "192.0.2.10" || s.SrcPort != "40001" || s.Dst != "198.51.100.10" ||
		s.TransSrc != "198.51.100.1" || s.TransSrcPort != "40000" || s.Rule != "trust/untrust/allow-udp" || s.Expires != 60 {
		t.Fatalf("unexpected session: %+v", s)
	}
	if sessions[2].SrcPort != "" || sessions[2].TransDstPort != "" {
		t.Fatalf("ICMP session should not have ports: %+v", sessions[2])
	}
	if sessions[3].Protocol != "icmpv6" || sessions[3].Src != "2001:db8:1::10" || sessions[3].Dst != "2001:db8:2::10" {
		t.Fatalf("unexpected IPv6 session: %+v", sessions[3])
	}
}

func TestLocalManagementRulesetAndCounters(t *testing.T) {
	c := sampleConfig(t)
	out := RenderLocalRuleset(c)
	for _, want := range []string{
		"table inet arca_fw_local",
		`set zone_mgmt { type ifname; elements = { "eth0" } }`,
		"iifname @zone_mgmt meta l4proto tcp th dport 22 ct state new counter ct mark set",
		`comment "arca-rule:mgmt|local|allow-ssh"`,
		"policy drop;",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("local ruleset missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "allow-https") {
		t.Errorf("transit policy must not be in local management ruleset:\n%s", out)
	}
	raw := `{"nftables":[{"rule":{"comment":"arca-rule:mgmt|local|allow-ssh","expr":[{"counter":{"packets":7}}]}},{"rule":{"comment":"arca-input-default-drop","expr":[{"counter":{"packets":2}}]}}]}`
	got, err := ParseCounters([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if got["arca-rule:mgmt|local|allow-ssh"] != 7 || got["arca-input-default-drop"] != 2 {
		t.Fatalf("unexpected counters: %#v", got)
	}
	entries := canonicalCIDRs([]string{"192.0.2.0/24", "192.0.2.10"})
	if len(entries) != 1 || entries[0] != "192.0.2.0/24" {
		t.Fatalf("unexpected canonical CIDRs: %v", entries)
	}
}

func TestRenderVPPConfigIPv6(t *testing.T) {
	c := sampleConfig(t)
	for _, args := range [][]string{
		{"address-book", "v6-nets", "address", "2001:db8:1::/48"},
		{"application", "icmpv6-echo", "protocol", "icmpv6"},
		{"application-set", "v6-diag", "application", "icmpv6-echo"},
		{"policy", "trust", "untrust", "allow-v6-icmp", "match", "application-set", "v6-diag", "source-address-book", "v6-nets", "then", "permit"},
		{"policy", "mgmt", "local", "allow-ssh-v6", "match", "protocol", "tcp", "destination-port", "22", "then", "permit"},
	} {
		if err := c.Set(args); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	out := RenderVPPConfig(c)
	if !strings.Contains(out, "RULE trust untrust trust|untrust|allow-v6-icmp permit icmpv6 0 2001:db8:1::/48 any") {
		t.Fatalf("IPv6 rule missing in VPP config:\n%s", out)
	}
	local := RenderLocalRuleset(c)
	if !strings.Contains(local, `set addrbook_`) || !strings.Contains(local, "_v6") {
		t.Errorf("IPv6 address-book set missing in local ruleset:\n%s", local)
	}
	if !strings.Contains(local, "meta nfproto ipv6 iifname @zone_mgmt meta l4proto tcp th dport 22") {
		t.Errorf("IPv6 local rule missing:\n%s", local)
	}
}

func TestParseVPPEvents(t *testing.T) {
	events := parseVPPEvents(`EVENT 1 START tcp 192.0.2.10 40000 198.51.100.10 443 192.0.2.10 40000 198.51.100.10 443 trust|untrust|allow-https - 123
EVENT 2 CLOSE icmpv6 2001:db8:1::10 - 2001:db8:2::10 - 2001:db8:1::10 - 2001:db8:2::10 - trust|untrust|allow-icmpv6 timeout 124
END
`)
	if len(events) != 2 {
		t.Fatalf("want 2 events, got %d", len(events))
	}
	if events[0].Kind != "START" || events[0].Rule != "trust/untrust/allow-https" || events[0].DstPort != "443" || events[0].Reason != "" {
		t.Fatalf("unexpected event: %+v", events[0])
	}
	if events[1].Kind != "CLOSE" || events[1].Protocol != "icmpv6" || events[1].Src != "2001:db8:1::10" || events[1].SrcPort != "" || events[1].Reason != "timeout" {
		t.Fatalf("unexpected IPv6 event: %+v", events[1])
	}
}

func TestParseLocalConntrack(t *testing.T) {
	c := sampleConfig(t)
	permit := localPermitMarks(c)
	var mark uint32
	for m := range permit {
		mark = m
	}
	line := "tcp 6 42 ESTABLISHED src=192.0.2.5 dst=192.0.2.1 sport=40000 dport=22 src=192.0.2.1 dst=192.0.2.5 sport=22 dport=40000 [ASSURED] mark=" + itoa(mark) + " use=1\n"
	got := parseLocalConntrack(line, permit)
	if len(got) != 1 {
		t.Fatalf("want 1 session, got %d", len(got))
	}
	if got[0].Rule != "mgmt/local/allow-ssh" || got[0].DstPort != "22" || got[0].Expires != 42 {
		t.Fatalf("unexpected session: %+v", got[0])
	}
}

func itoa(v uint32) string {
	if v == 0 {
		return "0"
	}
	var b [10]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

func TestRenderVPPConfigIPsecTunnelInterface(t *testing.T) {
	c := sampleConfig(t)
	if err := c.Set([]string{"ipsec", "profile", "site_b", "zone", "untrust", "interface", "host-eth2",
		"local-address", "192.0.2.1", "remote-address", "198.51.100.2",
		"local-subnet", "192.0.2.0/24", "remote-subnet", "10.20.0.0/24",
		"pre-shared-key", "test-psk-12345", "initiator"}); err != nil {
		t.Fatal(err)
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	out := RenderVPPConfig(c)
	for _, want := range []string{"IFACE ipsec-site_b untrust", "IPSEC_LOCAL 192.0.2.1 198.51.100.2"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
}

func TestIPsecReconcileCommands(t *testing.T) {
	c := sampleConfig(t)
	if err := c.Set([]string{"ipsec", "profile", "site_b", "zone", "untrust", "interface", "host-eth2",
		"local-address", "192.0.2.1", "remote-address", "198.51.100.2",
		"local-subnet", "192.0.2.0/24", "remote-subnet", "10.20.0.0/24",
		"pre-shared-key", "test-psk-12345", "initiator"}); err != nil {
		t.Fatal(err)
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	var calls []string
	d := &VPPDataPlane{
		VppctlPath: "vppctl",
		Runner: func(name string, args ...string) ([]byte, error) {
			call := name + " " + strings.Join(args, " ")
			calls = append(calls, call)
			switch {
			case strings.HasPrefix(call, "vppctl show ikev2 profile"):
				return []byte(""), nil
			case strings.HasPrefix(call, "vppctl show interface"):
				return []byte("host-eth1 1 up\nhost-eth2 2 up\n"), nil
			case strings.HasPrefix(call, "vppctl show ipip tunnel"):
				return []byte(""), nil
			case strings.HasPrefix(call, "vppctl create ipip tunnel"):
				return []byte(""), nil
			}
			return []byte(""), nil
		},
	}
	// Simulate tunnel appearing after create for rename lookup.
	created := false
	d.Runner = func(name string, args ...string) ([]byte, error) {
		call := name + " " + strings.Join(args, " ")
		calls = append(calls, call)
		switch {
		case strings.HasPrefix(call, "vppctl show ikev2 profile"):
			return []byte(""), nil
		case strings.HasPrefix(call, "vppctl show interface"):
			if created {
				return []byte("host-eth1 1 up\nhost-eth2 2 up\nipip0 3 down\n"), nil
			}
			return []byte("host-eth1 1 up\nhost-eth2 2 up\n"), nil
		case strings.HasPrefix(call, "vppctl show ipip tunnel"):
			if created {
				return []byte("[0] instance 0 src 192.0.2.1 dst 198.51.100.2 table-ID 0 sw-if-idx 3 flags [none] dscp CS0\n"), nil
			}
			return []byte(""), nil
		case strings.HasPrefix(call, "vppctl create ipip tunnel"):
			created = true
			return []byte(""), nil
		}
		return []byte(""), nil
	}
	if err := d.reconcileIPsec(c, config.NewDefault()); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	for _, want := range []string{
		"vppctl create ipip tunnel src 192.0.2.1 dst 198.51.100.2",
		"vppctl set interface name ipip0 ipsec-site_b",
		"vppctl ikev2 profile add site_b",
		"vppctl ikev2 profile set site_b auth shared-key-mic string test-psk-12345",
		"vppctl ikev2 profile set site_b traffic-selector local ip-range 192.0.2.0 - 192.0.2.255 port-range 0 - 65535 protocol 0",
		"vppctl ikev2 profile set site_b traffic-selector remote ip-range 10.20.0.0 - 10.20.0.255 port-range 0 - 65535 protocol 0",
		"vppctl ikev2 profile set site_b responder host-eth2 198.51.100.2",
		"vppctl ikev2 profile set site_b tunnel ipsec-site_b",
		"vppctl ikev2 profile set site_b ike-crypto-alg aes-cbc 256 ike-integ-alg hmac-sha2-256-128 ike-dh modp-2048",
		"vppctl ikev2 initiate sa-init site_b",
		"vppctl set interface ip address ipsec-site_b 169.254.",
		"vppctl ip route add 10.20.0.0/24 via ipsec-site_b",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing call %q in:\n%s", want, joined)
		}
	}
}

func TestLocalRulesetManagementRestrictions(t *testing.T) {
	c := sampleConfig(t)
	c.Management = &config.ManagementConfig{AllowedSources: []string{"192.0.2.0/24", "2001:db8::/32"}}
	c.Normalize()
	out := RenderLocalRuleset(c)
	for _, want := range []string{
		"set mgmt_allowed_v4 { type ipv4_addr; flags interval; elements = { 192.0.2.0/24 } }",
		"set mgmt_allowed_v6 { type ipv6_addr; flags interval; elements = { 2001:db8::/32 } }",
		`meta nfproto ipv4 ct state new ip saddr != @mgmt_allowed_v4 counter drop comment "arca-mgmt-source-drop"`,
		`meta nfproto ipv6 ct state new ip6 saddr != @mgmt_allowed_v6 counter drop comment "arca-mgmt-source-drop"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("local ruleset missing %q:\n%s", want, out)
		}
	}
}

func TestRenderDynamicAddressRefsAndSchedules(t *testing.T) {
	c := sampleConfig(t)
	for _, args := range [][]string{
		{"security", "address-book", "global", "address", "office-a", "192.0.2.0/24"},
		{"security", "address-book", "global", "address", "web", "dns-name", "app.example.com"},
		{"security", "address-book", "global", "address-set", "office", "address", "office-a"},
		{"security", "schedules", "work", "daily", "start-time", "09:00", "end-time", "17:00", "days", "mon", "tue", "wed", "thu", "fri"},
		{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-office", "match", "protocol", "tcp", "destination-port", "443", "source-address", "[", "office", "]"},
		{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-office", "scheduler-name", "work"},
		{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-office", "then", "permit"},
		{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-web", "match", "application", "arca-https", "source-address", "web"},
		{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-web", "then", "permit"},
		{"security", "policies", "from-zone", "mgmt", "to-zone", "local", "policy", "allow-admin", "match", "protocol", "tcp", "destination-port", "22", "source-address", "office-a"},
		{"security", "policies", "from-zone", "mgmt", "to-zone", "local", "policy", "allow-admin", "scheduler-name", "work"},
		{"security", "policies", "from-zone", "mgmt", "to-zone", "local", "policy", "allow-admin", "then", "permit"},
	} {
		if err := c.Set(args); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	c.DNSResolved = map[string][]string{"app.example.com": {"203.0.113.10"}}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	loc := time.FixedZone("test", 9*3600)
	monday10 := time.Date(2026, 12, 28, 10, 0, 0, 0, loc)
	monday18 := time.Date(2026, 12, 28, 18, 0, 0, 0, loc)
	active := RenderVPPConfigAt(c, monday10)
	for _, want := range []string{
		"RULE trust untrust trust|untrust|allow-office permit tcp 443 192.0.2.0/24 any",
		"RULE trust untrust trust|untrust|allow-web permit tcp 443 203.0.113.10/32 any",
	} {
		if !strings.Contains(active, want) {
			t.Errorf("active VPP config missing %q:\n%s", want, active)
		}
	}
	inactive := RenderVPPConfigAt(c, monday18)
	if strings.Contains(inactive, "allow-office") {
		t.Errorf("scheduled-off policy should be omitted:\n%s", inactive)
	}
	if !strings.Contains(inactive, "allow-web") {
		t.Errorf("unscheduled policy should remain:\n%s", inactive)
	}
	localActive := RenderLocalRulesetAt(c, monday10)
	if !strings.Contains(localActive, "set addrref_") || !strings.Contains(localActive, "allow-admin") {
		t.Errorf("local ruleset missing resolved address ref rule:\n%s", localActive)
	}
	localInactive := RenderLocalRulesetAt(c, monday18)
	if strings.Contains(localInactive, "allow-admin") {
		t.Errorf("local ruleset should omit scheduled-off policy:\n%s", localInactive)
	}
}

func TestRenderVPPConfigVLANBondVRF(t *testing.T) {
	c := sampleConfig(t)
	for _, args := range [][]string{
		{"security", "zones", "security-zone", "trust", "interfaces", "host-eth1.100"},
		{"security", "zones", "security-zone", "untrust", "interfaces", "host-eth2.100"},
		{"vrf", "blue", "table", "10"},
		{"vrf", "red", "table", "20"},
		{"interfaces", "host-eth1.100", "vrf", "blue"},
		{"interfaces", "host-eth2.100", "vrf", "red"},
		{"interfaces", "host-eth1", "vlan", "100", "unit", "host-eth1.100"},
		{"interfaces", "host-eth2", "vlan", "100", "unit", "host-eth2.100"},
		{"interfaces", "bond0", "lacp", "mode", "active", "members", "ens19", "ens20", "zone", "trust"},
		{"interfaces", "bond0", "vrf", "blue"},
	} {
		if err := c.Set(args); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	out := RenderVPPConfig(c)
	for _, want := range []string{
		"IFACE host-eth1.100 trust 10",
		"IFACE host-eth2.100 untrust 20",
		"IFACE bond0 trust 10",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("vpp config missing %q:\n%s", want, out)
		}
	}
	// Interfaces without VRF retain the 3-field format.
	if !strings.Contains(out, "IFACE host-eth1 trust\n") {
		t.Errorf("non-VRF IFACE format changed:\n%s", out)
	}
}

func TestRenderZoneProtectionAndParseZoneCounters(t *testing.T) {
	c := sampleConfig(t)
	for _, args := range [][]string{
		{"security", "zones", "security-zone", "trust", "protection", "max-sessions", "100"},
		{"security", "zones", "security-zone", "trust", "protection", "session-rate", "20"},
		{"security", "zones", "security-zone", "trust", "protection", "session-burst", "40"},
		{"security", "zones", "security-zone", "trust", "protection", "packet-rate", "1000"},
		{"security", "zones", "security-zone", "trust", "protection", "packet-burst", "2000"},
		{"security", "zones", "security-zone", "trust", "protection", "anti-spoof"},
		{"security", "zones", "security-zone", "trust", "protection", "allowed-source", "192.0.2.0/24"},
	} {
		if err := c.Set(args); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	out := RenderVPPConfig(c)
	want := "ZONE_PROTECT trust 100 20 40 1000 2000 1 192.0.2.0/24"
	if !strings.Contains(out, want) {
		t.Fatalf("VPP config missing %q:\n%s", want, out)
	}
	show := "RULE trust|untrust|allow-https 7\nZONE trust 2 3 4 5 6\nSTATS 0 0 0 1 100000\n"
	counters, _, ok := parseVPPShowRules(show)
	if !ok {
		t.Fatal("missing stats")
	}
	if counters[ZoneCounterKey("trust", "session-limit-drops")] != 2 ||
		counters[ZoneCounterKey("trust", "rate-drops")] != 3 ||
		counters[ZoneCounterKey("trust", "packet-drops")] != 4 ||
		counters[ZoneCounterKey("trust", "spoof-drops")] != 5 {
		t.Fatalf("unexpected zone counters: %#v", counters)
	}
}

func TestParseVPPSessionsWithCounters(t *testing.T) {
	out := `SESSION tcp 192.0.2.10 40000 198.51.100.10 443 198.51.100.1 40001 198.51.100.10 443 trust|untrust|allow-https 60 5 1234
END
`
	sessions := parseVPPSessions(out)
	if len(sessions) != 1 || sessions[0].Packets != 5 || sessions[0].Bytes != 1234 {
		t.Fatalf("unexpected parsed sessions: %+v", sessions)
	}
}

func TestSyncSessionsWritesDeltaFileForVPPCLI(t *testing.T) {
	var calls [][]string
	var content, reply string
	d := &VPPDataPlane{
		VppctlPath: "vppctl",
		Runner: func(name string, args ...string) ([]byte, error) {
			calls = append(calls, append([]string{name}, args...))
			data, err := os.ReadFile(args[len(args)-1])
			if err != nil {
				t.Fatalf("delta file unreadable while vppctl runs: %v", err)
			}
			content = string(data)
			return []byte(reply), nil
		},
	}
	delta := "SYNC tcp 10.0.0.1 1234 10.0.0.2 443 10.0.0.1 1234 10.0.0.2 443 rule 60 1 0 0\nDEL tcp 10.0.0.3 2000 10.0.0.4 80 0\nEND\n"
	reply = "OK\n"
	if err := d.SyncSessions(delta); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || len(calls[0]) != 5 || !reflect.DeepEqual(calls[0][:4], []string{"vppctl", "arca-fw", "sync", "sessions"}) {
		t.Fatalf("unexpected command: %q", calls)
	}
	if content != delta {
		t.Fatalf("delta file content %q, want %q", content, delta)
	}
	if _, err := os.Stat(calls[0][4]); !os.IsNotExist(err) {
		t.Fatalf("delta file %s left behind: %v", calls[0][4], err)
	}
	// A reply other than OK is a failed import, not a success.
	reply = "sync sessions: line 1 rejected\n"
	if err := d.SyncSessions(delta); err == nil || !strings.Contains(err.Error(), "line 1 rejected") {
		t.Fatalf("rejected import returned %v", err)
	}
	// Malformed or empty deltas never reach VPP.
	calls = nil
	if err := d.SyncSessions("SYNC tcp 10.0.0.1 1234\n"); err == nil {
		t.Fatal("malformed delta accepted")
	}
	if err := d.SyncSessions("END\n"); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 0 {
		t.Fatalf("vppctl called for malformed or empty delta: %q", calls)
	}
}

func TestRenderNATPoolsTwiceHairpin(t *testing.T) {
	c := sampleConfig(t)
	for _, args := range [][]string{
		{"security", "nat", "pool", "web-pool", "address", "198.51.100.1"},
		{"security", "nat", "pool", "web-pool", "address", "198.51.100.2"},
		{"security", "nat", "pool", "web-pool", "port-range", "40000-40100"},
		{"security", "nat", "snat", "snat-pool", "from-zone", "trust", "to-zone", "untrust", "protocol", "tcp", "destination-port", "443", "translate", "source-pool", "web-pool"},
		{"security", "nat", "twice", "twice-1", "from-zone", "trust", "to-zone", "untrust", "protocol", "tcp", "destination-port", "8080", "destination-address", "203.0.113.10", "translate", "source", "192.0.2.1", "translate", "destination", "10.0.0.20", "translate-port", "80"},
		{"security", "nat", "hairpin", "hairpin-1", "from-zone", "trust", "to-zone", "trust", "protocol", "tcp", "destination-port", "443", "destination-address", "198.51.100.10", "translate", "source", "192.0.2.1", "translate", "destination", "10.0.0.30"},
	} {
		if err := c.Set(args); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	out := RenderVPPConfig(c)
	for _, want := range []string{
		"SNAT_POOL snat-pool trust untrust tcp 443 any any 198.51.100.1,198.51.100.2 40000 40100",
		"TWICE twice-1 trust untrust tcp 8080 any 203.0.113.10/32 192.0.2.1 10.0.0.20 80 1024 65535",
		"TWICE hairpin-1 trust trust tcp 443 any 198.51.100.10/32 192.0.2.1 10.0.0.30 0 1024 65535",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("VPP config missing %q:\n%s", want, out)
		}
	}
}

func TestTraceFlowPoolTwiceHairpin(t *testing.T) {
	c := sampleConfig(t)
	for _, args := range [][]string{
		{"security", "nat", "pool", "web-pool", "address", "198.51.100.1"},
		{"security", "nat", "pool", "web-pool", "address", "198.51.100.2"},
		{"security", "nat", "snat", "snat-pool", "from-zone", "trust", "to-zone", "untrust", "protocol", "tcp", "destination-port", "443", "translate", "source-pool", "web-pool"},
		{"security", "nat", "twice", "twice-1", "from-zone", "trust", "to-zone", "untrust", "protocol", "tcp", "destination-port", "8080", "destination-address", "203.0.113.10", "translate", "source", "192.0.2.1", "translate", "destination", "10.0.0.20", "translate-port", "80"},
		{"security", "nat", "hairpin", "hairpin-1", "from-zone", "trust", "to-zone", "trust", "protocol", "tcp", "destination-port", "443", "destination-address", "198.51.100.10", "translate", "source", "192.0.2.1", "translate", "destination", "10.0.0.30"},
		{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-twice", "match", "protocol", "tcp", "destination-port", "80", "destination-address", "10.0.0.20"},
		{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-twice", "then", "permit"},
		{"security", "policies", "from-zone", "trust", "to-zone", "trust", "policy", "allow-hairpin", "match", "protocol", "tcp", "destination-port", "443", "destination-address", "10.0.0.30"},
		{"security", "policies", "from-zone", "trust", "to-zone", "trust", "policy", "allow-hairpin", "then", "permit"},
	} {
		if err := c.Set(args); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	res, err := c.TraceFlow(config.TraceQuery{FromZone: "trust", ToZone: "untrust", Protocol: "tcp", Source: "192.0.2.10", Destination: "203.0.113.10", DestinationPort: 8080})
	if err != nil {
		t.Fatal(err)
	}
	if res.Action != "permit" || res.Rule != "trust/untrust/allow-twice" || res.NATRule != "twice-1" || res.NATKind != "twice" ||
		res.TranslatedSource != "192.0.2.1" || res.TranslatedDestination != "10.0.0.20" || res.TranslatedDestinationPort != 80 {
		t.Fatalf("unexpected twice trace: %+v", res)
	}
	res, err = c.TraceFlow(config.TraceQuery{FromZone: "trust", ToZone: "trust", Protocol: "tcp", Source: "192.0.2.10", Destination: "198.51.100.10", DestinationPort: 443})
	if err != nil {
		t.Fatal(err)
	}
	if res.Action != "permit" || res.Rule != "trust/trust/allow-hairpin" || res.NATRule != "hairpin-1" ||
		res.TranslatedSource != "192.0.2.1" || res.TranslatedDestination != "10.0.0.30" {
		t.Fatalf("unexpected hairpin trace: %+v", res)
	}
	res, err = c.TraceFlow(config.TraceQuery{FromZone: "trust", ToZone: "untrust", Protocol: "tcp", Source: "192.0.2.10", Destination: "198.51.100.10", DestinationPort: 443})
	if err != nil {
		t.Fatal(err)
	}
	if res.NATRule != "snat-pool" || res.TranslatedSource != "198.51.100.1" {
		t.Fatalf("unexpected pool trace: %+v", res)
	}
}

func TestIPsecIPv6CertNATMultipleSelectorsReconcile(t *testing.T) {
	c := sampleConfig(t)
	if err := c.Set([]string{"ipsec", "local-key", "/etc/arca/local.key"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Set([]string{"ipsec", "profile", "site6", "zone", "untrust", "interface", "host-eth2",
		"local-address", "2001:db8:1::1", "remote-address", "2001:db8:2::1",
		"local-subnet", "2001:db8:10::/64", "remote-subnet", "2001:db8:20::/64",
		"local-subnet", "2001:db8:11::/64", "remote-subnet", "2001:db8:21::/64",
		"auth-method", "rsa-sig", "certificate", "/etc/arca/peer.pem",
		"disable-natt", "udp-encap", "initiator"}); err != nil {
		t.Fatal(err)
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	out := RenderVPPConfig(c)
	if !strings.Contains(out, "IPSEC_LOCAL 2001:db8:1::1 2001:db8:2::1") {
		t.Fatalf("missing IPv6 IPSEC_LOCAL:\n%s", out)
	}
	var calls []string
	created := false
	d := &VPPDataPlane{
		VppctlPath: "vppctl",
		Runner: func(name string, args ...string) ([]byte, error) {
			call := name + " " + strings.Join(args, " ")
			calls = append(calls, call)
			switch {
			case strings.HasPrefix(call, "vppctl show ikev2 profile"):
				return []byte(""), nil
			case strings.HasPrefix(call, "vppctl show interface"):
				if created {
					return []byte("host-eth1 1 up\nhost-eth2 2 up\nipip0 3 down\n"), nil
				}
				return []byte("host-eth1 1 up\nhost-eth2 2 up\n"), nil
			case strings.HasPrefix(call, "vppctl show ipip tunnel"):
				if created {
					return []byte("[0] instance 0 src 2001:db8:1::1 dst 2001:db8:2::1 table-ID 0 sw-if-idx 3 flags [none] dscp CS0\n"), nil
				}
				return []byte(""), nil
			case strings.HasPrefix(call, "vppctl create ipip tunnel"):
				created = true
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
		"vppctl set ikev2 local key /etc/arca/local.key",
		"vppctl create ipip tunnel src 2001:db8:1::1 dst 2001:db8:2::1",
		"vppctl set interface name ipip0 ipsec-site6",
		"vppctl set interface ip address ipsec-site6 fd00:",
		"vppctl ikev2 profile add site6",
		"vppctl ikev2 profile set site6 auth rsa-sig cert-file /etc/arca/peer.pem",
		"vppctl ikev2 profile set site6 id local ip6-addr 2001:db8:1::1",
		"vppctl ikev2 profile set site6 id remote ip6-addr 2001:db8:2::1",
		"vppctl ikev2 profile set site6 traffic-selector local ip-range 2001:db8:",
		"vppctl ikev2 profile set site6 traffic-selector remote ip-range 2001:db8:",
		"vppctl ikev2 profile set site6 responder host-eth2 2001:db8:2::1",
		"vppctl ikev2 profile set site6 tunnel ipsec-site6",
		"vppctl ikev2 profile set site6 disable natt",
		"vppctl ikev2 profile set site6 udp-encap",
		"vppctl ikev2 initiate sa-init site6",
		"vppctl ip route add 2001:db8:20::/64 via ipsec-site6",
		"vppctl ip route add 2001:db8:21::/64 via ipsec-site6",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing call %q in:\n%s", want, joined)
		}
	}
}

func TestCoveringCIDR(t *testing.T) {
	tests := []struct {
		in   []string
		want string
	}{
		{[]string{"10.1.0.0/24"}, "10.1.0.0/24"},
		{[]string{"10.1.0.0/24", "10.1.1.0/24"}, "10.1.0.0/23"},
		{[]string{"10.0.0.0/8", "10.1.0.0/24"}, "10.0.0.0/8"},
		{[]string{"2001:db8:10::/64", "2001:db8:11::/64"}, "2001:db8:10::/47"},
	}
	for _, tt := range tests {
		got, err := coveringCIDR(tt.in)
		if err != nil {
			t.Fatalf("%v: %v", tt.in, err)
		}
		if got != tt.want {
			t.Fatalf("%v: got %s want %s", tt.in, got, tt.want)
		}
	}
}

func TestSetBlockedSourcesCIDRFlowBlocksAndInspectionPolicy(t *testing.T) {
	var calls []string
	d := &VPPDataPlane{
		VppctlPath: "vppctl",
		Runner: func(name string, args ...string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			return []byte("OK\n"), nil
		},
	}
	if err := d.SetBlockedSources([]string{"192.0.2.10", "2001:db8::10", "198.51.100.0/24", "2001:db8:10::/64"}); err != nil {
		t.Fatal(err)
	}
	if err := d.SetFlowBlocks([]FlowBlock{
		{Proto: "tcp", Src: "192.0.2.50", SrcPort: 12345, Dst: "198.51.100.10", DstPort: 443},
		{Proto: "icmp", Src: "192.0.2.51", Dst: "198.51.100.11"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.SetInspectionPolicy(true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetInspectionPolicy(false); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"vppctl arca-fw clear blocks",
		"vppctl arca-fw block 192.0.2.10",
		"vppctl arca-fw block 2001:db8::10",
		"vppctl arca-fw block 198.51.100.0/24",
		"vppctl arca-fw block 2001:db8:10::/64",
		"vppctl arca-fw clear flow-blocks",
		"vppctl arca-fw block-flow tcp 192.0.2.50 12345 198.51.100.10 443",
		"vppctl arca-fw block-flow icmp 192.0.2.51 0 198.51.100.11 0",
		"vppctl arca-fw inspection drop",
		"vppctl arca-fw inspection pass",
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls:\n%s\nwant:\n%s", strings.Join(calls, "\n"), strings.Join(want, "\n"))
	}
}

func TestRoutingApplyFRRConfigAndSyncRoutes(t *testing.T) {
	dir := t.TempDir()
	frrPath := filepath.Join(dir, "frr.conf")
	reloadPath := filepath.Join(dir, "frr-reload.py")
	var calls []string
	d := &VPPDataPlane{
		VppctlPath: "vppctl",
		VtyshPath:  "vtysh",
		Runner: func(name string, args ...string) ([]byte, error) {
			call := name + " " + strings.Join(args, " ")
			calls = append(calls, call)
			if strings.Contains(call, "show ip route json") {
				return []byte(`{"10.10.1.0/24":[{"protocol":"bgp","selected":true,"metric":20,"nexthops":[{"ip":"203.0.113.2","interface":"eth2","active":true}]}]}`), nil
			}
			if strings.Contains(call, "show ipv6 route json") {
				return []byte(`{}`), nil
			}
			return []byte("OK\n"), nil
		},
	}
	c := sampleConfig(t)
	c.Hostname = "fw-routing"
	c.Zones = append(c.Zones, "backup")
	c.Interfaces["eth3"] = "backup"
	c.Routing = &config.RoutingConfig{
		FRR: config.FRRConfig{Enabled: true, ConfigFile: frrPath, ReloadCommand: reloadPath},
		BGP: &config.BGPConfig{LocalAS: 65001, RouterID: "192.0.2.1", Neighbors: []config.BGPNeighbor{{Address: "203.0.113.2", RemoteAS: 65002}}},
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := d.applyRouting(c, config.NewDefault()); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(frrPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "router bgp 65001") || !strings.Contains(string(data), "neighbor 203.0.113.2 remote-as 65002") {
		t.Fatalf("unexpected FRR config:\n%s", data)
	}
	joined := strings.Join(calls, "\n")
	if !strings.Contains(joined, reloadPath+" --reload "+frrPath) {
		t.Fatalf("FRR reload not invoked:\n%s", joined)
	}
	// Unchanged config skips the reload.
	calls = nil
	if err := d.applyRouting(c, c); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 0 {
		t.Fatalf("unchanged routing config should not reload: %v", calls)
	}
	// ReadRoutes parses vtysh JSON.
	routes, err := d.ReadRoutes()
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 1 || routes[0].Prefix != "10.10.1.0/24" || routes[0].Interface != "eth2" || routes[0].Protocol != "bgp" {
		t.Fatalf("unexpected routes: %+v", routes)
	}
	// SyncRoutes adds, moves and removes managed routes.
	calls = nil
	if err := d.SyncRoutes([]routing.RouteEntry{{Prefix: "10.10.1.0/24", Interface: "eth2"}}); err != nil {
		t.Fatal(err)
	}
	if err := d.SyncRoutes([]routing.RouteEntry{{Prefix: "10.10.1.0/24", Interface: "eth3"}}); err != nil {
		t.Fatal(err)
	}
	if err := d.SyncRoutes(nil); err != nil {
		t.Fatal(err)
	}
	joined = strings.Join(calls, "\n")
	for _, want := range []string{
		"vppctl ip route add 10.10.1.0/24 via eth2",
		"vppctl ip route del 10.10.1.0/24 via eth2",
		"vppctl ip route add 10.10.1.0/24 via eth3",
		"vppctl ip route del 10.10.1.0/24 via eth3",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing route command %q in:\n%s", want, joined)
		}
	}
}

func TestParseVPPShowRulesWithShardsLine(t *testing.T) {
	out := "RULE trust|untrust|allow-web 7\nNAT snat1 4\nZONE trust 1 2 3 4 5\nSCREEN trust 6\nSTATS 10 11 12 5 100\nSHARDS 64\n"
	counters, st, ok := parseVPPShowRules(out)
	if !ok || st.ActiveSessions != 5 || st.SessionLimit != 100 || st.DefaultDrops != 10 || st.NATFailures != 12 {
		t.Fatalf("unexpected stats: ok=%v st=%+v", ok, st)
	}
	if counters[RuleCommentPrefix+"trust|untrust|allow-web"] != 7 || counters[NATCommentPrefix+"snat1"] != 4 ||
		counters["zone:trust:screen-drops"] != 6 {
		t.Fatalf("unexpected counters: %+v", counters)
	}
}
