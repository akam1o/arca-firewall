package config

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/cli"
)

func richHierarchyConfig(t *testing.T) Config {
	t.Helper()
	c := NewDefault()
	applyLines(t, &c,
		"set system hostname fw",
		"set system rbac enabled true",
		"set system rbac default-role read-only",
		"set system rbac user alice role admin",
		"set management allowed-source 192.0.2.10/32",
		"set telemetry ipfix collector 192.0.2.50 port 2055 protocol udp source-id 1 interval 30",
		"set telemetry syslog host 192.0.2.60 port 514 protocol udp facility local0",
		"set routing frr enabled true",
		"set routing frr config-file /etc/frr/frr.conf",
		"set routing frr reload-command /usr/lib/frr/frr-reload.py",
		"set routing frr sync-routes true",
		"set routing bfd enabled true",
		"set routing bfd min-rx 300",
		"set routing bfd min-tx 300",
		"set routing bfd multiplier 3",
		"set routing bgp local-as 65001",
		"set routing bgp router-id 192.0.2.1",
		"set routing bgp neighbor 192.0.2.2 remote-as 65002 description peer bfd",
		"set routing bgp network 198.51.100.0/24 route-map RM",
		"set routing ospf router-id 192.0.2.1",
		"set routing ospf interface eth1 area 0 passive cost 10",
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone trust interfaces eth1",
		"set security zones security-zone untrust interfaces eth2",
		"set security zones security-zone trust protection max-sessions 100",
		"set security zones security-zone trust protection anti-spoof",
		"set security zones security-zone trust protection allowed-source 192.0.2.0/24",
		"set security address-book corp address 192.0.2.0/24",
		"set security address-book global address office 192.0.2.0/24",
		"set security address-book global address office dns-name app.example.com",
		"set security address-book global address branch 198.51.100.0/24",
		"set security address-book global address-set office-set address office",
		"set security schedules work daily start-time 09:00 end-time 17:00 days mon tue",
		"set security nat pool p1 address 198.51.100.10",
		"set security nat pool p1 port-range 10000-20000",
		"set security nat snat snat1 from-zone trust to-zone untrust protocol tcp destination-port 443 translate source-pool p1",
		"set security nat dnat dnat1 from-zone untrust to-zone trust protocol tcp destination-port 443 translate destination 192.0.2.10",
		"set security nat static st1 internal-zone trust external-zone untrust internal-address 192.0.2.10 external-address 198.51.100.10",
		"set security ipsec local-key /etc/arca/key.pem",
		"set security ipsec profile site_b zone trust interface eth1 local-address 198.51.100.1 remote-address 203.0.113.1 local-subnet 192.0.2.0/24 remote-subnet 198.51.100.0/24 pre-shared-key test-psk-12345",
		"set security flow session-limit 1000",
		"set security flow timeout tcp-established 1800",
		"set security flow timeout udp 60",
		"set security threat-feed bad url https://example.com/bad.txt interval 600",
		"set applications application https protocol tcp destination-port 443",
		"set applications application dns protocol udp destination-port 53",
		"set applications application-set web application https",
		"set interfaces host-eth1 vlan 100 unit host-eth1.100 zone trust",
		"set interfaces bond0 lacp mode active members ens19 ens20 zone trust",
		"set interfaces bond0 vrf blue",
		"set vrf blue table 10",
		"set vrf red table 20",
		"set suricata enabled true",
		"set suricata eve-log /var/log/suricata/eve.json",
		"set suricata block-alerts false",
		"set suricata block-timeout 600",
		"set suricata mode ids",
		"set suricata failure-policy pass",
		"set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-web description web",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit",
	)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("rich config validate: %v", err)
	}
	return c
}

func TestSharedSchemaAllHierarchyContexts(t *testing.T) {
	c := richHierarchyConfig(t)
	contexts := [][]string{
		{"system"},
		{"system", "rbac"},
		{"system", "rbac", "user", "alice"},
		{"management"},
		{"telemetry"},
		{"telemetry", "ipfix"},
		{"telemetry", "syslog"},
		{"routing"},
		{"routing", "frr"},
		{"routing", "bgp"},
		{"routing", "bgp", "neighbor", "192.0.2.2"},
		{"routing", "bgp", "network", "198.51.100.0/24"},
		{"routing", "ospf"},
		{"routing", "ospf", "interface", "eth1"},
		{"routing", "bfd"},
		{"suricata"},
		{"vrf"},
		{"vrf", "blue"},
		{"interfaces"},
		{"interfaces", "host-eth1"},
		{"interfaces", "host-eth1", "vlan", "100"},
		{"interfaces", "bond0", "lacp"},
		{"applications"},
		{"applications", "application", "https"},
		{"applications", "application-set", "web"},
		{"security"},
		{"security", "zones"},
		{"security", "zones", "security-zone", "trust"},
		{"security", "zones", "security-zone", "trust", "protection"},
		{"security", "zones", "security-zone", "trust", "interfaces", "eth1"},
		{"security", "policies"},
		{"security", "policies", "from-zone", "trust", "to-zone", "untrust"},
		{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-web"},
		{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-web", "match"},
		{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-web", "then"},
		{"security", "address-book"},
		{"security", "address-book", "corp"},
		{"security", "address-book", "global"},
		{"security", "address-book", "global", "address", "office"},
		{"security", "address-book", "global", "address-set", "office-set"},
		{"security", "schedules"},
		{"security", "schedules", "work"},
		{"security", "nat"},
		{"security", "nat", "pool", "p1"},
		{"security", "nat", "snat", "snat1"},
		{"security", "nat", "dnat", "dnat1"},
		{"security", "nat", "static", "st1"},
		{"security", "ipsec"},
		{"security", "ipsec", "profile", "site_b"},
		{"security", "flow"},
		{"security", "flow", "timeout"},
		{"security", "threat-feed"},
		{"security", "threat-feed", "bad"},
	}
	for _, ctx := range contexts {
		if !cli.ValidContext(ctx) {
			t.Errorf("ValidContext(%v) = false", ctx)
			continue
		}
		norm, err := cli.NormalizeContext(ctx)
		if err != nil {
			t.Errorf("NormalizeContext(%v): %v", ctx, err)
			continue
		}
		if strings.Join(norm, " ") != strings.Join(ctx, " ") {
			t.Errorf("NormalizeContext(%v) = %v", ctx, norm)
		}
		if got := cli.ParentContext(ctx); len(ctx) > 1 && len(got) >= len(ctx) {
			t.Errorf("ParentContext(%v) = %v", ctx, got)
		}
		rel := c.RenderSetSubtree(ctx)
		if strings.TrimSpace(rel) == "" {
			t.Errorf("RenderSetSubtree(%v) empty", ctx)
		}
		// A level that exists with nothing below it is the bare "set".
		holdsStatements := false
		for _, line := range strings.Split(strings.TrimSpace(rel), "\n") {
			if line != "set" {
				holdsStatements = true
			}
		}
		if out := c.RenderSubtree(ctx); (strings.TrimSpace(out) != "") != holdsStatements {
			t.Errorf("RenderSubtree(%v) = %q, statements below the level: %v", ctx, out, holdsStatements)
		}
		original := c.RenderSet()
		next := c.Clone()
		for _, line := range strings.Split(strings.TrimSpace(rel), "\n") {
			full := cli.ApplyContext(line, ctx)
			if err := next.ApplyConfigLine(full); err != nil {
				t.Errorf("ctx %v reapply %q: %v", ctx, full, err)
			}
		}
		next.Normalize()
		if next.RenderSet() != original {
			t.Errorf("ctx %v reapply changed config:\n%s", ctx, rel)
		}
	}
}

func TestRelativeSetAndDeleteAllHierarchies(t *testing.T) {
	cases := []struct {
		ctx []string
		set string
		del string
	}{
		{[]string{"system", "rbac"}, "set default-role operator", ""},
		{[]string{"system", "rbac", "user", "alice"}, "set role operator", "delete"},
		{[]string{"management"}, "set allowed-source 192.0.2.11/32", "delete allowed-source 192.0.2.10/32"},
		{[]string{"telemetry", "ipfix"}, "set interval 60", ""},
		{[]string{"telemetry", "syslog"}, "set port 1514", ""},
		{[]string{"routing", "frr"}, "set sync-routes false", ""},
		{[]string{"routing", "bgp"}, "set router-id 192.0.2.9", ""},
		{[]string{"routing", "bgp", "neighbor", "192.0.2.2"}, "set description peer2", "delete"},
		{[]string{"routing", "bgp", "network", "198.51.100.0/24"}, "set route-map RM2", "delete"},
		{[]string{"routing", "ospf", "interface", "eth1"}, "set cost 20", "delete"},
		{[]string{"routing", "bfd"}, "set min-rx 400", "delete"},
		{[]string{"security", "zones", "security-zone", "trust"}, "set interfaces eth3", "delete interfaces eth1"},
		{[]string{"security", "zones", "security-zone", "trust", "protection"}, "set max-sessions 200", ""},
		{[]string{"security", "address-book", "corp"}, "set address 198.51.100.0/24", "delete"},
		{[]string{"security", "address-book", "global", "address", "office"}, "set dns-name web.example.com", "delete"},
		{[]string{"security", "address-book", "global", "address-set", "office-set"}, "set address branch", "delete"},
		{[]string{"security", "schedules", "work"}, "set end-time 18:00", "delete"},
		{[]string{"security", "nat", "pool", "p1"}, "set address 198.51.100.11", "delete address 198.51.100.10"},
		{[]string{"security", "nat", "snat", "snat1"}, "set destination-port 8443", "delete"},
		{[]string{"security", "nat", "static", "st1"}, "set internal-address 192.0.2.20", "delete"},
		{[]string{"security", "ipsec", "profile", "site_b"}, "set local-id fw.local", "delete"},
		{[]string{"security", "flow"}, "set session-limit 2000", ""},
		{[]string{"security", "flow", "timeout"}, "set udp 120", "delete udp"},
		{[]string{"security", "threat-feed", "bad"}, "set interval 1200", "delete"},
		{[]string{"applications", "application", "https"}, "set destination-port 8443", "delete"},
		{[]string{"applications", "application-set", "web"}, "set application dns", "delete"},
		{[]string{"interfaces", "host-eth1"}, "set zone untrust", ""},
		{[]string{"interfaces", "host-eth1"}, "set vrf blue", "delete vrf"},
		{[]string{"interfaces", "host-eth1", "vlan", "100"}, "set zone untrust", ""},
		{[]string{"interfaces", "bond0", "lacp"}, "set members ens19 ens21", ""},
		{[]string{"vrf", "blue"}, "set table 20", ""},
		{[]string{"vrf", "red"}, "set table 30", "delete"},
		{[]string{"suricata"}, "set mode ips", ""},
		{[]string{"security", "policies", "from-zone", "trust", "to-zone", "untrust"}, "set policy p2 match protocol tcp destination-port 80", ""},
		{[]string{"security", "policies", "from-zone", "trust", "to-zone", "untrust"}, "set policy p3 match protocol udp then permit", ""},
		{[]string{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-web"}, "set description newdesc", "delete"},
		{[]string{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-web"}, "set match protocol udp then deny", ""},
		{[]string{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-web", "match"}, "set destination-port 8443", "delete protocol"},
		{[]string{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-web", "then"}, "set deny", ""},
	}
	for _, tc := range cases {
		c := richHierarchyConfig(t)
		before := c.RenderSet()
		full := cli.ApplyContext(tc.set, tc.ctx)
		if err := c.ApplyConfigLine(full); err != nil {
			t.Errorf("ctx %v set %q -> %q: %v", tc.ctx, tc.set, full, err)
			continue
		}
		c.Normalize()
		afterSet := c.RenderSet()
		if afterSet == before {
			t.Errorf("ctx %v set %q -> %q left the configuration unchanged", tc.ctx, tc.set, full)
		}
		if tc.del == "" {
			continue
		}
		full = cli.ApplyContext(tc.del, tc.ctx)
		if err := c.ApplyConfigLine(full); err != nil {
			t.Errorf("ctx %v delete %q -> %q: %v", tc.ctx, tc.del, full, err)
			continue
		}
		c.Normalize()
		if c.RenderSet() == afterSet {
			t.Errorf("ctx %v delete %q -> %q left the configuration unchanged", tc.ctx, tc.del, full)
		}
	}
}

func TestScopedShowHierarchies(t *testing.T) {
	c := richHierarchyConfig(t)
	cases := []struct {
		ctx     []string
		want    string
		exclude string
	}{
		{[]string{"system", "rbac"}, "default-role read-only;", "hostname"},
		{[]string{"telemetry", "ipfix"}, "collector 192.0.2.50", "syslog"},
		{[]string{"routing", "bgp", "neighbor", "192.0.2.2"}, "remote-as 65002 description peer bfd;", "ospf"},
		{[]string{"security", "nat", "pool", "p1"}, "address 198.51.100.10;", "snat1"},
		{[]string{"security", "nat", "snat", "snat1"}, "translate source-pool p1;", "dnat1"},
		{[]string{"security", "ipsec", "profile", "site_b"}, "local-address 198.51.100.1", "suricata"},
		{[]string{"security", "flow", "timeout"}, "tcp-established", "session-limit"},
		{[]string{"security", "threat-feed", "bad"}, "url https://example.com/bad.txt interval 600;", "schedules"},
		{[]string{"applications", "application", "https"}, "destination-port 443", "application-set"},
		{[]string{"interfaces", "host-eth1"}, "host-eth1", "bond0"},
		{[]string{"vrf", "blue"}, "table 10", "zone"},
		{[]string{"suricata"}, "failure-policy", "hostname"},
	}
	for _, tc := range cases {
		out := c.RenderSubtree(tc.ctx)
		if !strings.Contains(out, tc.want) || strings.Contains(out, tc.exclude) {
			t.Errorf("RenderSubtree(%v) unexpected:\n%s", tc.ctx, out)
		}
	}
}

func TestNestedAbbreviationsUseSharedSchema(t *testing.T) {
	c := NewDefault()
	applyLines(t, &c,
		"set sec zon sec trust",
		"set sec zon sec trust interfaces eth1",
		"set sys rb en true",
		"set sys rb def operator",
		"set sys rb us alice role admin",
		"set routing bgp local-as 65001",
		"set routing bfd enabled true",
		"set routing bgp neigh 192.0.2.2 rem 65002 desc peer bfd",
		"set routing ospf inter eth1 area 0 passive cost 10",
		"set telemetry ipf coll 192.0.2.50 port 2055",
		"set security nat po p1 addr 198.51.100.10",
		"set suric mo ips",
	)
	if len(c.Zones) != 1 || c.Zones[0] != "trust" || c.Interfaces["eth1"] != "trust" {
		t.Fatalf("abbreviated zone not applied: %+v %+v", c.Zones, c.Interfaces)
	}
	if c.RBAC == nil || !c.RBAC.Enabled || c.RBAC.DefaultRole != "operator" || c.RBAC.Users["alice"] != "admin" {
		t.Fatalf("abbreviated rbac not applied: %+v", c.RBAC)
	}
	if len(c.Routing.BGP.Neighbors) != 1 || c.Routing.BGP.Neighbors[0].RemoteAS != 65002 || c.Routing.BGP.Neighbors[0].Description != "peer" || !c.Routing.BGP.Neighbors[0].BFD {
		t.Fatalf("abbreviated bgp neighbor not applied: %+v", c.Routing.BGP.Neighbors)
	}
	if len(c.Routing.OSPF.Interfaces) != 1 || c.Routing.OSPF.Interfaces[0].Area != "0" {
		t.Fatalf("abbreviated ospf interface not applied: %+v", c.Routing.OSPF.Interfaces)
	}
	if c.Telemetry == nil || c.Telemetry.IPFIX == nil || c.Telemetry.IPFIX.Collector != "192.0.2.50" || c.Telemetry.IPFIX.Port != 2055 {
		t.Fatalf("abbreviated telemetry not applied: %+v", c.Telemetry)
	}
	if c.NATPools["p1"].Addresses[0] != "198.51.100.10" {
		t.Fatalf("abbreviated nat pool not applied: %+v", c.NATPools)
	}
	if c.Suricata.Mode != SuricataModeIPS {
		t.Fatalf("abbreviated suricata mode not applied: %+v", c.Suricata)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("validate abbreviated config: %v", err)
	}
}
