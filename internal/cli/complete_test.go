package cli

import (
	"strings"
	"testing"
)

func testDynamic() Dynamic {
	return Dynamic{
		Zones:           []string{"trust", "untrust"},
		Interfaces:      []string{"eth1", "eth2"},
		AddressBooks:    []string{"corp"},
		Applications:    []string{"https", "http"},
		ApplicationSets: []string{"web"},
		Policies:        map[string][]string{"trust/untrust": {"allow-web"}},
	}
}

func texts(cands []Candidate) []string {
	out := make([]string, len(cands))
	for i, c := range cands {
		out[i] = c.Text
	}
	return out
}

func hasCandidate(cands []Candidate, want string) bool {
	for _, c := range cands {
		if c.Text == want {
			return true
		}
	}
	return false
}

func TestDriftCompletion(t *testing.T) {
	for line, want := range map[string]string{"show system conf": "configuration-drift", "request system ": "reconcile", "request system reconcile ": "confirm", "request system configuration ": "rescue"} {
		_, items := Complete(line, nil, "operational", testDynamic())
		if !hasCandidate(items, want) {
			t.Fatalf("%s: %v", line, items)
		}
	}
}

func TestConsistencyCompletion(t *testing.T) {
	for line, want := range map[string]string{"show security data": "dataplane", "show security dataplane ": "consistency", "show system al": "alarms"} {
		_, items := Complete(line, nil, "operational", testDynamic())
		if !hasCandidate(items, want) {
			t.Fatalf("%s: %v", line, items)
		}
	}
}

func TestSystemCapabilitiesCompletion(t *testing.T) {
	_, items := Complete("show system ca", nil, "operational", testDynamic())
	if !hasCandidate(items, "capabilities") {
		t.Fatal(items)
	}
}

func TestCompletionContexts(t *testing.T) {
	dyn := testDynamic()
	cases := []struct {
		line string
		ctx  []string
		want []string
	}{
		{"set security pol", nil, []string{"policies"}},
		{"set security zones security-zone ", nil, []string{"trust", "untrust"}},
		{"set security zones security-zone trust interface ", nil, []string{"eth1", "eth2"}},
		{"set security policies from-zone trust to-zone ", nil, []string{"trust", "untrust"}},
		{"set security policies from-zone trust to-zone untrust policy ", nil, []string{"allow-web"}},
		{"set security policies from-zone trust to-zone untrust policy allow-web ", nil, []string{"match", "then"}},
		{"set security policies from-zone trust to-zone untrust policy allow-web then ", nil, []string{"deny", "permit"}},
		{"set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp then ", nil, []string{"deny", "permit"}},
		{"set match protocol tcp then log ", []string{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-web"}, []string{"session-close", "session-init"}},
		{"set security address-book ", nil, []string{"corp"}},
		{"set applications application ", nil, []string{"http", "https"}},
		{"set applications application-set web application ", nil, []string{"http", "https"}},
		{"set match ", []string{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-web"}, []string{"application", "application-set", "destination-address", "destination-address-book", "destination-port", "protocol", "source-address", "source-address-book"}},
		{"edit security zones security-zone ", nil, []string{"trust", "untrust"}},
		{"show security ", nil, []string{"address-book", "applications", "flow", "ipsec", "nat", "policies", "policy-match", "suricata"}},
		{"show configuration | display ", nil, []string{"set"}},
	}
	for _, tc := range cases {
		_, cands := Complete(tc.line, tc.ctx, "configure", dyn)
		for _, want := range tc.want {
			if !hasCandidate(cands, want) {
				t.Errorf("Complete(%q, ctx=%v) missing %q; got %v", tc.line, tc.ctx, want, texts(cands))
			}
		}
	}
}

func TestApplyContextAndValidContext(t *testing.T) {
	ctx := []string{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-web"}
	got := ApplyContext("set match protocol tcp destination-port 443", ctx)
	want := "set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443"
	if got != want {
		t.Fatalf("ApplyContext = %q, want %q", got, want)
	}
	// Already absolute input is unchanged.
	if got := ApplyContext(want, ctx); got != want {
		t.Fatalf("absolute ApplyContext changed line: %q", got)
	}
	zctx := []string{"security", "zones", "security-zone", "trust"}
	if got := ApplyContext("set interface eth3", zctx); got != "set security zones security-zone trust interface eth3" {
		t.Fatalf("zone context = %q", got)
	}
	for _, path := range [][]string{
		{"security"},
		{"security", "zones"},
		{"security", "zones", "security-zone", "trust"},
		{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "p"},
		{"security", "address-book", "corp"},
		{"applications", "application", "https"},
	} {
		if !ValidContext(path) {
			t.Errorf("ValidContext(%v) = false", path)
		}
	}
	if ValidContext([]string{"security", "bogus"}) {
		t.Error("invalid context accepted")
	}
}

func TestParseDynamicFromRenderSet(t *testing.T) {
	text := strings.Join([]string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone trust interface eth1",
		"set security address-book corp address 192.0.2.0/24",
		"set applications application https protocol tcp destination-port 443",
		"set applications application-set web application https",
		"set security policies from-zone trust to-zone untrust policy allow-web match application-set web",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit",
	}, "\n")
	dyn := ParseDynamic(text)
	if len(dyn.Zones) != 2 || len(dyn.Interfaces) != 1 || len(dyn.AddressBooks) != 1 || len(dyn.Applications) != 1 || len(dyn.ApplicationSets) != 1 {
		t.Fatalf("unexpected dynamic: %+v", dyn)
	}
	if len(dyn.Policies["trust/untrust"]) != 1 || dyn.Policies["trust/untrust"][0] != "allow-web" {
		t.Fatalf("unexpected policies: %+v", dyn.Policies)
	}
}

func TestParentContextLogicalLevels(t *testing.T) {
	cases := []struct {
		in   []string
		want []string
	}{
		{[]string{"security", "zones", "security-zone", "trust"}, []string{"security", "zones"}},
		{[]string{"security", "zones", "security-zone", "trust", "interfaces", "eth1"}, []string{"security", "zones", "security-zone", "trust"}},
		{[]string{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-web"}, []string{"security", "policies", "from-zone", "trust", "to-zone", "untrust"}},
		{[]string{"security", "policies", "from-zone", "trust", "to-zone", "untrust"}, []string{"security", "policies", "from-zone", "trust"}},
		{[]string{"applications", "application", "https"}, []string{"applications"}},
	}
	for _, tc := range cases {
		got := ParentContext(tc.in)
		if strings.Join(got, " ") != strings.Join(tc.want, " ") {
			t.Errorf("ParentContext(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestNormalizeContextAbbreviationsAndInterfaces(t *testing.T) {
	got, err := NormalizeContext([]string{"sec", "zon", "security-z", "trust"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, " ") != "security zones security-zone trust" {
		t.Fatalf("unexpected normalized context: %v", got)
	}
	got, err = NormalizeContext([]string{"security", "zones", "security-zone", "trust", "interface", "eth1"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, " ") != "security zones security-zone trust interface eth1" {
		t.Fatalf("legacy interface alias not normalized: %v", got)
	}
	if _, err := NormalizeContext([]string{"security", "zones", "security-zone", "trust", "int", "eth1"}); err == nil {
		t.Fatal("ambiguous interface abbreviation should be rejected")
	}
	if _, err := NormalizeContext([]string{"security", "zones", "security-zone", "trust", "interf", "eth1"}); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("ambiguous interface abbreviation should be rejected, got %v", err)
	}
	got, err = NormalizeContext([]string{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "p"})
	if err != nil || strings.Join(got, " ") != "security policies from-zone trust to-zone untrust policy p" {
		t.Fatalf("policy context normalize: %v %v", got, err)
	}
}

func TestSharedSchemaCompletionAcrossHierarchies(t *testing.T) {
	dyn := testDynamic()
	dyn.Schedules = []string{"work"}
	dyn.AddressNames = []string{"office"}
	dyn.AddressSets = []string{"office-set"}
	dyn.VRFs = []string{"blue"}
	dyn.NATPools = []string{"p1"}
	dyn.IPsecProfiles = []string{"site_b"}
	dyn.ThreatFeeds = []string{"bad"}
	dyn.BGPNeighbors = []string{"192.0.2.2"}
	dyn.Users = []string{"alice"}
	cases := []struct {
		line string
		ctx  []string
		want []string
	}{
		{"set system rbac ", nil, []string{"default-role", "enabled", "user"}},
		{"set system rbac user ", nil, []string{"alice"}},
		{"set interfaces ", nil, []string{"eth1", "eth2"}},
		{"set interfaces bond0 lacp mode ", nil, []string{"active", "on", "passive"}},
		{"set vrf ", nil, []string{"blue"}},
		{"set vrf blue ", nil, []string{"table"}},
		{"set telemetry ipfix ", nil, []string{"collector", "interval", "port", "protocol", "source-id"}},
		{"set telemetry syslog ", nil, []string{"facility", "host", "port", "protocol"}},
		{"set routing bgp neighbor ", nil, []string{"192.0.2.2"}},
		{"set routing bgp neighbor 192.0.2.2 ", nil, []string{"description", "remote-as", "route-map-in", "update-source"}},
		{"set routing ospf interface ", nil, []string{"eth1", "eth2"}},
		{"set routing bfd ", nil, []string{"enabled", "min-rx", "min-tx", "multiplier", "timers"}},
		{"set security nat ", nil, []string{"dnat", "hairpin", "pool", "snat", "static", "twice"}},
		{"set security nat pool ", nil, []string{"p1"}},
		{"set security ipsec profile ", nil, []string{"site_b"}},
		{"set security schedules ", nil, []string{"work"}},
		{"set security threat-feed ", nil, []string{"bad"}},
		{"set security flow timeout ", nil, []string{"icmp", "tcp-established", "tcp-unreplied", "udp"}},
		{"set security address-book global ", nil, []string{"address", "address-set"}},
		{"set security address-book global address ", nil, []string{"office"}},
		{"edit system ", nil, []string{"host-name", "rbac"}},
		{"edit interfaces ", nil, []string{"eth1", "eth2"}},
		{"edit vrf ", nil, []string{"blue"}},
		{"edit telemetry ipfix ", nil, []string{"collector", "port", "protocol"}},
		{"edit routing bgp neighbor ", nil, []string{"192.0.2.2"}},
		{"edit routing ospf interface ", nil, []string{"eth1", "eth2"}},
		{"edit security nat pool ", nil, []string{"p1"}},
		{"edit security ipsec profile ", nil, []string{"site_b"}},
		{"edit security schedules ", nil, []string{"work"}},
		{"edit security threat-feed ", nil, []string{"bad"}},
		{"edit security address-book global ", nil, []string{"address", "address-set"}},
		{"set mode ", []string{"suricata"}, []string{"ids", "ips"}},
		{"set min-rx ", []string{"routing", "bfd"}, []string{}},
		{"set remote-as ", []string{"routing", "bgp", "neighbor", "192.0.2.2"}, []string{}},
		{"set address ", []string{"security", "nat", "pool", "p1"}, []string{}},
		{"set collector ", []string{"telemetry", "ipfix"}, []string{}},
		{"set user ", []string{"system", "rbac"}, []string{"alice"}},
	}
	for _, tc := range cases {
		_, cands := Complete(tc.line, tc.ctx, "configure", dyn)
		for _, want := range tc.want {
			if !hasCandidate(cands, want) {
				t.Errorf("Complete(%q, ctx=%v) missing %q; got %v", tc.line, tc.ctx, want, texts(cands))
			}
		}
	}
}

func TestSharedSchemaNormalizeAndParentAcrossHierarchies(t *testing.T) {
	cases := []struct {
		in   []string
		want string
	}{
		{[]string{"sec", "pol", "fr", "trust", "to", "untrust", "pol", "p"}, "security policies from-zone trust to-zone untrust policy p"},
		{[]string{"sec", "zon", "sec", "tr"}, "security zones security-zone trust"},
		{[]string{"sys", "rb", "us", "alice"}, "system rbac user alice"},
	}
	// Abbreviation resolution across nested hierarchies.
	got, err := NormalizeContext([]string{"sec", "pol", "fr", "trust", "to", "untrust", "pol", "p"})
	if err != nil || strings.Join(got, " ") != cases[0].want {
		t.Fatalf("policy abbreviation normalize: %v %v", got, err)
	}
	got, err = NormalizeContext([]string{"sec", "zon", "sec", "trust"})
	if err != nil || strings.Join(got, " ") != cases[1].want {
		t.Fatalf("zone abbreviation normalize: %v %v", got, err)
	}
	got, err = NormalizeContext([]string{"sys", "rb", "us", "alice"})
	if err != nil || strings.Join(got, " ") != cases[2].want {
		t.Fatalf("rbac abbreviation normalize: %v %v", got, err)
	}
	if _, err := NormalizeContext([]string{"int", "eth1"}); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("root interfaces/interface abbreviation should be ambiguous, got %v", err)
	}
	parents := []struct {
		in   []string
		want []string
	}{
		{[]string{"routing", "bgp", "neighbor", "192.0.2.2"}, []string{"routing", "bgp"}},
		{[]string{"routing", "ospf", "interface", "eth1"}, []string{"routing", "ospf"}},
		{[]string{"security", "nat", "pool", "p1"}, []string{"security", "nat"}},
		{[]string{"security", "nat", "snat", "r1"}, []string{"security", "nat"}},
		{[]string{"security", "address-book", "corp"}, []string{"security", "address-book"}},
		{[]string{"security", "address-book", "global", "address", "office"}, []string{"security", "address-book", "global"}},
		{[]string{"interfaces", "host-eth1", "vlan", "100"}, []string{"interfaces", "host-eth1"}},
		{[]string{"system", "rbac", "user", "alice"}, []string{"system", "rbac"}},
		{[]string{"security", "threat-feed", "bad"}, []string{"security"}},
		{[]string{"security", "flow", "timeout"}, []string{"security", "flow"}},
		{[]string{"security", "zones", "security-zone", "trust", "protection"}, []string{"security", "zones", "security-zone", "trust"}},
	}
	for _, tc := range parents {
		got := ParentContext(tc.in)
		if strings.Join(got, " ") != strings.Join(tc.want, " ") {
			t.Errorf("ParentContext(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
	for _, path := range [][]string{
		{"system", "rbac"},
		{"interfaces", "host-eth1", "vlan", "100"},
		{"routing", "bgp", "neighbor", "192.0.2.2"},
		{"security", "nat", "pool", "p1"},
		{"security", "ipsec", "profile", "site_b"},
		{"security", "schedules"},
		{"security", "threat-feed"},
		{"security", "flow", "timeout"},
		{"applications", "application-set", "web"},
	} {
		if !ValidContext(path) {
			t.Errorf("ValidContext(%v) = false", path)
		}
	}
}

func TestIntegratedInterfaceCompletionAndContexts(t *testing.T) {
	dyn := testDynamic()
	cases := []struct {
		line string
		ctx  []string
		want []string
	}{
		{"set interfaces host-eth1 ", nil, []string{"mtu", "unit", "ether-options", "aggregated-ether-options", "tunnel", "zone", "vrf"}},
		{"set interfaces host-eth1 unit 0 ", nil, []string{"vlan-id", "family", "zone", "vrf"}},
		{"set interfaces host-eth1 unit 0 family ", nil, []string{"inet", "inet6"}},
		{"set interfaces host-eth1 unit 0 family inet ", nil, []string{"address"}},
		{"set interfaces ge-0/0/0 ether-options ", nil, []string{"802.3ad"}},
		{"set interfaces ae0 aggregated-ether-options lacp ", nil, []string{"active", "on", "passive"}},
		{"set interfaces st0 tunnel ", nil, []string{"source", "destination", "protocol"}},
		{"set family inet ", []string{"interfaces", "host-eth1", "unit", "0"}, []string{"address"}},
		{"edit interfaces host-eth1 unit 0 ", nil, []string{"vlan-id", "family", "zone", "vrf"}},
		{"edit interfaces host-eth1 unit 0 family inet ", nil, []string{"address"}},
		{"edit interfaces ge-0/0/0 ether-options ", nil, []string{"802.3ad"}},
		{"show interfaces ", nil, []string{"terse"}},
	}
	for _, tc := range cases {
		_, cands := Complete(tc.line, tc.ctx, "configure", dyn)
		for _, want := range tc.want {
			if !hasCandidate(cands, want) {
				t.Errorf("Complete(%q, ctx=%v) missing %q; got %v", tc.line, tc.ctx, want, texts(cands))
			}
		}
	}
	for _, ctx := range [][]string{
		{"interfaces", "host-eth1", "unit", "0", "family", "inet"},
		{"interfaces", "ge-0/0/0", "ether-options", "802.3ad"},
		{"interfaces", "ae0", "aggregated-ether-options", "lacp"},
		{"interfaces", "st0", "tunnel"},
	} {
		if !ValidContext(ctx) {
			t.Errorf("ValidContext(%v) = false", ctx)
		}
		if _, err := NormalizeContext(ctx); err != nil {
			t.Errorf("NormalizeContext(%v): %v", ctx, err)
		}
	}
	got := ParentContext([]string{"interfaces", "host-eth1", "unit", "0", "family", "inet"})
	if strings.Join(got, " ") != "interfaces host-eth1 unit 0" {
		t.Fatalf("ParentContext unit family = %v", got)
	}
}

func TestNATRuleSetAndScreenCompletion(t *testing.T) {
	dyn := testDynamic()
	dyn.NATRuleSets = []string{"rs1"}
	dyn.Screens = []string{"edge"}
	cases := []struct {
		line string
		ctx  []string
		want []string
	}{
		{"set security nat ", nil, []string{"source", "destination", "static", "pool", "snat", "dnat"}},
		{"set security nat source ", nil, []string{"pool", "rule-set"}},
		{"set security nat source rule-set ", nil, []string{"rs1"}},
		{"set security nat source rule-set rs1 ", nil, []string{"from", "to", "rule"}},
		{"set security nat source rule-set rs1 rule r1 ", nil, []string{"match", "then"}},
		{"set security nat source rule-set rs1 rule r1 then ", nil, []string{"source-nat", "translate"}},
		{"set security nat source rule-set rs1 rule r1 then source-nat ", nil, []string{"pool", "address", "interface"}},
		{"set security nat destination rule-set ds1 rule r1 then ", nil, []string{"destination-nat", "translate"}},
		{"set security nat destination rule-set ds1 rule r1 then destination-nat ", nil, []string{"pool", "address", "port"}},
		{"set security nat static rule-set ss1 rule r1 then ", nil, []string{"static-nat"}},
		{"set security nat static rule-set ss1 rule r1 then static-nat ", nil, []string{"prefix"}},
		{"set security screen ", nil, []string{"ids-option"}},
		{"set security screen ids-option ", nil, []string{"edge"}},
		{"set security screen ids-option edge tcp ", nil, []string{"syn-flood", "land", "winnuke", "tcp-sync"}},
		{"set security screen ids-option edge icmp ", nil, []string{"ping-of-death", "ip-sweep", "fragment", "large"}},
		{"set security screen ids-option edge udp ", nil, []string{"flood"}},
		{"set security screen ids-option edge ip ", nil, []string{"source-route-option", "tear-drop", "unknown-protocol", "spoofing"}},
		{"set security zones security-zone trust ", nil, []string{"screen", "host-inbound-traffic", "protection", "interfaces"}},
		{"set security zones security-zone trust screen ", nil, []string{"edge"}},
		{"set security zones security-zone trust host-inbound-traffic ", nil, []string{"system-services", "protocols"}},
		{"set security zones security-zone trust host-inbound-traffic system-services ", nil, []string{"ssh", "ping", "all"}},
		{"show security ", nil, []string{"screen"}},
	}
	for _, tc := range cases {
		_, cands := Complete(tc.line, tc.ctx, "configure", dyn)
		for _, want := range tc.want {
			if !hasCandidate(cands, want) {
				t.Errorf("Complete(%q) missing %q; got %v", tc.line, want, texts(cands))
			}
		}
	}
	for _, ctx := range [][]string{
		{"security", "nat", "source", "rule-set", "rs1"},
		{"security", "nat", "destination", "rule-set", "ds1", "rule", "r1"},
		{"security", "nat", "static", "rule-set", "ss1", "rule", "r1", "then"},
		{"security", "screen", "ids-option", "edge", "tcp"},
		{"security", "zones", "security-zone", "trust", "host-inbound-traffic"},
	} {
		if !ValidContext(ctx) {
			t.Errorf("ValidContext(%v) false", ctx)
		}
		if _, err := NormalizeContext(ctx); err != nil {
			t.Errorf("NormalizeContext(%v): %v", ctx, err)
		}
	}
}

func TestSharedRoutingCompletionAndContexts(t *testing.T) {
	dyn := testDynamic()
	cases := []struct {
		line string
		ctx  []string
		want []string
	}{
		{"set routing-options ", nil, []string{"autonomous-system", "router-id", "static"}},
		{"set routing-options static route 203.0.113.0/24 ", nil, []string{"next-hop", "next-table", "distance", "bfd"}},
		{"set routing-instances BLUE routing-options ", nil, []string{"static"}},
		{"set routing-instances BLUE routing-options static route 203.0.113.0/24 ", nil, []string{"next-hop", "next-table", "distance", "bfd"}},
		{"set route 203.0.113.0/24 ", []string{"routing-instances", "BLUE", "routing-options", "static"}, []string{"next-hop", "next-table", "distance", "bfd"}},
		{"set ", []string{"routing-instances", "BLUE", "routing-options", "static", "route", "203.0.113.0/24"}, []string{"next-hop", "next-table", "distance", "bfd"}},
		{"set protocols ", nil, []string{"bgp", "ospf", "bfd"}},
		{"set protocols bgp ", nil, []string{"group", "router-id", "network"}},
		{"set protocols bgp group EBGP ", nil, []string{"type", "import", "export", "neighbor", "network"}},
		{"set protocols bgp group EBGP neighbor 192.0.2.2 ", nil, []string{"peer-as", "description", "local-address", "bfd"}},
		{"set protocols ospf ", nil, []string{"router-id", "area"}},
		{"set protocols ospf area 0.0.0.0 interface eth1 ", nil, []string{"passive", "metric", "priority", "bfd"}},
		{"set protocols bfd profile arca ", nil, []string{"receive-interval", "transmit-interval", "detect-multiplier"}},
		{"set policy-options ", nil, []string{"prefix-list", "policy-statement"}},
		{"set policy-options policy-statement IMPORT term 10 ", nil, []string{"from", "then"}},
		{"set policy-options policy-statement IMPORT term 10 from ", nil, []string{"prefix-list", "protocol", "neighbor", "validation-state", "as-path"}},
		{"set policy-options policy-statement IMPORT term 10 then ", nil, []string{"accept", "reject", "local-preference", "community"}},
		{"set routing-instances BLUE ", nil, []string{"instance-type", "route-distinguisher", "vrf-target", "vrf-import", "vrf-export", "interface", "table", "routing-options"}},
		{"show route ", nil, []string{"terse", "table"}},
		{"show bgp ", nil, []string{"summary"}},
	}
	for _, tc := range cases {
		_, cands := Complete(tc.line, tc.ctx, "configure", dyn)
		for _, want := range tc.want {
			if !hasCandidate(cands, want) {
				t.Errorf("Complete(%q) missing %q; got %v", tc.line, want, texts(cands))
			}
		}
	}
	for _, ctx := range [][]string{
		{"routing-options", "static", "route", "203.0.113.0/24"},
		{"protocols", "bgp", "group", "EBGP", "neighbor", "192.0.2.2"},
		{"protocols", "ospf", "area", "0.0.0.0", "interface", "eth1"},
		{"policy-options", "policy-statement", "IMPORT", "term", "10", "then"},
		{"routing-instances", "BLUE", "interface", "eth1"},
		{"routing-instances", "BLUE", "routing-options"},
		{"routing-instances", "BLUE", "routing-options", "static"},
		{"routing-instances", "BLUE", "routing-options", "static", "route", "203.0.113.0/24"},
	} {
		if !ValidContext(ctx) {
			t.Errorf("ValidContext(%v) false", ctx)
		}
		if _, err := NormalizeContext(ctx); err != nil {
			t.Errorf("NormalizeContext(%v): %v", ctx, err)
		}
	}
	// Input relative to a hierarchy level and from the top is the same statement.
	const top = "set routing-instances BLUE routing-options static route 203.0.113.0/24 next-table inet.0"
	for _, tc := range []struct {
		line string
		ctx  []string
	}{
		{"set routing-options static route 203.0.113.0/24 next-table inet.0", []string{"routing-instances", "BLUE"}},
		{"set static route 203.0.113.0/24 next-table inet.0", []string{"routing-instances", "BLUE", "routing-options"}},
		{"set route 203.0.113.0/24 next-table inet.0", []string{"routing-instances", "BLUE", "routing-options", "static"}},
		{"set next-table inet.0", []string{"routing-instances", "BLUE", "routing-options", "static", "route", "203.0.113.0/24"}},
		{top, []string{"routing-instances", "BLUE", "routing-options", "static"}},
	} {
		if got := ApplyContext(tc.line, tc.ctx); got != top {
			t.Errorf("ApplyContext(%q, %v) = %q, want %q", tc.line, tc.ctx, got, top)
		}
	}
}

func TestIKEIPsecCompletionAndContexts(t *testing.T) {
	dyn := ParseDynamic(strings.Join([]string{
		"set security ike proposal ike_prop encryption-algorithm aes-256-cbc",
		"set security ike policy ike_pol proposals ike_prop",
		"set security ike gateway site_b_gw ike-policy ike_pol",
		"set security ipsec proposal esp_prop protocol esp",
		"set security ipsec policy ipsec_pol proposals esp_prop",
		"set security ipsec vpn site_b bind-interface st0.0",
		"set interfaces st0 tunnel source 192.0.2.1 destination 198.51.100.2",
		"set interfaces st0 unit 0 zone untrust",
	}, "\n"))
	cases := []struct {
		line string
		ctx  []string
		want []string
	}{
		{"set security ike ", nil, []string{"proposal", "policy", "gateway"}},
		{"set security ike proposal ike_prop ", nil, []string{"encryption-algorithm", "hash-algorithm", "dh-group", "lifetime-seconds"}},
		{"set security ike policy ike_pol ", nil, []string{"proposals", "pre-shared-key", "auth-method", "certificate"}},
		{"set security ike policy ike_pol proposals ", nil, []string{"ike_prop"}},
		{"set security ike gateway site_b_gw ", nil, []string{"ike-policy", "local-address", "remote-address", "local-interface", "initiator"}},
		{"set security ike gateway site_b_gw ike-policy ", nil, []string{"ike_pol"}},
		{"set security ipsec ", nil, []string{"local-key", "profile", "proposal", "policy", "vpn"}},
		{"set security ipsec proposal esp_prop ", nil, []string{"protocol", "encryption-algorithm", "authentication-algorithm", "lifetime-seconds"}},
		{"set security ipsec policy ipsec_pol ", nil, []string{"proposals", "perfect-forward-secrecy"}},
		{"set security ipsec policy ipsec_pol proposals ", nil, []string{"esp_prop"}},
		{"set security ipsec vpn site_b ", nil, []string{"bind-interface", "ike", "zone", "traffic-selector", "initiate"}},
		{"set security ipsec vpn site_b bind-interface ", nil, []string{"st0"}},
		{"set security ipsec vpn site_b ike ", nil, []string{"gateway", "ipsec-policy"}},
		{"set security ipsec vpn site_b ike gateway ", nil, []string{"site_b_gw"}},
		{"set security ipsec vpn site_b ike ipsec-policy ", nil, []string{"ipsec_pol"}},
		{"show security ike ", nil, []string{"proposals", "policies", "gateways"}},
		{"show security ", nil, []string{"ike", "ipsec"}},
	}
	for _, tc := range cases {
		_, cands := Complete(tc.line, tc.ctx, "configure", dyn)
		for _, want := range tc.want {
			if !hasCandidate(cands, want) {
				t.Errorf("Complete(%q) missing %q; got %v", tc.line, want, texts(cands))
			}
		}
	}
	for _, ctx := range [][]string{
		{"security", "ike"},
		{"security", "ike", "proposal", "ike_prop"},
		{"security", "ike", "policy", "ike_pol"},
		{"security", "ike", "gateway", "site_b_gw"},
		{"security", "ipsec", "proposal", "esp_prop"},
		{"security", "ipsec", "policy", "ipsec_pol"},
		{"security", "ipsec", "vpn", "site_b"},
		{"security", "ipsec", "vpn", "site_b", "ike", "gateway"},
		{"security", "ipsec", "vpn", "site_b", "traffic-selector"},
	} {
		if !ValidContext(ctx) {
			t.Errorf("ValidContext(%v) false", ctx)
		}
		if _, err := NormalizeContext(ctx); err != nil {
			t.Errorf("NormalizeContext(%v): %v", ctx, err)
		}
	}
}

func TestSharedCLIAlignmentCompletions(t *testing.T) {
	dyn := testDynamic()
	for _, tc := range []struct {
		line string
		want []string
	}{
		{"rollback ", []string{"rescue", "load"}},
		{"rollback load ", []string{"1", "2"}},
		{"commit confirmed ", []string{"10", "1", "5"}},
		{"edit security policies from-zone trust to-zone untrust ", nil},
		{"set security policies from-zone trust to-zone untrust policy p1 then ", []string{"permit", "deny"}},
	} {
		_, cands := Complete(tc.line, nil, "configure", dyn)
		for _, want := range tc.want {
			if !hasCandidate(cands, want) {
				t.Errorf("Complete(%q) missing %q; got %v", tc.line, want, texts(cands))
			}
		}
	}
}

func TestSystemHostNameCompletion(t *testing.T) {
	dyn := ParseDynamic("")
	for _, line := range []string{"set system ", "delete system ", "set system h", "set system host", "set ", "delete "} {
		ctx := []string(nil)
		if line == "set " || line == "delete " {
			ctx = []string{"system"}
		}
		_, cands := Complete(line, ctx, "configure", dyn)
		if !hasCandidate(cands, "host-name") {
			t.Errorf("Complete(%q, ctx=%v) lacks host-name: %v", line, ctx, texts(cands))
		}
		if hasCandidate(cands, "hostname") {
			t.Errorf("Complete(%q, ctx=%v) offers the earlier spelling: %v", line, ctx, texts(cands))
		}
	}
	for _, c := range func() []Candidate { _, c := Complete("set system host-name ", nil, "configure", dyn); return c }() {
		if c.Text == "<cr>" {
			t.Errorf("host-name is complete without a value: %v", c)
		}
	}
	if got := ApplyContext("set hostname fw1", []string{"system"}); got != "set system hostname fw1" {
		t.Errorf("ApplyContext = %q", got)
	}
}

func TestMatchApplicationOffersAny(t *testing.T) {
	dyn := ParseDynamic("set applications application web protocol tcp destination-port 8080\n")
	for _, tc := range []struct {
		line string
		ctx  []string
	}{
		{"set security policies from-zone trust to-zone untrust policy p1 match application ", nil},
		{"set match application ", []string{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "p1"}},
		{"set application ", []string{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "p1", "match"}},
		{"set security nat source rule-set out rule r1 match application ", nil},
	} {
		_, cands := Complete(tc.line, tc.ctx, "configure", dyn)
		if !hasCandidate(cands, "any") || !hasCandidate(cands, "web") {
			t.Errorf("Complete(%q, ctx=%v) = %v, want any and web", tc.line, tc.ctx, texts(cands))
		}
	}
	// any is not an application object: it is not offered where one is
	// defined or listed as a member.
	for _, line := range []string{"set applications application-set s1 application ", "delete applications application "} {
		_, cands := Complete(line, nil, "configure", dyn)
		if hasCandidate(cands, "any") {
			t.Errorf("Complete(%q) offers any: %v", line, texts(cands))
		}
	}
}

func TestShowSecurityMatchPoliciesCompletion(t *testing.T) {
	dyn := Dynamic{Zones: []string{"trust", "untrust"}}
	for _, tc := range []struct {
		line       string
		want, none []string
	}{
		{"show security ", []string{"match-policies", "policy-match"}, nil},
		{"show security match-policies ", []string{"from-zone", "to-zone", "source-ip", "destination-ip", "source-port", "destination-port", "protocol"}, nil},
		{"show security match-policies from-zone ", []string{"trust", "untrust"}, []string{"local"}},
		{"show security match-policies from-zone trust to-zone ", []string{"trust", "untrust", "local"}, nil},
		{"show security match-policies from-zone trust ", []string{"to-zone", "source-ip", "protocol"}, []string{"from-zone"}},
		{"show security match-policies from-zone trust to-zone untrust protocol ", []string{"tcp", "udp", "icmp", "icmp6"}, nil},
		{"show security match-policies from-zone trust to-zone untrust source-ip 192.0.2.10 destination-ip 198.51.100.10 source-port 40000 destination-port 443 protocol tcp ", []string{"|"}, []string{"from-zone", "protocol"}},
	} {
		for _, mode := range []string{"operational", "configure"} {
			_, cands := Complete(tc.line, nil, mode, dyn)
			for _, want := range tc.want {
				if !hasCandidate(cands, want) {
					t.Errorf("%s: Complete(%q) missing %q; got %v", mode, tc.line, want, texts(cands))
				}
			}
			for _, none := range tc.none {
				if hasCandidate(cands, none) {
					t.Errorf("%s: Complete(%q) offers %q; got %v", mode, tc.line, none, texts(cands))
				}
			}
		}
	}
}

func TestShowVersionCompletion(t *testing.T) {
	for _, mode := range []string{"operational", "configure"} {
		if _, cands := Complete("show ", nil, mode, Dynamic{}); !hasCandidate(cands, "version") {
			t.Errorf("%s: show does not offer version; got %v", mode, texts(cands))
		}
		if _, cands := Complete("show ver", nil, mode, Dynamic{}); !hasCandidate(cands, "version") {
			t.Errorf("%s: show ver does not complete to version; got %v", mode, texts(cands))
		}
	}
}

func TestShowConfigurationPathCompletion(t *testing.T) {
	dyn := Dynamic{Zones: []string{"trust", "untrust"}}
	for _, mode := range []string{"operational", "configure"} {
		_, cands := Complete("show configuration ", nil, mode, dyn)
		for _, want := range []string{"security", "system", "interfaces", "|"} {
			if !hasCandidate(cands, want) {
				t.Errorf("%s: show configuration does not offer %q; got %v", mode, want, texts(cands))
			}
		}
		if _, cands = Complete("show configuration sec", nil, mode, dyn); !hasCandidate(cands, "security") {
			t.Errorf("%s: show configuration sec does not complete to security; got %v", mode, texts(cands))
		}
		_, cands = Complete("show configuration security ", nil, mode, dyn)
		for _, want := range []string{"zones", "policies", "nat", "|"} {
			if !hasCandidate(cands, want) {
				t.Errorf("%s: show configuration security does not offer %q; got %v", mode, want, texts(cands))
			}
		}
		if _, cands = Complete("show configuration security zones security-zone ", nil, mode, dyn); !hasCandidate(cands, "trust") || !hasCandidate(cands, "untrust") {
			t.Errorf("%s: zone names are not offered; got %v", mode, texts(cands))
		}
		_, cands = Complete("show configuration security zones | ", nil, mode, dyn)
		for _, want := range []string{"display", "match", "except", "count"} {
			if !hasCandidate(cands, want) {
				t.Errorf("%s: the pipe does not offer %q; got %v", mode, want, texts(cands))
			}
		}
		// With a path only the set format is available.
		_, cands = Complete("show configuration security zones | display ", nil, mode, dyn)
		if !hasCandidate(cands, "set") || hasCandidate(cands, "json") || hasCandidate(cands, "xml") {
			t.Errorf("%s: display with a path must offer set only; got %v", mode, texts(cands))
		}
		_, cands = Complete("show configuration | display ", nil, mode, dyn)
		for _, want := range []string{"set", "json", "xml"} {
			if !hasCandidate(cands, want) {
				t.Errorf("%s: display without a path does not offer %q; got %v", mode, want, texts(cands))
			}
		}
	}

	// In configuration mode the path is below the edit level; run and
	// operational mode start at the top.
	ctx := []string{"security", "zones"}
	_, cands := Complete("show configuration ", ctx, "configure", dyn)
	if !hasCandidate(cands, "security-zone") || hasCandidate(cands, "system") {
		t.Errorf("the path is not completed below the edit level; got %v", texts(cands))
	}
	if _, cands = Complete("show configuration security-zone ", ctx, "configure", dyn); !hasCandidate(cands, "trust") {
		t.Errorf("zone names are not offered below the edit level; got %v", texts(cands))
	}
	if _, cands = Complete("run show configuration ", ctx, "configure", dyn); !hasCandidate(cands, "system") {
		t.Errorf("run show configuration must start at the top; got %v", texts(cands))
	}
	if _, cands = Complete("show configuration ", ctx, "operational", dyn); !hasCandidate(cands, "system") {
		t.Errorf("operational mode must start at the top; got %v", texts(cands))
	}
}

func TestLoadCompletion(t *testing.T) {
	_, cands := Complete("load ", nil, "configure", Dynamic{})
	for _, want := range []string{"set", "merge", "override"} {
		if !hasCandidate(cands, want) {
			t.Errorf("load does not offer %q; got %v", want, texts(cands))
		}
	}
	for _, action := range []string{"set", "merge", "override"} {
		if _, cands = Complete("load "+action+" ", nil, "configure", Dynamic{}); !hasCandidate(cands, "terminal") {
			t.Errorf("load %s does not offer terminal; got %v", action, texts(cands))
		}
		if _, cands = Complete("load "+action+" terminal ", nil, "configure", Dynamic{}); !hasCandidate(cands, "relative") {
			t.Errorf("load %s terminal does not offer relative; got %v", action, texts(cands))
		}
		if _, cands = Complete("load "+action+" terminal relative ", nil, "configure", Dynamic{}); len(cands) != 0 {
			t.Errorf("load %s terminal relative offers %v", action, texts(cands))
		}
	}
}

func TestConfigureModeCompletion(t *testing.T) {
	dyn := ParseDynamic("")
	_, cands := Complete("configure ", nil, "operational", dyn)
	for _, want := range []string{"private", "exclusive"} {
		if !hasCandidate(cands, want) {
			t.Errorf("Complete(configure) lacks %q: %v", want, texts(cands))
		}
	}
	if _, cands = Complete("configure private ", nil, "operational", dyn); len(cands) != 0 {
		t.Errorf("configure private takes no further word: %v", texts(cands))
	}
	if _, cands = Complete("u", nil, "configure", dyn); !hasCandidate(cands, "update") {
		t.Errorf("configuration mode lacks update: %v", texts(cands))
	}
	if _, cands = Complete("u", nil, "operational", dyn); hasCandidate(cands, "update") {
		t.Errorf("operational mode offers update: %v", texts(cands))
	}
}

func TestSourceNATOffersInterfacePoolAndAddress(t *testing.T) {
	const rule = "security nat source rule-set out rule r1"
	for _, tc := range []struct {
		line string
		ctx  []string
	}{
		{"set " + rule + " then source-nat ", nil},
		{"set then source-nat ", strings.Fields(rule)},
	} {
		_, cands := Complete(tc.line, tc.ctx, "configure", testDynamic())
		for _, want := range []string{"interface", "pool", "address"} {
			if !hasCandidate(cands, want) {
				t.Errorf("Complete(%q, ctx=%v) lacks %s: %v", tc.line, tc.ctx, want, texts(cands))
			}
		}
	}
	_, cands := Complete("set "+rule+" then source-nat int", nil, "configure", testDynamic())
	if len(cands) != 1 || cands[0].Text != "interface" || cands[0].Desc != "address of the output interface" {
		t.Errorf("Complete of the prefix int: %+v", cands)
	}
}

func TestLogicalSystemCompletion(t *testing.T) {
	dyn := ParseDynamic(strings.Join([]string{
		"set system security-profile gold policy maximum 10",
		"set system login class ls1-admin logical-system LS1",
		"set system login user alice class ls1-admin",
		"set security zones security-zone trust interfaces eth0",
		"set security address-book global address web 192.0.2.10/32",
		"set security policies from-zone trust to-zone trust policy root-only match application any",
		"set logical-systems LS1",
		"set logical-systems LS1 interfaces eth1 unit 0",
		"set logical-systems LS1 table 1",
		"set logical-systems LS1 security zones security-zone dmz interfaces eth1",
		"set logical-systems LS1 security zones security-zone inside",
		"set logical-systems LS1 security address-book global address db 10.1.0.10/32",
		"set logical-systems LS1 applications application app8080 protocol tcp destination-port 8080",
		"set logical-systems LS1 security policies from-zone inside to-zone dmz policy to-db match application any",
		"set logical-systems LS2",
	}, "\n"))
	for _, tc := range []struct {
		line       string
		ctx        []string
		want, none []string
	}{
		{"set ", nil, []string{"logical-systems", "security", "system"}, nil},
		{"set logical-systems ", nil, []string{"LS1", "LS2"}, []string{"trust"}},
		{"set logical-systems LS1 ", nil, []string{"interfaces", "table", "security", "applications", "routing-options"}, []string{"system", "routing-instances", "logical-systems"}},
		{"set logical-systems LS1 security ", nil, []string{"zones", "policies", "address-book", "nat", "screen"}, []string{"flow", "ike", "ipsec"}},
		{"set logical-systems LS1 security zones security-zone ", nil, []string{"dmz", "inside"}, []string{"trust"}},
		{"set logical-systems LS1 security zones security-zone dmz ", nil, []string{"interfaces", "screen"}, []string{"host-inbound-traffic"}},
		{"set logical-systems LS1 security policies from-zone ", nil, []string{"dmz", "inside"}, []string{"trust"}},
		{"set logical-systems LS1 security policies from-zone inside to-zone dmz policy ", nil, []string{"to-db"}, []string{"root-only"}},
		{"set logical-systems LS1 security policies from-zone inside to-zone dmz policy to-db match destination-address ", nil, []string{"db"}, []string{"web"}},
		{"set logical-systems LS1 security policies from-zone inside to-zone dmz policy to-db match application ", nil, []string{"app8080", "any"}, nil},
		{"set logical-systems LS2 security zones security-zone ", nil, nil, []string{"trust", "dmz"}},
		{"set logical-systems LS9 security zones security-zone ", nil, nil, []string{"trust", "dmz"}},
		{"set security zones security-zone ", nil, []string{"trust"}, []string{"dmz", "inside", "LS1"}},
		{"set security policies from-zone trust to-zone trust policy root-only match destination-address ", nil, []string{"web"}, []string{"db"}},
		// From inside the logical system the names are the same.
		{"set security-zone ", []string{"logical-systems", "LS1", "security", "zones"}, []string{"dmz", "inside"}, []string{"trust"}},
		{"set policy ", []string{"logical-systems", "LS1", "security", "policies", "from-zone", "inside", "to-zone", "dmz"}, []string{"to-db"}, []string{"root-only"}},
		{"edit logical-systems LS1 security policies from-zone ", nil, []string{"dmz", "inside"}, []string{"trust"}},
		{"show configuration logical-systems ", nil, []string{"LS1", "LS2"}, nil},
		{"show configuration logical-systems LS1 security zones security-zone ", nil, []string{"dmz", "inside"}, []string{"trust"}},
		{"delete logical-systems LS1 interfaces ", nil, []string{"eth1"}, nil},
		{"deactivate ", nil, []string{"security", "logical-systems"}, nil},
		{"deactivate logical-systems ", nil, []string{"LS1", "LS2"}, nil},
		{"deactivate logical-systems LS1 security policies from-zone ", nil, []string{"dmz", "inside"}, []string{"trust"}},
		{"insert logical-systems LS1 security policies from-zone inside to-zone dmz policy ", nil, []string{"to-db"}, []string{"root-only"}},
		{"deactivate security policies from-zone ", nil, []string{"trust"}, []string{"dmz"}},
		// Profiles and classes.
		{"set system ", nil, []string{"security-profile", "login"}, nil},
		{"set system security-profile ", nil, []string{"gold"}, nil},
		{"set system security-profile gold ", nil, []string{"policy", "zone", "flow-session", "nat-source-rule", "nat-destination-rule", "nat-static-rule", "logical-system", "root-logical-system"}, nil},
		{"set system security-profile gold policy ", nil, []string{"maximum", "reserved"}, nil},
		{"set system security-profile gold logical-system ", nil, []string{"LS1", "LS2"}, nil},
		{"set system login ", nil, []string{"class", "user"}, nil},
		{"set system login class ", nil, []string{"ls1-admin"}, nil},
		{"set system login class ls1-admin logical-system ", nil, []string{"LS1", "LS2"}, nil},
		{"set system login user ", nil, []string{"alice"}, nil},
		{"set system login user alice class ", nil, []string{"ls1-admin"}, nil},
	} {
		_, items := Complete(tc.line, tc.ctx, "configure", dyn)
		for _, want := range tc.want {
			if !hasCandidate(items, want) {
				t.Errorf("%q in %v: no %q in %v", tc.line, tc.ctx, want, texts(items))
			}
		}
		for _, none := range tc.none {
			if hasCandidate(items, none) {
				t.Errorf("%q in %v: %q is offered: %v", tc.line, tc.ctx, none, texts(items))
			}
		}
	}
	if _, items := Complete("deactivate ", nil, "configure", testDynamic()); hasCandidate(items, "logical-systems") {
		t.Errorf("logical-systems is offered without one: %v", texts(items))
	}
}
