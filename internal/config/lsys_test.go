package config

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/cli"
)

var lsysLines = []string{
	"set system security-profile gold policy maximum 10 reserved 2",
	"set system security-profile gold flow-session maximum 1000 reserved 100",
	"set system security-profile gold logical-system LS1",
	"set system login class ls1-admin logical-system LS1",
	"set system login user alice class ls1-admin",
	"set security zones security-zone trust interfaces eth0",
	"set security zones security-zone untrust interfaces eth9",
	"set security address-book global address web 192.0.2.10/32",
	"set security policies from-zone trust to-zone untrust policy p match source-address any destination-address web application any",
	"set security policies from-zone trust to-zone untrust policy p then permit",
	"set security nat source rule-set rs from zone trust",
	"set security nat source rule-set rs to zone untrust",
	"set security nat source rule-set rs rule r1 match source-address 10.0.0.0/24",
	"set security nat source rule-set rs rule r1 then source-nat interface",
	"set security screen ids-option s1 udp flood threshold 300",
	"set applications application app8080 protocol tcp destination-port 8081",
	"set routing-options static route 0.0.0.0/0 next-hop 192.0.2.1",
	"set logical-systems LS1 interfaces eth1 unit 0",
	"set logical-systems LS1 interfaces eth2 unit 100",
	"set logical-systems LS1 security zones security-zone trust interfaces eth1",
	"set logical-systems LS1 security zones security-zone untrust interfaces eth2.100",
	"set logical-systems LS1 security zones security-zone trust protection max-sessions 50",
	"set logical-systems LS1 security address-book global address web 10.1.0.10/32",
	"set logical-systems LS1 security address-book global address-set servers address web",
	"set logical-systems LS1 applications application app8080 protocol tcp destination-port 8080",
	"set logical-systems LS1 applications application-set webapps application app8080",
	"set logical-systems LS1 applications application-set webapps application arca-http",
	"set logical-systems LS1 security policies from-zone trust to-zone untrust policy p match source-address any destination-address servers application webapps",
	"set logical-systems LS1 security policies from-zone trust to-zone untrust policy p then permit",
	"set logical-systems LS1 security policies from-zone trust to-zone untrust policy q match source-address any destination-address any application any",
	"set logical-systems LS1 security policies from-zone trust to-zone untrust policy q then deny",
	"deactivate logical-systems LS1 security policies from-zone trust to-zone untrust policy q",
	"set logical-systems LS1 security nat source pool pool1 address 198.51.100.10",
	"set logical-systems LS1 security nat source rule-set rs from zone trust",
	"set logical-systems LS1 security nat source rule-set rs to zone untrust",
	"set logical-systems LS1 security nat source rule-set rs rule r1 match source-address 10.1.0.0/24",
	"set logical-systems LS1 security nat source rule-set rs rule r1 then source-nat pool pool1",
	"set logical-systems LS1 security screen ids-option s1 tcp land",
	"set logical-systems LS1 security zones security-zone untrust screen s1",
	"set logical-systems LS1 routing-options static route 0.0.0.0/0 next-hop 10.2.0.1",
	"set logical-systems LS2 interfaces eth3 unit 0",
	"set logical-systems LS2 security zones security-zone trust interfaces eth3",
	"set logical-systems LS2 security zones security-zone untrust",
	"set logical-systems LS2 security policies from-zone trust to-zone untrust policy p match source-address any destination-address any application any",
	"set logical-systems LS2 security policies from-zone trust to-zone untrust policy p then permit",
}

func lsysConfig(t *testing.T) Config {
	t.Helper()
	c := NewDefault()
	applyLines(t, &c, lsysLines...)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("Validate: %v\n%s", err, c.RenderSet())
	}
	return c
}

func lsysJSON(t *testing.T, c Config) string {
	t.Helper()
	data, err := c.withoutStoredOrder().Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestLogicalSystemSetFormatReadsBack(t *testing.T) {
	c := lsysConfig(t)
	back := NewDefault()
	for _, line := range strings.Split(c.RenderSet(), "\n") {
		if line == "" {
			continue
		}
		if err := back.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	back.EnsureDefaults()
	back.Normalize()
	if got, want := lsysJSON(t, back), lsysJSON(t, c); got != want {
		t.Fatalf("display set does not read back:\n%s\nwant:\n%s", got, want)
	}
	if got, want := back.RenderSet(), c.RenderSet(); got != want {
		t.Fatalf("display set changed after reading back:\n%s\nwant:\n%s", got, want)
	}
	if _, conflicts, err := Merge3(c, back, c); err != nil || len(conflicts) != 0 {
		t.Fatalf("Merge3: %v %v", err, conflicts)
	}
}

func TestLogicalSystemHierarchyReadsBack(t *testing.T) {
	c := lsysConfig(t)
	back := NewDefault()
	loadHierarchy(t, &back, c.Render(), nil)
	back.EnsureDefaults()
	if got, want := lsysJSON(t, back), lsysJSON(t, c); got != want {
		t.Fatalf("curly-brace format does not read back:\n%s\nwant:\n%s", got, want)
	}
	// The statements of one level of a logical system, entered from inside it.
	for _, ctx := range [][]string{
		{"logical-systems", "LS1"},
		{"logical-systems", "LS1", "security"},
		{"logical-systems", "LS1", "security", "policies", "from-zone", "trust", "to-zone", "untrust"},
		{"logical-systems", "LS1", "security", "nat", "source", "rule-set", "rs"},
	} {
		sub := c.RenderSetSubtree(ctx)
		if strings.TrimSpace(sub) == "" {
			t.Fatalf("%v: empty subtree", ctx)
		}
		next := c.Clone()
		if err := next.ApplyConfigLine("delete " + strings.Join(ctx, " ")); err != nil {
			// A level without a delete of its own is emptied statement by statement.
			next = c.Clone()
		}
		for _, line := range strings.Split(sub, "\n") {
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if err := next.ApplyConfigLine(cli.ApplyContext(line, ctx)); err != nil {
				t.Fatalf("%v: %s: %v", ctx, line, err)
			}
		}
		next.Normalize()
		if got, want := lsysJSON(t, next), lsysJSON(t, c); got != want {
			t.Fatalf("%v: relative statements do not give the same configuration:\n%s\nwant:\n%s", ctx, got, want)
		}
	}
}

func TestLogicalSystemNamesStayApart(t *testing.T) {
	c := lsysConfig(t)
	for _, want := range []string{"trust", "untrust", "LS1.trust", "LS1.untrust", "LS2.trust", "LS2.untrust"} {
		if !containsString(c.Zones, want) {
			t.Fatalf("zones %v: no %q", c.Zones, want)
		}
	}
	if got := c.NamedAddresses["web"].Addresses; len(got) != 1 || got[0] != "192.0.2.10/32" {
		t.Fatalf("root address web = %v", got)
	}
	if got := c.NamedAddresses["LS1.web"].Addresses; len(got) != 1 || got[0] != "10.1.0.10/32" {
		t.Fatalf("LS1 address web = %v", got)
	}
	if got := c.ApplicationSets["LS1.webapps"].Members; !reflect.DeepEqual(got, []string{"LS1.app8080", "arca-http"}) {
		t.Fatalf("LS1 application-set = %v", got)
	}
	if c.LogicalSystemTable("LS1") == 0 || c.LogicalSystemTable("LS1") == c.LogicalSystemTable("LS2") {
		t.Fatalf("tables %d %d", c.LogicalSystemTable("LS1"), c.LogicalSystemTable("LS2"))
	}
	if got := c.InterfaceVRFTable("eth2.100"); got != c.LogicalSystemTable("LS1") {
		t.Fatalf("eth2.100 is in table %d", got)
	}
	if got := c.InterfaceLogicalSystem("eth3"); got != "LS2" {
		t.Fatalf("eth3 belongs to %q", got)
	}
	inst := c.Routing.RoutingInstances["LS1.default"]
	if inst == nil || len(inst.StaticRoutes) != 1 || inst.StaticRoutes[0].Prefix != "0.0.0.0/0" {
		t.Fatalf("LS1 static routes: %+v", inst)
	}
	if len(c.Routing.StaticRoutes) != 1 || c.Routing.StaticRoutes[0].NextHop != "192.0.2.1" {
		t.Fatalf("root static routes: %+v", c.Routing.StaticRoutes)
	}
	sub := c.LogicalSystemConfig("LS1")
	if !reflect.DeepEqual(sub.Zones, []string{"trust", "untrust"}) || len(sub.Policies) != 2 || sub.Policies[0].Application != "webapps" {
		t.Fatalf("LS1 sees zones %v policies %+v", sub.Zones, sub.Policies)
	}
	// Changing what a logical system sees leaves the configuration alone.
	before := lsysJSON(t, c)
	sub.Policies[0].DestinationAddressRefs[0] = "changed"
	sub.ZoneProtections["trust"] = ZoneProtection{}
	if got := lsysJSON(t, c); got != before {
		t.Fatal("the configuration of a logical system shares data with the whole")
	}
}

func TestRootCommandsLeaveLogicalSystemsAlone(t *testing.T) {
	for _, line := range []string{
		"delete security zones security-zone trust",
		"delete security zones security-zone untrust interfaces eth9",
		"delete security policies from-zone trust to-zone untrust policy p",
		"delete security nat source rule-set rs rule r1",
		"delete security nat source rule-set rs",
		"delete security address-book global address web",
		"delete applications application app8080",
		"delete security screen ids-option s1",
		"delete routing-options static route 0.0.0.0/0",
		"set routing-instances blue interface eth7",
		"deactivate security policies from-zone trust to-zone untrust policy p",
		"rename security policies from-zone trust to-zone untrust policy p to policy z",
	} {
		c := lsysConfig(t)
		want := map[string]string{}
		for _, name := range c.LogicalSystemNames() {
			want[name] = c.LogicalSystemConfig(name).RenderSet()
		}
		tables := c.LogicalSystemTable("LS1")*100000 + c.LogicalSystemTable("LS2")
		before := lsysJSON(t, c)
		applyLines(t, &c, line)
		if lsysJSON(t, c) == before {
			t.Errorf("%s: nothing changed", line)
		}
		for _, name := range c.LogicalSystemNames() {
			if got := c.LogicalSystemConfig(name).RenderSet(); got != want[name] {
				t.Errorf("%s: logical system %s changed:\n%s\nwant:\n%s", line, name, got, want[name])
			}
		}
		if len(c.LogicalSystems) != 2 || c.LogicalSystemTable("LS1")*100000+c.LogicalSystemTable("LS2") != tables {
			t.Errorf("%s: logical systems %v, tables changed", line, c.LogicalSystemNames())
		}
		if got := c.LogicalSystemInterfaces("LS1"); !reflect.DeepEqual(got, []string{"eth1", "eth2.100"}) {
			t.Errorf("%s: LS1 interfaces %v", line, got)
		}
	}
	c := lsysConfig(t)
	applyLines(t, &c, "set routing-instances blue interface eth7")
	if table := c.Routing.RoutingInstances["blue"].Table; table == c.LogicalSystemTable("LS1") || table == c.LogicalSystemTable("LS2") {
		t.Fatalf("routing-instance blue got table %d of a logical system", table)
	}
}

func TestLogicalSystemCommandsLeaveTheRestAlone(t *testing.T) {
	for _, line := range []string{
		"delete logical-systems LS1 security zones security-zone untrust screen",
		"delete logical-systems LS1 security policies from-zone trust to-zone untrust policy q",
		"delete logical-systems LS1 security nat source rule-set rs rule r1",
		"delete logical-systems LS1 security screen ids-option s1 tcp land",
		"delete logical-systems LS1 applications application app8080",
		"delete logical-systems LS1 security address-book global address web",
		"delete logical-systems LS1 routing-options static route 0.0.0.0/0",
		"delete logical-systems LS1",
		"rename logical-systems LS1 security policies from-zone trust to-zone untrust policy p to policy z",
		"insert logical-systems LS1 security policies from-zone trust to-zone untrust policy q before policy p",
		"activate logical-systems LS1 security policies from-zone trust to-zone untrust policy q",
	} {
		c := lsysConfig(t)
		root, _ := c.lsysDetach()
		wantRoot, wantLS2, wantLS1 := root.renderSet(), c.LogicalSystemConfig("LS2").RenderSet(), c.LogicalSystemConfig("LS1").RenderSet()
		applyLines(t, &c, line)
		root, _ = c.lsysDetach()
		if got := root.renderSet(); got != wantRoot {
			t.Errorf("%s: the root system changed:\n%s\nwant:\n%s", line, got, wantRoot)
		}
		if got := c.LogicalSystemConfig("LS2").RenderSet(); got != wantLS2 {
			t.Errorf("%s: LS2 changed:\n%s", line, got)
		}
		if got := c.LogicalSystemConfig("LS1").RenderSet(); got == wantLS1 {
			t.Errorf("%s: LS1 did not change", line)
		}
	}
	c := lsysConfig(t)
	applyLines(t, &c, "delete logical-systems LS1")
	if _, ok := c.LogicalSystems["LS1"]; ok || c.LogicalSystemTable("LS1") != 0 || len(c.InterfaceVRFs) != 1 {
		t.Fatalf("LS1 is still there: %v %v", c.LogicalSystemNames(), c.InterfaceVRFs)
	}
	for _, text := range []string{c.RenderSet(), lsysJSON(t, c)} {
		if strings.Contains(text, "LS1.") || strings.Contains(text, "logical-systems LS1") {
			t.Fatalf("something of LS1 is left:\n%s", text)
		}
	}
	applyLines(t, &c, "delete logical-systems")
	if len(c.LogicalSystems) != 0 || strings.Contains(lsysJSON(t, c), "LS2") || len(c.VRFs) != 0 || len(c.Routing.RoutingInstances) != 0 {
		t.Fatalf("logical systems are left: %s", lsysJSON(t, c))
	}
	for _, line := range []string{
		"insert logical-systems LS3 security policies from-zone a to-zone b policy x before policy y",
		"delete logical-systems LS3 security zones security-zone trust",
		"activate logical-systems LS3 security policies from-zone a to-zone b policy x",
	} {
		if err := c.ApplyConfigLine(line); err == nil || !strings.Contains(err.Error(), `logical system "LS3" is not defined`) {
			t.Errorf("%s: %v", line, err)
		}
	}
}

func TestLogicalSystemRejections(t *testing.T) {
	for _, tc := range []struct{ line, want string }{
		// What belongs to the root system.
		{"set logical-systems LS1 security flow session-limit 5", "root system"},
		{"set logical-systems LS1 security ike proposal p1 dh-group group14", "root system"},
		{"set logical-systems LS1 system host-name x", "a logical system holds"},
		{"set logical-systems LS1 routing-instances r1 interface eth5", "a logical system holds"},
		{"set logical-systems LS1 logical-systems LS9", "a logical system holds"},
		{"set logical-systems LS1 routing-options router-id 192.0.2.1", "root system"},
		{"set logical-systems LS1 security zones security-zone trust host-inbound-traffic system-services ssh", "root system"},
		{"set logical-systems LS1 security policies from-zone trust to-zone local policy h match application any", "root system"},
		{"set logical-systems LS1 security address-book global address www dns-name www.example.com", "dns-name is not available"},
		{"set logical-systems LS1 routing-options static route 10.9.0.0/16 next-table blue.inet.0", "next-table is not available"},
		{"set logical-systems LS1 applications application arca-http protocol tcp destination-port 81", "predefined application"},
		{"set logical-systems LS1 security policies from-zone trust to-zone untrust policy p then permit inspect", "inspection is not available"},
		// Names.
		{"set logical-systems all", "reserved"},
		{"set logical-systems 1st", "invalid logical system name"},
		{"set logical-systems a.b", "invalid logical system name"},
		{"set logical-systems this-name-is-too-long", "invalid logical system name"},
		{"delete logical-systems LS9", "not defined"},
		{"delete logical-systems LS1 table", "cannot be deleted"},
		{"set logical-systems LS1 table 2", "table 2 is the table of vrf"},
		// One interface, one system.
		{"set logical-systems LS2 interfaces eth1 unit 0", `belongs to logical system "LS1"`},
		{"set logical-systems LS2 interfaces eth0 unit 0", `is in zone "trust"`},
		{"set security zones security-zone trust interfaces eth1", `belongs to logical system "LS1"`},
		{"set interfaces eth1 unit 0 vrf blue", `belongs to logical system "LS1"`},
		// The root system reaches a logical system through logical-systems only.
		{"set security zones security-zone LS1.dmz", `belongs to logical system "LS1"`},
		{"set security address-book global address LS2.x 10.0.0.1/32", `belongs to logical system "LS2"`},
		{"set applications application LS1.x protocol tcp destination-port 1", `belongs to logical system "LS1"`},
		{"set routing-instances LS1.default interface eth8", `routing table of logical system "LS1"`},
		{"set vrf LS1.default table 77", `routing table of logical system "LS1"`},
		// Permissions are roles.
		{"set system login class c1 permissions all", "system rbac user"},
	} {
		c := lsysConfig(t)
		before := lsysJSON(t, c)
		err := c.ApplyConfigLine(tc.line)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %s", tc.line, err, tc.want)
		}
		// A command of the root system is applied to a copy by its callers, as
		// before; one of a logical system changes nothing when it fails.
		if got := lsysJSON(t, c); got != before && strings.Contains(tc.line, " logical-systems ") {
			t.Errorf("%s: a rejected command changed the configuration", tc.line)
		}
	}
	c := NewDefault()
	applyLines(t, &c, "set security zones security-zone LS1.dmz")
	if err := c.ApplyConfigLine("set logical-systems LS1"); err == nil || !strings.Contains(err.Error(), `zone "LS1.dmz" of the root system`) {
		t.Fatalf("a logical system took over a zone of the root system: %v", err)
	}
}

func TestLogicalSystemValidation(t *testing.T) {
	for _, tc := range []struct {
		lines []string
		want  string
	}{
		// A logical system uses its own objects only.
		{[]string{"set logical-systems LS2 security policies from-zone trust to-zone untrust policy p match destination-address web"}, `"LS2.web"`},
		{[]string{"set logical-systems LS2 security zones security-zone untrust interfaces eth9"}, "not an interface of the logical system"},
		{[]string{"delete logical-systems LS1 interfaces eth1 unit 0"}, "not an interface of the logical system"},
		{[]string{"set logical-systems LS2 security zones security-zone untrust screen s1"}, `"LS2.s1"`},
		// Nothing outside a logical system uses what is inside it.
		{[]string{"set security policies from-zone trust to-zone LS1.trust policy x match application any", "set security policies from-zone trust to-zone LS1.trust policy x then permit"}, "cannot be used outside it"},
		{[]string{"set security policies from-zone trust to-zone untrust policy p match destination-address LS1.web"}, "cannot be used outside it"},
		// Profiles and classes.
		{[]string{"set system security-profile gold policy maximum 1 reserved 1"}, "more than the maximum 1"},
		{[]string{"set system security-profile silver logical-system LS1"}, "already has security-profile"},
		{[]string{"set system security-profile gold logical-system LS9"}, `logical system "LS9" is not defined`},
		{[]string{"set system security-profile gold policy maximum 5000 reserved 5000"}, "more than the 4096 the firewall holds"},
		{[]string{"set system security-profile gold flow-session maximum 200000 reserved 200000"}, "more than the 100000 the firewall holds"},
		{[]string{"set system security-profile gold zone maximum 3 reserved 4"}, "more than its maximum"},
		{[]string{"set system login user bob class nobody"}, `class "nobody" is not defined`},
		{[]string{"delete logical-systems LS1"}, `logical system "LS1" is not defined`},
	} {
		c := lsysConfig(t)
		applyLines(t, &c, tc.lines...)
		c.Normalize()
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: Validate = %v, want %s", tc.lines, err, tc.want)
		}
	}
	// A stored configuration is checked as well as an entered one.
	c := lsysConfig(t)
	c.Policies = append(c.Policies, Policy{Name: "leak", FromZone: "LS1.trust", ToZone: "LS2.trust", Application: "any", Action: "permit"})
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), `zone "LS2.trust" is not one of its own`) {
		t.Fatalf("policy between logical systems: %v", err)
	}
	c = lsysConfig(t)
	c.InterfaceVRFs["eth5"] = "LS1.default"
	c.Interfaces["eth5"] = "trust"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "table of logical system") {
		t.Fatalf("interface put into the table of a logical system: %v", err)
	}
	// An interface of a logical system is neither bridged nor bonded.
	c = lsysConfig(t)
	c.BridgeDomains = map[string]*BridgeDomain{"bd1": {Name: "bd1", DomainID: 10, Members: []string{"eth1"}}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), `cannot be a member of bridge-domain "bd1"`) {
		t.Fatalf("bridged interface of a logical system: %v", err)
	}
	c = lsysConfig(t)
	c.Bonds = map[string]BondSpec{"ae0": {Mode: "lacp", Members: []string{"eth3"}}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), `cannot be a member of bond "ae0"`) {
		t.Fatalf("bonded interface of a logical system: %v", err)
	}
	// The data plane numbers at most 32 logical systems.
	c = lsysConfig(t)
	for i := 0; i < 31; i++ {
		applyLines(t, &c, fmt.Sprintf("set logical-systems T%d", i))
	}
	c.Normalize()
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "33 logical systems are configured") {
		t.Fatalf("33 logical systems: %v", err)
	}
	applyLines(t, &c, "delete logical-systems T0")
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("32 logical systems: %v", err)
	}
}

func TestLogicalSystemLoginAndProfile(t *testing.T) {
	c := lsysConfig(t)
	if got := c.UserLogicalSystem("alice"); got != "LS1" {
		t.Fatalf("alice works in %q", got)
	}
	if got := c.UserLogicalSystem("bob"); got != "" {
		t.Fatalf("bob works in %q", got)
	}
	if name, p := c.SystemSecurityProfile("LS1"); name != "gold" || p.Limits[ResourceSession] != (ResourceLimit{Maximum: 1000, Reserved: 100}) {
		t.Fatalf("LS1 profile %q %+v", name, p)
	}
	if name, _ := c.SystemSecurityProfile("LS2"); name != "" {
		t.Fatalf("LS2 profile %q", name)
	}
	for resource, want := range map[string]int{ResourceZone: 2, ResourcePolicy: 2, ResourceNATSource: 1, ResourceNATDest: 0, ResourceSession: 0} {
		if got := c.SystemResourceUse("LS1", resource); got != want {
			t.Errorf("LS1 uses %d %s, want %d", got, resource, want)
		}
	}
	if got := c.SystemResourceUse("", ResourcePolicy); got != 1 {
		t.Errorf("the root system uses %d policies", got)
	}
	applyLines(t, &c,
		"set system security-profile gold root-logical-system",
		"delete system security-profile gold policy reserved",
		"delete system security-profile gold logical-system LS1",
		"delete system login user alice",
	)
	if name, p := c.SystemSecurityProfile(""); name != "gold" || p.Limits[ResourcePolicy] != (ResourceLimit{Maximum: 10}) || len(p.LogicalSystems) != 0 {
		t.Fatalf("root profile %q %+v", name, p)
	}
	if c.UserLogicalSystem("alice") != "" {
		t.Fatal("alice is still bound")
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

// Every field that holds a name has to be known to lsysRename, or a logical
// system could reach an object of another system through it. A field added to
// one of these types has to be sorted into one of the two lists.
func TestLogicalSystemNameFieldsAreSorted(t *testing.T) {
	for _, tc := range []struct {
		value        any
		names, plain []string
	}{
		{Policy{},
			[]string{"FromZone", "ToZone", "Application", "SourceAddressBook", "SourceAddressRefs", "DestinationAddressBook", "DestinationAddressRefs"},
			[]string{"Name", "Protocol", "DestinationPort", "SourceAddress", "DestinationAddress", "Description", "SchedulerName", "LogSessionInit", "LogSessionClose", "Action", "Inspect", "Inactive", "DynamicApplications"}},
		{NATRule{},
			[]string{"Name", "RuleSet", "FromZone", "ToZone", "Application", "SourceAddressBook", "DestinationAddressBook", "TranslateSourcePool", "TranslateDestinationPool", "InternalZone", "ExternalZone"},
			[]string{"Kind", "Protocol", "DestinationPort", "SourceAddress", "DestinationAddress", "TranslateSource", "TranslateSourceInterface", "TranslateDestination", "TranslatePort", "PortRangeStart", "PortRangeEnd", "InternalAddress", "ExternalAddress"}},
		{NATRuleSet{}, []string{"Name", "FromZone", "ToZone"}, []string{"Kind"}},
		{ZoneProtection{}, []string{"AllowedSources"}, []string{"MaxSessions", "SessionRate", "SessionBurst", "PacketRate", "PacketBurst", "AntiSpoof"}},
		{NATPool{}, nil, []string{"Addresses", "PortRangeStart", "PortRangeEnd"}},
		{NamedAddress{}, nil, []string{"Addresses", "DNSNames"}},
		{AddressSet{}, []string{"Members"}, nil},
		{Application{}, nil, []string{"Protocol", "DestinationPort"}},
		{ApplicationSet{}, []string{"Members"}, nil},
	} {
		known := stringSet(append(append([]string(nil), tc.names...), tc.plain...))
		typ := reflect.TypeOf(tc.value)
		if typ.NumField() != len(known) {
			t.Errorf("%s: %d fields, %d sorted", typ.Name(), typ.NumField(), len(known))
		}
		for i := 0; i < typ.NumField(); i++ {
			if !known[typ.Field(i).Name] {
				t.Errorf("%s.%s is not sorted into names or plain values", typ.Name(), typ.Field(i).Name)
			}
		}
		// A name field really is renamed.
		v := reflect.New(typ).Elem()
		for _, name := range tc.names {
			f := v.FieldByName(name)
			if f.Kind() == reflect.String {
				f.SetString("n")
			} else {
				f.Set(reflect.ValueOf([]string{"n"}))
			}
		}
		var c Config
		switch x := v.Interface().(type) {
		case Policy:
			c.Policies = []Policy{x}
		case NATRule:
			c.NATRules = []NATRule{x}
		case NATRuleSet:
			c.NATRuleSets = map[string]*NATRuleSet{"source/n": &x}
		case ZoneProtection:
			c.ZoneProtections = map[string]ZoneProtection{"n": x}
		case AddressSet:
			c.AddressSets = map[string]AddressSet{"n": x}
		case ApplicationSet:
			c.ApplicationSets = map[string]ApplicationSet{"n": x}
		default:
			continue
		}
		c.lsysRename(lsysMangle("X"))
		var got reflect.Value
		switch v.Interface().(type) {
		case Policy:
			got = reflect.ValueOf(c.Policies[0])
		case NATRule:
			got = reflect.ValueOf(c.NATRules[0])
		case NATRuleSet:
			got = reflect.ValueOf(*c.NATRuleSets["source/X.n"])
		case ZoneProtection:
			got = reflect.ValueOf(c.ZoneProtections["X.n"])
		case AddressSet:
			got = reflect.ValueOf(c.AddressSets["X.n"])
		case ApplicationSet:
			got = reflect.ValueOf(c.ApplicationSets["X.n"])
		}
		for _, name := range tc.names {
			f := got.FieldByName(name)
			if f.Kind() == reflect.String && f.String() != "X.n" || f.Kind() == reflect.Slice && f.Index(0).String() != "X.n" {
				t.Errorf("%s.%s is not renamed: %v", typ.Name(), name, f)
			}
		}
	}
	// The parts of a configuration a logical system owns. Every other field
	// belongs to the root system; a new one has to be listed here first.
	owned := stringSet([]string{"Zones", "Interfaces", "ZoneProtections", "ZoneScreens", "ScreenProfiles", "AddressBooks",
		"NamedAddresses", "AddressSets", "Applications", "ApplicationSets", "NATPools", "NATRuleSets", "NATRules", "Policies"})
	part := reflect.ValueOf(lsysConfig(t).lsysPart())
	for i := 0; i < part.NumField(); i++ {
		name := part.Type().Field(i).Name
		if owned[name] == part.Field(i).IsZero() && name != "Suricata" && name != "Flow" {
			t.Errorf("Config.%s: owned by a logical system = %v, in the part = %v", name, owned[name], !part.Field(i).IsZero())
		}
	}
	if got := reflect.TypeOf(Config{}).NumField(); got != 56 {
		t.Errorf("Config has %d fields: decide whether a logical system owns the new one, then change this number", got)
	}
}

func TestLogicalSystemViewShowsOneSystem(t *testing.T) {
	c := lsysConfig(t)
	var want []string
	for _, line := range strings.Split(c.RenderSet(), "\n") {
		verb, path, _ := strings.Cut(line, " ")
		if rest, ok := strings.CutPrefix(path, "logical-systems LS1 "); ok && !strings.HasPrefix(rest, "interfaces ") && !strings.HasPrefix(rest, "table ") {
			want = append(want, verb+" "+rest)
		}
	}
	view := c.LogicalSystemView("LS1")
	if got := strings.Split(strings.TrimSpace(view.RenderSet()), "\n"); !reflect.DeepEqual(got, want) {
		t.Fatalf("view of LS1:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// The view survives a copy, and is what the logical system enters.
	if got := view.Clone().RenderSet(); got != view.RenderSet() {
		t.Fatalf("a copy of the view renders\n%s", got)
	}
	sub := NewDefault()
	applyLines(t, &sub, want...)
	back := c.Clone()
	if err := back.ReplaceLogicalSystem("LS1", sub); err != nil {
		t.Fatal(err)
	}
	back.Normalize()
	if diff := Diff(c, back); diff != "" {
		t.Fatalf("the view does not read back:\n%s", diff)
	}
	for _, word := range []string{"LS2", "host-name", "security-profile", "login", "192.0.2.10"} {
		if strings.Contains(view.RenderSet(), word) || strings.Contains(view.Render(), word) {
			t.Errorf("the view of LS1 holds %q:\n%s", word, view.RenderSet())
		}
	}

	root := c.LogicalSystemView("")
	if len(root.Zones) != 2 || len(root.Policies) != 1 || len(root.NATRules) != 1 || root.NamedAddresses["web"].Addresses[0] != "192.0.2.10/32" {
		t.Fatalf("view of the root system: zones %v, %d policies, %d NAT rules", root.Zones, len(root.Policies), len(root.NATRules))
	}
	for _, p := range root.Policies {
		if c.LogicalSystemOf(p.FromZone) != "" {
			t.Errorf("the view of the root system holds policy %s", p.Key())
		}
	}
	if plain := NewDefault(); !reflect.DeepEqual(plain.LogicalSystemView(""), plain) {
		t.Errorf("a configuration without logical systems is not its own root view")
	}
}

func TestReplaceLogicalSystemChangesOneSystem(t *testing.T) {
	c := lsysConfig(t)
	before := c.RenderSet()
	sub := c.LogicalSystemConfig("LS1")
	applyLines(t, &sub,
		"set security policies from-zone trust to-zone untrust policy r match source-address any destination-address any application any",
		"set security policies from-zone trust to-zone untrust policy r then permit",
		"set routing-options static route 10.9.0.0/16 next-hop 10.2.0.9")
	next := c.Clone()
	if err := next.ReplaceLogicalSystem("LS1", sub); err != nil {
		t.Fatal(err)
	}
	next.Normalize()
	if err := next.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.RenderSet() != before {
		t.Fatalf("ReplaceLogicalSystem changed the configuration it copied")
	}
	if out := c.DiffOutsideLogicalSystem(next, "LS1"); out != "" {
		t.Fatalf("a change of LS1 shows outside it:\n%s", out)
	}
	if !strings.Contains(next.RenderSet(), "set logical-systems LS1 security policies from-zone trust to-zone untrust policy r then permit") ||
		!strings.Contains(next.RenderSet(), "set logical-systems LS1 routing-options static route 10.9.0.0/16 next-hop 10.2.0.9") {
		t.Fatalf("the change is missing:\n%s", next.RenderSet())
	}
	for _, other := range []string{"LS2", ""} {
		if out := c.DiffOutsideLogicalSystem(next, other); other != "" && out == "" {
			t.Errorf("a change of LS1 does not show outside %q", other)
		}
	}
	// Each of these is outside what LS1 owns.
	for _, line := range []string{
		"set logical-systems LS2 security zones security-zone dmz",
		"set security zones security-zone dmz",
		"set system host-name other",
		"set logical-systems LS1 table 4000",
		"delete logical-systems LS1 interfaces eth2 unit 100",
		"delete system login user alice",
	} {
		changed := next.Clone()
		if line == "delete logical-systems LS1 interfaces eth2 unit 100" {
			applyLines(t, &changed, "delete logical-systems LS1 security zones security-zone untrust interfaces eth2.100")
		}
		applyLines(t, &changed, line)
		changed.Normalize()
		if out := c.DiffOutsideLogicalSystem(changed, "LS1"); out == "" {
			t.Errorf("%s: not reported as a change outside LS1", line)
		}
	}

	bad := c.LogicalSystemConfig("LS1")
	bad.Hostname = "tenant"
	if err := next.ReplaceLogicalSystem("LS1", bad); err == nil || !strings.Contains(err.Error(), "root system") {
		t.Errorf("a host name in a logical system: %v", err)
	}
	if err := next.ReplaceLogicalSystem("LS9", sub); err == nil {
		t.Errorf("an undefined logical system was replaced")
	}
}

func TestReplaceLogicalSystemKeepsTheInterfacesOfOthers(t *testing.T) {
	c := lsysConfig(t)
	for _, iface := range []string{"eth3", "eth0", "eth7"} {
		sub := c.LogicalSystemConfig("LS1")
		applyLines(t, &sub, "set security zones security-zone trust interfaces "+iface)
		next := c.Clone()
		err := next.ReplaceLogicalSystem("LS1", sub)
		if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("interface %q is not an interface of the logical system", iface)) {
			t.Errorf("%s in a zone of LS1: %v", iface, err)
		}
		if next.RenderSet() != c.RenderSet() {
			t.Errorf("%s: a refused replacement changed the configuration", iface)
		}
	}
}

// The views of a logical system are what a commit of its user merges: the
// statements of the view have to come back as the same view.
func TestLogicalSystemViewsMerge(t *testing.T) {
	c := lsysConfig(t)
	mineWhole, theirsWhole := c.Clone(), c.Clone()
	applyLines(t, &mineWhole,
		"set logical-systems LS1 security address-book global address db 10.1.0.20/32",
		"set logical-systems LS1 routing-options static route 10.9.0.0/16 next-hop 10.2.0.9",
		"activate logical-systems LS1 security policies from-zone trust to-zone untrust policy q")
	applyLines(t, &theirsWhole,
		"set logical-systems LS1 applications application app9000 protocol tcp destination-port 9000",
		"set logical-systems LS1 security nat source rule-set rs rule r2 match source-address 10.1.1.0/24",
		"set logical-systems LS1 security nat source rule-set rs rule r2 then source-nat interface",
		"set logical-systems LS2 security zones security-zone dmz",
		"set system host-name other")
	for _, w := range []*Config{&mineWhole, &theirsWhole} {
		w.Normalize()
		if err := w.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	base, mine, theirs := c.LogicalSystemView("LS1"), mineWhole.LogicalSystemView("LS1"), theirsWhole.LogicalSystemView("LS1")
	merged, conflicts, err := Merge3(base, mine, theirs)
	if err != nil || len(conflicts) > 0 {
		t.Fatalf("Merge3: %v, %v", conflicts, err)
	}
	next := theirsWhole.Clone()
	if err := next.ReplaceLogicalSystem("LS1", merged); err != nil {
		t.Fatal(err)
	}
	next.Normalize()
	if err := next.Validate(); err != nil {
		t.Fatal(err)
	}
	if out := theirsWhole.DiffOutsideLogicalSystem(next, "LS1"); out != "" {
		t.Fatalf("the merge changed the configuration outside LS1:\n%s", out)
	}
	want := stringSet(strings.Split(strings.TrimSpace(theirs.RenderSet()), "\n"))
	want["set security address-book global address db 10.1.0.20/32"] = true
	want["set routing-options static route 10.9.0.0/16 next-hop 10.2.0.9"] = true
	delete(want, "deactivate security policies from-zone trust to-zone untrust policy q")
	got := stringSet(strings.Split(strings.TrimSpace(next.LogicalSystemView("LS1").RenderSet()), "\n"))
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the merged logical system:\n%s\nwant the statements:\n%v", next.LogicalSystemView("LS1").RenderSet(), want)
	}

	// The same statement changed on both sides.
	other := c.Clone()
	applyLines(t, &other, "delete logical-systems LS1 security policies from-zone trust to-zone untrust policy q")
	other.Normalize()
	_, conflicts, err = Merge3(base, mine, other.LogicalSystemView("LS1"))
	if err != nil || len(conflicts) != 1 || !strings.Contains(conflicts[0].String(), "policy q") || strings.Contains(conflicts[0].String(), "LS1") {
		t.Fatalf("Merge3 of a policy activated here and deleted there: %v, %v", conflicts, err)
	}
	kept, notes, err := Rebase(base, mine, other.LogicalSystemView("LS1"))
	if err != nil || len(notes) != 1 {
		t.Fatalf("Rebase: %v, %v", notes, err)
	}
	if !strings.Contains(kept.RenderSet(), "set security policies from-zone trust to-zone untrust policy q then deny") || strings.Contains(kept.RenderSet(), "deactivate") {
		t.Fatalf("Rebase did not keep the change made here:\n%s", kept.RenderSet())
	}
}

func TestLogicalSystemLocalText(t *testing.T) {
	for _, tc := range [][3]string{
		{"LS1", `policy LS1.trust/LS1.untrust/p: zone "LS1.dmz" is not defined`, `policy trust/untrust/p: zone "dmz" is not defined`},
		{"LS1", "LS1.LS1.web and XLS1.web and LS10.web and LS1.default", "LS1.web and XLS1.web and LS10.web and default"},
		{"LS1", "nat rule LS2.r1, address a.LS1.b", "nat rule LS2.r1, address a.LS1.b"},
		{"LS1", "logical-systems LS1: nothing", "logical-systems LS1: nothing"},
		{"", "LS1.trust", "LS1.trust"},
	} {
		if got := LogicalSystemLocalText(tc[0], tc[1]); got != tc[2] {
			t.Errorf("LogicalSystemLocalText(%q, %q) = %q, want %q", tc[0], tc[1], got, tc[2])
		}
	}
}
