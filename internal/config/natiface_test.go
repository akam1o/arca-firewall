package config

import (
	"encoding/json"
	"strings"
	"testing"
)

const natIfaceRule = "set security nat source rule-set out rule r1"

func natIfaceLines(then string) []string {
	return []string{
		"set security nat source rule-set out from zone trust",
		"set security nat source rule-set out to zone untrust",
		natIfaceRule + " match source-address 192.0.2.0/24",
		natIfaceRule + " then " + then,
	}
}

func TestSourceNATInterfaceSetRenderAndRoundTrip(t *testing.T) {
	c := natOrderConfig(t, natIfaceLines("source-nat interface")...)
	if len(c.NATRules) != 1 {
		t.Fatalf("rules: %+v", c.NATRules)
	}
	n := c.NATRules[0]
	if !n.TranslateSourceInterface || n.TranslateSource != "" || n.TranslateSourcePool != "" || n.Kind != "snat" {
		t.Fatalf("rule: %+v", n)
	}
	set := c.RenderSet()
	if !strings.Contains(set, natIfaceRule+" then source-nat interface\n") {
		t.Fatalf("display set lacks the statement:\n%s", set)
	}
	if got := c.NATTranslationText(n); got != "source interface:1024-65535" {
		t.Fatalf("translation text: %q", got)
	}

	back := NewDefault()
	for _, line := range strings.Split(strings.TrimSpace(set), "\n") {
		if err := back.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	back.EnsureDefaults()
	back.Normalize()
	if back.RenderSet() != set {
		t.Fatalf("display set changed when read back:\nwant:\n%s\ngot:\n%s", set, back.RenderSet())
	}

	text := c.Render()
	if !strings.Contains(text, "interface;") {
		t.Fatalf("show configuration lacks the statement:\n%s", text)
	}
	braces := loadText(t, text)
	if err := braces.Validate(); err != nil {
		t.Fatalf("Validate after load: %v", err)
	}
	if braces.RenderSet() != set {
		t.Fatalf("show configuration changed when loaded:\nwant:\n%s\ngot:\n%s", set, braces.RenderSet())
	}

	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"translate_source_interface":true`) {
		t.Fatalf("JSON lacks the field: %s", raw)
	}
	var fromJSON Config
	if err := json.Unmarshal(raw, &fromJSON); err != nil {
		t.Fatal(err)
	}
	fromJSON.Normalize()
	if fromJSON.RenderSet() != set {
		t.Fatalf("JSON changed the configuration:\n%s", fromJSON.RenderSet())
	}
}

func TestSourceNATInterfaceKeepsItsPortRange(t *testing.T) {
	c := natOrderConfig(t, natIfaceLines("source-nat interface port-range 20000-20999")...)
	n := c.NATRules[0]
	if !n.TranslateSourceInterface || n.PortRangeStart != 20000 || n.PortRangeEnd != 20999 {
		t.Fatalf("rule: %+v", n)
	}
	if !strings.Contains(c.RenderSet(), natIfaceRule+" then source-nat interface port-range 20000-20999\n") {
		t.Fatalf("display set:\n%s", c.RenderSet())
	}
	if got := c.NATTranslationText(n); got != "source interface:20000-20999" {
		t.Fatalf("translation text: %q", got)
	}
}

// interface, pool and address are one choice as in Junos: the statement
// entered last replaces the others.
func TestSourceNATInterfacePoolAndAddressReplaceEachOther(t *testing.T) {
	for _, tc := range []struct {
		name  string
		lines []string
		want  string
	}{
		{"address then interface", []string{
			natIfaceRule + " then source-nat address 198.51.100.1",
			natIfaceRule + " then source-nat interface",
		}, "then source-nat interface"},
		{"pool then interface", []string{
			natIfaceRule + " then source-nat pool p",
			natIfaceRule + " then source-nat interface",
		}, "then source-nat interface"},
		{"interface then address", []string{
			natIfaceRule + " then source-nat interface",
			natIfaceRule + " then source-nat address 198.51.100.1",
		}, "then source-nat address 198.51.100.1"},
		{"interface then pool", []string{
			natIfaceRule + " then source-nat interface",
			natIfaceRule + " then source-nat pool p",
		}, "then source-nat pool p"},
		{"interface then translate source", []string{
			natIfaceRule + " then source-nat interface",
			natIfaceRule + " then translate source 198.51.100.1",
		}, "then source-nat address 198.51.100.1"},
		{"interface then translate source-pool", []string{
			natIfaceRule + " then source-nat interface",
			natIfaceRule + " then translate source-pool p",
		}, "then source-nat pool p"},
		{"interface then the flat form with an address", []string{
			natIfaceRule + " then source-nat interface",
			"set security nat snat r1 translate source 198.51.100.1",
		}, "then source-nat address 198.51.100.1"},
		{"interface then the flat form with a pool", []string{
			natIfaceRule + " then source-nat interface",
			"set security nat snat r1 translate source-pool p",
		}, "then source-nat pool p"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines := append([]string{
				"set security nat source pool p address 198.51.100.7",
				"set security nat source rule-set out from zone trust",
				"set security nat source rule-set out to zone untrust",
				natIfaceRule + " match source-address 192.0.2.0/24",
			}, tc.lines...)
			c := natOrderConfig(t, lines...)
			want := natIfaceRule + " " + tc.want + "\n"
			if !strings.Contains(c.RenderSet(), want) {
				t.Fatalf("want %q in:\n%s", want, c.RenderSet())
			}
			if strings.Count(c.RenderSet(), natIfaceRule+" then ") != 1 {
				t.Fatalf("more than one then statement:\n%s", c.RenderSet())
			}
		})
	}
}

func TestDeleteSourceNATInterface(t *testing.T) {
	for _, del := range []string{
		"delete security nat source rule-set out rule r1 then",
		"delete security nat source rule-set out rule r1 then source-nat",
		"delete security nat snat r1 translate",
	} {
		t.Run(del, func(t *testing.T) {
			c := natOrderConfig(t, natIfaceLines("source-nat interface")...)
			if err := c.ApplyConfigLine(del); err != nil {
				t.Fatalf("%s: %v", del, err)
			}
			if c.NATRules[0].TranslateSourceInterface {
				t.Fatalf("the rule still translates to the interface: %+v", c.NATRules[0])
			}
			if err := c.Validate(); err == nil {
				t.Fatal("a source rule without a translation passed Validate")
			}
		})
	}
}

func TestSourceNATInterfaceIsRejectedWhereItHasNoMeaning(t *testing.T) {
	base := func() Config {
		c := NewDefault()
		c.Zones = []string{"trust", "untrust"}
		c.NATPools = map[string]NATPool{"p": {Addresses: []string{"198.51.100.7"}}}
		c.NATRuleSets = map[string]*NATRuleSet{
			"source/out":     {Name: "out", Kind: "source", FromZone: "trust", ToZone: "untrust"},
			"destination/in": {Name: "in", Kind: "destination", FromZone: "untrust", ToZone: "trust"},
			"static/st":      {Name: "st", Kind: "static", FromZone: "untrust", ToZone: "trust"},
		}
		return c
	}
	ok := base()
	ok.NATRules = []NATRule{{Name: "r", RuleSet: "out", Kind: "snat", FromZone: "trust", ToZone: "untrust", Protocol: "any", TranslateSourceInterface: true}}
	ok.Normalize()
	if err := ok.Validate(); err != nil {
		t.Fatalf("the rule of a source rule-set was rejected: %v", err)
	}
	for _, tc := range []struct {
		name string
		rule NATRule
		want string
	}{
		{"with an address", NATRule{Name: "r", RuleSet: "out", Kind: "snat", FromZone: "trust", ToZone: "untrust", Protocol: "any",
			TranslateSourceInterface: true, TranslateSource: "198.51.100.1"}, "specify one of source-nat interface, pool and address"},
		{"with a pool", NATRule{Name: "r", RuleSet: "out", Kind: "snat", FromZone: "trust", ToZone: "untrust", Protocol: "any",
			TranslateSourceInterface: true, TranslateSourcePool: "p"}, "specify one of source-nat interface, pool and address"},
		{"a rule outside a rule-set", NATRule{Name: "r", Kind: "snat", FromZone: "trust", ToZone: "untrust", Protocol: "any",
			TranslateSourceInterface: true}, "source-nat interface takes a rule of a source rule-set"},
		{"twice", NATRule{Name: "r", Kind: "twice", FromZone: "trust", ToZone: "untrust", Protocol: "tcp", DestinationPort: 80,
			DestinationAddress: "203.0.113.10/32", TranslateSourceInterface: true, TranslateSource: "198.51.100.1",
			TranslateDestination: "192.0.2.20"}, "twice does not accept source-nat interface"},
		{"hairpin", NATRule{Name: "r", Kind: "hairpin", FromZone: "trust", ToZone: "trust", Protocol: "tcp", DestinationPort: 80,
			DestinationAddress: "203.0.113.10/32", TranslateSourceInterface: true, TranslateSource: "198.51.100.1",
			TranslateDestination: "192.0.2.20"}, "hairpin does not accept source-nat interface"},
		{"destination", NATRule{Name: "r", RuleSet: "in", Kind: "dnat", FromZone: "untrust", ToZone: "trust", Protocol: "tcp",
			DestinationPort: 80, DestinationAddress: "203.0.113.10/32", TranslateSourceInterface: true,
			TranslateDestination: "192.0.2.20"}, "dnat does not accept source translation"},
		{"static", NATRule{Name: "r", RuleSet: "st", Kind: "static", InternalZone: "trust", ExternalZone: "untrust",
			InternalAddress: "192.0.2.40", ExternalAddress: "203.0.113.40", TranslateSourceInterface: true}, "static"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := base()
			c.NATRules = []NATRule{tc.rule}
			c.Normalize()
			err := c.Validate()
			if err == nil {
				t.Fatalf("accepted: %+v", tc.rule)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q lacks %q", err, tc.want)
			}
		})
	}

	// The flat form cannot express the rule, so changing the kind of a
	// rule-set rule through it must not pass either.
	c := natOrderConfig(t, natIfaceLines("source-nat interface")...)
	if err := c.ApplyConfigLine("set security nat twice r1 protocol tcp destination-port 80 destination-address 203.0.113.10 translate destination 192.0.2.20"); err == nil {
		c.Normalize()
		if err := c.Validate(); err == nil {
			t.Fatalf("a twice rule with source-nat interface passed Validate:\n%s", c.RenderSet())
		}
	}
}

func TestSourceNATRequiresATranslation(t *testing.T) {
	c := natOrderConfig(t)
	applyLines(t, &c,
		"set security nat source rule-set out from zone trust",
		"set security nat source rule-set out to zone untrust",
	)
	err := c.ApplyConfigLine(natIfaceRule + " then source-nat")
	if err == nil || !strings.Contains(err.Error(), "source-nat requires interface, pool or address") {
		t.Fatalf("error: %v", err)
	}
	err = c.ApplyConfigLine(natIfaceRule + " then source-nat egress")
	if err == nil || !strings.Contains(err.Error(), `unknown keyword "egress"`) {
		t.Fatalf("error: %v", err)
	}
}

func TestTraceOfSourceNATInterfaceNamesNoAddress(t *testing.T) {
	// The configured addresses are not what decides: the trace leaves the
	// address to the data plane.
	c := natOrderConfig(t, append(natIfaceLines("source-nat interface"),
		"set security policies from-zone trust to-zone untrust policy allow then permit",
		"set interfaces host-eth2 unit 0 family inet address 198.51.100.3/24",
		"set security zones security-zone untrust interfaces host-eth2",
	)...)
	res, err := c.TraceFlow(TraceQuery{FromZone: "trust", ToZone: "untrust", Protocol: "tcp", Source: "192.0.2.10", SourcePort: 40000,
		Destination: "203.0.113.5", DestinationPort: 443})
	if err != nil {
		t.Fatal(err)
	}
	if res.NATRule != "r1" || res.NATKind != "snat" || res.TranslatedSource != TraceSourceInterface {
		t.Fatalf("trace: %+v", res)
	}
}
