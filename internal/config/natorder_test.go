package config

import (
	"strings"
	"testing"
)

func natOrderConfig(t *testing.T, lines ...string) Config {
	t.Helper()
	c := NewDefault()
	applyLines(t, &c,
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone dmz",
	)
	applyLines(t, &c, lines...)
	c.EnsureDefaults()
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	return c
}

func natKeys(c Config) string {
	var keys []string
	for _, n := range c.NATRules {
		keys = append(keys, natRuleKey(n))
	}
	return strings.Join(keys, " ")
}

func sourceRuleSet(name, from, to string, rules ...string) []string {
	base := "set security nat source rule-set " + name
	out := []string{base + " from zone " + from, base + " to zone " + to}
	for _, r := range rules {
		out = append(out, sourceRule(name, r)...)
	}
	return out
}

func sourceRule(ruleSet, name string) []string {
	base := "set security nat source rule-set " + ruleSet + " rule " + name
	return []string{base + " match source-address 192.0.2.0/24", base + " then source-nat address 198.51.100.1"}
}

func destinationRuleSet(name, from, rule string) []string {
	base := "set security nat destination rule-set " + name
	return []string{
		base + " from zone " + from,
		base + " to zone trust",
		base + " rule " + rule + " match destination-address 198.51.100.20/32",
		base + " rule " + rule + " then destination-nat address 192.0.2.20",
	}
}

func staticRuleSet(name, from, rule, external, internal string) []string {
	base := "set security nat static rule-set " + name
	return []string{
		base + " from zone " + from,
		base + " to zone trust",
		base + " rule " + rule + " match destination-address " + external,
		base + " rule " + rule + " then static-nat prefix " + internal,
	}
}

func join(groups ...[]string) []string {
	var out []string
	for _, g := range groups {
		out = append(out, g...)
	}
	return out
}

func loadText(t *testing.T, text string) Config {
	t.Helper()
	c := NewDefault()
	loadHierarchy(t, &c, text, nil)
	c.EnsureDefaults()
	c.Normalize()
	return c
}

func TestNATOrderMattersOnlyForRulesThatMeet(t *testing.T) {
	snat := func(from, to string) NATRule { return NATRule{Kind: "snat", FromZone: from, ToZone: to} }
	dnat := func(from string) NATRule { return NATRule{Kind: "dnat", FromZone: from, ToZone: "trust"} }
	static := func(internal, external string) NATRule {
		return NATRule{Kind: "static", InternalZone: internal, ExternalZone: external}
	}
	twice := NATRule{Kind: "twice", FromZone: "trust", ToZone: "dmz"}
	for _, tc := range []struct {
		name string
		a, b NATRule
		want bool
	}{
		{"source rules of one zone pair", snat("trust", "untrust"), snat("trust", "untrust"), true},
		{"source rules of other destination zones", snat("trust", "untrust"), snat("trust", "dmz"), false},
		{"source rules of other source zones", snat("trust", "untrust"), snat("dmz", "untrust"), false},
		{"destination rules of one zone", dnat("untrust"), dnat("untrust"), true},
		{"destination rules of other zones", dnat("untrust"), dnat("dmz"), false},
		{"source and destination rules", snat("untrust", "trust"), dnat("untrust"), false},
		{"static and destination rules of the external zone", static("trust", "untrust"), dnat("untrust"), true},
		{"static and destination rules of other zones", static("trust", "untrust"), dnat("dmz"), false},
		{"static and source rules of the zone pair", static("trust", "untrust"), snat("trust", "untrust"), true},
		{"static and source rules of other zone pairs", static("trust", "untrust"), snat("dmz", "untrust"), false},
		{"static rules of one external zone", static("trust", "untrust"), static("dmz", "untrust"), true},
		{"twice and destination rules of one zone", twice, dnat("trust"), true},
		{"twice and source rules of the zone pair", twice, snat("trust", "dmz"), true},
		{"twice and source rules of other zone pairs", twice, snat("trust", "untrust"), false},
		{"a zone that is not set yet", snat("trust", ""), snat("trust", "untrust"), true},
		{"a kind that is not known", NATRule{Kind: "other"}, dnat("dmz"), true},
	} {
		if got := natOrderMatters(tc.a, tc.b); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
		if got := natOrderMatters(tc.b, tc.a); got != tc.want {
			t.Errorf("%s, swapped: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A new rule goes after the last rule of its rule-set, so the set language
// itself never interleaves the rules of rule-sets.
func TestSetKeepsTheRulesOfARuleSetTogether(t *testing.T) {
	c := natOrderConfig(t, join(
		sourceRuleSet("a", "trust", "untrust", "r1"),
		sourceRuleSet("b", "trust", "untrust", "r1"),
		sourceRule("a", "r2"),
	)...)
	if got, want := natKeys(c), "source/a/r1 source/a/r2 source/b/r1"; got != want {
		t.Fatalf("order = %s, want %s", got, want)
	}
}

func TestSetTextKeepsTheOrderOfFlatAndRuleSetNATRules(t *testing.T) {
	c := natOrderConfig(t, join(
		[]string{"set security nat snat flat1 from-zone trust to-zone untrust protocol tcp destination-port 443 translate source 198.51.100.9"},
		sourceRuleSet("a", "trust", "untrust", "r1"),
		[]string{"set security nat snat flat2 from-zone trust to-zone untrust protocol any translate source 198.51.100.8"},
		sourceRule("a", "r2"),
	)...)
	want := "//flat1 source/a/r1 source/a/r2 //flat2"
	if got := natKeys(c); got != want {
		t.Fatalf("order = %s, want %s", got, want)
	}
	back := NewDefault()
	if err := back.ApplyConfigContent(c.RenderSet()); err != nil {
		t.Fatalf("ApplyConfigContent: %v", err)
	}
	if got := natKeys(back); got != want {
		t.Errorf("order read back = %s, want %s", got, want)
	}
	if text := c.RenderSetMasked(nil); strings.Contains(text, "#") {
		t.Errorf("the set text has a comment:\n%s", text)
	}
	// The curly-brace format has one block for each level, which would put
	// flat2 before the rule-set. The rules are written in their order.
	text := c.RenderSubtree(nil)
	if !strings.Contains(text, natOrderNote) || strings.Contains(text, "Warning") {
		t.Fatalf("the hierarchy does not note the order:\n%s", text)
	}
	if got := natKeys(loadText(t, text)); got != want {
		t.Errorf("order read back from the hierarchy = %s, want %s", got, want)
	}
}

func TestHierarchyGroupsNATRulesThatNeverMeet(t *testing.T) {
	c := natOrderConfig(t, join(
		sourceRuleSet("a", "trust", "untrust", "r1"),
		destinationRuleSet("d", "untrust", "r1"),
		sourceRuleSet("b", "dmz", "untrust", "r1"),
	)...)
	if got, want := natKeys(c), "source/a/r1 destination/d/r1 source/b/r1"; got != want {
		t.Fatalf("order = %s, want %s", got, want)
	}
	text := c.RenderSubtree(nil)
	if strings.Contains(text, "#") || strings.Count(text, "        source {") != 1 {
		t.Fatalf("the source rule-sets are not in one block:\n%s", text)
	}
	back := loadText(t, text)
	if got, want := natKeys(back), "source/a/r1 source/b/r1 destination/d/r1"; got != want {
		t.Errorf("order read back = %s, want %s", got, want)
	}
	if !natOrderKept(c.NATRules, strings.Fields(natKeys(back))) {
		t.Errorf("the order read back changes the rule a packet matches")
	}
	// The order of rules that never meet is not a change.
	if diff := Diff(c, back); diff != "" {
		a, _ := c.Marshal()
		b, _ := back.Marshal()
		t.Errorf("Diff after reading the text back:\n%s\n%s\n%s", diff, a, b)
	}
	back.NATRuleSets[natRuleSetKey("source", "b")].FromZone = "trust"
	back.Normalize()
	if diff := Diff(c, back); !strings.Contains(diff, "zone") {
		t.Errorf("Diff of a changed zone:\n%s", diff)
	}
}

func TestHierarchyKeepsTheOrderOfNATRulesThatMeet(t *testing.T) {
	// A packet from untrust to 198.51.100.20 matches the destination rule
	// and the rule of static rule-set s2; the destination rule is first.
	c := natOrderConfig(t, join(
		staticRuleSet("s1", "untrust", "r1", "198.51.100.30", "192.0.2.30"),
		destinationRuleSet("d", "untrust", "r1"),
		staticRuleSet("s2", "untrust", "r1", "198.51.100.20", "192.0.2.21"),
	)...)
	want := "static/s1/r1 destination/d/r1 static/s2/r1"
	if got := natKeys(c); got != want {
		t.Fatalf("order = %s, want %s", got, want)
	}
	for _, ctx := range [][]string{nil, {"security"}, {"security", "nat"}} {
		text := c.RenderSubtree(ctx)
		if !strings.Contains(text, natOrderNote) || strings.Contains(text, "Warning") {
			t.Fatalf("%v: the hierarchy does not note the order:\n%s", ctx, text)
		}
		back := natOrderConfig(t)
		loadHierarchy(t, &back, text, ctx)
		if got := natKeys(back); got != want {
			t.Errorf("%v: order read back = %s, want %s", ctx, got, want)
		}
	}
	// One kind alone has nothing to keep apart.
	if text := c.RenderSubtree([]string{"security", "nat", "static"}); strings.Contains(text, "#") {
		t.Errorf("the static rule-sets are written with a comment:\n%s", text)
	}
	hier, set, err := c.RenderPath(nil, []string{"security", "nat"})
	if err != nil || !strings.Contains(hier, natOrderNote) || strings.Contains(set, "#") {
		t.Errorf("RenderPath: err=%v\n%s\n%s", err, hier, set)
	}
}

// An API takes the rules in any order. Rules of rule-sets that match the same
// traffic can then alternate, which no text keeps: both formats say so.
func TestTextWarnsOfNATRulesThatALoadWouldReorder(t *testing.T) {
	c := natOrderConfig(t, join(
		sourceRuleSet("a", "trust", "untrust", "r1", "r2"),
		sourceRuleSet("b", "trust", "untrust", "r1"),
	)...)
	for _, ctx := range [][]string{nil, {"security", "nat", "source"}} {
		if text := c.RenderSubtree(ctx) + c.RenderSetMasked(ctx); strings.Contains(text, "#") {
			t.Fatalf("%v: rule-sets that are not interleaved are written with a comment:\n%s", ctx, text)
		}
	}
	c.NATRules[1], c.NATRules[2] = c.NATRules[2], c.NATRules[1]
	if err := c.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	for _, ctx := range [][]string{nil, {"security", "nat", "source"}} {
		hier, set := c.RenderSubtree(ctx), c.RenderSetMasked(ctx)
		if !strings.HasPrefix(set, natOrderWarning) {
			t.Errorf("%v: the set text does not warn:\n%s", ctx, set)
		}
		if !strings.Contains(hier, natOrderWarning) || strings.Count(hier, "rule-set a {") != 3 {
			t.Errorf("%v: the hierarchy does not warn and show the order:\n%s", ctx, hier)
		}
		// The comments are not statements.
		back := natOrderConfig(t)
		loadHierarchy(t, &back, hier, ctx)
		if got, want := natKeys(back), "source/a/r1 source/a/r2 source/b/r1"; got != want {
			t.Errorf("%v: order read back = %s, want %s", ctx, got, want)
		}
	}
	hier, set, err := c.RenderPath(nil, []string{"security", "nat", "source"})
	if err != nil || !strings.Contains(hier, natOrderWarning) || !strings.HasPrefix(set, natOrderWarning) {
		t.Errorf("RenderPath: err=%v\n%s\n%s", err, hier, set)
	}
	// One rule-set alone is in order.
	hier, set, err = c.RenderPath(nil, []string{"security", "nat", "source", "rule-set", "a"})
	if err != nil || strings.Contains(hier+set, "#") {
		t.Errorf("RenderPath of one rule-set: err=%v\n%s\n%s", err, hier, set)
	}
	// Rule-sets of zone pairs that differ can alternate: no packet sees both.
	c.NATRuleSets[natRuleSetKey("source", "b")].FromZone = "dmz"
	c.Normalize()
	if text := c.RenderSubtree(nil) + c.RenderSetMasked(nil); strings.Contains(text, "#") {
		t.Errorf("rule-sets that never meet are written with a comment:\n%s", text)
	}
}
