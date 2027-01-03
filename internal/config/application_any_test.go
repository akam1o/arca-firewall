package config

import (
	"strings"
	"testing"
)

const anyPolicyPath = "security policies from-zone trust to-zone untrust policy p1"

func anyBase(t *testing.T) Config {
	t.Helper()
	c := NewDefault()
	applyLines(t, &c,
		"set security zones security-zone trust interfaces eth1",
		"set security zones security-zone untrust interfaces eth2",
	)
	return c
}

func anyFlows() []FlowQuery {
	return []FlowQuery{
		{FromZone: "trust", ToZone: "untrust", Protocol: "tcp", Source: "192.0.2.10", Destination: "198.51.100.10", DestinationPort: 443},
		{FromZone: "trust", ToZone: "untrust", Protocol: "tcp", Source: "192.0.2.10", Destination: "198.51.100.10", DestinationPort: 8080},
		{FromZone: "trust", ToZone: "untrust", Protocol: "udp", Source: "192.0.2.10", Destination: "198.51.100.10", DestinationPort: 53},
		{FromZone: "trust", ToZone: "untrust", Protocol: "icmp", Source: "192.0.2.10", Destination: "198.51.100.10"},
		{FromZone: "trust", ToZone: "untrust", Protocol: "icmpv6", Source: "2001:db8::10", Destination: "2001:db8:1::10"},
		{FromZone: "trust", ToZone: "untrust", Protocol: "esp", Source: "192.0.2.10", Destination: "198.51.100.10"},
		{FromZone: "untrust", ToZone: "trust", Protocol: "tcp", Source: "198.51.100.10", Destination: "192.0.2.10", DestinationPort: 443},
	}
}

func TestApplicationAnyMatchesWhatAPolicyWithoutApplicationMatches(t *testing.T) {
	withAny := anyBase(t)
	applyLines(t, &withAny,
		"set "+anyPolicyPath+" match application any",
		"set "+anyPolicyPath+" then permit",
	)
	omitted := anyBase(t)
	applyLines(t, &omitted, "set "+anyPolicyPath+" then permit")
	for _, c := range []Config{withAny, omitted} {
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	if p := withAny.Policies[0]; p.Application != "any" || p.Protocol != "" || p.DestinationPort != 0 {
		t.Fatalf("policy = %+v", p)
	}
	if len(withAny.Applications) != 0 || len(withAny.ApplicationSets) != 0 {
		t.Fatalf("application any created an object: %v %v", withAny.Applications, withAny.ApplicationSets)
	}
	got := withAny.UniquePolicyAppMatches(withAny.Policies[0])
	want := omitted.UniquePolicyAppMatches(omitted.Policies[0])
	if len(got) != 1 || len(want) != 1 || got[0].Protocol != want[0].Protocol || got[0].DestinationPort != want[0].DestinationPort {
		t.Fatalf("matches differ: any=%+v omitted=%+v", got, want)
	}
	for _, q := range anyFlows() {
		a, b := withAny.MatchFlow(q), omitted.MatchFlow(q)
		if a.Action != b.Action || (a.Winner == nil) != (b.Winner == nil) {
			t.Errorf("%+v: any=%s omitted=%s", q, a.Action, b.Action)
		}
		wantAction := "permit"
		if q.FromZone != "trust" {
			wantAction = "deny"
		}
		if a.Action != wantAction {
			t.Errorf("%+v: action %s, want %s", q, a.Action, wantAction)
		}
	}
	if r := withAny.MatchFlow(anyFlows()[0]); !strings.Contains(r.Reason, "application any") {
		t.Errorf("reason does not name the application: %s", r.Reason)
	}
}

func TestApplicationAnyIsShownAndReadBack(t *testing.T) {
	c := anyBase(t)
	applyLines(t, &c,
		"set "+anyPolicyPath+" match application any source-address 192.0.2.0/24",
		"set "+anyPolicyPath+" then permit",
	)
	set := c.RenderSet()
	if !strings.Contains(set, "set "+anyPolicyPath+" match application any source-address 192.0.2.0/24\n") {
		t.Fatalf("RenderSet:\n%s", set)
	}
	if strings.Contains(set, "set applications") {
		t.Fatalf("RenderSet defines an application:\n%s", set)
	}
	if text := c.Render(); !strings.Contains(text, "application any source-address 192.0.2.0/24;") {
		t.Fatalf("Render:\n%s", text)
	}
	if got := c.PolicyMatchText(c.Policies[0]); !strings.Contains(got, "application any") {
		t.Fatalf("PolicyMatchText = %q", got)
	}
	data, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"application": "any"`) {
		t.Fatalf("saved configuration:\n%s", data)
	}
	saved, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := saved.Validate(); err != nil {
		t.Fatal(err)
	}
	fromSet := NewDefault()
	if err := fromSet.ApplyConfigContent(set); err != nil {
		t.Fatal(err)
	}
	fromBraces := NewDefault()
	loadHierarchy(t, &fromBraces, c.Render(), nil)
	for name, other := range map[string]Config{"saved": saved, "display set": fromSet, "hierarchy": fromBraces} {
		if other.RenderSet() != set {
			t.Errorf("%s differs:\n%s\nwant:\n%s", name, other.RenderSet(), set)
		}
	}
}

func TestApplicationAnyIsNotCombinedWithProtocolOrPort(t *testing.T) {
	for _, match := range []string{
		"application any protocol tcp",
		"protocol tcp application any",
		"application any destination-port 443",
		"destination-port 443 application any",
		"protocol tcp destination-port 443 application any",
		"application any port 443",
	} {
		c := anyBase(t)
		err := c.ApplyConfigLine("set " + anyPolicyPath + " match " + match)
		if err == nil || !strings.Contains(err.Error(), "cannot be combined") {
			t.Errorf("match %s: %v", match, err)
		}
		legacy := anyBase(t)
		err = legacy.ApplyConfigLine("set policy trust untrust p1 match " + match + " then permit")
		if err == nil || !strings.Contains(err.Error(), "cannot be combined") {
			t.Errorf("legacy match %s: %v", match, err)
		}
	}
	for match, want := range map[string]string{
		"application [ any arca-http ]": "takes one name",
		"application [ arca-http any ]": "takes one name",
		"application-set any":           "not an application-set",
		"protocol [ tcp udp ]":          "takes one value",
		"destination-port [ 80 443 ]":   "takes one value",
	} {
		c := anyBase(t)
		err := c.ApplyConfigLine("set " + anyPolicyPath + " match " + match)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("match %s: %v, want %q", match, err, want)
		}
		if len(c.Policies) != 0 && (c.Policies[0].Application != "" || c.Policies[0].DestinationPort != 0) {
			t.Errorf("match %s left %+v", match, c.Policies[0])
		}
	}
	c := anyBase(t)
	c.Policies = append(c.Policies, Policy{Name: "p1", FromZone: "trust", ToZone: "untrust", Application: "any", Protocol: "tcp", DestinationPort: 443, Action: "permit"})
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "cannot be combined") {
		t.Fatalf("a loaded policy with application any and a port: %v", err)
	}
}

func TestApplicationAnyReplacesAndIsReplacedLikeAnApplication(t *testing.T) {
	c := anyBase(t)
	applyLines(t, &c,
		"set "+anyPolicyPath+" match protocol tcp destination-port 443",
		"set "+anyPolicyPath+" then permit",
		"set "+anyPolicyPath+" match application any",
	)
	if p := c.Policies[0]; p.Application != "any" || p.Protocol != "" || p.DestinationPort != 0 {
		t.Fatalf("after application any: %+v", p)
	}
	applyLines(t, &c, "set "+anyPolicyPath+" match protocol tcp destination-port 443")
	if p := c.Policies[0]; p.Application != "" || p.Protocol != "tcp" || p.DestinationPort != 443 {
		t.Fatalf("after protocol tcp: %+v", p)
	}
	if r := c.MatchFlow(anyFlows()[1]); r.Action != "deny" {
		t.Fatalf("tcp/8080 after narrowing: %s", r.Action)
	}
	applyLines(t, &c,
		"set "+anyPolicyPath+" match application any",
		"delete "+anyPolicyPath+" match application",
	)
	if p := c.Policies[0]; p.Application != "" || p.Protocol != "any" {
		t.Fatalf("after delete match application: %+v", p)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestApplicationAnyFollowsThePolicyOrderAndInactive(t *testing.T) {
	c := anyBase(t)
	applyLines(t, &c,
		"set security policies from-zone trust to-zone untrust policy block-dns match protocol udp destination-port 53",
		"set security policies from-zone trust to-zone untrust policy block-dns then deny",
		"set "+anyPolicyPath+" match application any",
		"set "+anyPolicyPath+" then permit",
	)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	dns, web := anyFlows()[2], anyFlows()[0]
	if r := c.MatchFlow(dns); r.Action != "deny" || r.Winner == nil || r.Winner.Name != "block-dns" {
		t.Fatalf("dns: %+v", r)
	}
	if r := c.MatchFlow(web); r.Action != "permit" || r.Winner.Name != "p1" {
		t.Fatalf("web: %+v", r)
	}
	applyLines(t, &c, "deactivate "+anyPolicyPath)
	if r := c.MatchFlow(web); r.Action != "deny" || r.Winner != nil {
		t.Fatalf("web with the policy inactive: %+v", r)
	}
}

func TestApplicationNamedAnyByTheUserKeepsItsDefinition(t *testing.T) {
	c := anyBase(t)
	applyLines(t, &c,
		"set applications application any protocol tcp destination-port 8080",
		"set "+anyPolicyPath+" match application any",
		"set "+anyPolicyPath+" then permit",
	)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.IsAnyApplication("any") {
		t.Fatal("the built-in any hides the definition")
	}
	if r := c.MatchFlow(anyFlows()[0]); r.Action != "deny" {
		t.Fatalf("tcp/443 with application any defined as tcp/8080: %s", r.Action)
	}
	if r := c.MatchFlow(anyFlows()[1]); r.Action != "permit" {
		t.Fatalf("tcp/8080: %s", r.Action)
	}
	// The definition does not forbid the port on the same command: it is an
	// ordinary application, and the later keyword replaces it as before.
	if err := c.ApplyConfigLine("delete applications application any"); err == nil || !strings.Contains(err.Error(), "matches every protocol and port") {
		t.Fatalf("deleting the definition in use: %v", err)
	}
	if _, ok := c.Applications["any"]; !ok {
		t.Fatal("the definition was deleted")
	}
	applyLines(t, &c,
		"set "+anyPolicyPath+" match protocol tcp destination-port 8080",
		"delete applications application any",
	)
	if !c.IsAnyApplication("any") {
		t.Fatal("any is not the built-in one after the definition is gone")
	}

	set := anyBase(t)
	applyLines(t, &set,
		"set applications application-set any application arca-http",
		"set "+anyPolicyPath+" match application-set any",
		"set "+anyPolicyPath+" then permit",
	)
	if err := set.Validate(); err != nil {
		t.Fatal(err)
	}
	if r := set.MatchFlow(anyFlows()[0]); r.Action != "deny" {
		t.Fatalf("tcp/443 with application-set any = arca-http: %s", r.Action)
	}
	for _, line := range []string{"delete applications application-set any", "delete applications application-set any application arca-http"} {
		if err := set.ApplyConfigLine(line); err == nil {
			t.Fatalf("%s removed a definition in use", line)
		}
	}
}

func TestApplicationAnyIsNotAMemberOfAnApplicationSet(t *testing.T) {
	c := anyBase(t)
	applyLines(t, &c, "set applications application-set web application any")
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "undefined application") {
		t.Fatalf("Validate: %v", err)
	}
}

func TestApplicationAnyInNATRuleSet(t *testing.T) {
	withAny := anyBase(t)
	applyLines(t, &withAny,
		"set security nat source rule-set out from zone trust",
		"set security nat source rule-set out to zone untrust",
		"set security nat source rule-set out rule r1 match application any",
		"set security nat source rule-set out rule r1 then source-nat address 203.0.113.1",
	)
	omitted := anyBase(t)
	applyLines(t, &omitted,
		"set security nat source rule-set out from zone trust",
		"set security nat source rule-set out to zone untrust",
		"set security nat source rule-set out rule r1 match source-address 0.0.0.0/0",
		"set security nat source rule-set out rule r1 then source-nat address 203.0.113.1",
	)
	for _, c := range []Config{withAny, omitted} {
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	a := withAny.UniqueNATAppMatches(withAny.NATRules[0])
	b := omitted.UniqueNATAppMatches(omitted.NATRules[0])
	if len(a) != 1 || len(b) != 1 || a[0].Protocol != b[0].Protocol || a[0].DestinationPort != b[0].DestinationPort {
		t.Fatalf("nat matches differ: any=%+v omitted=%+v", a, b)
	}
	if !strings.Contains(withAny.RenderSet(), "rule r1 match application any") {
		t.Fatalf("RenderSet:\n%s", withAny.RenderSet())
	}
	bad := anyBase(t)
	applyLines(t, &bad,
		"set security nat source rule-set out from zone trust",
		"set security nat source rule-set out to zone untrust",
	)
	if err := bad.ApplyConfigLine("set security nat source rule-set out rule r1 match application any protocol tcp"); err == nil {
		t.Fatal("application any with protocol was accepted in a nat rule")
	}
}
