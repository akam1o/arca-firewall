package config

import (
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/schema"
)

const appPolicies = "security policies from-zone trust to-zone untrust policy "

// appBase is a zone pair with the unified policies the tests decide on:
// web takes HTTP and TLS on their default ports, nossh denies SSH on every
// port, nodns denies DNS on every port, all permits the rest and legacy is a
// policy that does not look at the application.
func appBase(t *testing.T) Config {
	t.Helper()
	c := anyBase(t)
	applyLines(t, &c,
		"set "+appPolicies+"web match dynamic-application [ junos:HTTP junos:SSL ]",
		"set "+appPolicies+"web match source-address 192.0.2.0/24",
		"set "+appPolicies+"web then permit",
		"set "+appPolicies+"nossh match dynamic-application junos:SSH application any",
		"set "+appPolicies+"nossh then deny",
		"set "+appPolicies+"nodns match dynamic-application junos:DNS application any",
		"set "+appPolicies+"nodns then deny",
		"set "+appPolicies+"all match dynamic-application any",
		"set "+appPolicies+"all then permit",
		"set "+appPolicies+"legacy match dynamic-application none",
		"set "+appPolicies+"legacy match protocol tcp destination-port 25",
		"set "+appPolicies+"legacy then deny",
	)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

func appFlow(protocol string, port int, app string) FlowQuery {
	return FlowQuery{
		FromZone: "trust", ToZone: "untrust", Protocol: protocol,
		Source: "192.0.2.10", Destination: "198.51.100.10", DestinationPort: port,
		DynamicApplication: app,
	}
}

func TestDynamicApplicationTableAgreesWithTheSchema(t *testing.T) {
	if got, want := DynamicApplicationNames(), schema.DynamicApplications(); !reflect.DeepEqual(got, want) {
		t.Fatalf("names = %v, schema offers %v", got, want)
	}
	if JunosDefaultsApplication != "junos-defaults" || UnknownDynamicApplication != "junos:UNKNOWN" {
		t.Fatalf("reserved names changed: %s %s", JunosDefaultsApplication, UnknownDynamicApplication)
	}
	// The numbers are the plugin's and the Binary API's.
	want := map[string]int{
		"junos:UNKNOWN": 1, "junos:HTTP": 2, "junos:SSL": 3, "junos:SSH": 4,
		"junos:DNS": 5, "junos:QUIC": 6, "junos:NTP": 7,
	}
	apps := DynamicApplications()
	if len(apps) != len(want) {
		t.Fatalf("applications = %+v", apps)
	}
	for _, a := range apps {
		if want[a.Name] != a.ID || DynamicApplicationName(a.ID) != a.Name {
			t.Errorf("%s has number %d, want %d", a.Name, a.ID, want[a.Name])
		}
		if got, ok := LookupDynamicApplication(a.Name); !ok || got.ID != a.ID {
			t.Errorf("lookup of %s = %+v %v", a.Name, got, ok)
		}
	}
	if DynamicApplicationName(0) != "" || DynamicApplicationName(DynamicApplicationPendingID) != "" {
		t.Error("0 and the pending number must not name an application")
	}
	if got := possibleDynamicApplications("tcp"); !reflect.DeepEqual(got, []string{"junos:UNKNOWN", "junos:HTTP", "junos:SSL", "junos:SSH", "junos:DNS"}) {
		t.Errorf("TCP can be %v", got)
	}
	if got := possibleDynamicApplications("udp"); !reflect.DeepEqual(got, []string{"junos:UNKNOWN", "junos:DNS", "junos:QUIC", "junos:NTP"}) {
		t.Errorf("UDP can be %v", got)
	}
	if got := possibleDynamicApplications("icmp"); !reflect.DeepEqual(got, []string{"junos:UNKNOWN"}) {
		t.Errorf("ICMP can be %v", got)
	}
}

func TestDynamicApplicationIsShownAndReadBack(t *testing.T) {
	c := appBase(t)
	set := c.RenderSet()
	for _, want := range []string{
		"set " + appPolicies + "web match dynamic-application [junos:HTTP junos:SSL] source-address 192.0.2.0/24\n",
		"set " + appPolicies + "nossh match application any dynamic-application junos:SSH\n",
		"set " + appPolicies + "all match dynamic-application any\n",
		"set " + appPolicies + "legacy match protocol tcp destination-port 25 dynamic-application none\n",
	} {
		if !strings.Contains(set, want) {
			t.Errorf("RenderSet lacks %q:\n%s", want, set)
		}
	}
	// The application Junos adds at commit is not written into the
	// configuration, so what is shown is what was entered.
	if strings.Contains(set, JunosDefaultsApplication) || strings.Contains(set, "set applications") {
		t.Fatalf("RenderSet shows an implied application:\n%s", set)
	}
	if text := c.Render(); !strings.Contains(text, "dynamic-application [junos:HTTP junos:SSL] source-address 192.0.2.0/24;") {
		t.Fatalf("Render:\n%s", text)
	}
	data, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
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
		if err := other.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		// Values, rule order and the decisions must survive, not only the text.
		if len(other.Policies) != len(c.Policies) {
			t.Fatalf("%s has %d policies", name, len(other.Policies))
		}
		for i, p := range c.Policies {
			o := other.Policies[i]
			if o.Key() != p.Key() || !reflect.DeepEqual(o.DynamicApplications, p.DynamicApplications) ||
				o.Application != p.Application || o.Action != p.Action || o.Inactive != p.Inactive {
				t.Errorf("%s: policy %d = %+v, want %+v", name, i, o, p)
			}
		}
	}
}

func TestDynamicApplicationImpliesTheApplication(t *testing.T) {
	c := appBase(t)
	want := map[string]string{"web": JunosDefaultsApplication, "nossh": "any", "nodns": "any", "all": "any", "legacy": ""}
	for _, p := range c.Policies {
		if got := p.EffectiveApplication(); got != want[p.Name] {
			t.Errorf("%s: effective application %q, want %q", p.Name, got, want[p.Name])
		}
	}
	if p := c.Policies[0]; p.Application != "" {
		t.Fatalf("the implied application was written into the policy: %+v", p)
	}
	var got []string
	for _, m := range c.UniquePolicyAppMatches(c.Policies[0]) {
		got = append(got, m.Protocol+"/"+strconv.Itoa(m.DestinationPort)+" "+m.DynamicApplication)
		if m.Application != JunosDefaultsApplication {
			t.Errorf("match %+v is not junos-defaults", m)
		}
	}
	if want := []string{"tcp/80 junos:HTTP", "tcp/3128 junos:HTTP", "tcp/8000 junos:HTTP", "tcp/8080 junos:HTTP", "tcp/443 junos:SSL"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("junos-defaults expands to %v, want %v", got, want)
	}
	// Each default port belongs to its own application.
	explicit := anyBase(t)
	applyLines(t, &explicit,
		"set "+appPolicies+"p match dynamic-application [ junos:DNS junos:QUIC junos:NTP junos:SSH ] application junos-defaults",
		"set "+appPolicies+"p then permit",
	)
	if err := explicit.Validate(); err != nil {
		t.Fatal(err)
	}
	got = nil
	for _, m := range explicit.UniquePolicyAppMatches(explicit.Policies[0]) {
		got = append(got, m.Protocol+"/"+strconv.Itoa(m.DestinationPort)+" "+m.DynamicApplication)
	}
	sort.Strings(got)
	if want := []string{"tcp/22 junos:SSH", "tcp/53 junos:DNS", "udp/123 junos:NTP", "udp/443 junos:QUIC", "udp/53 junos:DNS"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("junos-defaults expands to %v, want %v", got, want)
	}
	if set := explicit.RenderSet(); !strings.Contains(set, "match application junos-defaults dynamic-application [junos:DNS junos:QUIC junos:NTP junos:SSH]\n") {
		t.Fatalf("an entered junos-defaults is not shown:\n%s", set)
	}
	for q, action := range map[FlowQuery]string{
		appFlow("udp", 53, "junos:DNS"):   "permit",
		appFlow("tcp", 53, "junos:DNS"):   "permit",
		appFlow("udp", 5353, "junos:DNS"): "deny",
		appFlow("udp", 443, "junos:QUIC"): "permit",
		appFlow("udp", 443, "junos:DNS"):  "deny",
		appFlow("tcp", 22, "junos:SSH"):   "permit",
		appFlow("tcp", 2222, "junos:SSH"): "deny",
		appFlow("udp", 123, "junos:NTP"):  "permit",
		appFlow("tcp", 22, "junos:HTTP"):  "deny",
	} {
		if r := explicit.MatchFlow(q); r.Action != action {
			t.Errorf("%s/%d as %s: %s, want %s", q.Protocol, q.DestinationPort, q.DynamicApplication, r.Action, action)
		}
	}
}

func TestDynamicApplicationDecidesOnceTheFlowIsIdentified(t *testing.T) {
	c := appBase(t)
	for _, tc := range []struct {
		q      FlowQuery
		action string
		rule   string
	}{
		{appFlow("tcp", 443, "junos:SSL"), "permit", "trust/untrust/web"},
		{appFlow("tcp", 80, "junos:HTTP"), "permit", "trust/untrust/web"},
		// HTTP on the TLS port is not on a default port of HTTP.
		{appFlow("tcp", 443, "junos:HTTP"), "permit", "trust/untrust/all"},
		{appFlow("tcp", 443, "junos:SSH"), "deny", "trust/untrust/nossh"},
		{appFlow("tcp", 22, "junos:SSH"), "deny", "trust/untrust/nossh"},
		{appFlow("tcp", 53, "junos:DNS"), "deny", "trust/untrust/nodns"},
		{appFlow("udp", 53, "junos:DNS"), "deny", "trust/untrust/nodns"},
		{appFlow("udp", 53, "junos:UNKNOWN"), "permit", "trust/untrust/all"},
		{appFlow("tcp", 25, "junos:UNKNOWN"), "permit", "trust/untrust/all"},
		{appFlow("icmp", 0, "junos:UNKNOWN"), "permit", "trust/untrust/all"},
	} {
		r := c.MatchFlow(tc.q)
		if r.Action != tc.action || r.RuleName() != tc.rule || r.Pending || r.Undecided || len(r.Candidates) != 0 {
			t.Errorf("%s/%d as %s: %s by %s (pending %v, candidates %v), want %s by %s",
				tc.q.Protocol, tc.q.DestinationPort, tc.q.DynamicApplication, r.Action, r.RuleName(), r.Pending, r.Candidates, tc.action, tc.rule)
		}
	}
	// A source the first policy does not take.
	q := appFlow("tcp", 443, "junos:SSL")
	q.Source = "203.0.113.9"
	if r := c.MatchFlow(q); r.RuleName() != "trust/untrust/all" {
		t.Errorf("TLS from another source: %s", r.RuleName())
	}
}

func TestUnidentifiedTCPIsForwardedWhileACandidatePermits(t *testing.T) {
	c := appBase(t)
	r := c.MatchFlow(appFlow("tcp", 443, ""))
	if r.Action != "permit" || !r.Pending || r.Undecided || r.RuleName() != PreIDDefaultPolicy {
		t.Fatalf("result = %+v", r)
	}
	// The data plane attaches the session to the first candidate.
	if r.Winner == nil || r.Winner.Key() != "trust/untrust/web" {
		t.Fatalf("winner = %+v", r.Winner)
	}
	if want := []string{"trust/untrust/web", "trust/untrust/nossh", "trust/untrust/nodns", "trust/untrust/all"}; !reflect.DeepEqual(r.Candidates, want) {
		t.Fatalf("candidates = %v, want %v", r.Candidates, want)
	}
	for _, want := range []string{
		PreIDDefaultPolicy + ": forwarded until the application is identified",
		"junos:SSL: permit by trust/untrust/web",
		"junos:SSH: deny by trust/untrust/nossh",
		"junos:DNS: deny by trust/untrust/nodns",
		"junos:UNKNOWN, junos:HTTP: permit by trust/untrust/all",
	} {
		if !strings.Contains(r.Reason, want) {
			t.Errorf("reason lacks %q: %s", want, r.Reason)
		}
	}
	if r.Summary() != "application not identified yet" {
		t.Errorf("summary = %q", r.Summary())
	}
	text := RenderMatchResult(appFlow("tcp", 443, ""), r)
	for _, want := range []string{"Action: permit\n", "Applied rule: " + PreIDDefaultPolicy + "\n", "Note: this is the decision before the application is known."} {
		if !strings.Contains(text, want) {
			t.Errorf("output lacks %q:\n%s", want, text)
		}
	}
	// Port 25 reaches the policy without an application only behind the
	// candidates, so it waits as well and that policy is the last candidate.
	legacyFirst := anyBase(t)
	applyLines(t, &legacyFirst,
		"set "+appPolicies+"web match dynamic-application junos:HTTP application any",
		"set "+appPolicies+"web then permit",
		"set "+appPolicies+"smtp match protocol tcp destination-port 25",
		"set "+appPolicies+"smtp then deny",
		"set "+appPolicies+"late match dynamic-application any",
		"set "+appPolicies+"late then permit",
	)
	r = legacyFirst.MatchFlow(appFlow("tcp", 25, ""))
	if !r.Pending || !reflect.DeepEqual(r.Candidates, []string{"trust/untrust/web", "trust/untrust/smtp"}) {
		t.Fatalf("result = %+v", r)
	}
	if r := legacyFirst.MatchFlow(appFlow("tcp", 25, "junos:UNKNOWN")); r.Action != "deny" || r.RuleName() != "trust/untrust/smtp" {
		t.Fatalf("identified flow: %s by %s", r.Action, r.RuleName())
	}
}

func TestUnidentifiedTCPIsDroppedWhenNoCandidatePermits(t *testing.T) {
	c := anyBase(t)
	applyLines(t, &c,
		"set "+appPolicies+"nossh match dynamic-application junos:SSH application any",
		"set "+appPolicies+"nossh then deny",
		"set "+appPolicies+"noweb match dynamic-application [ junos:HTTP junos:SSL ] application any",
		"set "+appPolicies+"noweb then deny",
	)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	r := c.MatchFlow(appFlow("tcp", 443, ""))
	if r.Action != "deny" || r.Pending || r.RuleName() != "trust/untrust/nossh" {
		t.Fatalf("result = %+v", r)
	}
	if !strings.Contains(r.Reason, "dropped without identifying it") {
		t.Errorf("reason = %s", r.Reason)
	}
	// A policy without an application behind them ends the candidates and
	// is one itself.
	applyLines(t, &c, "set "+appPolicies+"rest then permit")
	r = c.MatchFlow(appFlow("tcp", 443, ""))
	if r.Action != "permit" || !r.Pending || !reflect.DeepEqual(r.Candidates, []string{"trust/untrust/nossh", "trust/untrust/noweb", "trust/untrust/rest"}) {
		t.Fatalf("result = %+v", r)
	}
	// In front of them it decides alone, as before this release.
	first := anyBase(t)
	applyLines(t, &first,
		"set "+appPolicies+"rest then permit",
		"set "+appPolicies+"nossh match dynamic-application junos:SSH application any",
		"set "+appPolicies+"nossh then deny",
	)
	r = first.MatchFlow(appFlow("tcp", 22, ""))
	if r.Action != "permit" || r.Pending || len(r.Candidates) != 0 || r.RuleName() != "trust/untrust/rest" {
		t.Fatalf("result = %+v", r)
	}
}

func TestFirstPacketOfOtherProtocolsIsDecidedByItsApplication(t *testing.T) {
	c := appBase(t)
	// ICMP is only ever junos:UNKNOWN, so the answer is the final one.
	r := c.MatchFlow(appFlow("icmp", 0, ""))
	if r.Action != "permit" || r.Pending || r.Undecided || r.RuleName() != "trust/untrust/all" || len(r.Candidates) != 0 {
		t.Fatalf("ICMP: %+v", r)
	}
	if !strings.Contains(r.Reason, "identified as junos:UNKNOWN") {
		t.Errorf("reason = %s", r.Reason)
	}
	// UDP is DNS for one policy and something else for another.
	r = c.MatchFlow(appFlow("udp", 53, ""))
	if r.Action != UndecidedAction || !r.Undecided || r.Pending || r.Winner != nil {
		t.Fatalf("UDP: %+v", r)
	}
	if want := []string{"trust/untrust/all", "trust/untrust/nodns"}; !reflect.DeepEqual(r.Candidates, want) {
		t.Fatalf("candidates = %v, want %v", r.Candidates, want)
	}
	if r.RuleName() != "trust/untrust/all or trust/untrust/nodns" {
		t.Errorf("rule = %s", r.RuleName())
	}
	for _, want := range []string{"junos:UNKNOWN, junos:QUIC, junos:NTP: permit by trust/untrust/all", "junos:DNS: deny by trust/untrust/nodns"} {
		if !strings.Contains(r.Reason, want) {
			t.Errorf("reason lacks %q: %s", want, r.Reason)
		}
	}
	text := RenderMatchResult(appFlow("udp", 53, ""), r)
	for _, want := range []string{"Action: undecided\n", "Applied rule: trust/untrust/all or trust/untrust/nodns\n", "Note: the application is not given."} {
		if !strings.Contains(text, want) {
			t.Errorf("output lacks %q:\n%s", want, text)
		}
	}
	// Every application of the first packet under one policy is an answer.
	one := anyBase(t)
	applyLines(t, &one,
		"set "+appPolicies+"all match dynamic-application any",
		"set "+appPolicies+"all then permit",
	)
	r = one.MatchFlow(appFlow("udp", 53, ""))
	if r.Action != "permit" || r.Undecided || r.RuleName() != "trust/untrust/all" || len(r.Candidates) != 0 {
		t.Fatalf("UDP under one policy: %+v", r)
	}
	// The same action under different policies is decided, the rule is not.
	two := anyBase(t)
	applyLines(t, &two,
		"set "+appPolicies+"dns match dynamic-application junos:DNS",
		"set "+appPolicies+"dns then permit",
		"set "+appPolicies+"all match dynamic-application any",
		"set "+appPolicies+"all then permit",
	)
	r = two.MatchFlow(appFlow("udp", 53, ""))
	if r.Action != "permit" || r.Undecided || r.Winner != nil || r.RuleName() != "trust/untrust/all or trust/untrust/dns" {
		t.Fatalf("UDP under two permits: %+v", r)
	}
	// An application the protocol cannot carry never makes a candidate.
	none := anyBase(t)
	applyLines(t, &none,
		"set "+appPolicies+"web match dynamic-application junos:HTTP application any",
		"set "+appPolicies+"web then permit",
	)
	r = none.MatchFlow(appFlow("udp", 80, ""))
	if r.Action != "deny" || r.Winner != nil || len(r.Candidates) != 0 || !strings.Contains(r.Reason, "default deny") {
		t.Fatalf("UDP against an HTTP policy: %+v", r)
	}
}

func TestDynamicApplicationRejections(t *testing.T) {
	for line, want := range map[string]string{
		"match dynamic-application junos:HTTP protocol tcp":        "cannot be combined with protocol or destination-port",
		"match protocol tcp dynamic-application junos:HTTP":        "cannot be combined with protocol or destination-port",
		"match dynamic-application junos:HTTP destination-port 80": "cannot be combined with protocol or destination-port",
		"match dynamic-application":                                "",
	} {
		c := anyBase(t)
		err := c.ApplyConfigLine("set " + appPolicies + "x " + line)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", line, err, want)
		}
	}
	for _, tc := range []struct {
		lines []string
		want  string
	}{
		{[]string{"match dynamic-application junos:FOO"}, `unsupported dynamic-application "junos:FOO"`},
		{[]string{"match dynamic-application junos:web"}, "application groups and custom signatures are not supported"},
		{[]string{"match dynamic-application [ any junos:HTTP ]"}, "dynamic-application any cannot be combined"},
		{[]string{"match dynamic-application [ junos:HTTP none ]"}, "dynamic-application none cannot be combined"},
		{[]string{"match dynamic-application [ junos:HTTP junos:HTTP ]"}, "listed twice"},
		{[]string{"match application junos-defaults"}, "application junos-defaults requires dynamic-application"},
		{[]string{"match application junos-defaults", "match dynamic-application none"}, "application junos-defaults requires dynamic-application"},
		{[]string{"match dynamic-application junos:UNKNOWN"}, "junos:UNKNOWN has no default ports"},
		{[]string{"match protocol tcp destination-port 80", "match dynamic-application junos:HTTP"}, "cannot be combined with protocol/destination-port"},
		{[]string{"match dynamic-application junos:HTTP", "then permit inspect"}, "cannot be combined with then permit inspect"},
	} {
		c := anyBase(t)
		for _, line := range tc.lines {
			// What a single command cannot tell is left to commit.
			if err := c.ApplyConfigLine("set " + appPolicies + "x " + line); err != nil {
				t.Fatalf("%s: %v", line, err)
			}
		}
		if c.Policies[0].Action == "" {
			applyLines(t, &c, "set "+appPolicies+"x then permit")
		}
		err := c.Validate()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: %v, want %q", tc.lines, err, tc.want)
		}
	}
	// Traffic to the firewall itself is not identified.
	local := anyBase(t)
	applyLines(t, &local,
		"set security policies from-zone trust to-zone local policy in match dynamic-application junos:SSH",
		"set security policies from-zone trust to-zone local policy in then permit",
	)
	if err := local.Validate(); err == nil || !strings.Contains(err.Error(), "not supported towards local") {
		t.Errorf("to-zone local: %v", err)
	}
	// An inspecting policy cannot stand behind one that waits for the
	// application: the first packets would pass without inspection.
	behind := anyBase(t)
	applyLines(t, &behind,
		"set "+appPolicies+"web match dynamic-application junos:HTTP",
		"set "+appPolicies+"web then permit",
		"set "+appPolicies+"ips then permit inspect",
	)
	if err := behind.Validate(); err == nil || !strings.Contains(err.Error(), "cannot follow policy") {
		t.Errorf("inspect behind a unified policy: %v", err)
	}
	ahead := anyBase(t)
	applyLines(t, &ahead,
		"set "+appPolicies+"ips match protocol tcp destination-port 25",
		"set "+appPolicies+"ips then permit inspect",
		"set "+appPolicies+"web match dynamic-application junos:HTTP",
		"set "+appPolicies+"web then permit",
	)
	if err := ahead.Validate(); err != nil {
		t.Errorf("inspect ahead of a unified policy: %v", err)
	}
	// junos-defaults is reserved: it cannot be defined as an application.
	reserved := anyBase(t)
	if err := reserved.ApplyConfigLine("set applications application junos-defaults protocol tcp destination-port 80"); err == nil {
		if err := reserved.Validate(); err == nil {
			t.Error("junos-defaults was defined as an application")
		}
	}
}

func TestDynamicApplicationSetReplacesAndDeleteClears(t *testing.T) {
	c := anyBase(t)
	applyLines(t, &c,
		"set "+appPolicies+"p match dynamic-application [ junos:HTTP junos:SSL ]",
		"set "+appPolicies+"p then permit",
		"set "+appPolicies+"p match dynamic-application junos:SSH",
	)
	if got := c.Policies[0].DynamicApplications; !reflect.DeepEqual(got, []string{"junos:SSH"}) {
		t.Fatalf("set did not replace: %v", got)
	}
	// delete takes the keyword alone and clears the whole list.
	if err := c.ApplyConfigLine("delete " + appPolicies + "p match dynamic-application junos:SSH"); err == nil {
		t.Error("delete with a value was accepted")
	}
	applyLines(t, &c, "delete "+appPolicies+"p match dynamic-application")
	if p := c.Policies[0]; len(p.DynamicApplications) != 0 || p.UsesDynamicApplication() {
		t.Fatalf("delete left %v", p.DynamicApplications)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(c.RenderSet(), "dynamic-application") {
		t.Fatalf("RenderSet:\n%s", c.RenderSet())
	}
	// Deleting the whole match clears it too.
	applyLines(t, &c,
		"set "+appPolicies+"p match dynamic-application junos:SSH",
		"delete "+appPolicies+"p match",
	)
	if p := c.Policies[0]; len(p.DynamicApplications) != 0 {
		t.Fatalf("delete match left %v", p.DynamicApplications)
	}
	// none is kept as entered and makes a policy of the earlier kind.
	applyLines(t, &c, "set "+appPolicies+"p match dynamic-application none")
	if p := c.Policies[0]; p.UsesDynamicApplication() || p.EffectiveApplication() != "" {
		t.Fatalf("dynamic-application none: %+v", p)
	}
	if r := c.MatchFlow(appFlow("tcp", 22, "")); r.Action != "permit" || r.Pending || r.RuleName() != "trust/untrust/p" {
		t.Fatalf("result = %+v", r)
	}
}

func TestDynamicApplicationShadowing(t *testing.T) {
	c := anyBase(t)
	applyLines(t, &c,
		"set "+appPolicies+"web match dynamic-application [ junos:HTTP junos:SSL ] application any",
		"set "+appPolicies+"web then permit",
		"set "+appPolicies+"http match dynamic-application junos:HTTP application any",
		"set "+appPolicies+"http then deny",
		"set "+appPolicies+"ssh match dynamic-application junos:SSH application any",
		"set "+appPolicies+"ssh then deny",
		"set "+appPolicies+"all match dynamic-application any",
		"set "+appPolicies+"all then permit",
		"set "+appPolicies+"late match protocol tcp destination-port 25",
		"set "+appPolicies+"late then deny",
	)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	status := map[string]PolicyDiagnostic{}
	for _, d := range c.PolicyDiagnostics(nil, time.Now()) {
		status[d.Key] = d
	}
	if d := status["trust/untrust/http"]; d.Status != "shadowed" || d.ShadowedBy != "trust/untrust/web" {
		t.Errorf("http: %+v", d)
	}
	if d := status["trust/untrust/late"]; d.Status != "shadowed" || d.ShadowedBy != "trust/untrust/all" {
		t.Errorf("late: %+v", d)
	}
	for _, key := range []string{"trust/untrust/web", "trust/untrust/ssh", "trust/untrust/all"} {
		if d := status[key]; d.Status == "shadowed" {
			t.Errorf("%s is reported shadowed by %s", key, d.ShadowedBy)
		}
	}
}

func TestDynamicApplicationInRegressionTestsAndImpact(t *testing.T) {
	c := appBase(t)
	applyLines(t, &c,
		"set security regression-test tls from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443 dynamic-application junos:SSL expect permit",
		"set security regression-test ssh from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443 dynamic-application junos:SSH expect deny",
		"set security regression-test first from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443 expect permit",
		"set security regression-test dns from-zone trust to-zone untrust protocol udp source 192.0.2.10 destination 198.51.100.10 destination-port 53 expect permit",
	)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	report := c.RunPolicyTests(time.Now())
	got := map[string]PolicyTestResult{}
	for _, r := range report.Results {
		got[r.Name] = r
	}
	if r := got["tls"]; !r.Passed || r.Rule != "trust/untrust/web" {
		t.Errorf("tls: %+v", r)
	}
	if r := got["ssh"]; !r.Passed || r.Rule != "trust/untrust/nossh" {
		t.Errorf("ssh: %+v", r)
	}
	if r := got["first"]; !r.Passed || r.Rule != PreIDDefaultPolicy {
		t.Errorf("first: %+v", r)
	}
	// A test that leaves the application of a UDP flow open cannot pass.
	if r := got["dns"]; r.Passed || r.Actual != UndecidedAction {
		t.Errorf("dns: %+v", r)
	}
	set := c.RenderSet()
	if !strings.Contains(set, "destination-port 443 dynamic-application junos:SSL expect permit\n") {
		t.Fatalf("RenderSet:\n%s", set)
	}
	back := NewDefault()
	if err := back.ApplyConfigContent(set); err != nil {
		t.Fatal(err)
	}
	if back.RenderSet() != set {
		t.Fatalf("read back differs:\n%s", back.RenderSet())
	}
	for line, want := range map[string]string{
		"dynamic-application junos:FOO expect permit":  "unsupported dynamic-application",
		"dynamic-application junos:QUIC expect permit": "a tcp flow is not identified as junos:QUIC",
	} {
		bad := c.Clone()
		applyLines(t, &bad, "set security regression-test bad from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 "+line)
		if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", line, err)
		}
	}

	// Sessions are judged by what they were identified as.
	candidate := c.Clone()
	applyLines(t, &candidate,
		"delete "+appPolicies+"web match dynamic-application",
		"set "+appPolicies+"web match dynamic-application junos:HTTP",
	)
	if err := candidate.Validate(); err != nil {
		t.Fatal(err)
	}
	sessions := []ImpactSession{
		{FromZone: "trust", ToZone: "untrust", Protocol: "tcp", Source: "192.0.2.10", Destination: "198.51.100.10", DestinationPort: 443, Rule: "trust/untrust/web", DynamicApplication: "junos:SSL"},
		{FromZone: "trust", ToZone: "untrust", Protocol: "tcp", Source: "192.0.2.10", Destination: "198.51.100.10", DestinationPort: 80, Rule: "trust/untrust/web", DynamicApplication: "junos:HTTP"},
		{FromZone: "trust", ToZone: "untrust", Protocol: "tcp", Source: "192.0.2.10", Destination: "198.51.100.10", DestinationPort: 8443, Rule: PreIDDefaultPolicy},
	}
	impact := AnalyzePolicyImpact(c, candidate, sessions, time.Now())
	if len(impact.Sessions) != 3 {
		t.Fatalf("sessions = %+v", impact.Sessions)
	}
	if s := impact.Sessions[0]; !s.Affected || s.CommittedRule != "trust/untrust/web" || s.CandidateRule != "trust/untrust/all" {
		t.Errorf("TLS session: %+v", s)
	}
	if s := impact.Sessions[1]; s.Affected {
		t.Errorf("HTTP session: %+v", s)
	}
	if s := impact.Sessions[2]; s.Affected || s.CommittedRule != PreIDDefaultPolicy || s.CandidateRule != PreIDDefaultPolicy {
		t.Errorf("session being identified: %+v", s)
	}
}

func TestDynamicApplicationInALogicalSystem(t *testing.T) {
	c := lsysConfig(t)
	const policy = "set logical-systems LS1 security policies from-zone trust to-zone untrust policy web "
	applyLines(t, &c,
		policy+"match dynamic-application [ junos:HTTP junos:SSL ]",
		policy+"then permit",
	)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	set := c.RenderSet()
	if !strings.Contains(set, policy+"match dynamic-application [junos:HTTP junos:SSL]\n") {
		t.Fatalf("RenderSet:\n%s", set)
	}
	back := NewDefault()
	if err := back.ApplyConfigContent(set); err != nil {
		t.Fatal(err)
	}
	back.Normalize()
	if back.RenderSet() != set {
		t.Fatalf("read back differs:\n%s\nwant:\n%s", back.RenderSet(), set)
	}
	// The policy belongs to LS1 alone: the same flow in the root system and
	// in LS2 is decided by their own policies.
	var web *Policy
	for i, p := range back.Policies {
		if p.Name == "web" {
			web = &back.Policies[i]
		}
	}
	if web == nil || !reflect.DeepEqual(web.DynamicApplications, []string{"junos:HTTP", "junos:SSL"}) {
		t.Fatalf("policy web = %+v", web)
	}
	for _, p := range back.Policies {
		if p.Name != "web" && p.UsesDynamicApplication() {
			t.Errorf("policy %s took the dynamic application", p.Key())
		}
	}
	view := back.LogicalSystemView("LS1")
	if text := view.RenderSet(); !strings.Contains(text, "set security policies from-zone trust to-zone untrust policy web match dynamic-application [junos:HTTP junos:SSL]\n") {
		t.Fatalf("the view of LS1:\n%s", text)
	}
}
