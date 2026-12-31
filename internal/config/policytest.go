package config

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// PolicyTest is a configured policy regression flow with an expected decision.
type PolicyTest struct {
	FromZone        string `json:"from_zone"`
	ToZone          string `json:"to_zone"`
	Protocol        string `json:"protocol,omitempty"`
	Source          string `json:"source"`
	Destination     string `json:"destination"`
	DestinationPort int    `json:"destination_port,omitempty"`
	Expect          string `json:"expect"` // permit or deny
	Description     string `json:"description,omitempty"`
}

func (c *Config) setSecurityPolicyTest(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: set security regression-test <name> from-zone <zone> to-zone <zone> protocol <proto> source <ip> destination <ip> [destination-port <port>] expect <permit|deny> [description <text>]")
	}
	name := args[1]
	if !identRe.MatchString(name) {
		return fmt.Errorf("invalid policy-test name %q", name)
	}
	if c.PolicyTests == nil {
		c.PolicyTests = map[string]PolicyTest{}
	}
	t := c.PolicyTests[name]
	if t.Protocol == "" {
		t.Protocol = "any"
	}
	for i := 2; i < len(args); {
		kw, err := resolveKeyword(args[i], "from-zone", "to-zone", "protocol", "source", "destination", "source-port", "destination-port", "expect", "description")
		if err != nil {
			return fmt.Errorf("policy-test: %v", err)
		}
		i++
		if kw == "description" {
			t.Description = strings.Join(args[i:], " ")
			break
		}
		if i >= len(args) {
			return fmt.Errorf("missing value for %s", kw)
		}
		val := args[i]
		i++
		switch kw {
		case "from-zone":
			t.FromZone = val
		case "to-zone":
			t.ToZone = val
		case "protocol":
			p, err := resolveProtocol(val)
			if err != nil {
				return err
			}
			t.Protocol = p
		case "source":
			t.Source = val
		case "destination":
			t.Destination = val
		case "destination-port":
			n, err := strconv.Atoi(val)
			if err != nil {
				return fmt.Errorf("destination-port must be an integer")
			}
			t.DestinationPort = n
		case "expect":
			e, err := resolveKeyword(val, "permit", "deny")
			if err != nil {
				return fmt.Errorf("policy-test expect: %v", err)
			}
			t.Expect = e
		}
	}
	c.PolicyTests[name] = t
	return nil
}

func (c *Config) deleteSecurityPolicyTest(args []string) error {
	if len(args) != 2 || args[0] != "regression-test" {
		return fmt.Errorf("usage: delete security regression-test <name>")
	}
	name := args[1]
	if _, ok := c.PolicyTests[name]; !ok {
		return fmt.Errorf("policy-test %q not found", name)
	}
	delete(c.PolicyTests, name)
	return nil
}

func (c *Config) normalizePolicyTests() {
	if c.PolicyTests == nil {
		c.PolicyTests = map[string]PolicyTest{}
	}
	for name, t := range c.PolicyTests {
		t.Protocol = strings.ToLower(strings.TrimSpace(t.Protocol))
		if t.Protocol == "" {
			t.Protocol = "any"
		}
		t.Expect = strings.ToLower(strings.TrimSpace(t.Expect))
		t.FromZone = strings.TrimSpace(t.FromZone)
		t.ToZone = strings.TrimSpace(t.ToZone)
		t.Source = strings.TrimSpace(t.Source)
		t.Destination = strings.TrimSpace(t.Destination)
		t.Description = strings.TrimSpace(t.Description)
		c.PolicyTests[name] = t
	}
}

func (c Config) validatePolicyTests() error {
	zones := map[string]bool{LocalZone: true}
	for _, z := range c.Zones {
		zones[z] = true
	}
	for name, t := range c.PolicyTests {
		where := fmt.Sprintf("policy-test %q", name)
		if !identRe.MatchString(name) {
			return fmt.Errorf("%s: invalid name", where)
		}
		if t.FromZone == "" || t.FromZone == LocalZone || !zones[t.FromZone] {
			return fmt.Errorf("%s: undefined from-zone %q", where, t.FromZone)
		}
		if t.ToZone == "" || !zones[t.ToZone] {
			return fmt.Errorf("%s: undefined to-zone %q", where, t.ToZone)
		}
		proto := strings.ToLower(strings.TrimSpace(t.Protocol))
		if proto == "" {
			proto = "any"
		}
		switch proto {
		case "tcp", "udp", "icmp", "icmpv6", "esp", "any":
		default:
			return fmt.Errorf("%s: unsupported protocol %q", where, t.Protocol)
		}
		if net.ParseIP(strings.TrimSpace(t.Source)) == nil {
			return fmt.Errorf("%s: invalid source address %q", where, t.Source)
		}
		if net.ParseIP(strings.TrimSpace(t.Destination)) == nil {
			return fmt.Errorf("%s: invalid destination address %q", where, t.Destination)
		}
		if t.DestinationPort < 0 || t.DestinationPort > 65535 {
			return fmt.Errorf("%s: destination-port must be 1..65535", where)
		}
		if proto != "tcp" && proto != "udp" && t.DestinationPort != 0 {
			return fmt.Errorf("%s: ports are only valid for tcp/udp", where)
		}
		expect := strings.ToLower(strings.TrimSpace(t.Expect))
		if expect != "permit" && expect != "deny" {
			return fmt.Errorf("%s: expect must be permit or deny", where)
		}
	}
	return nil
}

func (c Config) RenderPolicyTestsSet() string {
	if len(c.PolicyTests) == 0 {
		return ""
	}
	names := make([]string, 0, len(c.PolicyTests))
	for name := range c.PolicyTests {
		names = append(names, name)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		t := c.PolicyTests[name]
		proto := t.Protocol
		if proto == "" {
			proto = "any"
		}
		fmt.Fprintf(&b, "set security regression-test %s from-zone %s to-zone %s protocol %s source %s destination %s", name, t.FromZone, t.ToZone, proto, t.Source, t.Destination)
		if t.DestinationPort != 0 {
			fmt.Fprintf(&b, " destination-port %d", t.DestinationPort)
		}
		fmt.Fprintf(&b, " expect %s", t.Expect)
		if t.Description != "" {
			fmt.Fprintf(&b, " description %s", t.Description)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func (c Config) renderPolicyTestsHuman(b *strings.Builder) {
	if len(c.PolicyTests) == 0 {
		return
	}
	b.WriteString("    regression-tests {\n")
	names := make([]string, 0, len(c.PolicyTests))
	for name := range c.PolicyTests {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		t := c.PolicyTests[name]
		proto := t.Protocol
		if proto == "" {
			proto = "any"
		}
		fmt.Fprintf(b, "        %s {\n            from-zone %s;\n            to-zone %s;\n            protocol %s;\n            source %s;\n            destination %s;\n", name, t.FromZone, t.ToZone, proto, t.Source, t.Destination)
		if t.DestinationPort != 0 {
			fmt.Fprintf(b, "            destination-port %d;\n", t.DestinationPort)
		}
		fmt.Fprintf(b, "            expect %s;\n", t.Expect)
		if t.Description != "" {
			fmt.Fprintf(b, "            description \"%s\";\n", t.Description)
		}
		b.WriteString("        }\n")
	}
	b.WriteString("    }\n")
}

// PolicyTestResult is the evaluation outcome for one configured policy test.
type PolicyTestResult struct {
	Name     string
	Test     PolicyTest
	Query    FlowQuery
	Expected string
	Actual   string
	Rule     string
	Passed   bool
}

// PolicyTestReport is the result of running all configured policy tests.
type PolicyTestReport struct {
	Results []PolicyTestResult
	Passed  int
	Failed  int
}

// RunPolicyTests evaluates every configured regression test against the
// configuration without changing runtime state.
func (c Config) RunPolicyTests(now time.Time) PolicyTestReport {
	if now.IsZero() {
		now = time.Now()
	}
	names := make([]string, 0, len(c.PolicyTests))
	for name := range c.PolicyTests {
		names = append(names, name)
	}
	sort.Strings(names)
	var report PolicyTestReport
	for _, name := range names {
		t := c.PolicyTests[name]
		proto := strings.ToLower(strings.TrimSpace(t.Protocol))
		if proto == "" {
			proto = "any"
		}
		q := FlowQuery{
			FromZone:        t.FromZone,
			ToZone:          t.ToZone,
			Protocol:        proto,
			Source:          t.Source,
			Destination:     t.Destination,
			DestinationPort: t.DestinationPort,
			Time:            now,
		}
		res := c.MatchFlow(q)
		actual := res.Action
		if actual == "" {
			actual = "deny"
		}
		rule := policyWinnerKey(res)
		passed := actual == t.Expect
		report.Results = append(report.Results, PolicyTestResult{
			Name: name, Test: t, Query: q,
			Expected: t.Expect, Actual: actual, Rule: rule, Passed: passed,
		})
		if passed {
			report.Passed++
		} else {
			report.Failed++
		}
	}
	return report
}

// Render renders the policy regression test report.
func (r PolicyTestReport) Render() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Policy regression tests: %d run, %d passed, %d failed\n", len(r.Results), r.Passed, r.Failed)
	for _, res := range r.Results {
		status := "PASS"
		if !res.Passed {
			status = "FAIL"
		}
		fmt.Fprintf(&b, "  %s %s: expected=%s actual=%s rule=%s\n", status, res.Name, res.Expected, res.Actual, res.Rule)
		if !res.Passed {
			fmt.Fprintf(&b, "    flow: %s\n", flowQueryText(res.Query))
			if res.Test.Description != "" {
				fmt.Fprintf(&b, "    description: %s\n", res.Test.Description)
			}
		}
	}
	return b.String()
}

// FailedSummary returns a compact description of failed tests for errors.
func (r PolicyTestReport) FailedSummary() string {
	var parts []string
	for _, res := range r.Results {
		if res.Passed {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s: expected %s, actual %s, rule %s [%s]", res.Name, res.Expected, res.Actual, res.Rule, flowQueryText(res.Query)))
	}
	return strings.Join(parts, "; ")
}
