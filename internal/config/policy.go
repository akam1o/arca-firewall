package config

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// AppMatch is one concrete protocol/port match contributed by a policy.
type AppMatch struct {
	Protocol        string
	DestinationPort int
	Application     string
	Set             string
}

// PolicyAppMatches resolves a policy's inline match or application reference
// into concrete protocol/port matches.
func (c Config) PolicyAppMatches(p Policy) []AppMatch {
	return c.resolveAppMatches(p.Application, p.Protocol, p.DestinationPort)
}

// NATAppMatches resolves a NAT rule's inline or application reference into
// concrete protocol/port matches.
func (c Config) NATAppMatches(n NATRule) []AppMatch {
	return c.resolveAppMatches(n.Application, n.Protocol, n.DestinationPort)
}

func (c Config) resolveAppMatches(application, protocol string, port int) []AppMatch {
	if application == "" {
		return []AppMatch{{Protocol: protocol, DestinationPort: port}}
	}
	if set, ok := c.ApplicationSets[application]; ok {
		out := make([]AppMatch, 0, len(set.Members))
		for _, member := range set.Members {
			if app, ok := c.LookupApplication(member); ok {
				out = append(out, AppMatch{
					Protocol:        app.Protocol,
					DestinationPort: app.DestinationPort,
					Application:     member,
					Set:             application,
				})
			}
		}
		return out
	}
	if app, ok := c.LookupApplication(application); ok {
		return []AppMatch{{
			Protocol:        app.Protocol,
			DestinationPort: app.DestinationPort,
			Application:     application,
		}}
	}
	if application == AnyApplication {
		return []AppMatch{{Protocol: "any", Application: application}}
	}
	return nil
}

// UniqueNATAppMatches returns NATAppMatches with duplicate protocol/port pairs
// removed, preserving order.
func (c Config) UniqueNATAppMatches(n NATRule) []AppMatch {
	return dedupeAppMatches(c.NATAppMatches(n))
}

// UniquePolicyAppMatches returns PolicyAppMatches with duplicate protocol/port
// pairs removed, preserving order.
func (c Config) UniquePolicyAppMatches(p Policy) []AppMatch {
	return dedupeAppMatches(c.PolicyAppMatches(p))
}

func dedupeAppMatches(matches []AppMatch) []AppMatch {
	seen := map[string]bool{}
	out := []AppMatch{}
	for _, m := range matches {
		key := fmt.Sprintf("%s/%d", m.Protocol, m.DestinationPort)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, m)
	}
	return out
}

// NATMatchText renders the match column for show security nat.
func (c Config) NATMatchText(n NATRule) string {
	if n.Kind == "static" {
		return fmt.Sprintf("%s:%s <-> %s:%s", n.ExternalZone, n.ExternalAddress, n.InternalZone, n.InternalAddress)
	}
	var parts []string
	if n.Application != "" {
		if _, isSet := c.ApplicationSets[n.Application]; isSet {
			parts = append(parts, "application-set "+n.Application)
		} else {
			parts = append(parts, "application "+n.Application)
		}
	} else {
		match := n.Protocol
		if n.DestinationPort != 0 {
			match += fmt.Sprintf("/%d", n.DestinationPort)
		}
		parts = append(parts, match)
	}
	if n.SourceAddress != "" {
		parts = append(parts, "src "+n.SourceAddress)
	}
	if n.SourceAddressBook != "" {
		parts = append(parts, "src book:"+n.SourceAddressBook)
	}
	if n.DestinationAddress != "" {
		parts = append(parts, "dst "+n.DestinationAddress)
	}
	if n.DestinationAddressBook != "" {
		parts = append(parts, "dst book:"+n.DestinationAddressBook)
	}
	return strings.Join(parts, " ")
}

// NATTranslationText renders the translation column for show security nat.
func (c Config) NATTranslationText(n NATRule) string {
	switch n.Kind {
	case "snat":
		src := n.TranslateSource
		if n.TranslateSourcePool != "" {
			src = "pool:" + n.TranslateSourcePool
		}
		if n.TranslateSourceInterface {
			src = "interface"
		}
		start, end := c.SNATPortRange(n)
		return fmt.Sprintf("source %s:%d-%d", src, start, end)
	case "dnat":
		out := "destination " + c.effectiveNATDestination(n)
		if n.TranslatePort != 0 {
			out += fmt.Sprintf(":%d", n.TranslatePort)
		}
		return out
	case "twice", "hairpin":
		start, end := c.SNATPortRange(n)
		out := fmt.Sprintf("source %s:%d-%d destination %s", n.TranslateSource, start, end, n.TranslateDestination)
		if n.TranslatePort != 0 {
			out += fmt.Sprintf(":%d", n.TranslatePort)
		}
		return out
	case "static":
		return fmt.Sprintf("%s <-> %s", n.ExternalAddress, n.InternalAddress)
	}
	return ""
}

// NATTranslationText is a compatibility wrapper using explicit fields only.
func NATTranslationText(n NATRule) string {
	return Config{}.NATTranslationText(n)
}

// PolicyMatchText renders the match column for show security policies.
func (c Config) PolicyMatchText(p Policy) string {
	var parts []string
	if p.Application != "" {
		if _, isSet := c.ApplicationSets[p.Application]; isSet {
			parts = append(parts, "application-set "+p.Application)
		} else {
			parts = append(parts, "application "+p.Application)
		}
	} else {
		match := p.Protocol
		if p.DestinationPort != 0 {
			match += fmt.Sprintf("/%d", p.DestinationPort)
		}
		parts = append(parts, match)
	}
	if p.SourceAddress != "" {
		parts = append(parts, "src "+p.SourceAddress)
	}
	if p.SourceAddressBook != "" {
		parts = append(parts, "src book:"+p.SourceAddressBook)
	}
	if len(p.SourceAddressRefs) > 0 {
		parts = append(parts, "src ["+strings.Join(p.SourceAddressRefs, " ")+"]")
	}
	if p.DestinationAddress != "" {
		parts = append(parts, "dst "+p.DestinationAddress)
	}
	if p.DestinationAddressBook != "" {
		parts = append(parts, "dst book:"+p.DestinationAddressBook)
	}
	if len(p.DestinationAddressRefs) > 0 {
		parts = append(parts, "dst ["+strings.Join(p.DestinationAddressRefs, " ")+"]")
	}
	return strings.Join(parts, " ")
}

// FlowQuery describes a flow to evaluate against policies.
type FlowQuery struct {
	FromZone        string
	ToZone          string
	Protocol        string
	Source          string
	Destination     string
	DestinationPort int
	Time            time.Time
}

// RuleMatch is one policy that matched a flow query.
type RuleMatch struct {
	Policy      Policy
	Position    int
	Explanation string
}

// MatchResult is the result of evaluating a flow query.
type MatchResult struct {
	Action         string
	Winner         *Policy
	WinnerPosition int
	Matches        []RuleMatch
	Reason         string
}

// Summary returns a compact decision reason suitable for session output.
func (r MatchResult) Summary() string {
	if r.Winner == nil {
		return "default deny (no matching rule)"
	}
	if len(r.Matches) <= 1 {
		return "first-match (1 rule matched)"
	}
	names := make([]string, 0, len(r.Matches))
	for _, m := range r.Matches {
		names = append(names, m.Policy.Key())
	}
	return fmt.Sprintf("first-match (%d rules matched: %s)", len(r.Matches), strings.Join(names, ", "))
}

// MatchFlow evaluates a flow using first-match policy order within the zone pair.
func (c Config) MatchFlow(q FlowQuery) MatchResult {
	res := MatchResult{Action: "deny"}
	position := 0
	now := q.Time
	if now.IsZero() {
		now = time.Now()
	}
	for _, p := range c.Policies {
		if !c.PolicyActiveAt(p, now) || p.FromZone != q.FromZone || p.ToZone != q.ToZone {
			continue
		}
		position++
		ok, explanation := c.policyMatchesFlow(p, q)
		if !ok {
			continue
		}
		res.Matches = append(res.Matches, RuleMatch{Policy: p, Position: position, Explanation: explanation})
	}
	if len(res.Matches) == 0 {
		res.Reason = fmt.Sprintf("default deny: no matching rule in from-zone %s to-zone %s", q.FromZone, q.ToZone)
		return res
	}
	winner := res.Matches[0]
	p := winner.Policy
	res.Action = p.Action
	res.Winner = &p
	res.WinnerPosition = winner.Position
	var b strings.Builder
	fmt.Fprintf(&b, "first-match: rule #%d in %s->%s matched first", winner.Position, q.FromZone, q.ToZone)
	if len(res.Matches) > 1 {
		names := make([]string, 0, len(res.Matches))
		for _, m := range res.Matches {
			names = append(names, m.Policy.Key())
		}
		fmt.Fprintf(&b, " (%d rules matched: %s)", len(res.Matches), strings.Join(names, ", "))
	}
	fmt.Fprintf(&b, "; %s", winner.Explanation)
	res.Reason = b.String()
	return res
}

func (c Config) policyMatchesFlow(p Policy, q FlowQuery) (bool, string) {
	srcIP := net.ParseIP(q.Source)
	dstIP := net.ParseIP(q.Destination)
	srcEntries, srcConstrained := c.PolicySourceCIDRs(p)
	if srcConstrained && !ipInEntries(srcIP, srcEntries) {
		return false, ""
	}
	dstEntries, dstConstrained := c.PolicyDestinationCIDRs(p)
	if dstConstrained && !ipInEntries(dstIP, dstEntries) {
		return false, ""
	}
	var matchedApp *AppMatch
	for _, app := range c.PolicyAppMatches(p) {
		if appMatchesFlow(app, q) {
			a := app
			matchedApp = &a
			break
		}
	}
	if matchedApp == nil {
		return false, ""
	}
	parts := []string{}
	if p.SourceAddressBook != "" {
		parts = append(parts, fmt.Sprintf("source %s in address-book %s", q.Source, p.SourceAddressBook))
	} else if len(p.SourceAddressRefs) > 0 {
		parts = append(parts, fmt.Sprintf("source %s in [%s]", q.Source, strings.Join(p.SourceAddressRefs, " ")))
	} else if p.SourceAddress != "" {
		parts = append(parts, fmt.Sprintf("source %s in %s", q.Source, p.SourceAddress))
	} else {
		parts = append(parts, "source any")
	}
	if p.DestinationAddressBook != "" {
		parts = append(parts, fmt.Sprintf("destination %s in address-book %s", q.Destination, p.DestinationAddressBook))
	} else if len(p.DestinationAddressRefs) > 0 {
		parts = append(parts, fmt.Sprintf("destination %s in [%s]", q.Destination, strings.Join(p.DestinationAddressRefs, " ")))
	} else if p.DestinationAddress != "" {
		parts = append(parts, fmt.Sprintf("destination %s in %s", q.Destination, p.DestinationAddress))
	} else {
		parts = append(parts, "destination any")
	}
	parts = append(parts, appMatchExplanation(*matchedApp))
	return true, strings.Join(parts, "; ")
}

func appMatchesFlow(app AppMatch, q FlowQuery) bool {
	switch app.Protocol {
	case "any":
		return true
	case "icmp":
		return q.Protocol == "icmp"
	case "icmpv6":
		return q.Protocol == "icmpv6"
	case "esp":
		return q.Protocol == "esp"
	case "tcp", "udp":
		if q.Protocol != app.Protocol {
			return false
		}
		if app.DestinationPort == 0 {
			return true
		}
		return q.DestinationPort == app.DestinationPort
	default:
		return false
	}
}

func appMatchExplanation(app AppMatch) string {
	desc := app.Protocol
	if app.DestinationPort != 0 {
		desc += fmt.Sprintf("/%d", app.DestinationPort)
	}
	if app.Set != "" {
		return fmt.Sprintf("application-set %s matched %s (%s)", app.Set, app.Application, desc)
	}
	if app.Application != "" {
		return fmt.Sprintf("application %s (%s)", app.Application, desc)
	}
	if app.Protocol == "any" {
		return "protocol any"
	}
	if app.DestinationPort != 0 {
		return fmt.Sprintf("protocol %s destination-port %d", app.Protocol, app.DestinationPort)
	}
	return "protocol " + app.Protocol
}

func ipInEntries(ip net.IP, entries []string) bool {
	if ip == nil {
		return false
	}
	for _, entry := range entries {
		if ipInCIDR(ip, entry) {
			return true
		}
	}
	return false
}

func ipInCIDR(ip net.IP, cidr string) bool {
	if ip == nil {
		return false
	}
	if parsed := net.ParseIP(cidr); parsed != nil {
		return parsed.Equal(ip)
	}
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return false
	}
	return network.Contains(ip)
}

// RenderMatchResult renders the policy-match diagnostic output.
func RenderMatchResult(q FlowQuery, r MatchResult) string {
	var b strings.Builder
	port := ""
	if q.DestinationPort != 0 {
		port = " destination-port " + strconv.Itoa(q.DestinationPort)
	}
	fmt.Fprintf(&b, "Flow: from-zone %s to-zone %s protocol %s source %s destination %s%s\n", q.FromZone, q.ToZone, q.Protocol, q.Source, q.Destination, port)
	fmt.Fprintf(&b, "Action: %s\n", r.Action)
	if r.Winner != nil {
		fmt.Fprintf(&b, "Applied rule: %s\n", r.Winner.Key())
	} else {
		b.WriteString("Applied rule: (none)\n")
	}
	fmt.Fprintf(&b, "Reason: %s\n", r.Reason)
	if len(r.Matches) > 0 {
		b.WriteString("Matching rules:\n")
		for i, m := range r.Matches {
			marker := " "
			if i == 0 {
				marker = "*"
			}
			fmt.Fprintf(&b, " %s %d. %s (%s): %s\n", marker, m.Position, m.Policy.Key(), m.Policy.Action, m.Explanation)
		}
	}
	return b.String()
}

// FindPolicy returns the policy with the given key.
func (c Config) FindPolicy(key string) (Policy, bool) {
	for _, p := range c.Policies {
		if p.Key() == key {
			return p, true
		}
	}
	return Policy{}, false
}
