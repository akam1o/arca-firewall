package config

import (
	"fmt"
	"net"
	"reflect"
	"sort"
	"strings"
	"time"
)

// ImpactSession describes an active session flow used for change impact
// analysis. FromZone/ToZone are resolved by the caller from the session rule
// against the committed configuration.
type ImpactSession struct {
	Protocol        string
	Source          string
	SourcePort      string
	Destination     string
	DestinationPort int
	FromZone        string
	ToZone          string
	Rule            string
	// DynamicApplication is what the session was identified as, "" when it
	// is not identified or its policy does not depend on it.
	DynamicApplication string
}

// FlowImpact compares the committed and candidate decisions for one test flow.
type FlowImpact struct {
	Name            string
	Query           FlowQuery
	CommittedAction string
	CommittedRule   string
	CandidateAction string
	CandidateRule   string
	Changed         bool
	Reason          string
}

// SessionImpact reports whether an active session is affected by the candidate.
type SessionImpact struct {
	Session         ImpactSession
	CommittedAction string
	CommittedRule   string
	CandidateAction string
	CandidateRule   string
	Affected        bool
	Reason          string
}

// ManagementImpact compares one management-access probe flow.
type ManagementImpact struct {
	Name            string
	Query           FlowQuery
	CommittedAction string
	CommittedRule   string
	CandidateAction string
	CandidateRule   string
	AtRisk          bool
	Reason          string
}

// PolicyChange describes an added, removed, modified or reordered policy.
type PolicyChange struct {
	Kind   string // added, removed, modified, reordered
	Key    string
	Detail string
}

// ImpactReport is the result of comparing committed and candidate policy
// decisions for test flows, active sessions and management access.
type ImpactReport struct {
	PolicyChanges      []PolicyChange
	TestFlows          []FlowImpact
	ChangedTestFlows   int
	Sessions           []SessionImpact
	AffectedSessions   int
	Management         []ManagementImpact
	ManagementWarnings []string
	HasManagementRisk  bool
}

func policyWinnerKey(r MatchResult) string {
	return r.RuleName()
}

func decisionText(action, rule string) string {
	if rule == "" || rule == "(none)" {
		return action
	}
	return action + " (" + rule + ")"
}

func representativeIP(entries []string, fallback string) string {
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if ip := net.ParseIP(entry); ip != nil {
			return ip.String()
		}
		if ip, network, err := net.ParseCIDR(entry); err == nil {
			// Prefer a usable host address rather than the network address.
			v4 := ip.To4()
			if v4 != nil {
				ones, bits := network.Mask.Size()
				if bits == 32 && ones < 32 {
					n := append(net.IP(nil), v4...)
					n[3]++
					if network.Contains(n) {
						return n.String()
					}
				}
				return v4.String()
			}
			if ones, bits := network.Mask.Size(); bits == 128 && ones < 128 {
				n := append(net.IP(nil), ip.To16()...)
				n[15]++
				if network.Contains(n) {
					return n.String()
				}
			}
			return ip.String()
		}
	}
	return fallback
}

func flowQueryForPolicy(c Config, p Policy, app AppMatch, toLocal bool) (FlowQuery, bool) {
	srcFallback, dstFallback := "192.0.2.10", "198.51.100.10"
	if toLocal {
		dstFallback = "192.0.2.1"
	}
	srcEntries, srcConstrained := c.PolicySourceCIDRs(p)
	if srcConstrained && len(srcEntries) == 0 {
		return FlowQuery{}, false
	}
	dstEntries, dstConstrained := c.PolicyDestinationCIDRs(p)
	if dstConstrained && len(dstEntries) == 0 {
		return FlowQuery{}, false
	}
	src := representativeIP(srcEntries, srcFallback)
	dst := representativeIP(dstEntries, dstFallback)
	if strings.Contains(src, ":") {
		if !srcConstrained {
			src = "2001:db8:1::10"
		}
		if !dstConstrained {
			dst = "2001:db8:2::10"
			if toLocal {
				dst = "2001:db8::1"
			}
		}
	}
	proto := app.Protocol
	if proto == "" {
		proto = "any"
	}
	dynamic := app.DynamicApplication
	if dynamic == DynamicApplicationAny {
		dynamic = ""
	} else if i := strings.Index(dynamic, ","); i >= 0 {
		dynamic = dynamic[:i]
	}
	return FlowQuery{
		FromZone: p.FromZone, ToZone: p.ToZone, Protocol: proto,
		Source: src, Destination: dst, DestinationPort: app.DestinationPort,
		DynamicApplication: dynamic,
	}, true
}

func policyFlowQueries(c Config, p Policy) []FlowQuery {
	apps := c.UniquePolicyAppMatches(p)
	if len(apps) == 0 {
		apps = []AppMatch{{Protocol: p.Protocol, DestinationPort: p.DestinationPort}}
	}
	var out []FlowQuery
	for _, app := range apps {
		if q, ok := flowQueryForPolicy(c, p, app, p.ToZone == LocalZone); ok {
			out = append(out, q)
		}
	}
	return out
}

func flowQueryKey(q FlowQuery) string {
	return fmt.Sprintf("%s|%s|%s|%s|%s|%d|%s", q.FromZone, q.ToZone, q.Protocol, q.Source, q.Destination, q.DestinationPort, q.DynamicApplication)
}

func flowQueryText(q FlowQuery) string {
	port := ""
	if q.DestinationPort != 0 {
		port = fmt.Sprintf(" destination-port %d", q.DestinationPort)
	}
	if q.DynamicApplication != "" {
		port += " dynamic-application " + q.DynamicApplication
	}
	return fmt.Sprintf("from-zone %s to-zone %s protocol %s source %s destination %s%s",
		q.FromZone, q.ToZone, q.Protocol, q.Source, q.Destination, port)
}

func policyChanges(committed, candidate Config) []PolicyChange {
	oldMap := map[string]Policy{}
	for _, p := range committed.Policies {
		oldMap[p.Key()] = p
	}
	newMap := map[string]Policy{}
	for _, p := range candidate.Policies {
		newMap[p.Key()] = p
	}
	var out []PolicyChange
	keys := map[string]bool{}
	for k := range oldMap {
		keys[k] = true
	}
	for k := range newMap {
		keys[k] = true
	}
	sorted := make([]string, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	for _, k := range sorted {
		oldP, hadOld := oldMap[k]
		newP, hasNew := newMap[k]
		switch {
		case !hadOld && hasNew:
			out = append(out, PolicyChange{Kind: "added", Key: k, Detail: fmt.Sprintf("action=%s", newP.Action)})
		case hadOld && !hasNew:
			out = append(out, PolicyChange{Kind: "removed", Key: k, Detail: fmt.Sprintf("action=%s", oldP.Action)})
		case !reflect.DeepEqual(oldP, newP):
			out = append(out, PolicyChange{Kind: "modified", Key: k, Detail: fmt.Sprintf("action %s->%s", oldP.Action, newP.Action)})
		}
	}
	// Detect relative order changes among policies present in both configs.
	var oldOrder, newOrder []string
	for _, p := range committed.Policies {
		if _, ok := newMap[p.Key()]; ok {
			oldOrder = append(oldOrder, p.Key())
		}
	}
	for _, p := range candidate.Policies {
		if _, ok := oldMap[p.Key()]; ok {
			newOrder = append(newOrder, p.Key())
		}
	}
	if strings.Join(oldOrder, "\x00") != strings.Join(newOrder, "\x00") {
		newPos := map[string]int{}
		for i, k := range newOrder {
			newPos[k] = i
		}
		for i, k := range oldOrder {
			if j := newPos[k]; j >= 0 && j != i {
				out = append(out, PolicyChange{Kind: "reordered", Key: k, Detail: fmt.Sprintf("position %d->%d", i+1, j+1)})
			}
		}
	}
	return out
}

func managementAllowedSourcesRisk(committed, candidate Config) []string {
	var oldSources, newSources []string
	if committed.Management != nil {
		oldSources = committed.Management.AllowedSources
	}
	if candidate.Management != nil {
		newSources = candidate.Management.AllowedSources
	}
	var warnings []string
	if len(oldSources) == 0 && len(newSources) > 0 {
		warnings = append(warnings, fmt.Sprintf("candidate restricts management allowed-sources to %s (previously unrestricted)", strings.Join(newSources, ",")))
		return warnings
	}
	if len(newSources) == 0 {
		return nil
	}
	for _, old := range oldSources {
		covered := false
		for _, cand := range newSources {
			if cidrContainsEntry(cand, old) {
				covered = true
				break
			}
		}
		if !covered {
			warnings = append(warnings, fmt.Sprintf("candidate management allowed-sources no longer covers %s", old))
		}
	}
	return warnings
}

// cidrContainsEntry reports whether candidate entry (IP/CIDR) covers the
// committed entry (IP/CIDR).
func cidrContainsEntry(candidate, committed string) bool {
	candIP := net.ParseIP(candidate)
	_, candNet, candErr := net.ParseCIDR(candidate)
	if candIP == nil && candErr != nil {
		return false
	}
	if ip := net.ParseIP(committed); ip != nil {
		if candIP != nil {
			return candIP.Equal(ip)
		}
		return candNet.Contains(ip)
	}
	oldIP, oldNet, err := net.ParseCIDR(committed)
	if err != nil {
		return false
	}
	if candIP != nil {
		return candIP.Equal(oldIP)
	}
	// A CIDR candidate covers committed CIDR if its network contains both the
	// committed network address and the committed last address.
	ones, bits := oldNet.Mask.Size()
	if bits != 32 && bits != 128 {
		return false
	}
	last := append(net.IP(nil), oldIP.To16()...)
	if bits == 32 {
		last = append(net.IP(nil), oldIP.To4()...)
	}
	hostBits := bits - ones
	for i := 0; i < hostBits; i++ {
		byteIdx := len(last) - 1 - i/8
		last[byteIdx] |= 1 << uint(i%8)
	}
	return candNet.Contains(oldIP) && candNet.Contains(last)
}

// AnalyzePolicyImpact compares committed and candidate policy decisions for
// representative test flows, active sessions and management-access probes.
func AnalyzePolicyImpact(committed, candidate Config, sessions []ImpactSession, now time.Time) ImpactReport {
	if now.IsZero() {
		now = time.Now()
	}
	report := ImpactReport{PolicyChanges: policyChanges(committed, candidate)}

	// Test flows: one representative flow per policy/app match from both
	// committed and candidate policies (deduplicated by query).
	seen := map[string]bool{}
	addFlow := func(p Policy, c Config) {
		for _, q := range policyFlowQueries(c, p) {
			q.Time = now
			key := flowQueryKey(q)
			if seen[key] {
				continue
			}
			seen[key] = true
			oldRes := committed.MatchFlow(q)
			newRes := candidate.MatchFlow(q)
			oldRule, newRule := policyWinnerKey(oldRes), policyWinnerKey(newRes)
			changed := oldRes.Action != newRes.Action || oldRule != newRule
			reason := "decision unchanged"
			if changed {
				reason = fmt.Sprintf("%s -> %s", decisionText(oldRes.Action, oldRule), decisionText(newRes.Action, newRule))
			}
			name := p.Key() + " test flow"
			if p.ToZone == LocalZone {
				name = "management " + p.Key()
			}
			report.TestFlows = append(report.TestFlows, FlowImpact{
				Name: name, Query: q,
				CommittedAction: oldRes.Action, CommittedRule: oldRule,
				CandidateAction: newRes.Action, CandidateRule: newRule,
				Changed: changed, Reason: reason,
			})
			if changed {
				report.ChangedTestFlows++
			}
		}
	}
	seenPolicy := map[string]bool{}
	for _, p := range committed.Policies {
		seenPolicy[p.Key()] = true
		addFlow(p, committed)
	}
	for _, p := range candidate.Policies {
		if seenPolicy[p.Key()] {
			continue
		}
		addFlow(p, candidate)
	}

	// Active sessions.
	for _, s := range sessions {
		q := FlowQuery{
			FromZone: s.FromZone, ToZone: s.ToZone, Protocol: s.Protocol,
			Source: s.Source, Destination: s.Destination,
			DestinationPort: s.DestinationPort, Time: now,
			DynamicApplication: s.DynamicApplication,
		}
		oldRes := committed.MatchFlow(q)
		newRes := candidate.MatchFlow(q)
		oldRule, newRule := policyWinnerKey(oldRes), policyWinnerKey(newRes)
		affected := newRes.Action != "permit" || oldRule != newRule
		reason := "decision unchanged"
		if affected {
			if newRes.Action != "permit" {
				reason = fmt.Sprintf("session would be denied by candidate policy (%s -> %s)", decisionText(oldRes.Action, oldRule), decisionText(newRes.Action, newRule))
			} else {
				reason = fmt.Sprintf("matched rule changes %s -> %s", oldRule, newRule)
			}
		}
		report.Sessions = append(report.Sessions, SessionImpact{
			Session:         s,
			CommittedAction: oldRes.Action, CommittedRule: oldRule,
			CandidateAction: newRes.Action, CandidateRule: newRule,
			Affected: affected, Reason: reason,
		})
		if affected {
			report.AffectedSessions++
		}
	}

	// Management access probes derived from committed to-zone local permit
	// policies.
	for _, p := range committed.Policies {
		if p.ToZone != LocalZone || p.Action != "permit" || !committed.PolicyActiveAt(p, now) {
			continue
		}
		apps := committed.UniquePolicyAppMatches(p)
		if len(apps) == 0 {
			apps = []AppMatch{{Protocol: p.Protocol, DestinationPort: p.DestinationPort}}
		}
		for _, app := range apps {
			q, ok := flowQueryForPolicy(committed, p, app, true)
			if !ok {
				continue
			}
			q.Time = now
			oldRes := committed.MatchFlow(q)
			newRes := candidate.MatchFlow(q)
			oldRule, newRule := policyWinnerKey(oldRes), policyWinnerKey(newRes)
			atRisk := newRes.Action != "permit"
			reason := "management access preserved"
			if atRisk {
				reason = fmt.Sprintf("management access may be lost (%s -> %s)", decisionText(oldRes.Action, oldRule), decisionText(newRes.Action, newRule))
				report.HasManagementRisk = true
			}
			report.Management = append(report.Management, ManagementImpact{
				Name: p.Key(), Query: q,
				CommittedAction: oldRes.Action, CommittedRule: oldRule,
				CandidateAction: newRes.Action, CandidateRule: newRule,
				AtRisk: atRisk, Reason: reason,
			})
		}
	}
	report.ManagementWarnings = managementAllowedSourcesRisk(committed, candidate)
	if len(report.ManagementWarnings) > 0 {
		report.HasManagementRisk = true
	}
	return report
}

// Render renders a human-readable impact analysis report.
func (r ImpactReport) Render() string {
	var b strings.Builder
	b.WriteString("Policy impact analysis (committed -> candidate)\n")
	if len(r.PolicyChanges) == 0 {
		b.WriteString("Policy changes: none\n")
	} else {
		fmt.Fprintf(&b, "Policy changes: %d\n", len(r.PolicyChanges))
		for _, c := range r.PolicyChanges {
			marker := "~"
			switch c.Kind {
			case "added":
				marker = "+"
			case "removed":
				marker = "-"
			case "reordered":
				marker = ">"
			}
			fmt.Fprintf(&b, "  %s %s %s (%s)\n", marker, c.Kind, c.Key, c.Detail)
		}
	}
	fmt.Fprintf(&b, "Test flows: %d evaluated, %d decision change(s)\n", len(r.TestFlows), r.ChangedTestFlows)
	for _, f := range r.TestFlows {
		if !f.Changed {
			continue
		}
		fmt.Fprintf(&b, "  ! %s: %s -> %s [%s]\n", f.Name, decisionText(f.CommittedAction, f.CommittedRule), decisionText(f.CandidateAction, f.CandidateRule), flowQueryText(f.Query))
	}
	fmt.Fprintf(&b, "Active sessions: %d checked, %d affected\n", len(r.Sessions), r.AffectedSessions)
	for _, s := range r.Sessions {
		if !s.Affected {
			continue
		}
		port := ""
		if s.Session.DestinationPort != 0 {
			port = fmt.Sprintf(":%d", s.Session.DestinationPort)
		}
		srcPort := ""
		if s.Session.SourcePort != "" {
			srcPort = ":" + s.Session.SourcePort
		}
		fmt.Fprintf(&b, "  ! %s %s%s -> %s%s rule=%s: %s\n", s.Session.Protocol, s.Session.Source, srcPort, s.Session.Destination, port, s.Session.Rule, s.Reason)
	}
	if len(r.Management) == 0 && len(r.ManagementWarnings) == 0 {
		b.WriteString("Management access: no management permit policies in committed configuration\n")
	} else if !r.HasManagementRisk {
		fmt.Fprintf(&b, "Management access: OK (%d probe flow(s) preserved)\n", len(r.Management))
	} else {
		b.WriteString("Management access: WARNING potential loss of management access\n")
		for _, m := range r.Management {
			if !m.AtRisk {
				continue
			}
			fmt.Fprintf(&b, "  ! %s: %s [%s]\n", m.Name, m.Reason, flowQueryText(m.Query))
		}
		for _, w := range r.ManagementWarnings {
			fmt.Fprintf(&b, "  ! %s\n", w)
		}
	}
	return b.String()
}
