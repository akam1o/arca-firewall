// Package cli implements interactive CLI helpers: hierarchical context
// handling, completion and line editing.
package cli

import (
	"sort"
	"strings"

	"github.com/akam1o/arca-firewall/internal/schema"
)

// Candidate is one completion candidate and its short description.
type Candidate struct {
	Text string
	Desc string
}

// Dynamic holds configured names used to complete values.
type Dynamic struct {
	Zones           []string
	Interfaces      []string
	AddressBooks    []string
	AddressNames    []string
	AddressSets     []string
	Applications    []string
	ApplicationSets []string
	Schedules       []string
	Policies        map[string][]string
	VRFs            []string
	NATPools        []string
	ThreatFeeds     []string
	IPsecProfiles   []string
	IKEProposals    []string
	IKEPolicies     []string
	IKEGateways     []string
	IPsecProposals  []string
	IPsecPolicies   []string
	IPsecVPNs       []string
	BGPNeighbors    []string
	OSPFInterfaces  []string
	Users           []string
	NATRuleSets     []string
	Screens         []string
	WANLinks        []string
	WireGuardIfaces []string

	LogicalSystems   []string
	SecurityProfiles []string
	LoginClasses     []string
	// Systems holds the names each logical system defines, by its name.
	Systems map[string]Dynamic
}

// ParseDynamic extracts names from "show configuration | display set" output.
func ParseDynamic(text string) Dynamic {
	d := Dynamic{Policies: map[string][]string{}}
	add := func(dst *[]string, v string) {
		if v == "" {
			return
		}
		for _, existing := range *dst {
			if existing == v {
				return
			}
		}
		*dst = append(*dst, v)
	}
	systems := map[string][]string{}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && f[0] == "set" && f[1] == "logical-systems" {
			// The statements of a logical system name its own objects.
			add(&d.LogicalSystems, f[2])
			systems[f[2]] = append(systems[f[2]], "set "+strings.Join(f[3:], " "))
			continue
		}
		if len(f) < 5 || f[0] != "set" {
			continue
		}
		switch {
		case f[1] == "system" && f[2] == "security-profile":
			add(&d.SecurityProfiles, f[3])
		case f[1] == "system" && f[2] == "login" && f[3] == "class":
			add(&d.LoginClasses, f[4])
		case f[1] == "system" && f[2] == "login" && f[3] == "user":
			add(&d.Users, f[4])
			if len(f) >= 7 && f[5] == "class" {
				add(&d.LoginClasses, f[6])
			}
		case f[1] == "security" && f[2] == "zones" && f[3] == "security-zone":
			add(&d.Zones, f[4])
			if len(f) >= 7 && (f[5] == "interfaces" || f[5] == "interface") {
				add(&d.Interfaces, f[6])
			}
		case f[1] == "security" && f[2] == "address-book" && f[3] == "global" && len(f) >= 6:
			if f[4] == "address" {
				add(&d.AddressBooks, f[5])
				add(&d.AddressNames, f[5])
			} else if f[4] == "address-set" {
				add(&d.AddressBooks, f[5])
				add(&d.AddressSets, f[5])
			}
		case f[1] == "security" && f[2] == "wireguard" && len(f) >= 5 && f[3] == "interface":
			add(&d.WireGuardIfaces, f[4])
		case f[1] == "routing-options" && len(f) >= 4 && f[2] == "wan-link":
			add(&d.WANLinks, f[3])
		case f[1] == "security" && f[2] == "address-book":
			add(&d.AddressBooks, f[3])
		case f[1] == "security" && f[2] == "schedules":
			add(&d.Schedules, f[3])
		case f[1] == "security" && f[2] == "nat" && f[3] == "pool":
			add(&d.NATPools, f[4])
		case f[1] == "security" && f[2] == "nat" && (f[3] == "source" || f[3] == "destination" || f[3] == "static") && len(f) >= 6 && f[4] == "rule-set":
			add(&d.NATRuleSets, f[5])
		case f[1] == "security" && f[2] == "nat" && (f[3] == "source" || f[3] == "destination") && len(f) >= 6 && f[4] == "pool":
			add(&d.NATPools, f[5])
		case f[1] == "security" && f[2] == "screen" && f[3] == "ids-option" && len(f) >= 5:
			add(&d.Screens, f[4])
		case f[1] == "security" && f[2] == "ipsec" && f[3] == "profile":
			add(&d.IPsecProfiles, f[4])
		case f[1] == "security" && f[2] == "ike" && len(f) >= 5 && f[3] == "proposal":
			add(&d.IKEProposals, f[4])
		case f[1] == "security" && f[2] == "ike" && len(f) >= 5 && f[3] == "policy":
			add(&d.IKEPolicies, f[4])
		case f[1] == "security" && f[2] == "ike" && len(f) >= 5 && f[3] == "gateway":
			add(&d.IKEGateways, f[4])
		case f[1] == "security" && f[2] == "ipsec" && len(f) >= 5 && f[3] == "proposal":
			add(&d.IPsecProposals, f[4])
		case f[1] == "security" && f[2] == "ipsec" && len(f) >= 5 && f[3] == "policy":
			add(&d.IPsecPolicies, f[4])
		case f[1] == "security" && f[2] == "ipsec" && len(f) >= 5 && f[3] == "vpn":
			add(&d.IPsecVPNs, f[4])
		case f[1] == "security" && f[2] == "threat-feed":
			add(&d.ThreatFeeds, f[3])
		case f[1] == "applications" && f[2] == "application":
			add(&d.Applications, f[3])
		case f[1] == "applications" && f[2] == "application-set":
			add(&d.ApplicationSets, f[3])
		case f[1] == "interfaces" && len(f) >= 3:
			add(&d.Interfaces, f[2])
		case f[1] == "vrf" && len(f) >= 3:
			add(&d.VRFs, f[2])
		case f[1] == "routing" && f[2] == "bgp" && f[3] == "neighbor" && len(f) >= 5:
			add(&d.BGPNeighbors, f[4])
		case f[1] == "routing" && f[2] == "ospf" && f[3] == "interface" && len(f) >= 5:
			add(&d.OSPFInterfaces, f[4])
		case f[1] == "system" && f[2] == "rbac" && f[3] == "user" && len(f) >= 5:
			add(&d.Users, f[4])
		case f[1] == "security" && f[2] == "policies" && len(f) >= 9 &&
			f[3] == "from-zone" && f[5] == "to-zone" && f[7] == "policy":
			key := f[4] + "/" + f[6]
			found := false
			for _, p := range d.Policies[key] {
				if p == f[8] {
					found = true
					break
				}
			}
			if !found {
				d.Policies[key] = append(d.Policies[key], f[8])
			}
		}
	}
	sort.Strings(d.Zones)
	sort.Strings(d.Interfaces)
	sort.Strings(d.AddressBooks)
	sort.Strings(d.AddressNames)
	sort.Strings(d.AddressSets)
	sort.Strings(d.Applications)
	sort.Strings(d.ApplicationSets)
	sort.Strings(d.Schedules)
	sort.Strings(d.VRFs)
	sort.Strings(d.NATPools)
	sort.Strings(d.ThreatFeeds)
	sort.Strings(d.IPsecProfiles)
	sort.Strings(d.IKEProposals)
	sort.Strings(d.IKEPolicies)
	sort.Strings(d.IKEGateways)
	sort.Strings(d.IPsecProposals)
	sort.Strings(d.IPsecPolicies)
	sort.Strings(d.IPsecVPNs)
	sort.Strings(d.BGPNeighbors)
	sort.Strings(d.OSPFInterfaces)
	sort.Strings(d.Users)
	sort.Strings(d.NATRuleSets)
	sort.Strings(d.Screens)
	sort.Strings(d.LogicalSystems)
	sort.Strings(d.SecurityProfiles)
	sort.Strings(d.LoginClasses)
	for k := range d.Policies {
		sort.Strings(d.Policies[k])
	}
	for name, lines := range systems {
		if d.Systems == nil {
			d.Systems = map[string]Dynamic{}
		}
		d.Systems[name] = ParseDynamic(strings.Join(lines, "\n"))
	}
	return d
}

// system returns the names that are visible at path: those of the logical
// system the path is in, or those of the root system.
func (d Dynamic) system(path []string) Dynamic {
	if len(path) >= 2 && path[0] == "logical-systems" {
		return d.Systems[path[1]]
	}
	return d
}

func c(text, desc string) Candidate { return Candidate{Text: text, Desc: desc} }

func list(pairs ...Candidate) []Candidate { return pairs }

// Complete returns the token start offset and candidates for the token at the
// end of line. line is the text before the cursor.
func Complete(line string, ctx []string, mode string, dyn Dynamic) (int, []Candidate) {
	start := len(line)
	for start > 0 && line[start-1] != ' ' && line[start-1] != '\t' {
		start--
	}
	prefix := line[start:]
	tokens := strings.Fields(line[:start])

	if mode == "configure" && len(ctx) > 0 && len(tokens) > 0 && isEditCommand(tokens[0]) {
		args := tokens[1:]
		if !hasPrefix(args, ctx) {
			tokens = append([]string{tokens[0]}, append(append([]string(nil), ctx...), args...)...)
		}
	}

	if mode == "configure" && len(ctx) > 0 && len(tokens) >= 2 && tokens[0] == "show" && tokens[1] == "configuration" && (len(tokens) == 2 || tokens[2] != "|") {
		// The path of show configuration is taken below the edit level.
		tokens = append([]string{"show", "configuration"}, append(append([]string(nil), ctx...), tokens[2:]...)...)
	}

	var cands []Candidate
	if len(tokens) == 0 {
		if mode == "configure" {
			cands = configureCommands()
		} else {
			cands = operationalCommands()
		}
	} else {
		cands = completeTokens(tokens, mode, dyn)
	}
	out := make([]Candidate, 0, len(cands))
	seen := map[string]bool{}
	for _, cand := range cands {
		if !strings.HasPrefix(cand.Text, prefix) || seen[cand.Text] {
			continue
		}
		seen[cand.Text] = true
		out = append(out, cand)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Text < out[j].Text })
	return start, out
}

func isEditCommand(cmd string) bool {
	switch cmd {
	case "set", "delete", "activate", "deactivate", "insert", "rename":
		return true
	}
	return false
}

func configureCommands() []Candidate {
	return list(
		c("edit", "navigate configuration hierarchy"),
		c("up", "move up one hierarchy level"),
		c("top", "move to top of configuration"),
		c("set", "edit candidate configuration"),
		c("delete", "delete candidate configuration"),
		c("activate", "activate a policy"),
		c("deactivate", "deactivate a policy"),
		c("insert", "reorder a policy"),
		c("rename", "rename a policy"),
		c("run", "run operational command"),
		c("show", "show configuration or status"),
		c("commit", "check or commit candidate configuration"),
		c("rollback", "discard candidate changes"),
		c("update", "bring a private candidate up to date with later commits"),
		c("load", "load configuration from a file or the terminal"),
		c("exit", "leave configuration mode"),
		c("quit", "exit CLI"),
		c("help", "command help"),
	)
}

func operationalCommands() []Candidate {
	return list(
		c("configure", "enter configuration mode"),
		c("show", "show status and configuration"),
		c("backup", "export configuration backup"),
		c("restore", "restore configuration backup"),
		c("request", "system requests (rescue and reconciliation)"),
		c("capture", "export a scoped, size-limited PCAP"),
		c("support-bundle", "export a sanitized support bundle"),
		c("help", "command help"),
		c("exit", "exit CLI"),
		c("quit", "exit CLI"),
	)
}

func completeTokens(tokens []string, mode string, dyn Dynamic) []Candidate {
	switch tokens[0] {
	case "set", "delete":
		return completeSchema(tokens[1:], tokens[0], dyn)
	case "activate", "deactivate":
		return completePolicyPath(tokens[0], tokens[1:], dyn)
	case "insert", "rename":
		return completePolicyPath(tokens[0], tokens[1:], dyn)
	case "edit":
		return completeSchema(tokens[1:], "edit", dyn)
	case "load":
		if len(tokens) == 1 {
			return list(c("set", "load set commands"), c("merge", "merge the curly-brace format or set commands into the candidate"), c("override", "replace the candidate"))
		}
		if len(tokens) == 2 {
			return list(c("terminal", "read the configuration from the terminal"))
		}
		if len(tokens) == 3 {
			return list(c("relative", "read at the current edit level (the default)"))
		}
		return nil
	case "commit":
		if len(tokens) == 1 {
			return list(c("check", "validate candidate"), c("confirmed", "confirmed commit"), c("and-quit", "commit and exit"), c("comment", "commit comment"))
		}
		if len(tokens) == 2 && tokens[1] == "confirmed" {
			return list(c("10", "minutes (default)"), c("1", "minutes"), c("5", "minutes"))
		}
		return nil
	case "show":
		return completeShow(tokens[1:], dyn)
	case "run":
		if len(tokens) == 1 {
			return list(c("show", "operational show command"))
		}
		if tokens[1] == "show" {
			return completeShow(tokens[2:], dyn)
		}
		return nil
	case "request":
		if len(tokens) == 1 {
			return list(c("system", "system requests"))
		}
		if len(tokens) == 2 && tokens[1] == "system" {
			return list(c("configuration", "configuration requests"), c("reconcile", "review configuration drift"))
		}
		if len(tokens) == 3 && tokens[1] == "system" && tokens[2] == "reconcile" {
			return list(c("confirm", "apply a reviewed drift digest"))
		}
		if len(tokens) == 3 && tokens[1] == "system" && tokens[2] == "configuration" {
			return list(c("rescue", "rescue configuration"))
		}
		if len(tokens) == 4 && tokens[1] == "system" && tokens[2] == "configuration" && tokens[3] == "rescue" {
			return list(c("save", "save committed configuration as rescue"))
		}
		return nil
	case "rollback":
		if len(tokens) == 1 {
			return list(c("rescue", "load rescue configuration as candidate"), c("load", "load revision into candidate without applying"))
		}
		if len(tokens) == 2 && tokens[1] == "load" {
			return list(c("1", "previous revision"), c("2", "older revision"))
		}
		return nil
	case "configure":
		if len(tokens) == 1 {
			return list(c("exclusive", "lock the configuration and discard uncommitted changes on exit"), c("private", "edit a private candidate that commit merges"))
		}
		return nil
	case "backup", "restore", "save", "help", "exit", "quit", "up", "top", "update":
		return nil
	}
	return nil
}

func completeSchema(args []string, verb string, all Dynamic) []Candidate {
	lookup := func(kind string, path []string) []string {
		switch kind {
		case "logical-systems":
			return all.LogicalSystems
		case "security-profiles":
			return all.SecurityProfiles
		case "login-classes":
			return all.LoginClasses
		}
		dyn := all.system(path)
		switch kind {
		case "zones":
			return dyn.Zones
		case "interfaces":
			return dyn.Interfaces
		case "address-books":
			return dyn.AddressBooks
		case "address-names":
			return dyn.AddressNames
		case "address-sets":
			return dyn.AddressSets
		case "addresses":
			out := append([]string(nil), dyn.AddressBooks...)
			out = append(out, dyn.AddressNames...)
			out = append(out, dyn.AddressSets...)
			return uniqueStrings(out)
		case "applications":
			return dyn.Applications
		case "match-applications":
			return uniqueStrings(append([]string{"any"}, dyn.Applications...))
		case "policy-applications":
			return uniqueStrings(append([]string{"any", schema.JunosDefaultsApplication}, dyn.Applications...))
		case "dynamic-applications":
			return append([]string{"any", "none"}, schema.DynamicApplications()...)
		case "application-sets":
			return dyn.ApplicationSets
		case "schedules":
			return dyn.Schedules
		case "policies":
			var from, to string
			for i := 0; i+1 < len(path); i++ {
				switch path[i] {
				case "from-zone":
					from = path[i+1]
				case "to-zone":
					to = path[i+1]
				}
			}
			if from == "" || to == "" || dyn.Policies == nil {
				return nil
			}
			return dyn.Policies[from+"/"+to]
		case "vrfs":
			return dyn.VRFs
		case "nat-pools":
			return dyn.NATPools
		case "threat-feeds":
			return dyn.ThreatFeeds
		case "ipsec-profiles":
			return dyn.IPsecProfiles
		case "ike-proposals":
			return dyn.IKEProposals
		case "ike-policies":
			return dyn.IKEPolicies
		case "ike-gateways":
			return dyn.IKEGateways
		case "ipsec-proposals":
			return dyn.IPsecProposals
		case "ipsec-policies":
			return dyn.IPsecPolicies
		case "ipsec-vpns":
			return dyn.IPsecVPNs
		case "bgp-neighbors":
			return dyn.BGPNeighbors
		case "users":
			return dyn.Users
		case "nat-rule-sets":
			return dyn.NATRuleSets
		case "screens":
			return dyn.Screens
		case "wan-links":
			return dyn.WANLinks
		case "wireguard-interfaces":
			return dyn.WireGuardIfaces
		}
		return nil
	}
	_ = verb
	cands := schema.Complete(args, lookup)
	out := make([]Candidate, 0, len(cands))
	for _, c := range cands {
		out = append(out, Candidate{Text: c.Text, Desc: c.Desc})
	}
	return out
}

func uniqueStrings(items []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range items {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func completePolicyPath(verb string, args []string, dyn Dynamic) []Candidate {
	// args must start with security policies ...
	if len(args) == 0 {
		if len(dyn.LogicalSystems) > 0 {
			return list(c("security", "security hierarchy"), c("logical-systems", "logical system"))
		}
		return list(c("security", "security hierarchy"))
	}
	if args[0] == "logical-systems" {
		if len(args) == 1 {
			return values(dyn.LogicalSystems, "logical system")
		}
		return completePolicyPath(verb, args[2:], dyn.Systems[args[1]])
	}
	if args[0] != "security" {
		return nil
	}
	if len(args) == 1 {
		return list(c("policies", "security policies"))
	}
	if args[1] != "policies" {
		return nil
	}
	rest := args[2:]
	if len(rest) == 0 {
		return list(c("from-zone", "source zone"))
	}
	if rest[0] != "from-zone" {
		return nil
	}
	if len(rest) == 1 {
		return values(dyn.Zones, "from-zone")
	}
	if len(rest) == 2 {
		return list(c("to-zone", "destination zone"))
	}
	if rest[2] != "to-zone" {
		return nil
	}
	if len(rest) == 3 {
		return values(dyn.Zones, "to-zone")
	}
	if len(rest) == 4 {
		return list(c("policy", "policy name"))
	}
	if rest[4] != "policy" {
		return nil
	}
	from, to := rest[1], rest[3]
	names := policyValues(dyn, from, to)
	if len(rest) == 5 {
		return names
	}
	policyName := rest[5]
	tail := rest[6:]
	if len(tail) == 0 {
		switch verb {
		case "activate", "deactivate":
			return nil
		case "insert":
			return list(c("before", "insert before policy"), c("after", "insert after policy"))
		case "rename":
			return list(c("to", "new policy name"))
		default:
			return list(c("match", "match criteria"), c("then", "policy action"), c("description", "policy description"), c("scheduler-name", "schedule name"))
		}
	}
	switch tail[0] {
	case "match":
		return completeMatch(verb, tail[1:], dyn)
	case "then":
		return completeThen(verb, tail)
	case "before", "after":
		if len(tail) == 1 {
			return names
		}
		if len(tail) == 2 && tail[1] == "policy" {
			return names
		}
	case "scheduler-name":
		if len(tail) == 1 {
			return values(dyn.Schedules, "schedule")
		}
	case "to":
		_ = policyName
		if len(tail) == 1 {
			return nil
		}
		if len(tail) == 2 && tail[1] == "policy" {
			return nil
		}
	}
	return nil
}

// completeThen completes a then clause; tail starts with the then keyword.
func completeThen(verb string, tail []string) []Candidate {
	if len(tail) == 1 && (verb == "set" || verb == "delete") {
		return list(c("permit", "permit matching traffic"), c("deny", "deny matching traffic"), c("log", "session logging"))
	}
	if len(tail) == 2 && tail[1] == "log" && (verb == "set" || verb == "delete") {
		return list(c("session-init", "log session start"), c("session-close", "log session close"))
	}
	return nil
}

func completeMatch(verb string, args []string, dyn Dynamic) []Candidate {
	if verb == "set" {
		for i := 0; i < len(args); i += 2 {
			if args[i] == "then" {
				return completeThen(verb, args[i:])
			}
		}
	}
	keywords := func() []Candidate {
		return list(
			c("protocol", "protocol"),
			c("destination-port", "destination port"),
			c("application", "application name, or any for every protocol and port"),
			c("application-set", "application set"),
			c("dynamic-application", "application the flow is identified as, any or none"),
			c("source-address", "source address or address book"),
			c("source-address-book", "source address book"),
			c("destination-address", "destination address or address book"),
			c("destination-address-book", "destination address book"),
		)
	}
	if len(args) == 0 {
		return keywords()
	}
	last := args[len(args)-1]
	if len(args)%2 == 1 {
		switch last {
		case "protocol":
			return list(c("tcp", ""), c("udp", ""), c("icmp", ""), c("icmpv6", ""), c("esp", ""), c("any", ""))
		case "application":
			return append(list(c("any", "every protocol and port"), c(schema.JunosDefaultsApplication, "default ports of the dynamic applications")), values(dyn.Applications, "application")...)
		case "application-set":
			return values(dyn.ApplicationSets, "application set")
		case "dynamic-application":
			return dynamicApplicationCandidates(true)
		case "source-address", "source-address-book", "destination-address", "destination-address-book":
			return values(dyn.AddressBooks, "address book")
		case "destination-port", "port":
			return list(c("22", "ssh"), c("80", "http"), c("443", "https"), c("500", "isakmp"))
		}
		return nil
	}
	if verb == "delete" {
		return keywords()
	}
	return append(keywords(), c("then", "policy action"))
}

func completeShow(args []string, dyn Dynamic) []Candidate {
	if len(args) == 0 {
		return list(
			c("configuration", "show configuration"),
			c("interfaces", "configured interfaces"),
			c("route", "routes"),
			c("bgp", "BGP status"),
			c("|", "pipe output"),
			c("security", "security status"),
			c("services", "application identification"),
			c("system", "system status"),
			c("version", "versions of the daemon, this client, VPP and the plugin"),
			c("compare", "compare candidate with committed"),
		)
	}
	switch args[0] {
	case "|":
		if len(args) == 1 {
			return list(c("compare", "candidate diff"), c("display", "display format"))
		}
		if len(args) == 2 && args[1] == "display" {
			return list(c("set", "set commands"), c("json", "JSON output"), c("xml", "XML output"))
		}
	case "configuration":
		return completeShowConfiguration(args[1:], dyn)
	case "interfaces":
		if len(args) == 1 {
			return list(c("terse", "brief interface summary"))
		}
	case "route":
		if len(args) == 1 {
			return list(c("terse", "brief route summary"), c("table", "routes of one routing table (inet.0, <instance>.inet.0)"))
		}
	case "bgp":
		if len(args) == 1 {
			return list(c("summary", "BGP neighbor summary"))
		}
	case "services":
		return completeShowServices(args[1:])
	case "security":
		if len(args) == 1 {
			return list(
				c("policies", "policy table"),
				c("policy-match", "policy lookup"),
				c("match-policies", "policy lookup with the arguments of Junos"),
				c("packet-trace", "predict policy/NAT and compare session"),
				c("policy-diagnostics", "shadowed/unused policy diagnostics"),
				c("flow", "flow sessions"),
				c("dataplane", "dataplane diagnostics"),
				c("nat", "NAT table"),
				c("ike", "IKE proposals, policies and gateways"),
				c("ipsec", "IPsec status"),
				c("suricata", "Suricata status"),
				c("threat-feed", "threat feed status"),
				c("routing", "FRR/BGP/OSPF/BFD routing"),
				c("wan", "multi-WAN link health and PBR"),
				c("wireguard", "WireGuard interfaces and peers"),
				c("nat64", "NAT64 and DNS64 prefix"),
				c("nptv6", "NPTv6 prefix bindings"),
				c("cgnat", "CGNAT port-block rules"),
				c("address-book", "address books"),
				c("applications", "applications"),
				c("zones", "zone protection and counters"),
				c("screen", "security screen profiles"),
			)
		}
		if args[len(args)-1] == "|" {
			return list(c("match", "include matching lines"), c("except", "exclude matching lines"), c("count", "count lines"))
		}
		if args[1] == "dataplane" && len(args) == 2 {
			return list(c("consistency", "check VPP generation, indexes, NAT, IPS and HA"))
		}
		if args[1] == "policies" && len(args) == 2 {
			return list(c("diagnostics", "shadowed/unused policy diagnostics"), c("detail", "policy details"), c("from-zone", "filter from-zone"), c("to-zone", "filter to-zone"))
		}
		if args[1] == "ike" && len(args) == 2 {
			return list(c("proposals", "IKE proposals"), c("policies", "IKE policies"), c("gateways", "IKE gateways"))
		}
		if args[1] == "zones" && len(args) == 2 {
			return list(c("protection", "zone DoS protection and counters"))
		}
		if args[1] == "flow" && len(args) == 2 {
			return list(c("session", "active sessions"), c("trace", "trace a flow"))
		}
		if args[1] == "flow" && len(args) == 3 && args[2] == "session" {
			return list(c("summary", "session summary"), c("top-talkers", "top talkers"), c("source-prefix", "source prefix filter"), c("destination-prefix", "destination prefix filter"), c("source-port", "source port filter"), c("destination-port", "destination port filter"), c("protocol", "protocol filter"), c("dynamic-application", "identified application filter"))
		}
		if args[1] == "flow" && len(args) >= 4 && args[2] == "session" && args[len(args)-1] == "dynamic-application" {
			return dynamicApplicationCandidates(false)
		}
		if args[1] == "ipsec" && len(args) == 2 {
			return list(c("sa", "IKEv2 SAs"))
		}
		if args[1] == "policy-match" && len(args) == 2 {
			return list(c("from-zone", ""))
		}
		if args[1] == "policy-match" && args[len(args)-1] == "dynamic-application" {
			return dynamicApplicationCandidates(false)
		}
		if args[1] == "match-policies" {
			return completeMatchPolicies(args[2:], dyn)
		}
	case "system":
		if len(args) == 1 {
			return list(c("status", "daemon status"), c("alarms", "active dataplane resource alarms"), c("capabilities", "local feature dependencies"), c("configuration-drift", "compare managed configuration"), c("events", "recent events"), c("telemetry", "IPFIX/Syslog configuration"), c("commit", "configuration revisions"), c("audit", "audit log"))
		}
		if args[len(args)-1] == "|" {
			return list(c("match", "include matching lines"), c("except", "exclude matching lines"), c("count", "count lines"))
		}
	}
	return nil
}

// completeShowConfiguration completes show configuration [<path>] [| display
// <format>]. The path is completed as the path of edit is.
func completeShowConfiguration(args []string, dyn Dynamic) []Candidate {
	for i, tok := range args {
		if tok != "|" {
			continue
		}
		switch rest := args[i+1:]; {
		case len(rest) == 0:
			return list(c("display", "display format"), c("match", "include matching lines"), c("except", "exclude matching lines"), c("count", "count lines"))
		case len(rest) == 1 && rest[0] == "display":
			if i > 0 {
				return list(c("set", "set commands"))
			}
			return list(c("set", "set commands"), c("json", "JSON output"), c("xml", "XML output"))
		}
		return nil
	}
	return append(completeSchema(args, "edit", dyn), c("|", "pipe output"))
}

// completeMatchPolicies completes the arguments of show security
// match-policies: the keywords that are not given yet, then the pipe.
func completeMatchPolicies(args []string, dyn Dynamic) []Candidate {
	if len(args)%2 == 1 {
		switch args[len(args)-1] {
		case "from-zone":
			return values(dyn.Zones, "zone")
		case "to-zone":
			return append(values(dyn.Zones, "zone"), c("local", "the firewall itself"))
		case "protocol":
			return list(c("tcp", ""), c("udp", ""), c("icmp", ""), c("icmp6", ""))
		case "dynamic-application":
			return dynamicApplicationCandidates(false)
		}
		return nil
	}
	given := map[string]bool{}
	for i := 0; i < len(args); i += 2 {
		given[args[i]] = true
	}
	var out []Candidate
	for _, k := range list(
		c("from-zone", "source zone"),
		c("to-zone", "destination zone"),
		c("source-ip", "source address"),
		c("destination-ip", "destination address"),
		c("source-port", "source port (checked, not matched by policies)"),
		c("destination-port", "destination port"),
		c("protocol", "tcp, udp, icmp, icmp6 or a protocol number"),
		c("dynamic-application", "application the flow is identified as"),
	) {
		if !given[k.Text] {
			out = append(out, k)
		}
	}
	return append(out, c("|", "pipe output"))
}

// completeShowServices completes show services application-identification.
func completeShowServices(args []string) []Candidate {
	switch {
	case len(args) == 0:
		return list(c("application-identification", "application identification"))
	case args[len(args)-1] == "|":
		return list(c("match", "include matching lines"), c("except", "exclude matching lines"), c("count", "count lines"))
	case len(args) == 1:
		return list(c("statistics", "sessions identified as each application"), c("counter", "sessions being identified and packets dropped for identification"))
	case len(args) == 2 && args[1] == "statistics":
		return list(c("applications", "sessions identified as each application"))
	}
	return nil
}

// dynamicApplicationCandidates lists the applications the dataplane
// identifies. A policy also takes any and none.
func dynamicApplicationCandidates(policy bool) []Candidate {
	var out []Candidate
	if policy {
		out = list(c("any", "every application"), c("none", "do not match on the application"))
	}
	return append(out, values(schema.DynamicApplications(), "application")...)
}

func values(items []string, desc string) []Candidate {
	out := make([]Candidate, 0, len(items))
	for _, item := range items {
		out = append(out, c(item, desc))
	}
	return out
}

func policyValues(dyn Dynamic, from, to string) []Candidate {
	if dyn.Policies == nil {
		return nil
	}
	return values(dyn.Policies[from+"/"+to], "policy")
}

// ApplyContext prefixes a relative configuration edit command with the current
// edit context. Commands that already contain the context path are unchanged.
func ApplyContext(line string, ctx []string) string {
	if len(ctx) == 0 {
		return line
	}
	fields := strings.Fields(line)
	if len(fields) == 0 || !isEditCommand(fields[0]) {
		return line
	}
	args := fields[1:]
	if hasPrefix(args, ctx) {
		return line
	}
	return fields[0] + " " + strings.Join(append(append([]string(nil), ctx...), args...), " ")
}

func hasPrefix(args, prefix []string) bool {
	if len(args) < len(prefix) {
		return false
	}
	for i := range prefix {
		if args[i] != prefix[i] {
			return false
		}
	}
	return true
}

// ValidContext reports whether tokens form a supported configuration hierarchy
// path for edit.
func ValidContext(tokens []string) bool {
	return schema.ValidPath(tokens)
}
