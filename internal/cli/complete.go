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
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || f[0] != "set" {
			continue
		}
		switch {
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
	for k := range d.Policies {
		sort.Strings(d.Policies[k])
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
		c("load", "load set-format configuration"),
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
			return list(c("set", "load set-format commands"), c("merge", "merge into candidate"), c("override", "replace candidate"))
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
	case "backup", "restore", "save", "help", "exit", "quit", "up", "top", "configure":
		return nil
	}
	return nil
}

func completeSchema(args []string, verb string, dyn Dynamic) []Candidate {
	lookup := func(kind string, path []string) []string {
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

func completeConfigTargets(verb string, args []string, dyn Dynamic) []Candidate {
	if len(args) == 0 {
		if verb == "set" {
			return list(
				c("security", "security hierarchy"),
				c("applications", "application definitions"),
				c("system", "system settings"),
				c("policy", "legacy policy alias"),
				c("zone", "legacy zone alias"),
				c("interface", "legacy interface alias"),
				c("interfaces", "VLAN, LACP, VRF interface settings"),
				c("vrf", "VRF table"),
				c("telemetry", "IPFIX/Syslog export settings"),
				c("telemetry", "IPFIX/Syslog export settings"),
				c("address-book", "legacy address-book alias"),
				c("application", "legacy application alias"),
				c("application-set", "legacy application-set alias"),
				c("nat", "legacy NAT alias"),
				c("ipsec", "legacy IPsec alias"),
				c("flow", "legacy flow alias"),
				c("suricata", "Suricata settings"),
				c("management", "management access settings"),
				c("routing", "FRR/BGP/OSPF/BFD routing"),
			)
		}
		return list(
			c("security", "security hierarchy"),
			c("applications", "application definitions"),
			c("system", "system settings"),
			c("policy", "legacy policy alias"),
			c("zone", "legacy zone alias"),
			c("interface", "legacy interface alias"),
			c("interfaces", "VLAN, LACP, VRF interface settings"),
			c("vrf", "VRF table"),
			c("telemetry", "IPFIX/Syslog export settings"),
			c("address-book", "legacy address-book alias"),
			c("application", "legacy application alias"),
			c("application-set", "legacy application-set alias"),
			c("nat", "legacy NAT alias"),
			c("ipsec", "legacy IPsec alias"),
			c("flow", "legacy flow alias"),
			c("suricata", "Suricata settings"),
			c("management", "management access settings"),
		)
	}
	switch args[0] {
	case "security":
		return completeSecurity(verb, args[1:], dyn)
	case "applications":
		return completeApplications(verb, args[1:], dyn)
	case "system":
		if len(args) == 1 {
			return list(c("hostname", "system hostname"), c("rbac", "role-based access control"))
		}
		if len(args) == 2 && args[1] == "rbac" {
			return list(c("enabled", "enable RBAC"), c("default-role", "default role"), c("user", "user role"))
		}
	case "zone":
		if len(args) == 1 {
			return values(dyn.Zones, "zone")
		}
	case "interface":
		if len(args) == 1 {
			return values(dyn.Interfaces, "interface")
		}
		if len(args) == 2 {
			return list(c("zone", "assigned zone"))
		}
		if len(args) == 3 {
			return values(dyn.Zones, "zone")
		}
	case "interfaces":
		if len(args) == 1 {
			return values(dyn.Interfaces, "interface")
		}
		if len(args) == 2 {
			return list(c("zone", "zone assignment"), c("vrf", "VRF assignment"), c("vlan", "VLAN subinterface"), c("lacp", "LACP bond"), c("members", "bond members"))
		}
	case "vrf":
		if len(args) == 2 {
			return list(c("table", "VRF table ID"))
		}
	case "telemetry":
		if len(args) == 1 {
			return list(c("ipfix", "IPFIX collector"), c("syslog", "Syslog receiver"))
		}
		if len(args) == 2 {
			if args[1] == "ipfix" {
				return list(c("collector", "collector host"), c("port", "collector port"), c("protocol", "udp or tcp"), c("source-id", "IPFIX source ID"), c("interval", "export interval"))
			}
			return list(c("host", "syslog host"), c("port", "syslog port"), c("protocol", "udp or tcp"), c("facility", "syslog facility"))
		}
	case "policy":
		return completeLegacyPolicy(verb, args[1:], dyn)
	case "address-book":
		if len(args) == 1 {
			return values(dyn.AddressBooks, "address book")
		}
		if len(args) == 2 {
			return list(c("address", "address entry"))
		}
	case "application":
		if len(args) == 1 {
			return values(dyn.Applications, "application")
		}
		if len(args) == 2 {
			return list(c("protocol", "protocol"))
		}
	case "application-set":
		if len(args) == 1 {
			return values(dyn.ApplicationSets, "application set")
		}
		if len(args) == 2 {
			return list(c("application", "member application"))
		}
		if len(args) == 3 {
			return values(dyn.Applications, "application")
		}
	case "nat":
		return completeLegacyNAT(args[1:], dyn)
	case "routing":
		if len(args) == 1 {
			return list(c("frr", "FRR process settings"), c("bgp", "BGP"), c("ospf", "OSPF"), c("bfd", "BFD"))
		}
		if args[1] == "frr" && len(args) == 2 {
			return list(c("enabled", ""), c("config-file", ""), c("reload-command", ""), c("sync-routes", ""))
		}
		if args[1] == "bgp" && len(args) == 2 {
			return list(c("local-as", ""), c("router-id", ""), c("neighbor", ""), c("network", ""))
		}
		if args[1] == "ospf" && len(args) == 2 {
			return list(c("router-id", ""), c("interface", ""))
		}
		if args[1] == "bfd" && len(args) == 2 {
			return list(c("enabled", ""), c("min-rx", ""), c("min-tx", ""), c("multiplier", ""), c("timers", ""))
		}
	case "suricata":
		if len(args) == 1 {
			return list(c("enabled", ""), c("eve-log", ""), c("block-alerts", ""), c("block-timeout", ""), c("mode", "ids or ips"), c("failure-policy", "pass or drop"))
		}
		if len(args) == 2 && args[1] == "mode" {
			return list(c("ids", "detect/log only"), c("ips", "inline block"))
		}
		if len(args) == 2 && args[1] == "failure-policy" {
			return list(c("pass", "fail open"), c("drop", "fail closed"))
		}
	case "flow":
		if len(args) == 1 {
			return list(c("session-limit", "session table limit"), c("timeout", "session timeouts"))
		}
		if len(args) == 2 && args[1] == "timeout" {
			return list(c("tcp-established", ""), c("tcp-unreplied", ""), c("udp", ""), c("icmp", ""))
		}
	}
	return nil
}

func completeSecurity(verb string, args []string, dyn Dynamic) []Candidate {
	if len(args) == 0 {
		return list(
			c("zones", "security zones"),
			c("policies", "security policies"),
			c("address-book", "address books"),
			c("schedules", "schedules"),
			c("nat", "NAT rules"),
			c("ipsec", "IPsec profiles"),
			c("threat-feed", "threat intelligence feed"),
			c("flow", "flow settings"),
		)
	}
	switch args[0] {
	case "zones":
		if len(args) == 1 {
			return list(c("security-zone", "security zone"))
		}
		if args[1] == "security-zone" {
			if len(args) == 2 {
				return values(dyn.Zones, "zone")
			}
			if len(args) == 3 {
				return list(c("interfaces", "zone interfaces"), c("protection", "DoS and spoofing protection"))
			}
			if len(args) == 4 && (args[3] == "interfaces" || args[3] == "interface") {
				return values(dyn.Interfaces, "interface")
			}
			if len(args) == 4 && args[3] == "protection" {
				return list(
					c("max-sessions", "per-zone session limit"),
					c("session-rate", "new sessions per second"),
					c("session-burst", "session burst"),
					c("packet-rate", "new-flow packets per second"),
					c("packet-burst", "packet burst"),
					c("anti-spoof", "source spoofing protection"),
					c("allowed-source", "allowed source address or address book"),
				)
			}
		}
	case "policies":
		return completePolicyPath(verb, append([]string{"security", "policies"}, args[1:]...), dyn)
	case "address-book":
		if len(args) == 1 {
			out := values(dyn.AddressBooks, "address book")
			return append(out, c("global", "global address book"))
		}
		if len(args) == 2 && args[1] == "global" {
			return list(c("address", "named address"), c("address-set", "address set"))
		}
		if len(args) == 2 {
			return list(c("address", "address entry"))
		}
		if len(args) >= 3 && args[1] == "global" && args[2] == "address" && len(args) == 4 {
			return list(c("dns-name", "DNS name"), c("address", "IP address or CIDR"))
		}
	case "schedules":
		if len(args) == 1 {
			return values(dyn.Schedules, "schedule")
		}
		if len(args) == 2 {
			return list(c("daily", "daily schedule"))
		}
	case "nat":
		return completeLegacyNAT(args[1:], dyn)
	case "ipsec":
		if len(args) == 1 {
			return list(c("profile", "IPsec profile"), c("local-key", "local certificate private key"))
		}
		if args[1] == "profile" {
			if len(args) >= 3 {
				switch args[len(args)-1] {
				case "zone":
					return values(dyn.Zones, "zone")
				case "interface", "source-interface":
					return values(dyn.Interfaces, "interface")
				case "auth-method":
					return list(c("psk", "pre-shared key"), c("rsa-sig", "certificate authentication"))
				case "protocol":
					return list(c("any", ""), c("tcp", ""), c("udp", ""), c("icmp", ""))
				case "nat-traversal":
					return list(c("true", ""), c("false", ""))
				default:
					return list(
						c("zone", "zone"), c("interface", "VPP interface"),
						c("local-address", "local WAN endpoint"), c("remote-address", "remote WAN endpoint"),
						c("local-subnet", "local traffic selector"), c("remote-subnet", "remote traffic selector"),
						c("pre-shared-key", "PSK authentication"), c("auth-method", "psk or rsa-sig"),
						c("certificate", "peer certificate file"), c("local-key", "local private key file"),
						c("initiator", "initiate IKEv2"), c("udp-encap", "ESP over UDP"),
						c("nat-traversal", "true or false"),
					)
				}
			}
		}
	case "routing":
		if len(args) == 1 {
			return list(c("frr", "FRR process settings"), c("bgp", "BGP"), c("ospf", "OSPF"), c("bfd", "BFD"))
		}
	case "threat-feed":
		if len(args) >= 2 {
			switch args[len(args)-1] {
			case "url", "source":
				return nil
			default:
				return list(c("url", "feed URL or path"), c("interval", "refresh interval seconds"))
			}
		}
	case "flow":
		if len(args) == 1 {
			return list(c("session-limit", "session table limit"), c("timeout", "session timeouts"))
		}
		if len(args) == 2 && args[1] == "timeout" {
			return list(c("tcp-established", ""), c("tcp-unreplied", ""), c("udp", ""), c("icmp", ""))
		}
	}
	return nil
}

func completePolicyPath(verb string, args []string, dyn Dynamic) []Candidate {
	// args must start with security policies ...
	if len(args) == 0 {
		return list(c("security", "security hierarchy"))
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
		if len(tail) == 1 && (verb == "set" || verb == "delete") {
			return list(c("permit", "permit matching traffic"), c("deny", "deny matching traffic"), c("log", "session logging"))
		}
		if len(tail) == 2 && tail[1] == "log" && (verb == "set" || verb == "delete") {
			return list(c("session-init", "log session start"), c("session-close", "log session close"))
		}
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

func completeMatch(verb string, args []string, dyn Dynamic) []Candidate {
	keywords := func() []Candidate {
		return list(
			c("protocol", "protocol"),
			c("destination-port", "destination port"),
			c("application", "application name"),
			c("application-set", "application set"),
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
			return values(dyn.Applications, "application")
		case "application-set":
			return values(dyn.ApplicationSets, "application set")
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

func completeApplications(verb string, args []string, dyn Dynamic) []Candidate {
	if len(args) == 0 {
		return list(c("application", "application definition"), c("application-set", "application set"))
	}
	switch args[0] {
	case "application":
		if len(args) == 1 {
			return values(dyn.Applications, "application")
		}
		if len(args) == 2 {
			if verb == "delete" {
				return nil
			}
			return list(c("protocol", "protocol"), c("term", "application term"))
		}
		// skip optional term <name>
		i := 2
		if i+1 < len(args) && args[i] == "term" {
			i += 2
		}
		if i == len(args) {
			return list(c("protocol", "protocol"))
		}
		if args[i] == "protocol" {
			if i+1 == len(args) {
				return list(c("tcp", ""), c("udp", ""), c("icmp", ""), c("icmpv6", ""), c("any", ""))
			}
			if i+2 == len(args) {
				return list(c("destination-port", "destination port"))
			}
		}
	case "application-set":
		if len(args) == 1 {
			return values(dyn.ApplicationSets, "application set")
		}
		if len(args) == 2 {
			if verb == "delete" {
				return list(c("application", "member application"))
			}
			return list(c("application", "member application"))
		}
		if len(args) == 3 {
			return values(dyn.Applications, "application")
		}
	}
	return nil
}

func completeLegacyPolicy(verb string, args []string, dyn Dynamic) []Candidate {
	if len(args) == 0 {
		return values(dyn.Zones, "from-zone")
	}
	if len(args) == 1 {
		return values(dyn.Zones, "to-zone")
	}
	if len(args) == 2 {
		names := policyValues(dyn, args[0], args[1])
		return names
	}
	if len(args) == 3 {
		if verb == "delete" {
			return nil
		}
		return list(c("match", "match criteria"), c("then", "policy action"))
	}
	switch args[3] {
	case "match":
		return completeMatch(verb, args[4:], dyn)
	case "then":
		if len(args) == 4 {
			return list(c("permit", ""), c("deny", ""))
		}
	}
	return nil
}

func completeLegacyNAT(args []string, dyn Dynamic) []Candidate {
	if len(args) == 0 {
		return list(c("snat", "source NAT"), c("dnat", "destination NAT"), c("static", "static NAT"))
	}
	if len(args) == 1 {
		return nil
	}
	switch args[1] {
	case "internal-zone", "external-zone", "from-zone", "to-zone":
		if len(args) == 2 {
			return values(dyn.Zones, "zone")
		}
	}
	if len(args) == 2 {
		return list(c("from-zone", ""), c("to-zone", ""), c("protocol", ""), c("translate", ""))
	}
	return nil
}

func completeEditPath(args []string, dyn Dynamic) []Candidate {
	if len(args) == 0 {
		return list(
			c("security", "security hierarchy"),
			c("applications", "application definitions"),
			c("system", "system settings"),
		)
	}
	if args[0] == "security" {
		if len(args) == 1 {
			return completeSecurity("set", nil, dyn)
		}
		sub := args[1:]
		if len(sub) == 1 {
			switch sub[0] {
			case "zones":
				return list(c("security-zone", "security zone"))
			case "policies":
				return list(c("from-zone", "source zone"))
			case "address-book":
				return values(dyn.AddressBooks, "address book")
			}
		}
		if sub[0] == "zones" && len(sub) == 2 && sub[1] == "security-zone" {
			return values(dyn.Zones, "zone")
		}
		if sub[0] == "zones" && len(sub) == 3 {
			return list(c("interfaces", "zone interfaces"))
		}
		if sub[0] == "zones" && len(sub) == 4 && (sub[3] == "interfaces" || sub[3] == "interface") {
			return values(dyn.Interfaces, "interface")
		}
		if sub[0] == "address-book" && len(sub) == 2 {
			return list(c("address", "address entry"))
		}
		if sub[0] == "policies" {
			return completePolicyPath("set", append([]string{"security", "policies"}, sub[1:]...), dyn)
		}
	}
	if args[0] == "applications" {
		return completeApplications("set", args[1:], dyn)
	}
	return nil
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
			c("system", "system status"),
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
		if len(args) == 1 {
			return list(c("|", "pipe output"))
		}
		if len(args) == 2 && args[1] == "|" {
			return list(c("display", "display format"))
		}
		if len(args) == 3 && args[1] == "|" && args[2] == "display" {
			return list(c("set", "set commands"), c("json", "JSON output"), c("xml", "XML output"))
		}
	case "interfaces":
		if len(args) == 1 {
			return list(c("terse", "brief interface summary"))
		}
	case "route":
		if len(args) == 1 {
			return list(c("terse", "brief route summary"))
		}
	case "bgp":
		if len(args) == 1 {
			return list(c("summary", "BGP neighbor summary"))
		}
	case "security":
		if len(args) == 1 {
			return list(
				c("policies", "policy table"),
				c("policy-match", "policy lookup"),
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
			return list(c("summary", "session summary"), c("top-talkers", "top talkers"), c("source-prefix", "source prefix filter"), c("destination-prefix", "destination prefix filter"), c("source-port", "source port filter"), c("destination-port", "destination port filter"), c("protocol", "protocol filter"))
		}
		if args[1] == "ipsec" && len(args) == 2 {
			return list(c("sa", "IKEv2 SAs"))
		}
		if args[1] == "policy-match" && len(args) == 2 {
			return list(c("from-zone", ""))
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
