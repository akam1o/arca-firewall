package config

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

var (
	securityTargets     = []string{"zones", "policies", "regression-test", "address-book", "nat", "ike", "ipsec", "wireguard", "nat64", "nptv6", "cgnat", "flow", "schedules", "threat-feed", "screen", "pki"}
	securityZoneTargets = []string{"security-zone"}
	interfaceKeywords   = []string{"interfaces", "interface"}
	matchKeywords       = []string{
		"protocol", "destination-port", "port", "application", "application-set", "dynamic-application",
		"source-address", "source", "source-address-book", "source-book",
		"destination-address", "destination", "destination-address-book", "destination-book",
	}
	policyActions = []string{"permit", "deny"}
)

// setSecurityZoneStatement sets one statement under security-zone <zone>.
func (c *Config) setSecurityZoneStatement(zone string, args []string) error {
	switch {
	case args[0] == "protection":
		return c.setZoneProtection(zone, args[1:])
	case len(args) == 2 && args[0] == "screen":
		return c.setZoneScreen(zone, args[1])
	case args[0] == "host-inbound-traffic":
		return c.setZoneHostInbound(zone, args[1:])
	case len(args) == 2:
		ifaceKw, err := resolveKeyword(args[0], interfaceKeywords...)
		if err != nil {
			return fmt.Errorf("security zones security-zone: %v", err)
		}
		if ifaceKw == "interfaces" || ifaceKw == "interface" {
			if c.Interfaces == nil {
				c.Interfaces = map[string]string{}
			}
			c.Interfaces[args[1]] = zone
			return nil
		}
	}
	return fmt.Errorf("usage: set security zones security-zone <name> [interfaces <iface>]")
}

// setSecurity implements the Junos SRX-style security hierarchy:
// security zones security-zone, security policies, security address-book,
// security nat, security ipsec and security flow.
func (c *Config) setSecurity(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("incomplete security set command")
	}
	target, err := resolveKeyword(args[0], securityTargets...)
	if err != nil {
		return fmt.Errorf("security set: %v", err)
	}
	switch target {
	case "zones":
		if len(args) >= 2 {
			kw, err := resolveKeyword(args[1], securityZoneTargets...)
			if err != nil {
				return fmt.Errorf("security zones: %v", err)
			}
			if kw == "security-zone" {
				if len(args) == 3 {
					return c.Set([]string{"zone", args[2]})
				}
				if len(args) >= 5 {
					if err := c.setSecurityZoneStatement(args[2], args[3:]); err != nil {
						return err
					}
					// As on SRX, a statement under a zone creates the zone.
					return c.Set([]string{"zone", args[2]})
				}
			}
		}
		return fmt.Errorf("usage: set security zones security-zone <name> [interfaces <iface>]")
	case "policies":
		return c.setPolicySRX(args[1:])
	case "regression-test":
		return c.setSecurityPolicyTest(args)
	case "pki":
		return c.setSecurityPKI(args[1:])
	case "address-book":
		if len(args) >= 3 && args[1] == "global" {
			return c.setAddressBookGlobal(args[2:])
		}
		if len(args) == 4 {
			kw, err := resolveKeyword(args[2], "address")
			if err != nil {
				return err
			}
			if kw == "address" {
				return c.Set([]string{"address-book", args[1], "address", args[3]})
			}
		}
		return fmt.Errorf("usage: set security address-book <name> address <ip-or-cidr> | set security address-book global address <name> <ip-or-cidr|dns-name <fqdn>> | set security address-book global address-set <name> address <member>")
	case "nat":
		return c.setNAT(args[1:])
	case "ike":
		return c.setSecurityIKE(args[1:])
	case "ipsec":
		return c.setSecurityIPsec(args[1:])
	case "wireguard":
		return c.setSecurityWireGuard(args[1:])
	case "nat64":
		return c.setSecurityNAT64(args[1:])
	case "nptv6":
		return c.setSecurityNPTv6(args[1:])
	case "cgnat":
		return c.setSecurityCGNAT(args[1:])
	case "threat-feed":
		return c.setThreatFeed(args[1:])
	case "flow":
		return c.Set(append([]string{"flow"}, args[1:]...))
	case "schedules":
		return c.setSchedules(args[1:])
	case "screen":
		return c.setScreen(args[1:])
	}
	return fmt.Errorf("unknown security set target %q", args[0])
}

func (c *Config) setApplications(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("incomplete applications set command")
	}
	target, err := resolveKeyword(args[0], "application", "application-set")
	if err != nil {
		return fmt.Errorf("applications set: %v", err)
	}
	switch target {
	case "application":
		if len(args) < 3 {
			return fmt.Errorf("usage: set applications application <name> [term <term>] protocol <proto> [destination-port <port>]")
		}
		name := args[1]
		i := 2
		if i+1 < len(args) {
			if kw, err := resolveKeyword(args[i], "term", "protocol"); err == nil && kw == "term" {
				i += 2
			}
		}
		existing, ok := c.Applications[name]
		app := existing
		protoGiven, portGiven := false, false
		var proto string
		port := 0
		for i < len(args) {
			kw, err := resolveKeyword(args[i], "protocol", "destination-port", "port")
			if err != nil {
				return fmt.Errorf("usage: set applications application <name> [term <term>] protocol <proto> [destination-port <port>]: %v", err)
			}
			if i+1 >= len(args) {
				return fmt.Errorf("missing value for %s", kw)
			}
			val := args[i+1]
			switch kw {
			case "protocol":
				p, err := resolveProtocol(val)
				if err != nil {
					return err
				}
				proto = p
				protoGiven = true
			case "destination-port", "port":
				n, err := strconv.Atoi(val)
				if err != nil {
					return fmt.Errorf("destination-port must be an integer")
				}
				port = n
				portGiven = true
			}
			i += 2
		}
		if protoGiven {
			app = Application{Protocol: proto}
			if portGiven {
				app.DestinationPort = port
			}
		} else if portGiven {
			if !ok || existing.Protocol == "" {
				return fmt.Errorf("usage: set applications application <name> [term <term>] protocol <proto> [destination-port <port>]")
			}
			app.DestinationPort = port
		} else {
			return fmt.Errorf("usage: set applications application <name> [term <term>] protocol <proto> [destination-port <port>]")
		}
		if c.Applications == nil {
			c.Applications = map[string]Application{}
		}
		c.Applications[name] = app
		return nil
	case "application-set":
		if len(args) != 4 {
			return fmt.Errorf("usage: set applications application-set <name> application <application-name>")
		}
		kw, err := resolveKeyword(args[2], "application")
		if err != nil || kw != "application" {
			return fmt.Errorf("usage: set applications application-set <name> application <application-name>")
		}
		return c.Set([]string{"application-set", args[1], "application", args[3]})
	}
	return fmt.Errorf("unknown applications set target %q", args[0])
}

func (c *Config) deleteSecurity(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("incomplete security delete command")
	}
	target, err := resolveKeyword(args[0], securityTargets...)
	if err != nil {
		return fmt.Errorf("security delete: %v", err)
	}
	switch target {
	case "zones":
		if len(args) >= 2 {
			kw, err := resolveKeyword(args[1], securityZoneTargets...)
			if err != nil {
				return fmt.Errorf("security zones: %v", err)
			}
			if kw == "security-zone" {
				if len(args) == 3 {
					return c.Delete([]string{"zone", args[2]})
				}
				if len(args) >= 4 && args[3] == "protection" {
					return c.deleteZoneProtection(args[2], args[4:])
				}
				if len(args) == 4 && args[3] == "screen" {
					delete(c.ZoneScreens, args[2])
					return nil
				}
				if len(args) >= 4 && args[3] == "host-inbound-traffic" {
					return c.deleteZoneHostInbound(args[2], args[4:])
				}
				if len(args) == 5 {
					ifaceKw, err := resolveKeyword(args[3], interfaceKeywords...)
					if err != nil {
						return fmt.Errorf("security zones security-zone: %v", err)
					}
					if ifaceKw == "interfaces" || ifaceKw == "interface" {
						if c.Interfaces[args[4]] == args[2] {
							delete(c.Interfaces, args[4])
						}
						return nil
					}
				}
			}
		}
		return fmt.Errorf("usage: delete security zones security-zone <name> [interfaces <iface>]")
	case "policies":
		return c.deletePolicySRX(args[1:])
	case "regression-test":
		return c.deleteSecurityPolicyTest(args)
	case "pki":
		return c.deleteSecurityPKI(args[1:])
	case "address-book":
		if len(args) >= 3 && args[1] == "global" {
			return c.deleteAddressBookGlobal(args[2:])
		}
		if len(args) == 2 {
			return c.Delete([]string{"address-book", args[1]})
		}
		if len(args) == 4 {
			kw, err := resolveKeyword(args[2], "address")
			if err == nil && kw == "address" {
				return c.Delete([]string{"address-book", args[1], "address", args[3]})
			}
		}
		return fmt.Errorf("usage: delete security address-book <name> [address <ip-or-cidr>]")
	case "nat":
		return c.Delete(append([]string{"nat"}, args[1:]...))
	case "ike":
		return c.deleteSecurityIKE(args[1:])
	case "ipsec":
		return c.deleteSecurityIPsec(args[1:])
	case "wireguard":
		return c.deleteSecurityWireGuard(args[1:])
	case "nat64":
		return c.deleteSecurityNAT64(args[1:])
	case "nptv6":
		return c.deleteSecurityNPTv6(args[1:])
	case "cgnat":
		return c.deleteSecurityCGNAT(args[1:])
	case "threat-feed":
		return c.deleteThreatFeed(args[1:])
	case "flow":
		return c.Delete(append([]string{"flow"}, args[1:]...))
	case "schedules":
		if len(args) != 2 {
			return fmt.Errorf("usage: delete security schedules <name>")
		}
		if _, ok := c.Schedules[args[1]]; !ok {
			return fmt.Errorf("schedule %q not found", args[1])
		}
		delete(c.Schedules, args[1])
		return nil
	case "screen":
		return c.deleteScreen(args[1:])
	}
	return fmt.Errorf("unknown security delete target %q", args[0])
}

func (c *Config) deleteApplications(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("incomplete applications delete command")
	}
	target, err := resolveKeyword(args[0], "application", "application-set")
	if err != nil {
		return fmt.Errorf("applications delete: %v", err)
	}
	switch target {
	case "application":
		if len(args) != 2 {
			return fmt.Errorf("usage: delete applications application <name>")
		}
		return c.Delete([]string{"application", args[1]})
	case "application-set":
		if len(args) == 2 {
			return c.Delete([]string{"application-set", args[1]})
		}
		if len(args) == 4 {
			kw, err := resolveKeyword(args[2], "application")
			if err == nil && kw == "application" {
				return c.Delete([]string{"application-set", args[1], "application", args[3]})
			}
		}
		return fmt.Errorf("usage: delete applications application-set <name> [application <application-name>]")
	}
	return fmt.Errorf("unknown applications delete target %q", args[0])
}

// parsePolicyPath parses:
// security policies from-zone <src> to-zone <dst> policy <name> [rest...]
func parsePolicyPath(args []string) (from, to, name string, rest []string, err error) {
	if len(args) < 8 {
		return "", "", "", nil, fmt.Errorf("expected: security policies from-zone <src> to-zone <dst> policy <name>")
	}
	if _, err := resolveKeyword(args[0], "security"); err != nil {
		return "", "", "", nil, fmt.Errorf("expected: security policies from-zone <src> to-zone <dst> policy <name>")
	}
	if _, err := resolveKeyword(args[1], "policies"); err != nil {
		return "", "", "", nil, fmt.Errorf("expected: security policies from-zone <src> to-zone <dst> policy <name>")
	}
	if kw, err := resolveKeyword(args[2], "from-zone"); err != nil || kw != "from-zone" {
		return "", "", "", nil, fmt.Errorf("expected: security policies from-zone <src> to-zone <dst> policy <name>")
	}
	if kw, err := resolveKeyword(args[4], "to-zone"); err != nil || kw != "to-zone" {
		return "", "", "", nil, fmt.Errorf("expected: security policies from-zone <src> to-zone <dst> policy <name>")
	}
	if kw, err := resolveKeyword(args[6], "policy"); err != nil || kw != "policy" {
		return "", "", "", nil, fmt.Errorf("expected: security policies from-zone <src> to-zone <dst> policy <name>")
	}
	return args[3], args[5], args[7], args[8:], nil
}

func (c *Config) findPolicyIndex(from, to, name string) int {
	key := from + "/" + to + "/" + name
	for i, p := range c.Policies {
		if p.Key() == key {
			return i
		}
	}
	return -1
}

func (c *Config) setPolicySRX(args []string) error {
	saved := append([]Policy(nil), c.Policies...)
	if err := c.applyPolicySRX(args); err != nil {
		c.Policies = saved
		return err
	}
	return nil
}

func (c *Config) applyPolicySRX(args []string) error {
	from, to, name, rest, err := parsePolicyPath(append([]string{"security", "policies"}, args...))
	if err != nil {
		return err
	}
	idx := c.findPolicyIndex(from, to, name)
	if idx < 0 {
		c.Policies = append(c.Policies, Policy{FromZone: from, ToZone: to, Name: name, Protocol: "any"})
		idx = len(c.Policies) - 1
	}
	p := &c.Policies[idx]
	if len(rest) == 0 {
		return nil
	}
	kw, err := resolveKeyword(rest[0], "match", "then", "description", "scheduler-name")
	if err != nil {
		return fmt.Errorf("expected match, then, description or scheduler-name after policy %q: %v", name, err)
	}
	switch kw {
	case "match":
		match, then := splitMatchThen(rest[1:])
		if err := c.applyPolicyMatch(p, match); err != nil {
			return err
		}
		if then != nil {
			return applyPolicyThen(p, then)
		}
	case "then":
		return applyPolicyThen(p, rest)
	case "description":
		if len(rest) < 2 {
			return fmt.Errorf("description requires a value")
		}
		p.Description = strings.Join(rest[1:], " ")
	case "scheduler-name":
		if len(rest) != 2 {
			return fmt.Errorf("usage: set security policies ... policy <name> scheduler-name <schedule>")
		}
		p.SchedulerName = rest[1]
	}
	return nil
}

// splitMatchThen separates the match terms from a then clause on the same
// line. then is recognized only where a match keyword is expected, so a
// value named "then" stays a value.
func splitMatchThen(terms []string) (match, then []string) {
	for i := 0; i < len(terms); {
		if terms[i] == "then" {
			return terms[:i], terms[i:]
		}
		_, next, err := readMatchValue(terms, i+1)
		if err != nil {
			break
		}
		i = next
	}
	return terms, nil
}

// applyPolicyThen applies a then clause; rest starts with the then keyword.
func applyPolicyThen(p *Policy, rest []string) error {
	if len(rest) == 2 && rest[1] == "inspect" {
		p.Inspect = true
	} else if len(rest) == 2 {
		action, err := resolveKeyword(rest[1], policyActions...)
		if err != nil {
			return fmt.Errorf("policy action: %v", err)
		}
		p.Action = action
		if action == "deny" {
			p.Inspect = false
		}
	} else if len(rest) == 3 && (rest[1] == "permit" || rest[1] == "deny") && rest[2] == "inspect" {
		p.Action = rest[1]
		p.Inspect = rest[1] == "permit"
	} else if len(rest) >= 3 && rest[1] == "log" {
		for _, item := range rest[2:] {
			what, err := resolveKeyword(item, "session-init", "session-close")
			if err != nil {
				return fmt.Errorf("policy log: %v", err)
			}
			switch what {
			case "session-init":
				p.LogSessionInit = true
			case "session-close":
				p.LogSessionClose = true
			}
		}
	} else {
		return fmt.Errorf("usage: set security policies ... policy <name> then <permit|deny> [inspect] | then inspect | then log <session-init|session-close>")
	}
	return nil
}

func readMatchValue(terms []string, i int) ([]string, int, error) {
	if i >= len(terms) {
		return nil, i, fmt.Errorf("missing value")
	}
	if terms[i] == "[" {
		i++
		var vals []string
		for i < len(terms) && terms[i] != "]" {
			vals = append(vals, terms[i])
			i++
		}
		if i >= len(terms) {
			return nil, i, fmt.Errorf("unterminated [ list")
		}
		return vals, i + 1, nil
	}
	if strings.HasPrefix(terms[i], "[") {
		tok := strings.TrimPrefix(terms[i], "[")
		if strings.HasSuffix(tok, "]") {
			inner := strings.TrimSuffix(tok, "]")
			if inner == "" {
				return nil, i + 1, nil
			}
			return []string{inner}, i + 1, nil
		}
		var vals []string
		if tok != "" {
			vals = append(vals, tok)
		}
		i++
		for i < len(terms) {
			if terms[i] == "]" {
				return vals, i + 1, nil
			}
			if strings.HasSuffix(terms[i], "]") {
				v := strings.TrimSuffix(terms[i], "]")
				if v != "" {
					vals = append(vals, v)
				}
				return vals, i + 1, nil
			}
			vals = append(vals, terms[i])
			i++
		}
		return nil, i, fmt.Errorf("unterminated [ list")
	}
	return []string{terms[i]}, i + 1, nil
}

func (c *Config) applyPolicyMatch(p *Policy, terms []string) error {
	if len(terms) == 0 {
		return fmt.Errorf("match requires a keyword")
	}
	i := 0
	var check matchValueCheck
	for i < len(terms) {
		rawKey := terms[i]
		key, err := resolveKeyword(rawKey, matchKeywords...)
		if err != nil {
			return fmt.Errorf("match: %v", err)
		}
		i++
		values, next, err := readMatchValue(terms, i)
		if err != nil {
			return fmt.Errorf("match %s: %v", key, err)
		}
		i = next
		if len(values) == 0 {
			return fmt.Errorf("match %s requires a value", key)
		}
		if err := check.see(c, key, values); err != nil {
			return err
		}
		switch key {
		case "protocol":
			proto, err := resolveProtocol(values[0])
			if err != nil {
				return err
			}
			p.Protocol = proto
			p.Application = ""
		case "destination-port", "port":
			n, err := strconv.Atoi(values[0])
			if err != nil {
				return fmt.Errorf("destination-port must be an integer")
			}
			p.DestinationPort = n
			p.Application = ""
		case "application", "application-set":
			p.Application = values[0]
			p.Protocol = ""
			p.DestinationPort = 0
		case "dynamic-application":
			p.DynamicApplications = append([]string(nil), values...)
		case "source-address", "source":
			if len(values) == 1 && values[0] == "any" {
				p.SourceAddress = ""
				p.SourceAddressBook = ""
				p.SourceAddressRefs = nil
			} else if len(values) == 1 && isAddressLiteral(values[0]) {
				p.SourceAddress = values[0]
				p.SourceAddressBook = ""
				p.SourceAddressRefs = nil
			} else if len(values) == 1 && c.legacyAddressBookOnly(values[0]) {
				p.SourceAddressBook = values[0]
				p.SourceAddress = ""
				p.SourceAddressRefs = nil
			} else {
				p.SourceAddressRefs = values
				p.SourceAddress = ""
				p.SourceAddressBook = ""
			}
		case "source-address-book", "source-book":
			p.SourceAddressBook = values[0]
			p.SourceAddress = ""
			p.SourceAddressRefs = nil
		case "destination-address", "destination":
			if len(values) == 1 && values[0] == "any" {
				p.DestinationAddress = ""
				p.DestinationAddressBook = ""
				p.DestinationAddressRefs = nil
			} else if len(values) == 1 && isAddressLiteral(values[0]) {
				p.DestinationAddress = values[0]
				p.DestinationAddressBook = ""
				p.DestinationAddressRefs = nil
			} else if len(values) == 1 && c.legacyAddressBookOnly(values[0]) {
				p.DestinationAddressBook = values[0]
				p.DestinationAddress = ""
				p.DestinationAddressRefs = nil
			} else {
				p.DestinationAddressRefs = values
				p.DestinationAddress = ""
				p.DestinationAddressBook = ""
			}
		case "destination-address-book", "destination-book":
			p.DestinationAddressBook = values[0]
			p.DestinationAddress = ""
			p.DestinationAddressRefs = nil
		}
	}
	if p.Application == "" && p.Protocol == "" {
		p.Protocol = "any"
	}
	return nil
}

func (c Config) legacyAddressBookOnly(name string) bool {
	if _, ok := c.AddressBooks[name]; !ok {
		return false
	}
	if _, ok := c.NamedAddresses[name]; ok {
		return false
	}
	if _, ok := c.AddressSets[name]; ok {
		return false
	}
	return true
}

func clearPolicyMatchField(p *Policy, key string) {
	switch key {
	case "application", "application-set":
		p.Application = ""
		p.Protocol = "any"
		p.DestinationPort = 0
	case "protocol":
		p.Protocol = "any"
		if p.Application != "" {
			p.Application = ""
		}
	case "destination-port", "port":
		p.DestinationPort = 0
	case "dynamic-application":
		p.DynamicApplications = nil
	case "source-address", "source", "source-address-book", "source-book":
		p.SourceAddress = ""
		p.SourceAddressBook = ""
		p.SourceAddressRefs = nil
	case "destination-address", "destination", "destination-address-book", "destination-book":
		p.DestinationAddress = ""
		p.DestinationAddressBook = ""
		p.DestinationAddressRefs = nil
	default:
		p.Application = ""
		p.Protocol = "any"
		p.DestinationPort = 0
		p.DynamicApplications = nil
		p.SourceAddress = ""
		p.SourceAddressBook = ""
		p.SourceAddressRefs = nil
		p.DestinationAddress = ""
		p.DestinationAddressBook = ""
		p.DestinationAddressRefs = nil
	}
}

func (c *Config) deletePolicySRX(args []string) error {
	from, to, name, rest, err := parsePolicyPath(append([]string{"security", "policies"}, args...))
	if err != nil {
		return err
	}
	idx := c.findPolicyIndex(from, to, name)
	if idx < 0 {
		return fmt.Errorf("policy %s/%s/%s not found", from, to, name)
	}
	if len(rest) == 0 {
		c.Policies = append(c.Policies[:idx], c.Policies[idx+1:]...)
		return nil
	}
	p := &c.Policies[idx]
	kw, err := resolveKeyword(rest[0], "match", "then", "description", "scheduler-name")
	if err != nil {
		return fmt.Errorf("expected match, then, description or scheduler-name in policy delete: %v", err)
	}
	switch kw {
	case "then":
		if len(rest) == 1 {
			p.Action = ""
			p.Inspect = false
			p.LogSessionInit = false
			p.LogSessionClose = false
			return nil
		}
		if len(rest) == 2 && rest[1] == "inspect" {
			p.Inspect = false
			return nil
		}
		if len(rest) >= 2 && rest[1] == "log" {
			if len(rest) == 2 {
				p.LogSessionInit = false
				p.LogSessionClose = false
				return nil
			}
			for _, item := range rest[2:] {
				what, err := resolveKeyword(item, "session-init", "session-close")
				if err != nil {
					return fmt.Errorf("policy log: %v", err)
				}
				switch what {
				case "session-init":
					p.LogSessionInit = false
				case "session-close":
					p.LogSessionClose = false
				}
			}
			return nil
		}
		return fmt.Errorf("usage: delete security policies ... policy <name> then [inspect | log [session-init|session-close]]")
	case "description":
		if len(rest) != 1 {
			return fmt.Errorf("usage: delete security policies ... policy <name> description")
		}
		p.Description = ""
		return nil
	case "scheduler-name":
		if len(rest) != 1 {
			return fmt.Errorf("usage: delete security policies ... policy <name> scheduler-name")
		}
		p.SchedulerName = ""
		return nil
	case "match":
		if len(rest) == 1 {
			clearPolicyMatchField(p, "")
			return nil
		}
		for _, rawKey := range rest[1:] {
			key, err := resolveKeyword(rawKey, matchKeywords...)
			if err != nil {
				return fmt.Errorf("match: %v", err)
			}
			clearPolicyMatchField(p, key)
		}
		return nil
	}
	return nil
}

// SetPolicyActiveCommand implements activate/deactivate security policies ...
func (c *Config) SetPolicyActiveCommand(args []string, active bool) error {
	verb := "deactivate"
	if active {
		verb = "activate"
	}
	return c.lsysApply(verb, args, func(c *Config, args []string) error { return c.setPolicyActiveCommand(args, active) })
}

func (c *Config) setPolicyActiveCommand(args []string, active bool) error {
	from, to, name, rest, err := parsePolicyPath(args)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return fmt.Errorf("unexpected arguments after policy %q", name)
	}
	idx := c.findPolicyIndex(from, to, name)
	if idx < 0 {
		return fmt.Errorf("policy %s/%s/%s not found", from, to, name)
	}
	c.Policies[idx].Inactive = !active
	return nil
}

// InsertPolicyCommand implements insert security policies ... policy <name> before|after [policy] <other>
func (c *Config) InsertPolicyCommand(args []string) error {
	return c.lsysApply("insert", args, (*Config).insertPolicyCommand)
}

func (c *Config) insertPolicyCommand(args []string) error {
	from, to, name, rest, err := parsePolicyPath(args)
	if err != nil {
		return err
	}
	if len(rest) < 2 {
		return fmt.Errorf("usage: insert security policies ... policy <name> before|after [policy] <other>")
	}
	pos, err := resolveKeyword(rest[0], "before", "after")
	if err != nil {
		return fmt.Errorf("usage: insert security policies ... policy <name> before|after [policy] <other>: %v", err)
	}
	target := ""
	if len(rest) == 2 {
		target = rest[1]
	} else if len(rest) == 3 {
		kw, err := resolveKeyword(rest[1], "policy")
		if err != nil || kw != "policy" {
			return fmt.Errorf("usage: insert security policies ... policy <name> before|after [policy] <other>")
		}
		target = rest[2]
	} else {
		return fmt.Errorf("usage: insert security policies ... policy <name> before|after [policy] <other>")
	}
	src := c.findPolicyIndex(from, to, name)
	dst := c.findPolicyIndex(from, to, target)
	if src < 0 {
		return fmt.Errorf("policy %s/%s/%s not found", from, to, name)
	}
	if dst < 0 {
		return fmt.Errorf("target policy %s/%s/%s not found", from, to, target)
	}
	if src == dst {
		return nil
	}
	p := c.Policies[src]
	c.Policies = append(c.Policies[:src], c.Policies[src+1:]...)
	// Recompute target after removal.
	dst = c.findPolicyIndex(from, to, target)
	if pos == "after" {
		dst++
	}
	c.Policies = append(c.Policies, Policy{})
	copy(c.Policies[dst+1:], c.Policies[dst:])
	c.Policies[dst] = p
	return nil
}

// RenamePolicyCommand implements rename security policies ... policy <old> to [policy] <new>
func (c *Config) RenamePolicyCommand(args []string) error {
	return c.lsysApply("rename", args, (*Config).renamePolicyCommand)
}

func (c *Config) renamePolicyCommand(args []string) error {
	from, to, name, rest, err := parsePolicyPath(args)
	if err != nil {
		return err
	}
	if len(rest) < 2 {
		return fmt.Errorf("usage: rename security policies ... policy <old> to [policy] <new>")
	}
	kw, err := resolveKeyword(rest[0], "to")
	if err != nil || kw != "to" {
		return fmt.Errorf("usage: rename security policies ... policy <old> to [policy] <new>")
	}
	newName := ""
	if len(rest) == 2 {
		newName = rest[1]
	} else if len(rest) == 3 {
		pk, err := resolveKeyword(rest[1], "policy")
		if err != nil || pk != "policy" {
			return fmt.Errorf("usage: rename security policies ... policy <old> to [policy] <new>")
		}
		newName = rest[2]
	} else {
		return fmt.Errorf("usage: rename security policies ... policy <old> to [policy] <new>")
	}
	idx := c.findPolicyIndex(from, to, name)
	if idx < 0 {
		return fmt.Errorf("policy %s/%s/%s not found", from, to, name)
	}
	if existing := c.findPolicyIndex(from, to, newName); existing >= 0 && existing != idx {
		return fmt.Errorf("policy %s/%s/%s already exists", from, to, newName)
	}
	c.Policies[idx].Name = newName
	return nil
}

// ApplyConfigLine applies one configuration command (set/delete/activate/deactivate/insert/rename).
func (c *Config) ApplyConfigLine(line string) error {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return nil
	}
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return nil
	}
	verb, err := resolveKeyword(fields[0], "set", "delete", "activate", "deactivate", "insert", "rename")
	if err != nil {
		return fmt.Errorf("unsupported configuration command %q", fields[0])
	}
	switch verb {
	case "set":
		return c.Set(fields[1:])
	case "delete":
		return c.Delete(fields[1:])
	case "activate":
		return c.SetPolicyActiveCommand(fields[1:], true)
	case "deactivate":
		return c.SetPolicyActiveCommand(fields[1:], false)
	case "insert":
		return c.InsertPolicyCommand(fields[1:])
	case "rename":
		return c.RenamePolicyCommand(fields[1:])
	}
	return fmt.Errorf("unsupported configuration command %q", fields[0])
}

// ApplyConfigContent applies display-set configuration lines.
func (c *Config) ApplyConfigContent(content string) error {
	for _, line := range strings.Split(content, "\n") {
		if err := c.ApplyConfigLine(line); err != nil {
			return fmt.Errorf("%s: %w", strings.TrimSpace(line), err)
		}
	}
	return nil
}

func (c *Config) setAddressBookGlobal(args []string) error {
	if len(args) < 3 {
		return fmt.Errorf("usage: set security address-book global address <name> <ip-or-cidr|dns-name <fqdn>> | address-set <name> address <member>")
	}
	kind, err := resolveKeyword(args[0], "address", "address-set")
	if err != nil {
		return err
	}
	name := args[1]
	rest := args[2:]
	if kind == "address" {
		if len(rest) == 1 {
			if validateCIDR(rest[0]) != nil {
				return fmt.Errorf("invalid address %q", rest[0])
			}
			if c.NamedAddresses == nil {
				c.NamedAddresses = map[string]NamedAddress{}
			}
			entry := c.NamedAddresses[name]
			norm := normalizeCIDR(rest[0])
			found := false
			for _, a := range entry.Addresses {
				if a == norm {
					found = true
				}
			}
			if !found {
				entry.Addresses = append(entry.Addresses, norm)
				sort.Strings(entry.Addresses)
			}
			c.NamedAddresses[name] = entry
			return nil
		}
		if len(rest) != 2 {
			return fmt.Errorf("usage: set security address-book global address <name> <ip-or-cidr|dns-name <fqdn>>")
		}
		sub, err := resolveKeyword(rest[0], "address", "dns-name")
		if err != nil {
			return err
		}
		if c.NamedAddresses == nil {
			c.NamedAddresses = map[string]NamedAddress{}
		}
		entry := c.NamedAddresses[name]
		if sub == "address" {
			if validateCIDR(rest[1]) != nil {
				return fmt.Errorf("invalid address %q", rest[1])
			}
			norm := normalizeCIDR(rest[1])
			found := false
			for _, a := range entry.Addresses {
				if a == norm {
					found = true
				}
			}
			if !found {
				entry.Addresses = append(entry.Addresses, norm)
				sort.Strings(entry.Addresses)
			}
		} else {
			if !validDNSName(rest[1]) {
				return fmt.Errorf("invalid dns-name %q", rest[1])
			}
			dns := strings.ToLower(strings.TrimSuffix(rest[1], "."))
			found := false
			for _, d := range entry.DNSNames {
				if d == dns {
					found = true
				}
			}
			if !found {
				entry.DNSNames = append(entry.DNSNames, dns)
				sort.Strings(entry.DNSNames)
			}
		}
		c.NamedAddresses[name] = entry
		return nil
	}
	// address-set
	if len(rest) < 2 {
		return fmt.Errorf("usage: set security address-book global address-set <name> address <member>")
	}
	if _, err := resolveKeyword(rest[0], "address", "address-set"); err != nil {
		return err
	}
	if c.AddressSets == nil {
		c.AddressSets = map[string]AddressSet{}
	}
	set := c.AddressSets[name]
	for _, member := range rest[1:] {
		found := false
		for _, m := range set.Members {
			if m == member {
				found = true
			}
		}
		if !found {
			set.Members = append(set.Members, member)
		}
	}
	sort.Strings(set.Members)
	c.AddressSets[name] = set
	return nil
}

func (c *Config) deleteAddressBookGlobal(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: delete security address-book global address <name> [...] | address-set <name> [...]")
	}
	kind, err := resolveKeyword(args[0], "address", "address-set")
	if err != nil {
		return err
	}
	name := args[1]
	rest := args[2:]
	if kind == "address" {
		entry, ok := c.NamedAddresses[name]
		if !ok {
			return fmt.Errorf("address %q not found", name)
		}
		if len(rest) == 0 {
			delete(c.NamedAddresses, name)
			return nil
		}
		if len(rest) != 2 {
			return fmt.Errorf("usage: delete security address-book global address <name> [address <cidr> | dns-name <fqdn>]")
		}
		sub, err := resolveKeyword(rest[0], "address", "dns-name")
		if err != nil {
			return err
		}
		if sub == "address" {
			target := normalizeCIDR(rest[1])
			var out []string
			for _, a := range entry.Addresses {
				if normalizeCIDR(a) != target {
					out = append(out, a)
				}
			}
			entry.Addresses = out
		} else {
			target := strings.ToLower(strings.TrimSuffix(rest[1], "."))
			var out []string
			for _, d := range entry.DNSNames {
				if d != target {
					out = append(out, d)
				}
			}
			entry.DNSNames = out
		}
		if len(entry.Addresses) == 0 && len(entry.DNSNames) == 0 {
			delete(c.NamedAddresses, name)
		} else {
			c.NamedAddresses[name] = entry
		}
		return nil
	}
	set, ok := c.AddressSets[name]
	if !ok {
		return fmt.Errorf("address-set %q not found", name)
	}
	if len(rest) == 0 {
		delete(c.AddressSets, name)
		return nil
	}
	if len(rest) < 2 {
		return fmt.Errorf("usage: delete security address-book global address-set <name> [address <member>]")
	}
	if _, err := resolveKeyword(rest[0], "address", "address-set"); err != nil {
		return err
	}
	remove := map[string]bool{}
	for _, m := range rest[1:] {
		remove[m] = true
	}
	var out []string
	for _, m := range set.Members {
		if !remove[m] {
			out = append(out, m)
		}
	}
	if len(out) == 0 {
		delete(c.AddressSets, name)
	} else {
		c.AddressSets[name] = AddressSet{Members: out}
	}
	return nil
}

func (c *Config) setSchedules(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: set security schedules <name> daily start-time <HH:MM> end-time <HH:MM> [days <day>...]")
	}
	name := args[0]
	rest := args[1:]
	if c.Schedules == nil {
		c.Schedules = map[string]Schedule{}
	}
	sch := c.Schedules[name]
	i := 0
	if rest[0] == "daily" {
		i = 1
	}
	if i >= len(rest) {
		return fmt.Errorf("usage: set security schedules <name> daily start-time <HH:MM> end-time <HH:MM> [days <day>...]")
	}
	for i < len(rest) {
		key, err := resolveKeyword(rest[i], "start-time", "end-time", "days", "day")
		if err != nil {
			return err
		}
		i++
		switch key {
		case "start-time", "end-time":
			if i >= len(rest) {
				return fmt.Errorf("missing value for %s", key)
			}
			if _, err := ParseClock(rest[i]); err != nil {
				return err
			}
			if key == "start-time" {
				sch.StartTime = rest[i]
			} else {
				sch.EndTime = rest[i]
			}
			i++
		case "days", "day":
			if i >= len(rest) {
				return fmt.Errorf("missing day for %s", key)
			}
			var days []string
			for i < len(rest) {
				day, err := parseDay(rest[i])
				if err != nil {
					return err
				}
				days = append(days, day)
				i++
			}
			sch.Days = days
		}
	}
	c.Schedules[name] = sch
	return nil
}

// RenderSet renders the configuration as set/deactivate commands suitable for
// "show configuration | display set" and load set/merge/override.
func (c Config) renderSet() string {
	var b strings.Builder
	if c.Hostname != "" {
		fmt.Fprintf(&b, "set system host-name %s\n", c.Hostname)
	}
	b.WriteString(c.RenderRBACSet())
	b.WriteString(c.RenderLoginSet())
	b.WriteString(c.RenderSecurityProfileSet())
	b.WriteString(c.RenderAuthSet())
	b.WriteString(c.RenderSNMPSet())
	b.WriteString(c.RenderServicesSet())
	b.WriteString(c.RenderQoSSet())
	b.WriteString(c.RenderBridgeDomainSet())
	zones := append([]string(nil), c.Zones...)
	sort.Strings(zones)
	for _, z := range zones {
		fmt.Fprintf(&b, "set security zones security-zone %s\n", z)
	}
	ifaces := make([]string, 0, len(c.Interfaces))
	for iface := range c.Interfaces {
		ifaces = append(ifaces, iface)
	}
	sort.Strings(ifaces)
	for _, iface := range ifaces {
		if c.unitHasRenderedZone(iface) {
			continue
		}
		fmt.Fprintf(&b, "set security zones security-zone %s interfaces %s\n", c.Interfaces[iface], iface)
	}
	b.WriteString(c.RenderZoneProtectionSet())
	b.WriteString(c.RenderScreenSet())
	b.WriteString(c.RenderNetworkSet())
	b.WriteString(c.RenderTelemetrySet())
	namedNames := make([]string, 0, len(c.NamedAddresses))
	for name := range c.NamedAddresses {
		namedNames = append(namedNames, name)
	}
	sort.Strings(namedNames)
	for _, name := range namedNames {
		addr := c.NamedAddresses[name]
		addresses := append([]string(nil), addr.Addresses...)
		sort.Strings(addresses)
		for _, entry := range addresses {
			fmt.Fprintf(&b, "set security address-book global address %s %s\n", name, entry)
		}
		dnsNames := append([]string(nil), addr.DNSNames...)
		sort.Strings(dnsNames)
		for _, dns := range dnsNames {
			fmt.Fprintf(&b, "set security address-book global address %s dns-name %s\n", name, dns)
		}
	}
	addressSetNames := make([]string, 0, len(c.AddressSets))
	for name := range c.AddressSets {
		addressSetNames = append(addressSetNames, name)
	}
	sort.Strings(addressSetNames)
	for _, name := range addressSetNames {
		members := append([]string(nil), c.AddressSets[name].Members...)
		sort.Strings(members)
		for _, member := range members {
			fmt.Fprintf(&b, "set security address-book global address-set %s address %s\n", name, member)
		}
	}
	bookNames := make([]string, 0, len(c.AddressBooks))
	for name := range c.AddressBooks {
		bookNames = append(bookNames, name)
	}
	sort.Strings(bookNames)
	for _, name := range bookNames {
		entries := append([]string(nil), c.AddressBooks[name]...)
		sort.Strings(entries)
		for _, entry := range entries {
			fmt.Fprintf(&b, "set security address-book %s address %s\n", name, entry)
		}
	}
	appNames := make([]string, 0, len(c.Applications))
	for name := range c.Applications {
		appNames = append(appNames, name)
	}
	sort.Strings(appNames)
	for _, name := range appNames {
		app := c.Applications[name]
		fmt.Fprintf(&b, "set applications application %s protocol %s", name, app.Protocol)
		if app.DestinationPort != 0 {
			fmt.Fprintf(&b, " destination-port %d", app.DestinationPort)
		}
		b.WriteString("\n")
	}
	setNames := make([]string, 0, len(c.ApplicationSets))
	for name := range c.ApplicationSets {
		setNames = append(setNames, name)
	}
	sort.Strings(setNames)
	for _, name := range setNames {
		members := append([]string(nil), c.ApplicationSets[name].Members...)
		sort.Strings(members)
		for _, m := range members {
			fmt.Fprintf(&b, "set applications application-set %s application %s\n", name, m)
		}
	}
	b.WriteString(c.RenderNATPoolSet())
	b.WriteString(c.renderNATRulesSet())
	if c.IPsecLocalKey != "" {
		fmt.Fprintf(&b, "set ipsec local-key %s\n", c.IPsecLocalKey)
	}
	for _, p := range c.IPsecProfiles {
		fmt.Fprintf(&b, "set security ipsec profile %s zone %s interface %s local-address %s remote-address %s",
			p.Name, p.Zone, p.Interface, p.LocalAddress, p.RemoteAddress)
		for _, sel := range p.Selectors() {
			fmt.Fprintf(&b, " local-subnet %s remote-subnet %s", sel.Local, sel.Remote)
		}
		if p.EffectiveAuthMethod() == "rsa-sig" {
			fmt.Fprintf(&b, " auth-method rsa-sig certificate %s", p.CertificateFile)
		} else {
			fmt.Fprintf(&b, " pre-shared-key %s", p.PreSharedKey)
		}
		if p.Initiator {
			b.WriteString(" initiator")
		}
		if p.LocalID != "" {
			fmt.Fprintf(&b, " local-id %s", p.LocalID)
		}
		if p.RemoteID != "" {
			fmt.Fprintf(&b, " remote-id %s", p.RemoteID)
		}
		if p.Protocol != "" && p.Protocol != "any" {
			fmt.Fprintf(&b, " protocol %s", p.Protocol)
		}
		if p.PortRangeStart != 0 || (p.PortRangeEnd != 0 && p.PortRangeEnd != 65535) {
			fmt.Fprintf(&b, " port-range %d-%d", p.PortRangeStart, p.PortRangeEnd)
		}
		if p.DisableNATTraversal {
			b.WriteString(" nat-traversal false")
		}
		if p.UDPEncapsulation {
			b.WriteString(" udp-encap")
		}
		b.WriteString("\n")
	}
	b.WriteString(c.RenderIKEIPsecSet())
	b.WriteString(c.RenderWireGuardSet())
	b.WriteString(c.RenderTransitionSet())
	b.WriteString(c.RenderPolicyTestsSet())
	b.WriteString(c.RenderPKISet())
	scheduleNames := make([]string, 0, len(c.Schedules))
	for name := range c.Schedules {
		scheduleNames = append(scheduleNames, name)
	}
	sort.Strings(scheduleNames)
	for _, name := range scheduleNames {
		sch := c.Schedules[name]
		fmt.Fprintf(&b, "set security schedules %s daily start-time %s end-time %s\n", name, sch.StartTime, sch.EndTime)
		if len(sch.Days) > 0 {
			fmt.Fprintf(&b, "set security schedules %s days %s\n", name, strings.Join(sch.Days, " "))
		}
	}
	b.WriteString(c.RenderRoutingSet())
	fmt.Fprintf(&b, "set suricata enabled %v\n", c.Suricata.Enabled)
	fmt.Fprintf(&b, "set suricata eve-log %s\n", c.Suricata.EveLog)
	fmt.Fprintf(&b, "set suricata block-alerts %v\n", c.Suricata.BlockAlerts)
	fmt.Fprintf(&b, "set suricata block-timeout %d\n", c.Suricata.BlockTimeout)
	fmt.Fprintf(&b, "set suricata mode %s\n", c.Suricata.Mode)
	fmt.Fprintf(&b, "set suricata failure-policy %s\n", c.Suricata.FailurePolicy)
	fmt.Fprintf(&b, "set suricata inspection-timeout %d\n", c.Suricata.InspectionTimeout)
	fmt.Fprintf(&b, "set suricata verdict-socket %s\n", c.Suricata.VerdictSocket)
	if c.Suricata.VerdictCommand != "" {
		fmt.Fprintf(&b, "set suricata verdict-command %s\n", c.Suricata.VerdictCommand)
	}
	b.WriteString(c.RenderThreatFeedsSet())
	if c.Management != nil {
		for _, src := range c.Management.AllowedSources {
			fmt.Fprintf(&b, "set management allowed-source %s\n", src)
		}
	}
	fmt.Fprintf(&b, "set security flow session-limit %d\n", c.Flow.SessionLimit)
	b.WriteString(c.RenderFlowTraceOptionsSet())
	fmt.Fprintf(&b, "set security flow timeout tcp-established %d\n", c.Flow.TCPEstablished)
	fmt.Fprintf(&b, "set security flow timeout tcp-unreplied %d\n", c.Flow.TCPUnreplied)
	fmt.Fprintf(&b, "set security flow timeout udp %d\n", c.Flow.UDPTimeout)
	fmt.Fprintf(&b, "set security flow timeout icmp %d\n", c.Flow.ICMPTimeout)
	for _, p := range c.Policies {
		match := []string{}
		if p.Application != "" {
			_, isSet := c.ApplicationSets[p.Application]
			if isSet {
				match = append(match, "application-set", p.Application)
			} else {
				match = append(match, "application", p.Application)
			}
		} else if p.EffectiveApplication() == "" {
			// A policy that takes its application from dynamic-application
			// shows none, as Junos does.
			proto := p.Protocol
			if proto == "" {
				proto = "any"
			}
			match = append(match, "protocol", proto)
			if p.DestinationPort != 0 {
				match = append(match, "destination-port", strconv.Itoa(p.DestinationPort))
			}
		}
		if len(p.DynamicApplications) > 0 {
			match = append(match, "dynamic-application", bracketList(p.DynamicApplications))
		}
		if p.SourceAddress != "" {
			match = append(match, "source-address", p.SourceAddress)
		}
		if p.SourceAddressBook != "" {
			match = append(match, "source-address-book", p.SourceAddressBook)
		}
		if len(p.SourceAddressRefs) > 0 {
			if len(p.SourceAddressRefs) == 1 {
				match = append(match, "source-address", p.SourceAddressRefs[0])
			} else {
				match = append(match, "source-address", "["+strings.Join(p.SourceAddressRefs, " ")+"]")
			}
		}
		if p.DestinationAddress != "" {
			match = append(match, "destination-address", p.DestinationAddress)
		}
		if p.DestinationAddressBook != "" {
			match = append(match, "destination-address-book", p.DestinationAddressBook)
		}
		if len(p.DestinationAddressRefs) > 0 {
			if len(p.DestinationAddressRefs) == 1 {
				match = append(match, "destination-address", p.DestinationAddressRefs[0])
			} else {
				match = append(match, "destination-address", "["+strings.Join(p.DestinationAddressRefs, " ")+"]")
			}
		}
		fmt.Fprintf(&b, "set security policies from-zone %s to-zone %s policy %s match %s\n", p.FromZone, p.ToZone, p.Name, strings.Join(match, " "))
		if p.Description != "" {
			fmt.Fprintf(&b, "set security policies from-zone %s to-zone %s policy %s description %s\n", p.FromZone, p.ToZone, p.Name, p.Description)
		}
		if p.SchedulerName != "" {
			fmt.Fprintf(&b, "set security policies from-zone %s to-zone %s policy %s scheduler-name %s\n", p.FromZone, p.ToZone, p.Name, p.SchedulerName)
		}
		if p.Action != "" {
			fmt.Fprintf(&b, "set security policies from-zone %s to-zone %s policy %s then %s\n", p.FromZone, p.ToZone, p.Name, p.Action)
		}
		if p.Inspect {
			fmt.Fprintf(&b, "set security policies from-zone %s to-zone %s policy %s then inspect\n", p.FromZone, p.ToZone, p.Name)
		}
		if p.LogSessionInit {
			fmt.Fprintf(&b, "set security policies from-zone %s to-zone %s policy %s then log session-init\n", p.FromZone, p.ToZone, p.Name)
		}
		if p.LogSessionClose {
			fmt.Fprintf(&b, "set security policies from-zone %s to-zone %s policy %s then log session-close\n", p.FromZone, p.ToZone, p.Name)
		}
		if p.Inactive {
			fmt.Fprintf(&b, "deactivate security policies from-zone %s to-zone %s policy %s\n", p.FromZone, p.ToZone, p.Name)
		}
	}
	return b.String()
}

func renderNATSet(n NATRule) string {
	var parts []string
	parts = append(parts, "set", "security", "nat", n.Kind, n.Name)
	if n.Kind == "static" {
		parts = append(parts, "internal-zone", n.InternalZone, "external-zone", n.ExternalZone,
			"internal-address", n.InternalAddress, "external-address", n.ExternalAddress)
		return strings.Join(parts, " ") + "\n"
	}
	parts = append(parts, "from-zone", n.FromZone, "to-zone", n.ToZone)
	if n.Application != "" {
		parts = append(parts, "application", n.Application)
	} else {
		proto := n.Protocol
		if proto == "" {
			proto = "any"
		}
		parts = append(parts, "protocol", proto)
		if n.DestinationPort != 0 {
			parts = append(parts, "destination-port", strconv.Itoa(n.DestinationPort))
		}
	}
	if n.SourceAddress != "" {
		parts = append(parts, "source-address", n.SourceAddress)
	}
	if n.SourceAddressBook != "" {
		parts = append(parts, "source-address-book", n.SourceAddressBook)
	}
	if n.DestinationAddress != "" {
		parts = append(parts, "destination-address", n.DestinationAddress)
	}
	if n.DestinationAddressBook != "" {
		parts = append(parts, "destination-address-book", n.DestinationAddressBook)
	}
	switch n.Kind {
	case "snat":
		if n.TranslateSourcePool != "" {
			parts = append(parts, "translate", "source-pool", n.TranslateSourcePool)
		} else {
			parts = append(parts, "translate", "source", n.TranslateSource)
		}
		if n.PortRangeStart != 0 {
			parts = append(parts, "port-range", fmt.Sprintf("%d-%d", n.PortRangeStart, n.PortRangeEnd))
		}
	case "dnat":
		parts = append(parts, "translate", "destination", n.TranslateDestination)
		if n.TranslatePort != 0 {
			parts = append(parts, "translate-port", strconv.Itoa(n.TranslatePort))
		}
	case "twice", "hairpin":
		parts = append(parts, "translate", "source", n.TranslateSource)
		if n.PortRangeStart != 0 {
			parts = append(parts, "port-range", fmt.Sprintf("%d-%d", n.PortRangeStart, n.PortRangeEnd))
		}
		parts = append(parts, "translate", "destination", n.TranslateDestination)
		if n.TranslatePort != 0 {
			parts = append(parts, "translate-port", strconv.Itoa(n.TranslatePort))
		}
	}
	return strings.Join(parts, " ") + "\n"
}
