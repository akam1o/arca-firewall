package config

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// NATRuleSet describes a named source/destination/static NAT rule-set.
type NATRuleSet struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"` // source, destination, static
	FromZone string `json:"from_zone,omitempty"`
	ToZone   string `json:"to_zone,omitempty"`
}

func natRuleSetKey(kind, name string) string {
	return kind + "/" + name
}

func natRuleSetKindForRule(kind string) string {
	switch kind {
	case "snat", "twice", "hairpin":
		return "source"
	case "dnat":
		return "destination"
	case "static":
		return "static"
	}
	return kind
}

func (c Config) getNATRuleSet(kind, name string) *NATRuleSet {
	if c.NATRuleSets == nil {
		return nil
	}
	return c.NATRuleSets[natRuleSetKey(kind, name)]
}

func (c *Config) ensureNATRuleSet(kind, name string) *NATRuleSet {
	if c.NATRuleSets == nil {
		c.NATRuleSets = map[string]*NATRuleSet{}
	}
	key := natRuleSetKey(kind, name)
	rs := c.NATRuleSets[key]
	if rs == nil {
		rs = &NATRuleSet{Name: name, Kind: kind}
		c.NATRuleSets[key] = rs
	}
	return rs
}

func (c *Config) inferNATRuleSetToZone(rs *NATRuleSet) {
	if rs == nil || rs.ToZone != "" || rs.FromZone == "" || (rs.Kind != "destination" && rs.Kind != "static" && rs.Kind != "source") {
		return
	}
	var others []string
	for _, z := range c.Zones {
		if z != rs.FromZone && z != LocalZone {
			others = append(others, z)
		}
	}
	if len(others) == 1 {
		rs.ToZone = others[0]
	}
}

func (c *Config) applyNATRuleSetZones(kind, rsName string) {
	rs := c.getNATRuleSet(kind, rsName)
	if rs == nil {
		return
	}
	c.inferNATRuleSetToZone(rs)
	for i := range c.NATRules {
		n := &c.NATRules[i]
		if n.RuleSet != rsName || natRuleSetKindForRule(n.Kind) != kind {
			continue
		}
		if kind == "static" {
			if rs.FromZone != "" {
				n.ExternalZone = rs.FromZone
			}
			if rs.ToZone != "" {
				n.InternalZone = rs.ToZone
			}
		} else {
			if rs.FromZone != "" {
				n.FromZone = rs.FromZone
			}
			if rs.ToZone != "" {
				n.ToZone = rs.ToZone
			}
		}
	}
}

// setNATRuleSetCommand handles:
//
//	security nat source|destination|static rule-set <rs> [from zone <z>] [to zone <z>] [rule <name> ...]
func (c *Config) setNATRuleSetCommand(kind string, args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: set security nat %s rule-set <name> [from zone <zone>] [to zone <zone>] [rule <name> ...]", kind)
	}
	kw, err := resolveKeyword(args[0], "rule-set")
	if err != nil || kw != "rule-set" {
		return fmt.Errorf("usage: set security nat %s rule-set <name> [from zone <zone>] [to zone <zone>] [rule <name> ...]", kind)
	}
	rsName := args[1]
	if !identRe.MatchString(rsName) {
		return fmt.Errorf("invalid nat rule-set name %q", rsName)
	}
	rs := c.ensureNATRuleSet(kind, rsName)
	i := 2
	for i < len(args) {
		switch args[i] {
		case "from", "from-zone":
			if args[i] == "from" {
				if i+1 >= len(args) {
					return fmt.Errorf("missing zone")
				}
				zk, err := resolveKeyword(args[i+1], "zone")
				if err != nil || zk != "zone" {
					return fmt.Errorf("expected zone after from")
				}
				if i+2 >= len(args) {
					return fmt.Errorf("missing zone")
				}
				rs.FromZone = args[i+2]
				i += 3
			} else {
				if i+1 >= len(args) {
					return fmt.Errorf("missing zone")
				}
				rs.FromZone = args[i+1]
				i += 2
			}
		case "to", "to-zone":
			if args[i] == "to" {
				if i+1 >= len(args) {
					return fmt.Errorf("missing zone")
				}
				zk, err := resolveKeyword(args[i+1], "zone")
				if err != nil || zk != "zone" {
					return fmt.Errorf("expected zone after to")
				}
				if i+2 >= len(args) {
					return fmt.Errorf("missing zone")
				}
				rs.ToZone = args[i+2]
				i += 3
			} else {
				if i+1 >= len(args) {
					return fmt.Errorf("missing zone")
				}
				rs.ToZone = args[i+1]
				i += 2
			}
		case "rule":
			if i+2 >= len(args) {
				return fmt.Errorf("usage: set security nat %s rule-set <rs> rule <name> ...", kind)
			}
			ruleName := args[i+1]
			if !identRe.MatchString(ruleName) {
				return fmt.Errorf("invalid nat rule name %q", ruleName)
			}
			if err := c.applyNATRuleSetRule(kind, rsName, ruleName, args[i+2:]); err != nil {
				return err
			}
			i = len(args)
		default:
			return fmt.Errorf("unknown nat rule-set keyword %q", args[i])
		}
	}
	c.applyNATRuleSetZones(kind, rsName)
	return nil
}

func (c *Config) findNATRule(rsName, kind, name string) int {
	for i := range c.NATRules {
		n := &c.NATRules[i]
		if n.RuleSet == rsName && natRuleSetKindForRule(n.Kind) == kind && n.Name == name {
			return i
		}
	}
	return -1
}

func (c *Config) applyNATRuleSetRule(kind, rsName, ruleName string, tokens []string) error {
	idx := c.findNATRule(rsName, kind, ruleName)
	var n NATRule
	if idx >= 0 {
		n = c.NATRules[idx]
	} else {
		n = NATRule{Name: ruleName, RuleSet: rsName}
		switch kind {
		case "source":
			n.Kind = "snat"
		case "destination":
			n.Kind = "dnat"
		case "static":
			n.Kind = "static"
		}
	}
	rs := c.getNATRuleSet(kind, rsName)
	if rs != nil {
		if kind == "static" {
			n.ExternalZone = rs.FromZone
			n.InternalZone = rs.ToZone
		} else {
			n.FromZone = rs.FromZone
			n.ToZone = rs.ToZone
		}
	}
	if len(tokens) == 0 {
		return nil
	}
	i := 0
	for i < len(tokens) {
		switch tokens[i] {
		case "match":
			i++
			for i < len(tokens) && tokens[i] != "then" {
				key, err := resolveKeyword(tokens[i], matchKeywords...)
				if err != nil {
					return fmt.Errorf("match: %v", err)
				}
				i++
				vals, next, err := readMatchValue(tokens, i)
				if err != nil {
					return fmt.Errorf("match %s: %v", key, err)
				}
				if len(vals) == 0 {
					return fmt.Errorf("match %s requires a value", key)
				}
				i = next
				switch key {
				case "protocol":
					proto, err := resolveProtocol(vals[0])
					if err != nil {
						return err
					}
					n.Protocol = proto
					n.Application = ""
				case "destination-port", "port":
					p, err := strconv.Atoi(vals[0])
					if err != nil {
						return fmt.Errorf("destination-port must be an integer")
					}
					n.DestinationPort = p
					n.Application = ""
				case "application", "application-set":
					n.Application = vals[0]
					n.Protocol = ""
					n.DestinationPort = 0
				case "source-address", "source":
					if isAddressLiteral(vals[0]) {
						n.SourceAddress = vals[0]
						n.SourceAddressBook = ""
					} else {
						n.SourceAddressBook = vals[0]
						n.SourceAddress = ""
					}
				case "source-address-book", "source-book":
					n.SourceAddressBook = vals[0]
					n.SourceAddress = ""
				case "destination-address", "destination":
					if kind == "static" {
						n.ExternalAddress = vals[0]
						n.DestinationAddress = ""
						n.DestinationAddressBook = ""
					} else if isAddressLiteral(vals[0]) {
						n.DestinationAddress = vals[0]
						n.DestinationAddressBook = ""
					} else {
						n.DestinationAddressBook = vals[0]
						n.DestinationAddress = ""
					}
				case "destination-address-book", "destination-book":
					if kind != "static" {
						n.DestinationAddressBook = vals[0]
						n.DestinationAddress = ""
					}
				}
			}
		case "then":
			i++
			for i < len(tokens) {
				key := tokens[i]
				i++
				switch key {
				case "source-nat":
					if i >= len(tokens) {
						return fmt.Errorf("source-nat requires pool or address")
					}
					sub := tokens[i]
					i++
					switch sub {
					case "pool":
						if i >= len(tokens) {
							return fmt.Errorf("missing source-nat pool")
						}
						n.TranslateSourcePool = tokens[i]
						n.TranslateSource = ""
						i++
					case "source", "address", "to":
						if i >= len(tokens) {
							return fmt.Errorf("missing source-nat address")
						}
						n.TranslateSource = tokens[i]
						n.TranslateSourcePool = ""
						i++
					case "interface":
						return fmt.Errorf("source-nat interface is not supported; use pool or address")
					default:
						return fmt.Errorf("unknown source-nat action %q", sub)
					}
				case "destination-nat":
					if i >= len(tokens) {
						return fmt.Errorf("destination-nat requires pool or address")
					}
					sub := tokens[i]
					i++
					switch sub {
					case "pool":
						if i >= len(tokens) {
							return fmt.Errorf("missing destination-nat pool")
						}
						n.TranslateDestinationPool = tokens[i]
						n.TranslateDestination = ""
						i++
					case "address", "destination", "to":
						if i >= len(tokens) {
							return fmt.Errorf("missing destination-nat address")
						}
						n.TranslateDestination = tokens[i]
						n.TranslateDestinationPool = ""
						i++
					case "port":
						if i >= len(tokens) {
							return fmt.Errorf("missing destination-nat port")
						}
						p, err := strconv.Atoi(tokens[i])
						if err != nil || p < 1 || p > 65535 {
							return fmt.Errorf("destination-nat port must be 1..65535")
						}
						n.TranslatePort = p
						i++
					default:
						return fmt.Errorf("unknown destination-nat action %q", sub)
					}
				case "port":
					if i >= len(tokens) {
						return fmt.Errorf("missing translate port")
					}
					p, err := strconv.Atoi(tokens[i])
					if err != nil || p < 1 || p > 65535 {
						return fmt.Errorf("port must be 1..65535")
					}
					n.TranslatePort = p
					i++
				case "static-nat":
					if i >= len(tokens) {
						return fmt.Errorf("static-nat requires prefix or address")
					}
					sub := tokens[i]
					i++
					if sub != "prefix" && sub != "address" && sub != "to" && sub != "inet" {
						return fmt.Errorf("unknown static-nat action %q", sub)
					}
					if i >= len(tokens) {
						return fmt.Errorf("missing static-nat address")
					}
					addr := tokens[i]
					addr = strings.TrimSuffix(addr, "/32")
					n.InternalAddress = addr
					i++
				case "translate":
					if i >= len(tokens) {
						return fmt.Errorf("translate requires source, source-pool or destination")
					}
					sub := tokens[i]
					i++
					if i >= len(tokens) {
						return fmt.Errorf("missing value for translate %s", sub)
					}
					val := tokens[i]
					i++
					switch sub {
					case "source":
						n.TranslateSource = val
						n.TranslateSourcePool = ""
					case "source-pool":
						n.TranslateSourcePool = val
						n.TranslateSource = ""
					case "destination":
						n.TranslateDestination = val
						n.TranslateDestinationPool = ""
					default:
						return fmt.Errorf("unknown translate action %q", sub)
					}
				case "port-range":
					if i >= len(tokens) {
						return fmt.Errorf("missing port-range")
					}
					parts := strings.Split(tokens[i], "-")
					if len(parts) != 2 {
						return fmt.Errorf("port-range must be <start>-<end>")
					}
					start, err1 := strconv.Atoi(parts[0])
					end, err2 := strconv.Atoi(parts[1])
					if err1 != nil || err2 != nil {
						return fmt.Errorf("port-range must be <start>-<end>")
					}
					n.PortRangeStart, n.PortRangeEnd = start, end
					i++
				default:
					return fmt.Errorf("unknown then keyword %q", key)
				}
			}
		default:
			return fmt.Errorf("unknown nat rule keyword %q", tokens[i])
		}
	}
	if kind != "static" && n.Application == "" && n.Protocol == "" {
		n.Protocol = "any"
	}
	if idx >= 0 {
		c.NATRules[idx] = n
		return nil
	}
	// Insert after the last rule of the same rule-set so rules stay grouped
	// in rule-set order and preserve their order inside the rule-set.
	insert := len(c.NATRules)
	for j := len(c.NATRules) - 1; j >= 0; j-- {
		if c.NATRules[j].RuleSet == rsName && natRuleSetKindForRule(c.NATRules[j].Kind) == kind {
			insert = j + 1
			break
		}
	}
	c.NATRules = append(c.NATRules, NATRule{})
	copy(c.NATRules[insert+1:], c.NATRules[insert:])
	c.NATRules[insert] = n
	return nil
}

func (c *Config) deleteNATRuleSetCommand(kind string, args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: delete security nat %s rule-set <name> [rule <name> | from|to zone <zone>]", kind)
	}
	kw, err := resolveKeyword(args[0], "rule-set")
	if err != nil || kw != "rule-set" {
		return fmt.Errorf("usage: delete security nat %s rule-set <name>", kind)
	}
	rsName := args[1]
	rs := c.getNATRuleSet(kind, rsName)
	if rs == nil {
		return fmt.Errorf("nat rule-set %q not found", rsName)
	}
	if len(args) == 2 {
		delete(c.NATRuleSets, natRuleSetKey(kind, rsName))
		var keep []NATRule
		for _, n := range c.NATRules {
			if n.RuleSet == rsName && natRuleSetKindForRule(n.Kind) == kind {
				continue
			}
			keep = append(keep, n)
		}
		c.NATRules = keep
		return nil
	}
	if args[2] == "from" || args[2] == "to" || args[2] == "from-zone" || args[2] == "to-zone" {
		if args[2] == "from" || args[2] == "to" {
			if len(args) != 5 || args[3] != "zone" {
				return fmt.Errorf("usage: delete security nat %s rule-set <name> %s zone <zone>", kind, args[2])
			}
		} else if len(args) != 4 {
			return fmt.Errorf("usage: delete security nat %s rule-set <name> %s <zone>", kind, args[2])
		}
		clearFrom := args[2] == "from" || args[2] == "from-zone"
		if clearFrom {
			rs.FromZone = ""
		} else {
			rs.ToZone = ""
		}
		for i := range c.NATRules {
			n := &c.NATRules[i]
			if n.RuleSet != rsName || natRuleSetKindForRule(n.Kind) != kind {
				continue
			}
			if kind == "static" {
				if clearFrom {
					n.ExternalZone = ""
				} else {
					n.InternalZone = ""
				}
			} else if clearFrom {
				n.FromZone = ""
			} else {
				n.ToZone = ""
			}
		}
		return nil
	}
	if args[2] != "rule" || len(args) < 4 {
		return fmt.Errorf("usage: delete security nat %s rule-set <name> rule <rule>", kind)
	}
	ruleName := args[3]
	idx := c.findNATRule(rsName, kind, ruleName)
	if idx < 0 {
		return fmt.Errorf("nat rule %q not found in rule-set %q", ruleName, rsName)
	}
	if len(args) == 4 {
		c.NATRules = append(c.NATRules[:idx], c.NATRules[idx+1:]...)
		return nil
	}
	n := &c.NATRules[idx]
	rest := args[4:]
	if rest[0] == "match" {
		fields := rest[1:]
		if len(fields) == 0 {
			clearNATMatchFields(n, kind)
			return nil
		}
		for _, raw := range fields {
			key, err := resolveKeyword(raw, matchKeywords...)
			if err != nil {
				return err
			}
			clearNATMatchFields(n, kind, key)
		}
		return nil
	}
	if rest[0] == "then" {
		clearNATTranslation(n, kind)
		return nil
	}
	return fmt.Errorf("usage: delete security nat %s rule-set <name> rule <rule> [match [field...] | then]", kind)
}

func clearNATMatchFields(n *NATRule, kind string, fields ...string) {
	clearAll := len(fields) == 0
	has := func(f string) bool {
		if clearAll {
			return true
		}
		for _, x := range fields {
			if x == f {
				return true
			}
		}
		return false
	}
	if has("protocol") || has("application") || has("application-set") || has("destination-port") || has("port") {
		n.Protocol = "any"
		n.Application = ""
		n.DestinationPort = 0
	}
	if has("source-address") || has("source") || has("source-address-book") || has("source-book") {
		n.SourceAddress = ""
		n.SourceAddressBook = ""
	}
	if has("destination-address") || has("destination") || has("destination-address-book") || has("destination-book") {
		if kind == "static" {
			n.ExternalAddress = ""
		} else {
			n.DestinationAddress = ""
			n.DestinationAddressBook = ""
		}
	}
}

func clearNATTranslation(n *NATRule, kind string) {
	switch kind {
	case "source":
		n.TranslateSource = ""
		n.TranslateSourcePool = ""
		n.PortRangeStart, n.PortRangeEnd = 0, 0
	case "destination":
		n.TranslateDestination = ""
		n.TranslateDestinationPool = ""
		n.TranslatePort = 0
	case "static":
		n.InternalAddress = ""
	}
}

// EffectiveNATDestination resolves a destination NAT address from either an
// explicit address or a destination NAT pool.
func (c Config) EffectiveNATDestination(n NATRule) string {
	return c.effectiveNATDestination(n)
}

func (c Config) effectiveNATDestination(n NATRule) string {
	if n.TranslateDestination != "" {
		return n.TranslateDestination
	}
	if n.TranslateDestinationPool != "" {
		if pool, ok := c.NATPools[n.TranslateDestinationPool]; ok && len(pool.Addresses) > 0 {
			return pool.Addresses[0]
		}
	}
	return ""
}

func (c Config) validateNATRuleSets() error {
	zones := map[string]bool{}
	for _, z := range c.Zones {
		zones[z] = true
	}
	for key, rs := range c.NATRuleSets {
		if rs == nil {
			return fmt.Errorf("nat rule-set %q is nil", key)
		}
		if !identRe.MatchString(rs.Name) {
			return fmt.Errorf("nat rule-set %q: invalid name", rs.Name)
		}
		switch rs.Kind {
		case "source", "destination", "static":
		default:
			return fmt.Errorf("nat rule-set %q: unsupported kind %q", rs.Name, rs.Kind)
		}
		if rs.FromZone != "" && (!zones[rs.FromZone] || rs.FromZone == LocalZone) {
			return fmt.Errorf("nat rule-set %q: from zone %q is undefined", rs.Name, rs.FromZone)
		}
		if rs.ToZone != "" && (!zones[rs.ToZone] || rs.ToZone == LocalZone) {
			return fmt.Errorf("nat rule-set %q: to zone %q is undefined", rs.Name, rs.ToZone)
		}
	}
	return nil
}

func (c *Config) normalizeNATRuleSets() {
	for key, rs := range c.NATRuleSets {
		if rs == nil {
			delete(c.NATRuleSets, key)
			continue
		}
		rs.Kind = strings.ToLower(strings.TrimSpace(rs.Kind))
	}
	zones := append([]string(nil), c.Zones...)
	for i := range c.NATRules {
		n := &c.NATRules[i]
		if n.RuleSet == "" {
			continue
		}
		kind := natRuleSetKindForRule(n.Kind)
		rs := c.getNATRuleSet(kind, n.RuleSet)
		if rs == nil {
			continue
		}
		c.inferNATRuleSetToZone(rs)
		if kind == "static" {
			if rs.FromZone != "" {
				n.ExternalZone = rs.FromZone
			}
			if rs.ToZone != "" {
				n.InternalZone = rs.ToZone
			}
			if n.ExternalZone != "" && n.InternalZone == "" {
				var others []string
				for _, z := range zones {
					if z != n.ExternalZone && z != LocalZone {
						others = append(others, z)
					}
				}
				if len(others) == 1 {
					n.InternalZone = others[0]
				}
			}
		} else {
			if rs.FromZone != "" {
				n.FromZone = rs.FromZone
			}
			if rs.ToZone != "" {
				n.ToZone = rs.ToZone
			}
			if n.FromZone != "" && n.ToZone == "" {
				var others []string
				for _, z := range zones {
					if z != n.FromZone && z != LocalZone {
						others = append(others, z)
					}
				}
				if len(others) == 1 {
					n.ToZone = others[0]
				}
			}
		}
	}
}

func (c Config) renderNATRuleSetMatch(n NATRule, kind string) []string {
	var parts []string
	if kind == "static" {
		if n.ExternalAddress != "" {
			parts = append(parts, "destination-address", n.ExternalAddress)
		}
		return parts
	}
	if n.Application != "" {
		if _, isSet := c.ApplicationSets[n.Application]; isSet {
			parts = append(parts, "application-set", n.Application)
		} else {
			parts = append(parts, "application", n.Application)
		}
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
	return parts
}

func (c Config) renderNATRuleSetRule(kind, rsName string, n NATRule) string {
	base := "set security nat " + kind + " rule-set " + rsName + " rule " + n.Name
	var b strings.Builder
	match := c.renderNATRuleSetMatch(n, kind)
	if len(match) > 0 {
		fmt.Fprintf(&b, "%s match %s\n", base, strings.Join(match, " "))
	}
	switch kind {
	case "source":
		fmt.Fprintf(&b, "%s then source-nat", base)
		if n.TranslateSourcePool != "" {
			fmt.Fprintf(&b, " pool %s", n.TranslateSourcePool)
		} else {
			fmt.Fprintf(&b, " address %s", n.TranslateSource)
		}
		if n.PortRangeStart != 0 {
			fmt.Fprintf(&b, " port-range %d-%d", n.PortRangeStart, n.PortRangeEnd)
		}
		b.WriteString("\n")
	case "destination":
		fmt.Fprintf(&b, "%s then destination-nat", base)
		if n.TranslateDestinationPool != "" {
			fmt.Fprintf(&b, " pool %s", n.TranslateDestinationPool)
		} else {
			fmt.Fprintf(&b, " address %s", c.effectiveNATDestination(n))
		}
		if n.TranslatePort != 0 {
			fmt.Fprintf(&b, " port %d", n.TranslatePort)
		}
		b.WriteString("\n")
	case "static":
		fmt.Fprintf(&b, "%s then static-nat prefix %s\n", base, n.InternalAddress)
	}
	return b.String()
}

// RenderNATRuleSetSet renders rule-set metadata and rules in configuration
// order.
func (c Config) RenderNATRuleSetSet() string {
	var b strings.Builder
	rendered := map[string]bool{}
	for _, n := range c.NATRules {
		if n.RuleSet == "" {
			continue
		}
		kind := natRuleSetKindForRule(n.Kind)
		key := natRuleSetKey(kind, n.RuleSet)
		if !rendered[key] {
			rs := c.NATRuleSets[key]
			if rs != nil {
				base := "set security nat " + kind + " rule-set " + rs.Name
				if rs.FromZone != "" {
					fmt.Fprintf(&b, "%s from zone %s\n", base, rs.FromZone)
				}
				if rs.ToZone != "" {
					fmt.Fprintf(&b, "%s to zone %s\n", base, rs.ToZone)
				}
			}
			rendered[key] = true
		}
		b.WriteString(c.renderNATRuleSetRule(kind, n.RuleSet, n))
	}
	keys := make([]string, 0, len(c.NATRuleSets))
	for key := range c.NATRuleSets {
		if !rendered[key] {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		rs := c.NATRuleSets[key]
		if rs == nil {
			continue
		}
		base := "set security nat " + rs.Kind + " rule-set " + rs.Name
		if rs.FromZone != "" {
			fmt.Fprintf(&b, "%s from zone %s\n", base, rs.FromZone)
		}
		if rs.ToZone != "" {
			fmt.Fprintf(&b, "%s to zone %s\n", base, rs.ToZone)
		}
	}
	return b.String()
}

func (c Config) renderNATRuleSetsHuman(b *strings.Builder, indent string) {
	for _, kind := range []string{"source", "destination", "static"} {
		names := make([]string, 0)
		for key, rs := range c.NATRuleSets {
			if rs != nil && rs.Kind == kind && strings.HasPrefix(key, kind+"/") {
				names = append(names, rs.Name)
			}
		}
		if len(names) == 0 {
			continue
		}
		sort.Strings(names)
		fmt.Fprintf(b, "%s%s {\n", indent, kind)
		for _, name := range names {
			rs := c.NATRuleSets[natRuleSetKey(kind, name)]
			fmt.Fprintf(b, "%s    rule-set %s {\n", indent, name)
			if rs.FromZone != "" {
				fmt.Fprintf(b, "%s        from zone %s;\n", indent, rs.FromZone)
			}
			if rs.ToZone != "" {
				fmt.Fprintf(b, "%s        to zone %s;\n", indent, rs.ToZone)
			}
			for _, n := range c.NATRules {
				if n.RuleSet != name || natRuleSetKindForRule(n.Kind) != kind {
					continue
				}
				fmt.Fprintf(b, "%s        rule %s {\n", indent, n.Name)
				if kind == "static" {
					if n.ExternalAddress != "" {
						fmt.Fprintf(b, "%s            match {\n%s                destination-address %s;\n%s            }\n", indent, indent, n.ExternalAddress, indent)
					}
					if n.InternalAddress != "" {
						fmt.Fprintf(b, "%s            then static-nat prefix %s;\n", indent, n.InternalAddress)
					}
				} else {
					match := c.renderNATRuleSetMatch(n, kind)
					if len(match) > 0 {
						fmt.Fprintf(b, "%s            match {\n", indent)
						for i := 0; i+1 < len(match); i += 2 {
							fmt.Fprintf(b, "%s                %s %s;\n", indent, match[i], match[i+1])
						}
						fmt.Fprintf(b, "%s            }\n", indent)
					}
					switch kind {
					case "source":
						fmt.Fprintf(b, "%s            then source-nat", indent)
						if n.TranslateSourcePool != "" {
							fmt.Fprintf(b, " pool %s", n.TranslateSourcePool)
						} else {
							fmt.Fprintf(b, " address %s", n.TranslateSource)
						}
						if n.PortRangeStart != 0 {
							fmt.Fprintf(b, " port-range %d-%d", n.PortRangeStart, n.PortRangeEnd)
						}
						b.WriteString(";\n")
					case "destination":
						fmt.Fprintf(b, "%s            then destination-nat", indent)
						if n.TranslateDestinationPool != "" {
							fmt.Fprintf(b, " pool %s", n.TranslateDestinationPool)
						} else {
							fmt.Fprintf(b, " address %s", c.effectiveNATDestination(n))
						}
						if n.TranslatePort != 0 {
							fmt.Fprintf(b, " port %d", n.TranslatePort)
						}
						b.WriteString(";\n")
					}
				}
				fmt.Fprintf(b, "%s        }\n", indent)
			}
			fmt.Fprintf(b, "%s    }\n", indent)
		}
		fmt.Fprintf(b, "%s}\n", indent)
	}
}
