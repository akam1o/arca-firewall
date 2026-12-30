package config

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

var (
	securityTargets     = []string{"zones", "policies", "address-book", "nat", "ipsec", "flow"}
	securityZoneTargets = []string{"security-zone"}
	interfaceKeywords   = []string{"interfaces", "interface"}
	matchKeywords       = []string{
		"protocol", "destination-port", "port", "application", "application-set",
		"source-address", "source", "source-address-book", "source-book",
		"destination-address", "destination", "destination-address-book", "destination-book",
	}
	policyActions = []string{"permit", "deny"}
)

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
				if len(args) == 5 {
					ifaceKw, err := resolveKeyword(args[3], interfaceKeywords...)
					if err != nil {
						return fmt.Errorf("security zones security-zone: %v", err)
					}
					if ifaceKw == "interfaces" || ifaceKw == "interface" {
						if c.Interfaces == nil {
							c.Interfaces = map[string]string{}
						}
						c.Interfaces[args[4]] = args[2]
						return nil
					}
				}
			}
		}
		return fmt.Errorf("usage: set security zones security-zone <name> [interfaces <iface>]")
	case "policies":
		return c.setPolicySRX(args[1:])
	case "address-book":
		if len(args) == 4 {
			kw, err := resolveKeyword(args[2], "address")
			if err != nil {
				return err
			}
			if kw == "address" {
				return c.Set([]string{"address-book", args[1], "address", args[3]})
			}
		}
		return fmt.Errorf("usage: set security address-book <name> address <ip-or-cidr>")
	case "nat":
		return c.setNAT(args[1:])
	case "ipsec":
		return c.setIPsec(args[1:])
	case "flow":
		return c.Set(append([]string{"flow"}, args[1:]...))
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
		if i < len(args) {
			if kw, err := resolveKeyword(args[i], "term", "protocol"); err == nil && kw == "term" {
				i += 2
			}
		}
		if i+1 >= len(args) {
			return fmt.Errorf("usage: set applications application <name> [term <term>] protocol <proto> [destination-port <port>]")
		}
		kw, err := resolveKeyword(args[i], "protocol")
		if err != nil || kw != "protocol" {
			if err == nil {
				err = fmt.Errorf("expected protocol")
			}
			return fmt.Errorf("usage: set applications application <name> [term <term>] protocol <proto> [destination-port <port>]: %v", err)
		}
		proto, err := resolveProtocol(args[i+1])
		if err != nil {
			return err
		}
		app := Application{Protocol: proto}
		i += 2
		if i < len(args) {
			if i+1 >= len(args) {
				return fmt.Errorf("unexpected keyword %q", args[i])
			}
			portKw, err := resolveKeyword(args[i], "destination-port", "port")
			if err != nil {
				return err
			}
			if portKw != "destination-port" && portKw != "port" {
				return fmt.Errorf("unexpected keyword %q", args[i])
			}
			n, err := strconv.Atoi(args[i+1])
			if err != nil {
				return fmt.Errorf("destination-port must be an integer")
			}
			app.DestinationPort = n
			i += 2
		}
		if i != len(args) {
			return fmt.Errorf("unexpected keyword %q", args[i])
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
	case "address-book":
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
	case "ipsec":
		return c.Delete(append([]string{"ipsec"}, args[1:]...))
	case "flow":
		return c.Delete(append([]string{"flow"}, args[1:]...))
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
	kw, err := resolveKeyword(rest[0], "match", "then")
	if err != nil {
		return fmt.Errorf("expected match or then after policy %q: %v", name, err)
	}
	switch kw {
	case "match":
		if err := applyPolicyMatch(p, rest[1:]); err != nil {
			return err
		}
	case "then":
		if len(rest) != 2 {
			return fmt.Errorf("usage: set security policies ... policy <name> then <permit|deny>")
		}
		action, err := resolveKeyword(rest[1], policyActions...)
		if err != nil {
			return fmt.Errorf("policy action: %v", err)
		}
		p.Action = action
	}
	return nil
}

func applyPolicyMatch(p *Policy, terms []string) error {
	if len(terms) == 0 {
		return fmt.Errorf("match requires a keyword")
	}
	i := 0
	for i < len(terms) {
		rawKey := terms[i]
		if i+1 >= len(terms) {
			return fmt.Errorf("missing value for %q", rawKey)
		}
		key, err := resolveKeyword(rawKey, matchKeywords...)
		if err != nil {
			return fmt.Errorf("match: %v", err)
		}
		val := terms[i+1]
		i += 2
		switch key {
		case "protocol":
			proto, err := resolveProtocol(val)
			if err != nil {
				return err
			}
			p.Protocol = proto
			p.Application = ""
		case "destination-port", "port":
			n, err := strconv.Atoi(val)
			if err != nil {
				return fmt.Errorf("destination-port must be an integer")
			}
			p.DestinationPort = n
			p.Application = ""
		case "application", "application-set":
			p.Application = val
			p.Protocol = ""
			p.DestinationPort = 0
		case "source-address", "source":
			if val == "any" {
				p.SourceAddress = ""
				p.SourceAddressBook = ""
			} else if isAddressLiteral(val) {
				p.SourceAddress = val
				p.SourceAddressBook = ""
			} else {
				p.SourceAddressBook = val
				p.SourceAddress = ""
			}
		case "source-address-book", "source-book":
			p.SourceAddressBook = val
			p.SourceAddress = ""
		case "destination-address", "destination":
			if val == "any" {
				p.DestinationAddress = ""
				p.DestinationAddressBook = ""
			} else if isAddressLiteral(val) {
				p.DestinationAddress = val
				p.DestinationAddressBook = ""
			} else {
				p.DestinationAddressBook = val
				p.DestinationAddress = ""
			}
		case "destination-address-book", "destination-book":
			p.DestinationAddressBook = val
			p.DestinationAddress = ""
		}
	}
	if p.Application == "" && p.Protocol == "" {
		p.Protocol = "any"
	}
	return nil
}

func isMatchKeyword(key string) bool {
	_, err := resolveKeyword(key, matchKeywords...)
	return err == nil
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
	case "source-address", "source", "source-address-book", "source-book":
		p.SourceAddress = ""
		p.SourceAddressBook = ""
	case "destination-address", "destination", "destination-address-book", "destination-book":
		p.DestinationAddress = ""
		p.DestinationAddressBook = ""
	default:
		p.Application = ""
		p.Protocol = "any"
		p.DestinationPort = 0
		p.SourceAddress = ""
		p.SourceAddressBook = ""
		p.DestinationAddress = ""
		p.DestinationAddressBook = ""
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
	kw, err := resolveKeyword(rest[0], "match", "then")
	if err != nil {
		return fmt.Errorf("expected match or then in policy delete: %v", err)
	}
	switch kw {
	case "then":
		if len(rest) != 1 {
			return fmt.Errorf("usage: delete security policies ... policy <name> then")
		}
		p.Action = ""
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

// RenderSet renders the configuration as set/deactivate commands suitable for
// "show configuration | display set" and load set/merge/override.
func (c Config) RenderSet() string {
	var b strings.Builder
	if c.Hostname != "" {
		fmt.Fprintf(&b, "set system hostname %s\n", c.Hostname)
	}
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
		fmt.Fprintf(&b, "set security zones security-zone %s interfaces %s\n", c.Interfaces[iface], iface)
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
	for _, n := range c.NATRules {
		b.WriteString(renderNATSet(n))
	}
	for _, p := range c.IPsecProfiles {
		fmt.Fprintf(&b, "set security ipsec profile %s zone %s interface %s local-address %s remote-address %s local-subnet %s remote-subnet %s pre-shared-key %s",
			p.Name, p.Zone, p.Interface, p.LocalAddress, p.RemoteAddress, p.LocalTrafficSelector, p.RemoteTrafficSelector, p.PreSharedKey)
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
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "set suricata enabled %v\n", c.Suricata.Enabled)
	fmt.Fprintf(&b, "set suricata eve-log %s\n", c.Suricata.EveLog)
	fmt.Fprintf(&b, "set suricata block-alerts %v\n", c.Suricata.BlockAlerts)
	fmt.Fprintf(&b, "set suricata block-timeout %d\n", c.Suricata.BlockTimeout)
	if c.Management != nil {
		for _, src := range c.Management.AllowedSources {
			fmt.Fprintf(&b, "set management allowed-source %s\n", src)
		}
	}
	fmt.Fprintf(&b, "set security flow session-limit %d\n", c.Flow.SessionLimit)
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
		} else {
			proto := p.Protocol
			if proto == "" {
				proto = "any"
			}
			match = append(match, "protocol", proto)
			if p.DestinationPort != 0 {
				match = append(match, "destination-port", strconv.Itoa(p.DestinationPort))
			}
		}
		if p.SourceAddress != "" {
			match = append(match, "source-address", p.SourceAddress)
		}
		if p.SourceAddressBook != "" {
			match = append(match, "source-address-book", p.SourceAddressBook)
		}
		if p.DestinationAddress != "" {
			match = append(match, "destination-address", p.DestinationAddress)
		}
		if p.DestinationAddressBook != "" {
			match = append(match, "destination-address-book", p.DestinationAddressBook)
		}
		fmt.Fprintf(&b, "set security policies from-zone %s to-zone %s policy %s match %s\n", p.FromZone, p.ToZone, p.Name, strings.Join(match, " "))
		if p.Action != "" {
			fmt.Fprintf(&b, "set security policies from-zone %s to-zone %s policy %s then %s\n", p.FromZone, p.ToZone, p.Name, p.Action)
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
	if n.Kind == "snat" {
		parts = append(parts, "translate", "source", n.TranslateSource)
		if n.PortRangeStart != 0 {
			parts = append(parts, "port-range", fmt.Sprintf("%d-%d", n.PortRangeStart, n.PortRangeEnd))
		}
	} else {
		parts = append(parts, "translate", "destination", n.TranslateDestination)
		if n.TranslatePort != 0 {
			parts = append(parts, "translate-port", strconv.Itoa(n.TranslatePort))
		}
	}
	return strings.Join(parts, " ") + "\n"
}
