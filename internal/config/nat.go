package config

import (
	"fmt"
	"sort"
	"strings"
)

// NATPool is a named pool of IPv4 translation addresses for SNAT.
type NATPool struct {
	Addresses      []string `json:"addresses,omitempty"`
	PortRangeStart int      `json:"port_range_start,omitempty"`
	PortRangeEnd   int      `json:"port_range_end,omitempty"`
}

// Source NAT that shares one address between flows has to translate the
// source port; without a configured range it draws from this one.
const (
	DefaultSNATPortStart = 1024
	DefaultSNATPortEnd   = 65535
)

// SNATPortRange returns the source port range of a port-translating source
// NAT rule (snat, twice, hairpin): the rule's range, else its pool's, else
// the default. Static NAT maps addresses one to one and has none.
func (c Config) SNATPortRange(n NATRule) (start, end int) {
	switch n.Kind {
	case "snat", "twice", "hairpin":
	default:
		return 0, 0
	}
	if n.PortRangeStart != 0 {
		return n.PortRangeStart, n.PortRangeEnd
	}
	if n.Kind == "snat" && n.TranslateSourcePool != "" {
		if pool, ok := c.NATPools[n.TranslateSourcePool]; ok && pool.PortRangeStart != 0 {
			return pool.PortRangeStart, pool.PortRangeEnd
		}
	}
	return DefaultSNATPortStart, DefaultSNATPortEnd
}

// TraceSourceInterface stands for the translated source of a trace when the
// rule translates to the address of the output interface. The address is the
// one VPP has on the interface the route chooses, which the configuration
// does not tell: VPP keeps an address that was deleted from the configuration
// until it restarts, and an interface can get its address from
// vpp-ifaces.conf.
const TraceSourceInterface = "interface"

func (c Config) validateNATPools() error {
	for name, pool := range c.NATPools {
		if !identRe.MatchString(name) {
			return fmt.Errorf("nat pool %q: invalid name", name)
		}
		if len(pool.Addresses) == 0 {
			return fmt.Errorf("nat pool %q: at least one address is required", name)
		}
		if len(pool.Addresses) > 16 {
			return fmt.Errorf("nat pool %q: at most 16 addresses are supported", name)
		}
		seen := map[string]bool{}
		for _, addr := range pool.Addresses {
			if err := validateSingleIP(addr); err != nil {
				return fmt.Errorf("nat pool %q: %v", name, err)
			}
			if seen[addr] {
				return fmt.Errorf("nat pool %q: duplicate address %s", name, addr)
			}
			seen[addr] = true
		}
		if pool.PortRangeStart != 0 || pool.PortRangeEnd != 0 {
			if pool.PortRangeStart < 1 || pool.PortRangeStart > 65535 || pool.PortRangeEnd < 1 || pool.PortRangeEnd > 65535 || pool.PortRangeStart > pool.PortRangeEnd {
				return fmt.Errorf("nat pool %q: port-range must be 1..65535 with start <= end", name)
			}
		}
	}
	return nil
}

func (c *Config) setNATPool(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: set security nat pool <name> address <ip> | port-range <start>-<end>")
	}
	name := args[0]
	if c.NATPools == nil {
		c.NATPools = map[string]NATPool{}
	}
	pool := c.NATPools[name]
	i := 1
	for i < len(args) {
		kw, err := resolveKeyword(args[i], "address", "port-range")
		if err != nil {
			return err
		}
		if i+1 >= len(args) {
			return fmt.Errorf("missing value for %s", kw)
		}
		val := args[i+1]
		i += 2
		switch kw {
		case "address":
			if validateSingleIP(val) != nil {
				return fmt.Errorf("invalid pool address %q", val)
			}
			found := false
			for _, a := range pool.Addresses {
				if a == val {
					found = true
				}
			}
			if !found {
				pool.Addresses = append(pool.Addresses, val)
				sort.Strings(pool.Addresses)
			}
		case "port-range":
			parts := strings.Split(val, "-")
			if len(parts) != 2 {
				return fmt.Errorf("port-range must be <start>-<end>")
			}
			start, err1 := parseIntRange(parts[0], 1, 65535, "port-range start")
			end, err2 := parseIntRange(parts[1], 1, 65535, "port-range end")
			if err1 != nil || err2 != nil || start > end {
				return fmt.Errorf("port-range must be 1..65535 with start <= end")
			}
			pool.PortRangeStart, pool.PortRangeEnd = start, end
		}
	}
	c.NATPools[name] = pool
	return nil
}

func (c *Config) deleteNATPool(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: delete security nat pool <name>")
	}
	name := args[0]
	if len(args) == 1 {
		delete(c.NATPools, name)
		return nil
	}
	pool, ok := c.NATPools[name]
	if !ok {
		return fmt.Errorf("nat pool %q not found", name)
	}
	if len(args) != 3 || args[1] != "address" {
		return fmt.Errorf("usage: delete security nat pool <name> [address <ip>]")
	}
	var keep []string
	for _, a := range pool.Addresses {
		if a != args[2] {
			keep = append(keep, a)
		}
	}
	if len(keep) == 0 {
		delete(c.NATPools, name)
	} else {
		pool.Addresses = keep
		c.NATPools[name] = pool
	}
	return nil
}

func (c Config) RenderNATPoolSet() string {
	if len(c.NATPools) == 0 {
		return ""
	}
	var b strings.Builder
	names := sortedKeys(c.NATPools)
	for _, name := range names {
		pool := c.NATPools[name]
		addrs := append([]string(nil), pool.Addresses...)
		sort.Strings(addrs)
		for _, addr := range addrs {
			fmt.Fprintf(&b, "set security nat pool %s address %s\n", name, addr)
		}
		if pool.PortRangeStart != 0 {
			fmt.Fprintf(&b, "set security nat pool %s port-range %d-%d\n", name, pool.PortRangeStart, pool.PortRangeEnd)
		}
	}
	return b.String()
}
