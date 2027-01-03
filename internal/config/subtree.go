package config

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/akam1o/arca-firewall/internal/schema"
)

func tokensHavePrefix(tokens, prefix []string) bool {
	if len(tokens) < len(prefix) {
		return false
	}
	for i := range prefix {
		if tokens[i] != prefix[i] {
			return false
		}
	}
	return true
}

func canonicalContext(ctx []string) []string {
	if len(ctx) == 0 {
		return nil
	}
	if c, err := schema.CanonicalPath(ctx); err == nil {
		return c
	}
	return ctx
}

// RenderSetSubtree renders set-format commands relative to ctx so that they can
// be reapplied at the same hierarchy level.
func (c Config) RenderSetSubtree(ctx []string) string {
	full := c.RenderSet()
	if len(ctx) == 0 {
		return full
	}
	ctx = canonicalContext(ctx)
	var b strings.Builder
	emit := func(line string) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			return
		}
		verb := fields[0]
		switch verb {
		case "set", "delete", "activate", "deactivate", "insert", "rename":
		default:
			return
		}
		if !tokensHavePrefix(fields[1:], ctx) {
			return
		}
		rest := fields[1+len(ctx):]
		if len(rest) == 0 {
			b.WriteString(verb + "\n")
		} else {
			b.WriteString(verb + " " + strings.Join(rest, " ") + "\n")
		}
	}
	for _, line := range strings.Split(full, "\n") {
		if line != "" {
			emit(line)
		}
	}
	// Zone assignments are rendered under security zones in display set but
	// are also editable from the canonical interfaces hierarchy.
	if len(ctx) >= 1 && ctx[0] == "interfaces" {
		if len(ctx) == 1 {
			for _, iface := range sortedKeys(c.Interfaces) {
				fmt.Fprintf(&b, "set %s zone %s\n", iface, c.Interfaces[iface])
			}
		} else {
			iface := ctx[1]
			if len(ctx) == 2 {
				if zone := c.Interfaces[iface]; zone != "" {
					fmt.Fprintf(&b, "set zone %s\n", zone)
				}
			} else if len(ctx) >= 4 && ctx[2] == "vlan" {
				id, err := strconv.Atoi(ctx[3])
				if err == nil {
					unit := ""
					for name, v := range c.VLANs {
						if v.Parent == iface && v.ID == id {
							unit = name
							break
						}
					}
					if unit != "" {
						if zone := c.Interfaces[unit]; zone != "" {
							if len(ctx) >= 6 && ctx[4] == "unit" && ctx[5] == unit {
								fmt.Fprintf(&b, "set zone %s\n", zone)
							} else {
								fmt.Fprintf(&b, "set unit %s zone %s\n", unit, zone)
							}
						}
					}
				}
			} else if len(ctx) == 4 && ctx[2] == "unit" {
				num, err := strconv.Atoi(ctx[3])
				if err == nil {
					logical := logicalUnitName(iface, num)
					if zone := c.Interfaces[logical]; zone != "" && !c.unitZoneRendered(iface, num) {
						fmt.Fprintf(&b, "set zone %s\n", zone)
					}
					if vrf := c.InterfaceVRFs[logical]; vrf != "" && !c.unitVRFRendered(iface, num) {
						fmt.Fprintf(&b, "set vrf %s\n", vrf)
					}
				}
			}
		}
	}
	return b.String()
}

// extractBlock returns the first block in text whose header is exactly
// "<header> {", including nested braces.
func extractBlock(text, header string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) != header+" {" {
			continue
		}
		depth := 0
		for j := i; j < len(lines); j++ {
			depth += strings.Count(lines[j], "{") - strings.Count(lines[j], "}")
			if depth == 0 {
				return strings.Join(lines[i:j+1], "\n") + "\n"
			}
		}
	}
	return ""
}

func filterBlockLine(block, prefix string) string {
	for _, line := range strings.Split(block, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, prefix) {
			return trimmed + "\n"
		}
	}
	return ""
}

func filterBlockLines(block, substr string) string {
	var out []string
	for _, line := range strings.Split(block, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.Contains(trimmed, substr) {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return ""
	}
	return strings.Join(out, "\n") + "\n"
}

// RenderSubtree renders the human-readable configuration limited to ctx.
func (c Config) RenderSubtree(ctx []string) string {
	if len(ctx) == 0 {
		return c.Render()
	}
	ctx = canonicalContext(ctx)
	full := c.Render()
	switch ctx[0] {
	case "system":
		block := extractBlock(full, "system")
		if len(ctx) == 1 {
			return block
		}
		switch ctx[1] {
		case "hostname":
			return filterBlockLine(block, "hostname ")
		case "rbac":
			rb := extractBlock(block, "rbac")
			if len(ctx) == 2 {
				return rb
			}
			if ctx[2] == "user" && len(ctx) >= 4 {
				return filterBlockLine(rb, "user "+ctx[3]+" ")
			}
			return filterBlockLine(rb, ctx[2]+" ")
		}
		return block
	case "management":
		block := extractBlock(full, "management")
		if len(ctx) >= 3 && ctx[1] == "allowed-source" {
			return filterBlockLine(block, "allowed-source "+ctx[2])
		}
		return block
	case "telemetry":
		block := extractBlock(full, "telemetry")
		if len(ctx) == 1 {
			return block
		}
		sub := extractBlock(block, ctx[1])
		if len(ctx) == 2 {
			return sub
		}
		return filterBlockLine(sub, ctx[2]+" ")
	case "routing":
		block := extractBlock(full, "routing")
		if len(ctx) == 1 {
			return block
		}
		sub := extractBlock(block, ctx[1])
		if len(ctx) == 2 {
			return sub
		}
		switch ctx[1] {
		case "bgp":
			switch ctx[2] {
			case "neighbor":
				if len(ctx) >= 4 {
					nb := extractBlock(sub, "neighbor "+ctx[3])
					if len(ctx) == 4 {
						return nb
					}
					return filterBlockLine(nb, ctx[4]+" ")
				}
			case "network":
				if len(ctx) >= 4 {
					return filterBlockLine(sub, "network "+ctx[3])
				}
			default:
				return filterBlockLine(sub, ctx[2]+" ")
			}
		case "ospf":
			if ctx[2] == "interface" && len(ctx) >= 4 {
				oi := extractBlock(sub, "interface "+ctx[3])
				if len(ctx) == 4 {
					return oi
				}
				return filterBlockLine(oi, ctx[4]+" ")
			}
			return filterBlockLine(sub, ctx[2]+" ")
		default:
			return filterBlockLine(sub, ctx[2]+" ")
		}
		return sub
	case "routing-options":
		block := extractBlock(full, "routing-options")
		if len(ctx) == 1 {
			return block
		}
		if ctx[1] == "static" && len(ctx) >= 3 && ctx[2] == "route" {
			if len(ctx) == 3 {
				return block
			}
			route := extractBlock(block, "route "+ctx[3])
			if len(ctx) == 4 {
				return route
			}
			return filterBlockLine(route, ctx[4]+" ")
		}
		return filterBlockLine(block, ctx[1]+" ")
	case "protocols":
		block := extractBlock(full, "protocols")
		if len(ctx) == 1 {
			return block
		}
		sub := extractBlock(block, ctx[1])
		if len(ctx) == 2 {
			return sub
		}
		if ctx[1] == "bgp" && ctx[2] == "group" && len(ctx) >= 4 {
			group := extractBlock(sub, "group "+ctx[3])
			if len(ctx) == 4 {
				return group
			}
			if ctx[4] == "neighbor" && len(ctx) >= 6 {
				nb := extractBlock(group, "neighbor "+ctx[5])
				if len(ctx) == 6 {
					return nb
				}
				return filterBlockLine(nb, ctx[6]+" ")
			}
			return filterBlockLine(group, ctx[4]+" ")
		}
		if ctx[1] == "ospf" && ctx[2] == "area" && len(ctx) >= 4 {
			area := extractBlock(sub, "area "+ctx[3])
			if len(ctx) == 4 {
				return area
			}
			if ctx[4] == "interface" && len(ctx) >= 6 {
				iface := extractBlock(area, "interface "+ctx[5])
				if len(ctx) == 6 {
					return iface
				}
				return filterBlockLine(iface, ctx[6]+" ")
			}
			return filterBlockLine(area, ctx[4]+" ")
		}
		if ctx[1] == "bfd" && ctx[2] == "profile" && len(ctx) >= 4 {
			return extractBlock(sub, "profile "+ctx[3])
		}
		return filterBlockLine(sub, ctx[2]+" ")
	case "policy-options":
		block := extractBlock(full, "policy-options")
		if len(ctx) == 1 {
			return block
		}
		if ctx[1] == "prefix-list" && len(ctx) >= 3 {
			pl := extractBlock(block, "prefix-list "+ctx[2])
			if len(ctx) == 3 {
				return pl
			}
			return filterBlockLine(pl, ctx[3]+" ")
		}
		if ctx[1] == "policy-statement" && len(ctx) >= 3 {
			ps := extractBlock(block, "policy-statement "+ctx[2])
			if len(ctx) == 3 {
				return ps
			}
			if ctx[3] == "term" && len(ctx) >= 5 {
				term := extractBlock(ps, "term "+ctx[4])
				if len(ctx) == 5 {
					return term
				}
				if ctx[5] == "from" || ctx[5] == "then" {
					sub := extractBlock(term, ctx[5])
					if len(ctx) == 6 {
						return sub
					}
					return filterBlockLine(sub, ctx[6]+" ")
				}
				return term
			}
			return ps
		}
		return block
	case "routing-instances":
		block := extractBlock(full, "routing-instances")
		if len(ctx) == 1 {
			return block
		}
		inst := extractBlock(block, ctx[1])
		if len(ctx) == 2 {
			return inst
		}
		if ctx[2] == "routing-options" {
			options := extractBlock(inst, "routing-options")
			if len(ctx) < 6 || ctx[3] != "static" || ctx[4] != "route" {
				return options
			}
			route := extractBlock(options, "route "+ctx[5])
			if len(ctx) == 6 {
				return route
			}
			return filterBlockLine(route, ctx[6]+" ")
		}
		return filterBlockLine(inst, ctx[2]+" ")
	case "applications":
		apps := extractBlock(full, "applications")
		sets := extractBlock(full, "application-sets")
		if len(ctx) == 1 {
			return apps + sets
		}
		if ctx[1] == "application" && len(ctx) >= 3 {
			block := extractBlock(apps, ctx[2])
			if len(ctx) >= 4 {
				return filterBlockLine(block, ctx[3]+" ")
			}
			return block
		}
		if ctx[1] == "application-set" && len(ctx) >= 3 {
			block := extractBlock(sets, ctx[2])
			if len(ctx) >= 4 {
				return filterBlockLine(block, ctx[3]+" ")
			}
			return block
		}
		return apps + sets
	case "interfaces":
		ifaces := extractBlock(full, "interfaces")
		vlans := extractBlock(full, "vlans")
		bonds := extractBlock(full, "bonds")
		if len(ctx) == 1 {
			return ifaces + vlans + bonds
		}
		iface := ctx[1]
		if len(ctx) == 2 {
			out := extractBlock(ifaces, iface)
			if b := extractBlock(bonds, iface); b != "" {
				out += b
			}
			if v := extractBlock(vlans, iface); v != "" {
				out += v
			}
			for _, name := range sortedKeys(c.VLANs) {
				if c.VLANs[name].Parent == iface {
					out += extractBlock(vlans, name)
				}
			}
			return out
		}
		switch ctx[2] {
		case "unit":
			if len(ctx) >= 4 {
				unit := extractBlock(extractBlock(ifaces, iface), "unit "+ctx[3])
				if len(ctx) == 4 {
					return unit
				}
				if ctx[4] == "family" {
					if len(ctx) == 5 {
						return unit
					}
					fam := extractBlock(unit, "family "+ctx[5])
					if len(ctx) >= 8 && ctx[6] == "address" {
						return filterBlockLine(fam, "address "+ctx[7]+";")
					}
					return fam
				}
				return filterBlockLine(unit, ctx[4]+" ")
			}
			return extractBlock(ifaces, iface)
		case "mtu", "description", "host-interface", "ether-options", "aggregated-ether-options":
			return filterBlockLine(extractBlock(ifaces, iface), ctx[2]+" ")
		case "tunnel":
			block := extractBlock(extractBlock(ifaces, iface), "tunnel")
			if len(ctx) == 3 {
				return block
			}
			return filterBlockLine(block, ctx[3]+" ")
		case "vlan":
			if len(ctx) >= 4 {
				id, err := strconv.Atoi(ctx[3])
				if err == nil {
					for _, name := range sortedKeys(c.VLANs) {
						v := c.VLANs[name]
						if v.Parent == iface && v.ID == id {
							if len(ctx) >= 6 && ctx[4] == "zone" {
								if zone := c.Interfaces[name]; zone != "" {
									return fmt.Sprintf("interfaces %s {\n    zone %s;\n}\n", name, zone)
								}
							}
							return extractBlock(vlans, name)
						}
					}
				}
			}
			return vlans
		case "lacp", "mode", "members":
			return extractBlock(bonds, iface)
		case "zone", "vrf":
			block := extractBlock(ifaces, iface)
			if len(ctx) >= 4 {
				return filterBlockLine(block, ctx[2]+" "+ctx[3]+";")
			}
			return filterBlockLine(block, ctx[2]+" ")
		}
		return extractBlock(ifaces, iface)
	case "vrf":
		vrfs := extractBlock(full, "vrfs")
		if len(ctx) == 1 {
			return vrfs
		}
		block := extractBlock(vrfs, ctx[1])
		if len(ctx) >= 3 {
			return filterBlockLine(block, ctx[2]+" ")
		}
		return block
	case "suricata":
		block := extractBlock(extractBlock(full, "security"), "suricata")
		if len(ctx) >= 2 {
			return filterBlockLine(block, ctx[1]+" ")
		}
		return block
	case "threat-feed":
		feeds := extractBlock(extractBlock(full, "security"), "threat-feeds")
		if len(ctx) == 1 {
			return feeds
		}
		block := extractBlock(feeds, "feed "+ctx[1])
		if len(ctx) >= 3 {
			return filterBlockLine(block, ctx[2]+" ")
		}
		return block
	case "security":
		return c.renderSecuritySubtree(full, ctx)
	}
	return full
}

func (c Config) renderSecuritySubtree(full string, ctx []string) string {
	security := extractBlock(full, "security")
	if len(ctx) == 1 {
		return security
	}
	switch ctx[1] {
	case "screen":
		block := extractBlock(security, "screen")
		if len(ctx) == 2 {
			return block
		}
		if len(ctx) >= 4 && ctx[2] == "ids-option" {
			profile := extractBlock(block, "ids-option "+ctx[3])
			if len(ctx) >= 5 {
				return filterBlockLine(profile, ctx[4]+" ")
			}
			return profile
		}
		return block
	case "zones":
		return c.renderZonesSubtree(full, ctx[2:])
	case "policies":
		policies := extractBlock(security, "policies")
		if len(ctx) == 2 {
			return policies
		}
		if len(ctx) >= 6 && ctx[2] == "from-zone" && ctx[4] == "to-zone" {
			pair := extractBlock(policies, "from-zone "+ctx[3]+" to-zone "+ctx[5])
			if len(ctx) == 6 {
				return pair
			}
			if len(ctx) >= 8 && ctx[6] == "policy" {
				policy := extractBlock(pair, "policy "+ctx[7])
				if len(ctx) == 8 {
					return policy
				}
				if len(ctx) > 8 {
					switch ctx[8] {
					case "match":
						return extractBlock(policy, "match")
					case "then":
						return filterBlockLines(policy, "then ")
					case "description":
						return filterBlockLine(policy, "description ")
					case "scheduler-name":
						return filterBlockLine(policy, "scheduler-name ")
					}
				}
			}
		}
		return policies
	case "address-book":
		books := extractBlock(security, "address-book")
		if len(ctx) == 2 {
			return books
		}
		if ctx[2] == "global" {
			global := extractBlock(books, "global")
			if len(ctx) == 3 {
				return global
			}
			if len(ctx) >= 4 && (ctx[3] == "address" || ctx[3] == "address-set") {
				if len(ctx) == 4 {
					return global
				}
				block := extractBlock(global, ctx[3]+" "+ctx[4])
				if len(ctx) >= 6 {
					if ctx[3] == "address" {
						if len(ctx) >= 7 {
							switch ctx[5] {
							case "address":
								return filterBlockLine(block, "address "+ctx[6]+";")
							case "dns-name":
								return filterBlockLine(block, "dns-name "+ctx[6]+";")
							}
						}
						return filterBlockLine(block, "address "+ctx[5]+";")
					}
					if len(ctx) >= 7 {
						return filterBlockLine(block, "address "+ctx[6]+";")
					}
					return filterBlockLine(block, "address "+ctx[5]+";")
				}
				return block
			}
		}
		book := extractBlock(books, ctx[2])
		if len(ctx) >= 5 && ctx[3] == "address" {
			return filterBlockLine(book, "address "+ctx[4]+";")
		}
		return book
	case "nat":
		block := extractBlock(security, "nat")
		if len(ctx) == 2 {
			return block
		}
		if ctx[2] == "pool" && len(ctx) >= 4 {
			pool := extractBlock(block, "pool "+ctx[3])
			if len(ctx) == 4 {
				return pool
			}
			return filterBlockLine(pool, ctx[4]+" ")
		}
		if (ctx[2] == "source" || ctx[2] == "destination" || ctx[2] == "static") && len(ctx) >= 3 {
			kindBlock := extractBlock(block, ctx[2])
			if len(ctx) == 3 || len(ctx) < 4 || ctx[3] != "rule-set" {
				if len(ctx) == 3 {
					return kindBlock
				}
			} else {
				rs := extractBlock(kindBlock, "rule-set "+ctx[4])
				if len(ctx) == 5 {
					return rs
				}
				if len(ctx) >= 7 && ctx[5] == "rule" {
					rule := extractBlock(rs, "rule "+ctx[6])
					if len(ctx) == 7 {
						return rule
					}
					if ctx[7] == "match" {
						return extractBlock(rule, "match")
					}
					if ctx[7] == "then" {
						return filterBlockLines(rule, "then ")
					}
					return filterBlockLine(rule, ctx[7]+" ")
				}
				return filterBlockLine(rs, ctx[5]+" ")
			}
		}
		if len(ctx) >= 4 {
			switch ctx[2] {
			case "snat", "dnat", "static", "twice", "hairpin":
				rule := extractBlock(block, "rule "+ctx[3])
				if len(ctx) == 4 {
					return rule
				}
				switch ctx[4] {
				case "match":
					return extractBlock(rule, "match")
				case "translate":
					return filterBlockLines(rule, "translate ")
				default:
					return filterBlockLine(rule, ctx[4]+" ")
				}
			}
		}
		return block
	case "ike":
		block := extractBlock(security, "ike")
		if len(ctx) == 2 {
			return block
		}
		wrapper := map[string]string{"proposal": "proposals", "policy": "policies", "gateway": "gateways"}[ctx[2]]
		if wrapper != "" {
			group := extractBlock(block, wrapper)
			if len(ctx) == 3 {
				return group
			}
			if len(ctx) >= 4 {
				item := extractBlock(group, ctx[3])
				if len(ctx) == 4 {
					return item
				}
				return filterBlockLine(item, ctx[4]+" ")
			}
		}
		return block
	case "ipsec":
		block := extractBlock(security, "ipsec")
		if len(ctx) == 2 {
			return block
		}
		if ctx[2] == "local-key" {
			return filterBlockLine(block, "local-key ")
		}
		if ctx[2] == "profile" && len(ctx) >= 4 {
			profile := extractBlock(block, "profile "+ctx[3])
			if len(ctx) == 4 {
				return profile
			}
			return filterBlockLine(profile, ctx[4]+" ")
		}
		wrapper := map[string]string{"proposal": "proposals", "policy": "policies", "vpn": "vpns"}[ctx[2]]
		if wrapper != "" {
			group := extractBlock(block, wrapper)
			if len(ctx) == 3 {
				return group
			}
			if len(ctx) >= 4 {
				item := extractBlock(group, ctx[3])
				if len(ctx) == 4 {
					return item
				}
				return filterBlockLine(item, ctx[4]+" ")
			}
		}
		return block
	case "suricata":
		block := extractBlock(security, "suricata")
		if len(ctx) >= 3 {
			return filterBlockLine(block, ctx[2]+" ")
		}
		return block
	case "threat-feed", "threat-feeds":
		block := extractBlock(security, "threat-feeds")
		if len(ctx) == 2 {
			return block
		}
		feed := extractBlock(block, "feed "+ctx[2])
		if len(ctx) >= 4 {
			return filterBlockLine(feed, ctx[3]+" ")
		}
		return feed
	case "schedules":
		block := extractBlock(security, "schedules")
		if len(ctx) == 2 {
			return block
		}
		sched := extractBlock(block, ctx[2])
		if len(ctx) >= 4 {
			return filterBlockLine(sched, ctx[3]+" ")
		}
		return sched
	case "flow":
		block := extractBlock(security, "flow")
		if len(ctx) == 2 {
			return block
		}
		if ctx[2] == "timeout" {
			timeout := extractBlock(block, "timeout")
			if len(ctx) == 3 {
				return timeout
			}
			return filterBlockLine(timeout, ctx[3]+" ")
		}
		return filterBlockLine(block, ctx[2]+" ")
	}
	return security
}

func (c Config) renderZonesSubtree(full string, ctx []string) string {
	if len(ctx) == 0 {
		var b strings.Builder
		b.WriteString("zones {\n")
		zones := append([]string(nil), c.Zones...)
		sort.Strings(zones)
		for _, z := range zones {
			fmt.Fprintf(&b, "    %s;\n", z)
		}
		b.WriteString("}\ninterfaces {\n")
		ifaces := make([]string, 0, len(c.Interfaces))
		for iface := range c.Interfaces {
			ifaces = append(ifaces, iface)
		}
		sort.Strings(ifaces)
		for _, iface := range ifaces {
			fmt.Fprintf(&b, "    %s {\n        zone %s;\n    }\n", iface, c.Interfaces[iface])
		}
		b.WriteString("}\n")
		return b.String()
	}
	if len(ctx) >= 2 && ctx[0] == "security-zone" {
		zone := ctx[1]
		if len(ctx) == 2 {
			var ifaces []string
			for iface, z := range c.Interfaces {
				if z == zone {
					ifaces = append(ifaces, iface)
				}
			}
			sort.Strings(ifaces)
			var b strings.Builder
			fmt.Fprintf(&b, "security-zone %s {\n", zone)
			for _, iface := range ifaces {
				fmt.Fprintf(&b, "    interfaces %s;\n", iface)
			}
			b.WriteString("}\n")
			return b.String()
		}
		if ctx[2] == "protection" {
			security := extractBlock(full, "security")
			zp := extractBlock(security, "zone-protection")
			return extractBlock(zp, zone)
		}
		if ctx[2] == "screen" || ctx[2] == "host-inbound-traffic" {
			security := extractBlock(full, "security")
			zs := extractBlock(security, "zone-screens")
			zoneBlock := extractBlock(zs, zone)
			if ctx[2] == "screen" {
				return filterBlockLine(zoneBlock, "screen ")
			}
			hit := extractBlock(zoneBlock, "host-inbound-traffic")
			if len(ctx) <= 3 {
				return hit
			}
			return filterBlockLine(hit, ctx[3]+" ")
		}
		if len(ctx) >= 4 && (ctx[2] == "interfaces" || ctx[2] == "interface") {
			iface := ctx[3]
			return fmt.Sprintf("interfaces %s {\n    zone %s;\n}\n", iface, zone)
		}
	}
	return ""
}
