package config

import (
	"fmt"
	"sort"
	"strings"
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

// RenderSetSubtree renders set-format commands relative to ctx so that they can
// be reapplied at the same hierarchy level.
func (c Config) RenderSetSubtree(ctx []string) string {
	full := c.RenderSet()
	if len(ctx) == 0 {
		return full
	}
	var b strings.Builder
	for _, line := range strings.Split(full, "\n") {
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		verb := fields[0]
		switch verb {
		case "set", "delete", "activate", "deactivate", "insert", "rename":
		default:
			continue
		}
		if !tokensHavePrefix(fields[1:], ctx) {
			continue
		}
		rest := fields[1+len(ctx):]
		if len(rest) == 0 {
			b.WriteString(verb + "\n")
		} else {
			b.WriteString(verb + " " + strings.Join(rest, " ") + "\n")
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

// RenderSubtree renders the human-readable configuration limited to ctx.
func (c Config) RenderSubtree(ctx []string) string {
	if len(ctx) == 0 {
		return c.Render()
	}
	full := c.Render()
	if ctx[0] == "applications" {
		apps := extractBlock(full, "applications")
		sets := extractBlock(full, "application-sets")
		switch {
		case len(ctx) == 1:
			return apps + sets
		case len(ctx) >= 3 && ctx[1] == "application":
			block := extractBlock(apps, ctx[2])
			if len(ctx) >= 5 && ctx[3] == "protocol" {
				return block
			}
			return block
		case len(ctx) >= 3 && ctx[1] == "application-set":
			return extractBlock(sets, ctx[2])
		}
		return apps + sets
	}
	if ctx[0] != "security" {
		return full
	}
	if len(ctx) == 1 {
		return extractBlock(full, "security")
	}
	switch ctx[1] {
	case "zones":
		return c.renderZonesSubtree(ctx[2:])
	case "policies":
		policies := extractBlock(full, "policies")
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
					if ctx[8] == "match" {
						return extractBlock(policy, "match")
					}
					if ctx[8] == "then" {
						for _, line := range strings.Split(policy, "\n") {
							if strings.Contains(line, "then ") {
								return strings.TrimSpace(line) + "\n"
							}
						}
					}
				}
			}
		}
		return policies
	case "address-book":
		books := extractBlock(full, "address-book")
		if len(ctx) == 2 {
			return books
		}
		book := extractBlock(books, ctx[2])
		if len(ctx) >= 5 && ctx[3] == "address" {
			for _, line := range strings.Split(book, "\n") {
				if strings.TrimSpace(line) == "address "+ctx[4]+";" {
					return "address " + ctx[4] + ";\n"
				}
			}
		}
		return book
	case "schedules", "vrfs", "vlans", "bonds":
		return extractBlock(full, ctx[1])
	case "nat", "ipsec", "suricata", "threat-feeds", "routing", "flow":
		block := extractBlock(full, ctx[1])
		if block == "" {
			return full
		}
		return block
	}
	return full
}

func (c Config) renderZonesSubtree(ctx []string) string {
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
		if len(ctx) >= 4 && (ctx[2] == "interfaces" || ctx[2] == "interface") {
			iface := ctx[3]
			return fmt.Sprintf("interfaces %s {\n    zone %s;\n}\n", iface, zone)
		}
	}
	return ""
}
