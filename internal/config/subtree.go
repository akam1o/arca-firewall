package config

import (
	"fmt"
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
	return c.setSubtree(c.RenderSet(), ctx)
}

// RenderSetMasked is RenderSetSubtree for display: secret values are masked.
func (c Config) RenderSetMasked(ctx []string) string {
	return c.setSubtree(maskSetText(c.RenderSet()), ctx)
}

// setSubtree rewrites the set-format text of the whole configuration relative
// to ctx.
func (c Config) setSubtree(full string, ctx []string) string {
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

// RenderSubtree returns the configuration below ctx in the hierarchical
// curly-brace format for display, with secret values masked. The enclosing
// levels are not repeated: the text is what a load at ctx reads back.
func (c Config) RenderSubtree(ctx []string) string {
	return RenderHierarchy(c.RenderSetMasked(ctx), ctx)
}
