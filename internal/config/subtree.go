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

// RenderSetMasked is RenderSetSubtree for display: secret values are masked,
// and a comment warns when loading the text would evaluate the NAT rules in
// another order.
func (c Config) RenderSetMasked(ctx []string) string {
	text := c.setSubtree(maskSetText(c.RenderSet()), ctx)
	return c.natSetWarning(text, ctx) + text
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

// RenderPath returns what the configuration holds at path for display, with
// secret values masked: hier in the hierarchical curly-brace format and set as
// set and deactivate lines. path is written below ctx, the level the command
// is given at, and is resolved as an edit path is. A path that names a level
// shows what is inside that level; a path that ends inside a level, at a
// statement or at the keyword of named instances, shows the statements that
// start with it. The set lines are relative to ctx, so they are complete
// commands when ctx is empty. A path that the schema does not know is an
// error; a path that holds nothing gives empty text.
func (c Config) RenderPath(ctx, path []string) (hier, set string, err error) {
	ctx = canonicalContext(ctx)
	full, err := schema.CanonicalPath(append(append([]string(nil), ctx...), path...))
	if err != nil {
		return "", "", fmt.Errorf("invalid configuration path %q: %v", strings.Join(path, " "), err)
	}
	if len(full) < len(ctx) || !tokensHavePrefix(full, ctx) {
		return "", "", fmt.Errorf("invalid configuration path %q", strings.Join(path, " "))
	}
	container, _, err := schema.Container(full)
	if err != nil {
		return "", "", fmt.Errorf("invalid configuration path %q: %v", strings.Join(path, " "), err)
	}
	if len(container) < len(ctx) {
		container = ctx
	}
	rel := full[len(ctx):]
	skip := len(container) - len(ctx)
	var setText, inner strings.Builder
	for _, line := range strings.Split(c.RenderSetMasked(ctx), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || (fields[0] != "set" && fields[0] != "deactivate") || !tokensHavePrefix(fields[1:], rel) {
			continue
		}
		setText.WriteString(line + "\n")
		inner.WriteString(strings.Join(append([]string{fields[0]}, fields[1+skip:]...), " ") + "\n")
	}
	return c.renderHierarchy(inner.String(), container), c.natSetWarning(setText.String(), ctx) + setText.String(), nil
}

// RenderSubtree returns the configuration below ctx in the hierarchical
// curly-brace format for display, with secret values masked. The enclosing
// levels are not repeated: the text is what a load at ctx reads back.
func (c Config) RenderSubtree(ctx []string) string {
	return c.renderHierarchy(c.RenderSetMasked(ctx), ctx)
}
