package config

import (
	"fmt"
	"sort"
	"strings"
)

// BridgeDomain describes a transparent L2 bridge domain whose member
// interfaces can be assigned to different zones for stateful filtering.
type BridgeDomain struct {
	Name     string   `json:"name"`
	DomainID int      `json:"domain_id"`
	Members  []string `json:"members,omitempty"`
}

func (c *Config) ensureBridgeDomains() {
	if c.BridgeDomains == nil {
		c.BridgeDomains = map[string]*BridgeDomain{}
	}
}

func (c *Config) setBridgeDomain(args []string) error {
	if len(args) < 3 {
		return fmt.Errorf("usage: set bridge-domain <name> domain-id <id> | interface <iface>...")
	}
	name := args[0]
	if !identRe.MatchString(name) {
		return fmt.Errorf("invalid bridge-domain name %q", name)
	}
	c.ensureBridgeDomains()
	bd := c.BridgeDomains[name]
	if bd == nil {
		bd = &BridgeDomain{Name: name}
		c.BridgeDomains[name] = bd
	}
	rest := args[1:]
	for i := 0; i < len(rest); {
		kw, err := resolveKeyword(rest[i], "domain-id", "id", "interface", "interfaces")
		if err != nil {
			return err
		}
		i++
		if kw == "domain-id" || kw == "id" {
			if i >= len(rest) {
				return fmt.Errorf("missing bridge-domain id")
			}
			id, err := parseIntRange(rest[i], 1, 16777215, "domain-id")
			if err != nil {
				return err
			}
			bd.DomainID = id
			i++
			continue
		}
		if i >= len(rest) {
			return fmt.Errorf("missing bridge-domain interface")
		}
		for i < len(rest) {
			// Interface names are positional until the next keyword.
			if _, err := resolveKeyword(rest[i], "domain-id", "id", "interface", "interfaces"); err == nil {
				break
			}
			if !ifaceRe.MatchString(rest[i]) {
				return fmt.Errorf("invalid bridge-domain interface %q", rest[i])
			}
			bd.Members = appendUniqueStrings(bd.Members, rest[i])
			i++
		}
	}
	return nil
}

func (c *Config) deleteBridgeDomain(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: delete bridge-domain <name> [interface <iface>]")
	}
	name := args[0]
	if c.BridgeDomains == nil {
		return nil
	}
	bd := c.BridgeDomains[name]
	if bd == nil {
		return nil
	}
	if len(args) == 1 {
		delete(c.BridgeDomains, name)
		if len(c.BridgeDomains) == 0 {
			c.BridgeDomains = nil
		}
		return nil
	}
	kw, err := resolveKeyword(args[1], "interface", "interfaces")
	if err != nil || len(args) != 3 {
		return fmt.Errorf("usage: delete bridge-domain <name> [interface <iface>]")
	}
	_ = kw
	var keep []string
	for _, m := range bd.Members {
		if m != args[2] {
			keep = append(keep, m)
		}
	}
	bd.Members = keep
	if bd.DomainID == 0 && len(bd.Members) == 0 {
		delete(c.BridgeDomains, name)
	}
	return nil
}

func (c Config) validateBridgeDomains() error {
	if len(c.BridgeDomains) == 0 {
		return nil
	}
	ids := map[int]string{}
	usedBy := map[string]string{}
	for name, bd := range c.BridgeDomains {
		if !identRe.MatchString(name) || bd == nil {
			return fmt.Errorf("bridge-domain %q: invalid definition", name)
		}
		if bd.DomainID < 1 || bd.DomainID > 16777215 {
			return fmt.Errorf("bridge-domain %q: domain-id must be 1..16777215", name)
		}
		if other, ok := ids[bd.DomainID]; ok {
			return fmt.Errorf("bridge-domain %q: domain-id %d already used by %q", name, bd.DomainID, other)
		}
		ids[bd.DomainID] = name
		for _, member := range bd.Members {
			if !ifaceRe.MatchString(member) {
				return fmt.Errorf("bridge-domain %q: invalid member interface %q", name, member)
			}
			if _, ok := c.Interfaces[member]; !ok {
				return fmt.Errorf("bridge-domain %q: interface %q is not assigned to a zone", name, member)
			}
			if other, ok := usedBy[member]; ok && other != name {
				return fmt.Errorf("bridge-domain %q: interface %q already belongs to bridge-domain %q", name, member, other)
			}
			usedBy[member] = name
		}
	}
	return nil
}

func (c *Config) normalizeBridgeDomains() {
	for _, bd := range c.BridgeDomains {
		if bd == nil {
			continue
		}
		sort.Strings(bd.Members)
	}
}

func (c Config) RenderBridgeDomainSet() string {
	if len(c.BridgeDomains) == 0 {
		return ""
	}
	var b strings.Builder
	names := make([]string, 0, len(c.BridgeDomains))
	for name := range c.BridgeDomains {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		bd := c.BridgeDomains[name]
		if bd == nil {
			continue
		}
		if bd.DomainID != 0 {
			fmt.Fprintf(&b, "set bridge-domain %s domain-id %d\n", name, bd.DomainID)
		}
		members := append([]string(nil), bd.Members...)
		sort.Strings(members)
		for _, m := range members {
			fmt.Fprintf(&b, "set bridge-domain %s interface %s\n", name, m)
		}
	}
	return b.String()
}

func (c Config) renderBridgeDomainsHuman(b *strings.Builder) {
	if len(c.BridgeDomains) == 0 {
		return
	}
	names := make([]string, 0, len(c.BridgeDomains))
	for name := range c.BridgeDomains {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		bd := c.BridgeDomains[name]
		if bd == nil {
			continue
		}
		fmt.Fprintf(b, "bridge-domain %s {\n", name)
		if bd.DomainID != 0 {
			fmt.Fprintf(b, "    domain-id %d;\n", bd.DomainID)
		}
		members := append([]string(nil), bd.Members...)
		sort.Strings(members)
		for _, m := range members {
			fmt.Fprintf(b, "    interface %s;\n", m)
		}
		b.WriteString("}\n")
	}
}

func (c Config) cloneBridgeDomains() map[string]*BridgeDomain {
	if len(c.BridgeDomains) == 0 {
		return nil
	}
	out := make(map[string]*BridgeDomain, len(c.BridgeDomains))
	for name, bd := range c.BridgeDomains {
		if bd == nil {
			continue
		}
		cp := *bd
		cp.Members = append([]string(nil), bd.Members...)
		out[name] = &cp
	}
	return out
}
