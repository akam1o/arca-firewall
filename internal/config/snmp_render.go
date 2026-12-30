package config

import (
	"fmt"
	"sort"
	"strings"
)

// RenderSNMPSet renders SNMP configuration as set commands.
func (c Config) RenderSNMPSet() string {
	if c.SNMP == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "set system snmp enabled %v\n", c.SNMP.Enabled)
	if c.SNMP.Listen != "" {
		fmt.Fprintf(&b, "set system snmp listen %s\n", c.SNMP.Listen)
	}
	if c.SNMP.EngineID != "" {
		fmt.Fprintf(&b, "set system snmp engine-id %s\n", c.SNMP.EngineID)
	}
	names := make([]string, 0, len(c.SNMP.Users))
	for name := range c.SNMP.Users {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		u := c.SNMP.Users[name]
		if u == nil {
			continue
		}
		fmt.Fprintf(&b, "set system snmp v3 user %s auth-protocol %s", name, u.AuthProtocol)
		if u.AuthPassword != "" {
			fmt.Fprintf(&b, " auth-password %s", u.AuthPassword)
		}
		fmt.Fprintf(&b, " priv-protocol %s", u.PrivProtocol)
		if u.PrivPassword != "" {
			fmt.Fprintf(&b, " priv-password %s", u.PrivPassword)
		}
		if u.SecurityLevel != "" {
			fmt.Fprintf(&b, " security-level %s", u.SecurityLevel)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func (c Config) renderSNMPHuman(b *strings.Builder) {
	if c.SNMP == nil {
		return
	}
	fmt.Fprintf(b, "    snmp {\n        enabled %v;\n", c.SNMP.Enabled)
	if c.SNMP.Listen != "" {
		fmt.Fprintf(b, "        listen %s;\n", c.SNMP.Listen)
	}
	if c.SNMP.EngineID != "" {
		fmt.Fprintf(b, "        engine-id %s;\n", c.SNMP.EngineID)
	}
	names := make([]string, 0, len(c.SNMP.Users))
	for name := range c.SNMP.Users {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		u := c.SNMP.Users[name]
		if u == nil {
			continue
		}
		fmt.Fprintf(b, "        v3 user %s {\n            auth-protocol %s;\n", name, u.AuthProtocol)
		if u.AuthPassword != "" {
			b.WriteString("            auth-password ********;\n")
		}
		fmt.Fprintf(b, "            priv-protocol %s;\n", u.PrivProtocol)
		if u.PrivPassword != "" {
			b.WriteString("            priv-password ********;\n")
		}
		if u.SecurityLevel != "" {
			fmt.Fprintf(b, "            security-level %s;\n", u.SecurityLevel)
		}
		b.WriteString("        }\n")
	}
	b.WriteString("    }\n")
}

func (c Config) cloneSNMP() *SNMPConfig {
	if c.SNMP == nil {
		return nil
	}
	out := *c.SNMP
	out.Users = map[string]*SNMPUser{}
	for name, u := range c.SNMP.Users {
		if u != nil {
			cp := *u
			out.Users[name] = &cp
		}
	}
	return &out
}
