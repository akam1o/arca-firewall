package config

import (
	"fmt"
	"sort"
	"strings"
)

// VLANSpec describes a VLAN subinterface.
type VLANSpec struct {
	Parent string `json:"parent"`
	ID     int    `json:"vlan_id"`
	Unit   int    `json:"unit,omitempty"`
	Junos  bool   `json:"junos,omitempty"`
}

// BondSpec describes a LACP/aggregate interface.
type BondSpec struct {
	Mode    string   `json:"mode,omitempty"`
	Members []string `json:"members,omitempty"`
	Junos   bool     `json:"junos,omitempty"`
}

// VRFSpec describes a routing VRF and its VPP table ID.
type VRFSpec struct {
	Table int `json:"table"`
}

var bondModes = []string{"active", "passive", "on"}

// InterfaceVRFTable returns the VPP table ID for iface, or 0 when not in a VRF.
func (c Config) InterfaceVRFTable(iface string) int {
	name := c.InterfaceVRFs[iface]
	if name == "" {
		return 0
	}
	return c.VRFs[name].Table
}

// ValidateNetwork validates VLAN, LACP bond and VRF configuration.
func (c Config) validateNetwork() error {
	tables := map[int]string{}
	for name, vrf := range c.VRFs {
		if !identRe.MatchString(name) {
			return fmt.Errorf("invalid vrf name %q", name)
		}
		if vrf.Table < 1 || vrf.Table > 65535 {
			return fmt.Errorf("vrf %q: table must be 1..65535", name)
		}
		if other, ok := tables[vrf.Table]; ok {
			return fmt.Errorf("vrf %q: table %d already used by vrf %q", name, vrf.Table, other)
		}
		tables[vrf.Table] = name
	}
	for iface, vrfName := range c.InterfaceVRFs {
		if !ifaceRe.MatchString(iface) {
			return fmt.Errorf("invalid interface name %q in vrf assignment", iface)
		}
		if _, ok := c.Interfaces[iface]; !ok && !c.isLsysInstance(vrfName) {
			return fmt.Errorf("interface %q assigned to vrf %q is not assigned to a zone", iface, vrfName)
		}
		if _, ok := c.VRFs[vrfName]; !ok {
			return fmt.Errorf("interface %q references undefined vrf %q", iface, vrfName)
		}
	}
	type vlanKey struct {
		parent string
		id     int
	}
	seenVLAN := map[vlanKey]string{}
	for name, v := range c.VLANs {
		if !ifaceRe.MatchString(name) {
			return fmt.Errorf("invalid vlan interface name %q", name)
		}
		if !ifaceRe.MatchString(v.Parent) {
			return fmt.Errorf("vlan interface %q: invalid parent interface %q", name, v.Parent)
		}
		if v.ID < 1 || v.ID > 4094 {
			return fmt.Errorf("vlan interface %q: vlan id must be 1..4094", name)
		}
		if _, ok := c.Interfaces[name]; !ok && !v.Junos {
			return fmt.Errorf("vlan interface %q is not assigned to a zone", name)
		}
		k := vlanKey{parent: v.Parent, id: v.ID}
		if other, ok := seenVLAN[k]; ok {
			return fmt.Errorf("vlan interface %q duplicates %s.%d already used by %q", name, v.Parent, v.ID, other)
		}
		seenVLAN[k] = name
	}
	memberBond := map[string]string{}
	for name, b := range c.Bonds {
		if !ifaceRe.MatchString(name) {
			return fmt.Errorf("invalid bond interface name %q", name)
		}
		if _, ok := c.Interfaces[name]; !ok && !b.Junos {
			return fmt.Errorf("bond interface %q is not assigned to a zone", name)
		}
		mode := b.Mode
		if mode == "" {
			mode = "active"
		}
		validMode := false
		for _, m := range bondModes {
			if mode == m {
				validMode = true
			}
		}
		if !validMode {
			return fmt.Errorf("bond %q: invalid lacp mode %q (want active, passive or on)", name, b.Mode)
		}
		if len(b.Members) == 0 && !b.Junos {
			return fmt.Errorf("bond %q: at least one member interface is required", name)
		}
		seen := map[string]bool{}
		for _, member := range b.Members {
			if !ifaceRe.MatchString(member) {
				return fmt.Errorf("bond %q: invalid member interface %q", name, member)
			}
			if member == name {
				return fmt.Errorf("bond %q cannot include itself as a member", name)
			}
			if seen[member] {
				return fmt.Errorf("bond %q: duplicate member %q", name, member)
			}
			seen[member] = true
			if other, ok := memberBond[member]; ok {
				return fmt.Errorf("interface %q is a member of both bond %q and %q", member, other, name)
			}
			memberBond[member] = name
		}
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// RenderNetworkSet renders VLAN, bond, VRF and VRF-assignment set commands.
func (c Config) RenderNetworkSet() string {
	var b strings.Builder
	for _, name := range sortedKeys(c.VRFs) {
		fmt.Fprintf(&b, "set vrf %s table %d\n", name, c.VRFs[name].Table)
	}
	for _, name := range sortedKeys(c.VLANs) {
		v := c.VLANs[name]
		if v.Junos {
			continue
		}
		fmt.Fprintf(&b, "set interfaces %s vlan %d unit %s\n", v.Parent, v.ID, name)
	}
	for _, name := range sortedKeys(c.Bonds) {
		bond := c.Bonds[name]
		if bond.Junos {
			continue
		}
		mode := bond.Mode
		if mode == "" {
			mode = "active"
		}
		members := append([]string(nil), bond.Members...)
		sort.Strings(members)
		fmt.Fprintf(&b, "set interfaces %s lacp mode %s members %s\n", name, mode, strings.Join(members, " "))
	}
	for _, iface := range sortedKeys(c.InterfaceVRFs) {
		if c.unitHasRenderedVRF(iface) {
			continue
		}
		fmt.Fprintf(&b, "set interfaces %s vrf %s\n", iface, c.InterfaceVRFs[iface])
	}
	b.WriteString(c.RenderInterfaceConfigSet())
	return b.String()
}

// setInterfaces implements the canonical "set interfaces" hierarchy for
// VLANs, LACP bonds, VRF assignments and zone assignment.
func (c *Config) setInterfaces(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: set interfaces <iface> zone <zone> | vrf <name> | vlan <id> [unit <name>] [zone <zone>] | lacp mode <active|passive|on> members <iface>...")
	}
	name := args[0]
	rest := args[1:]
	first, err := resolveKeyword(rest[0], "zone", "vrf", "vlan", "lacp", "mode", "members",
		"mtu", "description", "host-interface", "unit", "ether-options", "aggregated-ether-options", "tunnel")
	if err != nil {
		return err
	}
	if handled, err := c.setInterfaceFeature(name, rest); handled {
		return err
	}
	switch first {
	case "zone":
		if len(rest) != 2 {
			return fmt.Errorf("usage: set interfaces <iface> zone <zone>")
		}
		return c.Set([]string{"interface", name, "zone", rest[1]})
	case "vrf":
		if len(rest) != 2 {
			return fmt.Errorf("usage: set interfaces <iface> vrf <name>")
		}
		if c.InterfaceVRFs == nil {
			c.InterfaceVRFs = map[string]string{}
		}
		c.InterfaceVRFs[name] = rest[1]
		return nil
	case "vlan":
		if len(rest) < 2 {
			return fmt.Errorf("usage: set interfaces <parent> vlan <id> [unit <name>] [zone <zone>]")
		}
		id, err := parseIntRange(rest[1], 1, 4094, "vlan id")
		if err != nil {
			return err
		}
		unit := fmt.Sprintf("%s.%d", name, id)
		zone := ""
		i := 2
		for i < len(rest) {
			kw, err := resolveKeyword(rest[i], "unit", "zone")
			if err != nil {
				return err
			}
			if i+1 >= len(rest) {
				return fmt.Errorf("missing value for %s", kw)
			}
			switch kw {
			case "unit":
				unit = rest[i+1]
			case "zone":
				zone = rest[i+1]
			}
			i += 2
		}
		if c.VLANs == nil {
			c.VLANs = map[string]VLANSpec{}
		}
		c.VLANs[unit] = VLANSpec{Parent: name, ID: id}
		if zone != "" {
			if c.Interfaces == nil {
				c.Interfaces = map[string]string{}
			}
			c.Interfaces[unit] = zone
		}
		return nil
	case "lacp", "mode", "members":
		// Bond configuration: lacp mode <mode> members <iface>... [zone <zone>] [vrf <name>]
		mode := ""
		var members []string
		zone := ""
		vrfName := ""
		i := 0
		for i < len(rest) {
			kw, err := resolveKeyword(rest[i], "lacp", "mode", "members", "zone", "vrf")
			if err != nil {
				return err
			}
			i++
			switch kw {
			case "lacp":
				if i >= len(rest) {
					return fmt.Errorf("lacp requires mode active|passive|on")
				}
				if mk, err := resolveKeyword(rest[i], "mode", "members", "zone", "vrf"); err == nil {
					if mk == "mode" {
						i++
						if i >= len(rest) {
							return fmt.Errorf("mode requires active|passive|on")
						}
						m, err := resolveKeyword(rest[i], bondModes...)
						if err != nil {
							return err
						}
						mode = m
						i++
					}
					// For members/zone/vrf leave the token for the main loop.
					break
				}
				m, err := resolveKeyword(rest[i], bondModes...)
				if err != nil {
					return err
				}
				mode = m
				i++
			case "mode":
				if i >= len(rest) {
					return fmt.Errorf("mode requires active|passive|on")
				}
				m, err := resolveKeyword(rest[i], bondModes...)
				if err != nil {
					return err
				}
				mode = m
				i++
			case "members":
				start := i
				for i < len(rest) {
					if _, err := resolveKeyword(rest[i], "lacp", "mode", "members", "zone", "vrf"); err == nil {
						break
					}
					members = append(members, rest[i])
					i++
				}
				if i == start {
					return fmt.Errorf("members requires at least one interface")
				}
			case "zone":
				if i >= len(rest) {
					return fmt.Errorf("missing zone")
				}
				zone = rest[i]
				i++
			case "vrf":
				if i >= len(rest) {
					return fmt.Errorf("missing vrf")
				}
				vrfName = rest[i]
				i++
			}
		}
		if c.Bonds == nil {
			c.Bonds = map[string]BondSpec{}
		}
		bond, existed := c.Bonds[name]
		if len(members) > 0 {
			bond.Members = normalizeUniqueStrings(members)
		}
		if mode != "" {
			bond.Mode = mode
		} else if !existed && bond.Mode == "" {
			bond.Mode = "active"
		}
		c.Bonds[name] = bond
		if zone != "" {
			if c.Interfaces == nil {
				c.Interfaces = map[string]string{}
			}
			c.Interfaces[name] = zone
		}
		if vrfName != "" {
			if c.InterfaceVRFs == nil {
				c.InterfaceVRFs = map[string]string{}
			}
			c.InterfaceVRFs[name] = vrfName
		}
		return nil
	}
	return fmt.Errorf("unsupported interfaces keyword %q", rest[0])
}

func (c *Config) deleteInterfaces(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: delete interfaces <iface> [vlan <id>|members <iface>...|vrf]")
	}
	name := args[0]
	rest := args[1:]
	if len(rest) == 0 {
		c.deleteAllInterfaceConfig(name)
		delete(c.Interfaces, name)
		delete(c.InterfaceVRFs, name)
		delete(c.VLANs, name)
		delete(c.Bonds, name)
		for bname, bond := range c.Bonds {
			var keep []string
			for _, m := range bond.Members {
				if m != name {
					keep = append(keep, m)
				}
			}
			if len(keep) != len(bond.Members) {
				if len(keep) == 0 {
					delete(c.Bonds, bname)
				} else {
					bond.Members = keep
					c.Bonds[bname] = bond
				}
			}
		}
		return nil
	}
	kw, err := resolveKeyword(rest[0], "vlan", "members", "vrf", "zone",
		"mtu", "description", "host-interface", "unit", "ether-options", "aggregated-ether-options", "tunnel")
	if err != nil {
		return err
	}
	if handled, err := c.deleteInterfaceFeature(name, rest); handled {
		return err
	}
	switch kw {
	case "vlan":
		if len(rest) != 2 {
			return fmt.Errorf("usage: delete interfaces <parent> vlan <id>")
		}
		id, err := parseIntRange(rest[1], 1, 4094, "vlan id")
		if err != nil {
			return err
		}
		unit := fmt.Sprintf("%s.%d", name, id)
		for vname, v := range c.VLANs {
			if v.Parent == name && v.ID == id {
				delete(c.VLANs, vname)
				delete(c.Interfaces, vname)
				delete(c.InterfaceVRFs, vname)
			}
		}
		delete(c.VLANs, unit)
		delete(c.Interfaces, unit)
		delete(c.InterfaceVRFs, unit)
		return nil
	case "members":
		bond, ok := c.Bonds[name]
		if !ok {
			return fmt.Errorf("bond %q not found", name)
		}
		remove := map[string]bool{}
		for _, m := range rest[1:] {
			remove[m] = true
		}
		var keep []string
		for _, m := range bond.Members {
			if !remove[m] {
				keep = append(keep, m)
			}
		}
		if len(keep) == 0 {
			delete(c.Bonds, name)
		} else {
			bond.Members = keep
			c.Bonds[name] = bond
		}
		return nil
	case "vrf":
		delete(c.InterfaceVRFs, name)
		c.clearUnitByLogicalName(name, "vrf")
		return nil
	case "zone":
		delete(c.Interfaces, name)
		c.clearUnitByLogicalName(name, "zone")
		return nil
	}
	return nil
}

func (c *Config) setVRF(args []string) error {
	if len(args) < 3 {
		return fmt.Errorf("usage: set vrf <name> table <id>")
	}
	name := args[0]
	if kw, err := resolveKeyword(args[1], "table"); err != nil || kw != "table" {
		return fmt.Errorf("usage: set vrf <name> table <id>")
	}
	table, err := parseIntRange(args[2], 1, 65535, "vrf table")
	if err != nil {
		return err
	}
	if c.VRFs == nil {
		c.VRFs = map[string]VRFSpec{}
	}
	c.VRFs[name] = VRFSpec{Table: table}
	return nil
}

func (c *Config) deleteVRF(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: delete vrf <name>")
	}
	name := args[0]
	if _, ok := c.VRFs[name]; !ok {
		return fmt.Errorf("vrf %q not found", name)
	}
	for iface, vrf := range c.InterfaceVRFs {
		if vrf == name {
			return fmt.Errorf("vrf %q is in use by interface %q", name, iface)
		}
	}
	delete(c.VRFs, name)
	return nil
}

func parseIntRange(s string, min, max int, what string) (int, error) {
	n := 0
	if s == "" {
		return 0, fmt.Errorf("invalid %s %q", what, s)
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("invalid %s %q", what, s)
		}
		n = n*10 + int(r-'0')
	}
	if n < min || n > max {
		return 0, fmt.Errorf("%s must be %d..%d", what, min, max)
	}
	return n, nil
}
