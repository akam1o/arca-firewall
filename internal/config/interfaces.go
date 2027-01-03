package config

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// InterfaceConfig holds integrated interface management settings for one
// logical interface (physical/host, aggregate or tunnel).
type InterfaceConfig struct {
	Description   string                 `json:"description,omitempty"`
	HostInterface string                 `json:"host_interface,omitempty"`
	MTU           int                    `json:"mtu,omitempty"`
	Aggregate     string                 `json:"aggregate,omitempty"`
	Tunnel        *TunnelSpec            `json:"tunnel,omitempty"`
	Units         map[int]*InterfaceUnit `json:"units,omitempty"`
}

// InterfaceUnit describes one logical unit under an interface.
type InterfaceUnit struct {
	VLANID   int                 `json:"vlan_id,omitempty"`
	Families map[string][]string `json:"families,omitempty"`
	Zone     string              `json:"zone,omitempty"`
	VRF      string              `json:"vrf,omitempty"`
}

// TunnelSpec describes an IPIP tunnel interface (st*).
type TunnelSpec struct {
	Source      string `json:"source,omitempty"`
	Destination string `json:"destination,omitempty"`
	Protocol    string `json:"protocol,omitempty"`
}

func logicalUnitName(parent string, unit int) string {
	if unit == 0 {
		return parent
	}
	return parent + "." + strconv.Itoa(unit)
}

func (c *Config) interfaceConfig(name string) *InterfaceConfig {
	if c.InterfaceConfigs == nil {
		c.InterfaceConfigs = map[string]*InterfaceConfig{}
	}
	ic := c.InterfaceConfigs[name]
	if ic == nil {
		ic = &InterfaceConfig{}
		c.InterfaceConfigs[name] = ic
	}
	return ic
}

func (c *Config) interfaceUnit(name string, unit int) *InterfaceUnit {
	ic := c.interfaceConfig(name)
	if ic.Units == nil {
		ic.Units = map[int]*InterfaceUnit{}
	}
	u := ic.Units[unit]
	if u == nil {
		u = &InterfaceUnit{}
		ic.Units[unit] = u
	}
	if u.Families == nil {
		u.Families = map[string][]string{}
	}
	return u
}

func (c *Config) cleanupInterfaceConfig(name string) {
	ic := c.InterfaceConfigs[name]
	if ic == nil {
		return
	}
	if ic.Description == "" && ic.HostInterface == "" && ic.MTU == 0 && ic.Aggregate == "" && ic.Tunnel == nil && len(ic.Units) == 0 {
		if bond, ok := c.Bonds[name]; ok && bond.Junos {
			return
		}
		delete(c.InterfaceConfigs, name)
	}
}

func (c *Config) setInterfaceFeature(name string, rest []string) (bool, error) {
	switch rest[0] {
	case "mtu":
		if len(rest) != 2 {
			return true, fmt.Errorf("usage: set interfaces <iface> mtu <68..65535>")
		}
		mtu, err := parseIntRange(rest[1], 68, 65535, "mtu")
		if err != nil {
			return true, err
		}
		c.interfaceConfig(name).MTU = mtu
		return true, nil
	case "description":
		if len(rest) < 2 {
			return true, fmt.Errorf("usage: set interfaces <iface> description <text>")
		}
		desc := strings.Join(rest[1:], " ")
		if strings.ContainsAny(desc, "\r\n") {
			return true, fmt.Errorf("interface description must be a single line")
		}
		c.interfaceConfig(name).Description = desc
		return true, nil
	case "host-interface":
		if len(rest) != 2 || !ifaceRe.MatchString(rest[1]) {
			return true, fmt.Errorf("usage: set interfaces <iface> host-interface <linux-if>")
		}
		c.interfaceConfig(name).HostInterface = rest[1]
		return true, nil
	case "ether-options":
		if len(rest) != 3 {
			return true, fmt.Errorf("usage: set interfaces <iface> ether-options 802.3ad <ae>")
		}
		kw, err := resolveKeyword(rest[1], "802.3ad")
		if err != nil || kw != "802.3ad" {
			return true, fmt.Errorf("usage: set interfaces <iface> ether-options 802.3ad <ae>")
		}
		ae := rest[2]
		if !ifaceRe.MatchString(ae) || ae == name {
			return true, fmt.Errorf("invalid aggregate interface %q", ae)
		}
		ic := c.interfaceConfig(name)
		old := ic.Aggregate
		if old != "" && old != ae {
			c.removeBondMember(old, name)
		}
		ic.Aggregate = ae
		if c.Bonds == nil {
			c.Bonds = map[string]BondSpec{}
		}
		bond, ok := c.Bonds[ae]
		if !ok {
			bond = BondSpec{Mode: "active", Junos: true}
		}
		bond.Junos = true
		if bond.Mode == "" {
			bond.Mode = "active"
		}
		found := false
		for _, m := range bond.Members {
			if m == name {
				found = true
			}
		}
		if !found {
			bond.Members = append(bond.Members, name)
		}
		c.Bonds[ae] = bond
		c.interfaceConfig(ae)
		return true, nil
	case "aggregated-ether-options":
		if len(rest) != 3 {
			return true, fmt.Errorf("usage: set interfaces <iface> aggregated-ether-options lacp <active|passive|on>")
		}
		kw, err := resolveKeyword(rest[1], "lacp")
		if err != nil || kw != "lacp" {
			return true, fmt.Errorf("usage: set interfaces <iface> aggregated-ether-options lacp <active|passive|on>")
		}
		mode, err := resolveKeyword(rest[2], bondModes...)
		if err != nil {
			return true, err
		}
		if c.Bonds == nil {
			c.Bonds = map[string]BondSpec{}
		}
		bond, ok := c.Bonds[name]
		if !ok {
			bond = BondSpec{}
		}
		bond.Mode = mode
		bond.Junos = true
		c.Bonds[name] = bond
		c.interfaceConfig(name)
		return true, nil
	case "tunnel":
		if len(rest) < 2 {
			return true, fmt.Errorf("usage: set interfaces <iface> tunnel source <ip> destination <ip> [protocol ipip]")
		}
		ic := c.interfaceConfig(name)
		if ic.Tunnel == nil {
			ic.Tunnel = &TunnelSpec{}
		}
		i := 1
		for i < len(rest) {
			kw, err := resolveKeyword(rest[i], "source", "source-address", "destination", "destination-address", "protocol", "mode")
			if err != nil {
				return true, err
			}
			if i+1 >= len(rest) {
				return true, fmt.Errorf("missing value for %s", kw)
			}
			val := rest[i+1]
			switch kw {
			case "source", "source-address":
				if net.ParseIP(val) == nil {
					return true, fmt.Errorf("invalid tunnel source %q", val)
				}
				ic.Tunnel.Source = val
			case "destination", "destination-address":
				if net.ParseIP(val) == nil {
					return true, fmt.Errorf("invalid tunnel destination %q", val)
				}
				ic.Tunnel.Destination = val
			case "protocol", "mode":
				proto, err := resolveKeyword(strings.ToLower(val), "ipip")
				if err != nil {
					return true, fmt.Errorf("tunnel protocol must be ipip")
				}
				ic.Tunnel.Protocol = proto
			}
			i += 2
		}
		return true, nil
	case "unit":
		if len(rest) < 2 {
			return true, fmt.Errorf("usage: set interfaces <iface> unit <n> [vlan-id <id>] [family inet|inet6 address <cidr>] [zone <zone>] [vrf <name>]")
		}
		unitNum, err := parseIntRange(rest[1], 0, 65535, "unit")
		if err != nil {
			return true, err
		}
		if len(rest) == 2 {
			c.interfaceUnit(name, unitNum)
			return true, nil
		}
		i := 2
		for i < len(rest) {
			kw, err := resolveKeyword(rest[i], "vlan-id", "family", "zone", "vrf")
			if err != nil {
				return true, err
			}
			i++
			switch kw {
			case "vlan-id":
				if i >= len(rest) {
					return true, fmt.Errorf("missing vlan-id")
				}
				id, err := parseIntRange(rest[i], 1, 4094, "vlan-id")
				if err != nil {
					return true, err
				}
				if unitNum == 0 {
					return true, fmt.Errorf("unit 0 cannot have a vlan-id")
				}
				i++
				u := c.interfaceUnit(name, unitNum)
				u.VLANID = id
				if c.VLANs == nil {
					c.VLANs = map[string]VLANSpec{}
				}
				logical := logicalUnitName(name, unitNum)
				c.VLANs[logical] = VLANSpec{Parent: name, ID: id, Unit: unitNum, Junos: true}
			case "family":
				if i >= len(rest) {
					return true, fmt.Errorf("missing address family")
				}
				fam, err := resolveKeyword(rest[i], "inet", "inet6")
				if err != nil {
					return true, err
				}
				i++
				if i >= len(rest) {
					return true, fmt.Errorf("missing address keyword")
				}
				ak, err := resolveKeyword(rest[i], "address")
				if err != nil || ak != "address" {
					return true, fmt.Errorf("expected address after family %s", fam)
				}
				i++
				if i >= len(rest) {
					return true, fmt.Errorf("missing address value")
				}
				cidr := rest[i]
				if err := validateCIDR(cidr); err != nil {
					return true, fmt.Errorf("invalid %s address %q: %v", fam, cidr, err)
				}
				if err := validateFamilyAddress(fam, cidr); err != nil {
					return true, err
				}
				i++
				u := c.interfaceUnit(name, unitNum)
				norm := normalizeCIDR(cidr)
				found := false
				for _, a := range u.Families[fam] {
					if a == norm {
						found = true
					}
				}
				if !found {
					u.Families[fam] = append(u.Families[fam], norm)
					sort.Strings(u.Families[fam])
				}
			case "zone":
				if i >= len(rest) {
					return true, fmt.Errorf("missing zone")
				}
				u := c.interfaceUnit(name, unitNum)
				u.Zone = rest[i]
				if c.Interfaces == nil {
					c.Interfaces = map[string]string{}
				}
				c.Interfaces[logicalUnitName(name, unitNum)] = rest[i]
				i++
			case "vrf":
				if i >= len(rest) {
					return true, fmt.Errorf("missing vrf")
				}
				u := c.interfaceUnit(name, unitNum)
				u.VRF = rest[i]
				if c.InterfaceVRFs == nil {
					c.InterfaceVRFs = map[string]string{}
				}
				c.InterfaceVRFs[logicalUnitName(name, unitNum)] = rest[i]
				i++
			}
		}
		return true, nil
	}
	return false, nil
}

func validateFamilyAddress(family, cidr string) error {
	ip, _, err := net.ParseCIDR(cidr)
	if err != nil {
		return fmt.Errorf("invalid %s address %q: %v", family, cidr, err)
	}
	is4 := ip.To4() != nil
	if family == "inet" && !is4 {
		return fmt.Errorf("family inet requires an IPv4 address, got %q", cidr)
	}
	if family == "inet6" && is4 {
		return fmt.Errorf("family inet6 requires an IPv6 address, got %q", cidr)
	}
	return nil
}

func (c *Config) removeBondMember(bondName, member string) {
	bond, ok := c.Bonds[bondName]
	if !ok {
		return
	}
	var keep []string
	for _, m := range bond.Members {
		if m != member {
			keep = append(keep, m)
		}
	}
	if len(keep) == 0 {
		if bond.Junos {
			bond.Members = nil
			c.Bonds[bondName] = bond
		} else {
			delete(c.Bonds, bondName)
		}
		return
	}
	bond.Members = keep
	c.Bonds[bondName] = bond
}

func (c *Config) deleteInterfaceFeature(name string, rest []string) (bool, error) {
	ic := c.InterfaceConfigs[name]
	switch rest[0] {
	case "mtu":
		if len(rest) != 1 {
			return true, fmt.Errorf("usage: delete interfaces <iface> mtu")
		}
		if ic != nil {
			ic.MTU = 0
		}
		c.cleanupInterfaceConfig(name)
		return true, nil
	case "description":
		if len(rest) != 1 {
			return true, fmt.Errorf("usage: delete interfaces <iface> description")
		}
		if ic != nil {
			ic.Description = ""
		}
		c.cleanupInterfaceConfig(name)
		return true, nil
	case "host-interface":
		if len(rest) != 1 {
			return true, fmt.Errorf("usage: delete interfaces <iface> host-interface")
		}
		if ic != nil {
			ic.HostInterface = ""
		}
		c.cleanupInterfaceConfig(name)
		return true, nil
	case "ether-options":
		if ic == nil || ic.Aggregate == "" {
			return true, nil
		}
		c.removeBondMember(ic.Aggregate, name)
		ic.Aggregate = ""
		c.cleanupInterfaceConfig(name)
		return true, nil
	case "aggregated-ether-options":
		if bond, ok := c.Bonds[name]; ok {
			bond.Mode = ""
			if len(bond.Members) == 0 {
				delete(c.Bonds, name)
			} else {
				c.Bonds[name] = bond
			}
		}
		c.cleanupInterfaceConfig(name)
		return true, nil
	case "tunnel":
		if ic == nil || ic.Tunnel == nil {
			return true, nil
		}
		if len(rest) == 1 {
			ic.Tunnel = nil
		} else {
			for _, key := range rest[1:] {
				switch key {
				case "source", "source-address":
					ic.Tunnel.Source = ""
				case "destination", "destination-address":
					ic.Tunnel.Destination = ""
				case "protocol", "mode":
					ic.Tunnel.Protocol = ""
				default:
					return true, fmt.Errorf("unknown tunnel delete keyword %q", key)
				}
			}
			if ic.Tunnel.Source == "" && ic.Tunnel.Destination == "" && ic.Tunnel.Protocol == "" {
				ic.Tunnel = nil
			}
		}
		c.cleanupInterfaceConfig(name)
		return true, nil
	case "unit":
		if len(rest) < 2 {
			return true, fmt.Errorf("usage: delete interfaces <iface> unit <n> [...]")
		}
		unitNum, err := parseIntRange(rest[1], 0, 65535, "unit")
		if err != nil {
			return true, err
		}
		logical := logicalUnitName(name, unitNum)
		if ic == nil || ic.Units == nil || ic.Units[unitNum] == nil {
			delete(c.VLANs, logical)
			delete(c.Interfaces, logical)
			delete(c.InterfaceVRFs, logical)
			return true, nil
		}
		if len(rest) == 2 {
			delete(ic.Units, unitNum)
			delete(c.VLANs, logical)
			delete(c.Interfaces, logical)
			delete(c.InterfaceVRFs, logical)
			c.cleanupInterfaceConfig(name)
			return true, nil
		}
		u := ic.Units[unitNum]
		i := 2
		for i < len(rest) {
			kw, err := resolveKeyword(rest[i], "vlan-id", "family", "zone", "vrf")
			if err != nil {
				return true, err
			}
			i++
			switch kw {
			case "vlan-id":
				if len(rest) != i {
					return true, fmt.Errorf("usage: delete interfaces <iface> unit <n> vlan-id")
				}
				u.VLANID = 0
				delete(c.VLANs, logical)
			case "family":
				if i >= len(rest) {
					return true, fmt.Errorf("missing address family")
				}
				fam, err := resolveKeyword(rest[i], "inet", "inet6")
				if err != nil {
					return true, err
				}
				i++
				if i >= len(rest) {
					delete(u.Families, fam)
					continue
				}
				ak, err := resolveKeyword(rest[i], "address")
				if err != nil || ak != "address" {
					return true, fmt.Errorf("expected address after family %s", fam)
				}
				i++
				if i >= len(rest) {
					delete(u.Families, fam)
					continue
				}
				target := normalizeCIDR(rest[i])
				var keep []string
				for _, a := range u.Families[fam] {
					if normalizeCIDR(a) != target {
						keep = append(keep, a)
					}
				}
				if len(keep) == 0 {
					delete(u.Families, fam)
				} else {
					u.Families[fam] = keep
				}
				i++
			case "zone":
				u.Zone = ""
				delete(c.Interfaces, logical)
			case "vrf":
				u.VRF = ""
				delete(c.InterfaceVRFs, logical)
			}
		}
		if len(u.Families) == 0 && u.VLANID == 0 && u.Zone == "" && u.VRF == "" {
			delete(ic.Units, unitNum)
		}
		c.cleanupInterfaceConfig(name)
		return true, nil
	}
	return false, nil
}

func (c *Config) deleteAllInterfaceConfig(name string) {
	if ic := c.InterfaceConfigs[name]; ic != nil {
		if ic.Aggregate != "" {
			c.removeBondMember(ic.Aggregate, name)
		}
		for num := range ic.Units {
			logical := logicalUnitName(name, num)
			delete(c.VLANs, logical)
			delete(c.Interfaces, logical)
			delete(c.InterfaceVRFs, logical)
		}
		delete(c.InterfaceConfigs, name)
	}
	for vname, v := range c.VLANs {
		if v.Parent == name {
			delete(c.VLANs, vname)
			delete(c.Interfaces, vname)
			delete(c.InterfaceVRFs, vname)
		}
	}
	for bname, bond := range c.Bonds {
		var keep []string
		for _, m := range bond.Members {
			if m == name {
				if mic := c.InterfaceConfigs[m]; mic != nil {
					mic.Aggregate = ""
				}
				continue
			}
			keep = append(keep, m)
		}
		if len(keep) != len(bond.Members) {
			if len(keep) == 0 && !bond.Junos {
				delete(c.Bonds, bname)
			} else {
				bond.Members = keep
				c.Bonds[bname] = bond
			}
		}
	}
}

func (c *Config) clearUnitByLogicalName(logical, field string) {
	for parent, ic := range c.InterfaceConfigs {
		if ic == nil {
			continue
		}
		for num, u := range ic.Units {
			if u == nil || logicalUnitName(parent, num) != logical {
				continue
			}
			if field == "zone" {
				u.Zone = ""
			} else if field == "vrf" {
				u.VRF = ""
			}
		}
	}
}

func (c *Config) normalizeInterfaceConfigs() {
	for name, ic := range c.InterfaceConfigs {
		if ic == nil {
			delete(c.InterfaceConfigs, name)
			continue
		}
		if ic.Description != "" {
			ic.Description = strings.TrimSpace(ic.Description)
		}
		if ic.Tunnel != nil {
			if ip := net.ParseIP(ic.Tunnel.Source); ip != nil {
				ic.Tunnel.Source = ip.String()
			}
			if ip := net.ParseIP(ic.Tunnel.Destination); ip != nil {
				ic.Tunnel.Destination = ip.String()
			}
			if ic.Tunnel.Source == "" && ic.Tunnel.Destination == "" && ic.Tunnel.Protocol == "" {
				ic.Tunnel = nil
			}
		}
		for num, u := range ic.Units {
			if u == nil {
				delete(ic.Units, num)
				continue
			}
			for fam, addrs := range u.Families {
				u.Families[fam] = normalizeAndDedupeCIDRs(addrs)
				if len(u.Families[fam]) == 0 {
					delete(u.Families, fam)
				}
			}
			if len(u.Families) == 0 {
				u.Families = nil
			}
			logical := logicalUnitName(name, num)
			if u.Zone != "" {
				if c.Interfaces == nil {
					c.Interfaces = map[string]string{}
				}
				c.Interfaces[logical] = u.Zone
			}
			if u.VRF != "" {
				if c.InterfaceVRFs == nil {
					c.InterfaceVRFs = map[string]string{}
				}
				c.InterfaceVRFs[logical] = u.VRF
			}
			if u.VLANID != 0 && num > 0 {
				if c.VLANs == nil {
					c.VLANs = map[string]VLANSpec{}
				}
				c.VLANs[logical] = VLANSpec{Parent: name, ID: u.VLANID, Unit: num, Junos: true}
			}
		}
		c.cleanupInterfaceConfig(name)
	}
	for name, bond := range c.Bonds {
		if bond.Junos && bond.Mode == "" {
			bond.Mode = "active"
			c.Bonds[name] = bond
		}
	}
}

func (c Config) validateInterfaceConfigs() error {
	for name, ic := range c.InterfaceConfigs {
		if ic == nil {
			continue
		}
		if !ifaceRe.MatchString(name) {
			return fmt.Errorf("invalid interface name %q", name)
		}
		if ic.MTU != 0 && (ic.MTU < 68 || ic.MTU > 65535) {
			return fmt.Errorf("interface %q: mtu must be 68..65535", name)
		}
		if ic.HostInterface != "" && !ifaceRe.MatchString(ic.HostInterface) {
			return fmt.Errorf("interface %q: invalid host-interface %q", name, ic.HostInterface)
		}
		if strings.ContainsAny(ic.Description, "\r\n") {
			return fmt.Errorf("interface %q: description must be a single line", name)
		}
		if ic.Aggregate != "" {
			if ic.Aggregate == name {
				return fmt.Errorf("interface %q cannot aggregate into itself", name)
			}
			if _, ok := c.Bonds[ic.Aggregate]; !ok {
				return fmt.Errorf("interface %q references undefined aggregate %q", name, ic.Aggregate)
			}
			if len(ic.Units) > 0 {
				return fmt.Errorf("interface %q: aggregate member cannot have units", name)
			}
		}
		if ic.Tunnel != nil {
			src := net.ParseIP(ic.Tunnel.Source)
			dst := net.ParseIP(ic.Tunnel.Destination)
			if ic.Tunnel.Source == "" || ic.Tunnel.Destination == "" {
				return fmt.Errorf("interface %q: tunnel requires source and destination", name)
			}
			if src == nil {
				return fmt.Errorf("interface %q: invalid tunnel source %q", name, ic.Tunnel.Source)
			}
			if dst == nil {
				return fmt.Errorf("interface %q: invalid tunnel destination %q", name, ic.Tunnel.Destination)
			}
			if (src.To4() != nil) != (dst.To4() != nil) {
				return fmt.Errorf("interface %q: tunnel source and destination must use the same address family", name)
			}
			if src.Equal(dst) {
				return fmt.Errorf("interface %q: tunnel source and destination must differ", name)
			}
			if ic.Tunnel.Protocol != "" && ic.Tunnel.Protocol != "ipip" {
				return fmt.Errorf("interface %q: unsupported tunnel protocol %q (want ipip)", name, ic.Tunnel.Protocol)
			}
		}
		for num, u := range ic.Units {
			if u == nil {
				continue
			}
			if num < 0 || num > 65535 {
				return fmt.Errorf("interface %q: unit must be 0..65535", name)
			}
			if u.VLANID != 0 {
				if num == 0 {
					return fmt.Errorf("interface %q: unit 0 cannot have a vlan-id", name)
				}
				if u.VLANID < 1 || u.VLANID > 4094 {
					return fmt.Errorf("interface %q unit %d: vlan-id must be 1..4094", name, num)
				}
			}
			for fam, addrs := range u.Families {
				if fam != "inet" && fam != "inet6" {
					return fmt.Errorf("interface %q unit %d: unsupported family %q", name, num, fam)
				}
				for _, addr := range addrs {
					if err := validateCIDR(addr); err != nil {
						return fmt.Errorf("interface %q unit %d family %s: %v", name, num, fam, err)
					}
					if err := validateFamilyAddress(fam, addr); err != nil {
						return fmt.Errorf("interface %q unit %d: %v", name, num, err)
					}
				}
			}
			if u.Zone != "" {
				found := false
				for _, z := range c.Zones {
					if z == u.Zone {
						found = true
					}
				}
				if !found {
					return fmt.Errorf("interface %q unit %d references undefined zone %q", name, num, u.Zone)
				}
			}
			if u.VRF != "" {
				if _, ok := c.VRFs[u.VRF]; !ok {
					return fmt.Errorf("interface %q unit %d references undefined vrf %q", name, num, u.VRF)
				}
			}
		}
	}
	return nil
}

// validateInterfaceAddresses rejects addresses of two interfaces that overlap
// in one routing table. VPP refuses the second address when the configuration
// is applied, so the commit would fail after it has started.
func (c Config) validateInterfaceAddresses() error {
	type assigned struct {
		iface  string
		prefix netip.Prefix
	}
	byTable := map[int][]assigned{}
	names := make([]string, 0, len(c.InterfaceConfigs))
	for name := range c.InterfaceConfigs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		ic := c.InterfaceConfigs[name]
		if ic == nil {
			continue
		}
		nums := make([]int, 0, len(ic.Units))
		for num := range ic.Units {
			nums = append(nums, num)
		}
		sort.Ints(nums)
		for _, num := range nums {
			u := ic.Units[num]
			if u == nil {
				continue
			}
			iface := logicalUnitName(name, num)
			table := c.InterfaceVRFTable(iface)
			for _, fam := range []string{"inet", "inet6"} {
				for _, addr := range u.Families[fam] {
					prefix, err := netip.ParsePrefix(addr)
					if err != nil {
						continue
					}
					for _, other := range byTable[table] {
						if other.iface != iface && other.prefix.Overlaps(prefix) {
							return fmt.Errorf("interface %q: address %s overlaps %s of interface %q in the same routing table", iface, addr, other.prefix, other.iface)
						}
					}
					byTable[table] = append(byTable[table], assigned{iface, prefix})
				}
			}
		}
	}
	return nil
}

func (c Config) unitHasRenderedZone(logical string) bool {
	for parent, ic := range c.InterfaceConfigs {
		if ic == nil {
			continue
		}
		for num, u := range ic.Units {
			if u != nil && logicalUnitName(parent, num) == logical && u.Zone != "" {
				return true
			}
		}
	}
	return false
}

func (c Config) unitHasRenderedVRF(logical string) bool {
	for parent, ic := range c.InterfaceConfigs {
		if ic == nil {
			continue
		}
		for num, u := range ic.Units {
			if u != nil && logicalUnitName(parent, num) == logical && u.VRF != "" {
				return true
			}
		}
	}
	return false
}

func (c Config) unitZoneRendered(parent string, unit int) bool {
	ic := c.InterfaceConfigs[parent]
	if ic == nil || ic.Units == nil {
		return false
	}
	u := ic.Units[unit]
	return u != nil && u.Zone != ""
}

func (c Config) unitVRFRendered(parent string, unit int) bool {
	ic := c.InterfaceConfigs[parent]
	if ic == nil || ic.Units == nil {
		return false
	}
	u := ic.Units[unit]
	return u != nil && u.VRF != ""
}

// RenderInterfaceConfigSet renders integrated interface configuration as set
// commands compatible with arca-router's interfaces ... unit ... family syntax.
func (c Config) RenderInterfaceConfigSet() string {
	var b strings.Builder
	names := make([]string, 0, len(c.InterfaceConfigs))
	for name := range c.InterfaceConfigs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		ic := c.InterfaceConfigs[name]
		if ic == nil {
			continue
		}
		if ic.Description != "" {
			fmt.Fprintf(&b, "set interfaces %s description %s\n", name, ic.Description)
		}
		if ic.HostInterface != "" {
			fmt.Fprintf(&b, "set interfaces %s host-interface %s\n", name, ic.HostInterface)
		}
		if ic.MTU != 0 {
			fmt.Fprintf(&b, "set interfaces %s mtu %d\n", name, ic.MTU)
		}
		if ic.Aggregate != "" {
			fmt.Fprintf(&b, "set interfaces %s ether-options 802.3ad %s\n", name, ic.Aggregate)
		}
		if ic.Tunnel != nil {
			fmt.Fprintf(&b, "set interfaces %s tunnel source %s destination %s", name, ic.Tunnel.Source, ic.Tunnel.Destination)
			if ic.Tunnel.Protocol != "" {
				fmt.Fprintf(&b, " protocol %s", ic.Tunnel.Protocol)
			}
			b.WriteString("\n")
		}
		nums := make([]int, 0, len(ic.Units))
		for n := range ic.Units {
			nums = append(nums, n)
		}
		sort.Ints(nums)
		for _, n := range nums {
			u := ic.Units[n]
			if u == nil {
				continue
			}
			if u.VLANID != 0 {
				fmt.Fprintf(&b, "set interfaces %s unit %d vlan-id %d\n", name, n, u.VLANID)
			}
			fams := make([]string, 0, len(u.Families))
			for fam := range u.Families {
				fams = append(fams, fam)
			}
			sort.Strings(fams)
			for _, fam := range fams {
				addrs := append([]string(nil), u.Families[fam]...)
				sort.Strings(addrs)
				for _, addr := range addrs {
					fmt.Fprintf(&b, "set interfaces %s unit %d family %s address %s\n", name, n, fam, addr)
				}
			}
			if u.Zone != "" {
				fmt.Fprintf(&b, "set interfaces %s unit %d zone %s\n", name, n, u.Zone)
			}
			if u.VRF != "" {
				fmt.Fprintf(&b, "set interfaces %s unit %d vrf %s\n", name, n, u.VRF)
			}
		}
	}
	bonds := make([]string, 0, len(c.Bonds))
	for name, bond := range c.Bonds {
		if bond.Junos {
			bonds = append(bonds, name)
		}
	}
	sort.Strings(bonds)
	for _, name := range bonds {
		bond := c.Bonds[name]
		mode := bond.Mode
		if mode == "" {
			mode = "active"
		}
		fmt.Fprintf(&b, "set interfaces %s aggregated-ether-options lacp %s\n", name, mode)
	}
	return b.String()
}

func (c Config) renderInterfaceDetailsHuman(b *strings.Builder, name, indent string) {
	ic := c.InterfaceConfigs[name]
	if ic == nil {
		return
	}
	if ic.Description != "" {
		fmt.Fprintf(b, "%sdescription %s;\n", indent, ic.Description)
	}
	if ic.HostInterface != "" {
		fmt.Fprintf(b, "%shost-interface %s;\n", indent, ic.HostInterface)
	}
	if ic.MTU != 0 {
		fmt.Fprintf(b, "%smtu %d;\n", indent, ic.MTU)
	}
	if ic.Aggregate != "" {
		fmt.Fprintf(b, "%sether-options 802.3ad %s;\n", indent, ic.Aggregate)
	}
	if bond, ok := c.Bonds[name]; ok && bond.Junos {
		mode := bond.Mode
		if mode == "" {
			mode = "active"
		}
		fmt.Fprintf(b, "%saggregated-ether-options lacp %s;\n", indent, mode)
	}
	if ic.Tunnel != nil {
		fmt.Fprintf(b, "%stunnel {\n", indent)
		if ic.Tunnel.Source != "" {
			fmt.Fprintf(b, "%s    source %s;\n", indent, ic.Tunnel.Source)
		}
		if ic.Tunnel.Destination != "" {
			fmt.Fprintf(b, "%s    destination %s;\n", indent, ic.Tunnel.Destination)
		}
		if ic.Tunnel.Protocol != "" {
			fmt.Fprintf(b, "%s    protocol %s;\n", indent, ic.Tunnel.Protocol)
		}
		fmt.Fprintf(b, "%s}\n", indent)
	}
	nums := make([]int, 0, len(ic.Units))
	for n := range ic.Units {
		nums = append(nums, n)
	}
	sort.Ints(nums)
	for _, n := range nums {
		u := ic.Units[n]
		if u == nil {
			continue
		}
		logical := logicalUnitName(name, n)
		fmt.Fprintf(b, "%sunit %d {\n", indent, n)
		if u.VLANID != 0 {
			fmt.Fprintf(b, "%s    vlan-id %d;\n", indent, u.VLANID)
		}
		fams := make([]string, 0, len(u.Families))
		for fam := range u.Families {
			fams = append(fams, fam)
		}
		sort.Strings(fams)
		for _, fam := range fams {
			fmt.Fprintf(b, "%s    family %s {\n", indent, fam)
			addrs := append([]string(nil), u.Families[fam]...)
			sort.Strings(addrs)
			for _, addr := range addrs {
				fmt.Fprintf(b, "%s        address %s;\n", indent, addr)
			}
			fmt.Fprintf(b, "%s    }\n", indent)
		}
		zone := u.Zone
		if zone == "" {
			zone = c.Interfaces[logical]
		}
		if zone != "" {
			fmt.Fprintf(b, "%s    zone %s;\n", indent, zone)
		}
		vrf := u.VRF
		if vrf == "" {
			vrf = c.InterfaceVRFs[logical]
		}
		if vrf != "" {
			fmt.Fprintf(b, "%s    vrf %s;\n", indent, vrf)
		}
		fmt.Fprintf(b, "%s}\n", indent)
	}
}
