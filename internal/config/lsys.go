package config

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// LogicalSystem is a virtual firewall. It owns security zones, policies,
// address books, applications, NAT and screens of its own, the logical
// interfaces the root system gives it and a routing table.
//
// The objects of a logical system are stored among those of the root system
// under the name "<logical-system>.<name>", so that the data plane and the
// show commands see one flat configuration. The routing instance
// "<logical-system>.default" holds its interfaces, its table and its static
// routes. Nothing outside this file builds or parses these names.
type LogicalSystem struct{}

var lsysNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,15}$`)

var lsysReservedNames = map[string]bool{
	"all": true, "root": true, "root-logical-system": true, "default": true,
	"local": true, "any": true,
}

// Limits of the data plane that a name with the logical system in front of it
// has to stay within.
const (
	lsysMaxZoneName   = 47
	lsysMaxPolicyKey  = 127
	lsysMaxNATName    = 63
	lsysMaxZones      = 64
	lsysMaxPolicies   = 4096
	lsysMaxNATRules   = 256
	lsysMaxSystems    = 32
	lsysKeyword       = "logical-systems"
	lsysObjectsRoot   = "a logical system holds interfaces, a table, security zones, policies, address-book, nat and screen, applications and routing-options static"
	lsysOutsideSuffix = "; an object of a logical system cannot be used outside it"
)

func validLogicalSystemName(name string) error {
	if !lsysNameRe.MatchString(name) {
		return fmt.Errorf("invalid logical system name %q (a letter, then up to 15 letters, digits, - or _)", name)
	}
	if lsysReservedNames[name] {
		return fmt.Errorf("logical system name %q is reserved", name)
	}
	return nil
}

// lsysInstance is the name of the routing instance of a logical system.
func lsysInstance(name string) string { return name + ".default" }

// LogicalSystemNames returns the logical systems in name order.
func (c Config) LogicalSystemNames() []string { return sortedKeys(c.LogicalSystems) }

// LogicalSystemOf returns the logical system that owns the zone, address,
// application, screen, NAT pool, rule-set or rule called name, and "" for an
// object of the root system.
func (c Config) LogicalSystemOf(name string) string {
	if len(c.LogicalSystems) == 0 {
		return ""
	}
	i := strings.IndexByte(name, '.')
	if i <= 0 {
		return ""
	}
	if _, ok := c.LogicalSystems[name[:i]]; ok {
		return name[:i]
	}
	return ""
}

// LogicalSystemLocalName returns name as its logical system spells it.
func (c Config) LogicalSystemLocalName(name string) string {
	if owner := c.LogicalSystemOf(name); owner != "" {
		return name[len(owner)+1:]
	}
	return name
}

// LogicalSystemTable returns the routing table of a logical system, or 0.
func (c Config) LogicalSystemTable(name string) int {
	if inst := c.lsysInstancePtr(name); inst != nil {
		return inst.Table
	}
	return 0
}

// LogicalSystemInterfaces returns the logical interfaces of a logical system.
func (c Config) LogicalSystemInterfaces(name string) []string {
	inst := c.lsysInstancePtr(name)
	if inst == nil {
		return nil
	}
	out := append([]string(nil), inst.Interfaces...)
	sort.Strings(out)
	return out
}

// InterfaceLogicalSystem returns the logical system iface is given to.
func (c Config) InterfaceLogicalSystem(iface string) string {
	vrf := c.InterfaceVRFs[iface]
	if owner := c.LogicalSystemOf(vrf); owner != "" && vrf == lsysInstance(owner) {
		return owner
	}
	return ""
}

func (c Config) lsysInstancePtr(name string) *RoutingInstance {
	if c.Routing == nil {
		return nil
	}
	return c.Routing.RoutingInstances[lsysInstance(name)]
}

// isLsysInstance reports whether a routing instance or VRF name is the one of
// a logical system.
func (c Config) isLsysInstance(name string) bool {
	owner := c.LogicalSystemOf(name)
	return owner != "" && name == lsysInstance(owner)
}

// The kinds of name a logical system object carries.
type lsysKind int

const (
	lsysZoneName lsysKind = iota
	lsysAddressName
	lsysAddressRef
	lsysApplicationName
	lsysApplicationRef
	lsysScreenName
	lsysPoolName
	lsysRuleSetName
	lsysNATRuleName
)

func (k lsysKind) String() string {
	switch k {
	case lsysZoneName:
		return "zone"
	case lsysAddressName, lsysAddressRef:
		return "address"
	case lsysApplicationName, lsysApplicationRef:
		return "application"
	case lsysScreenName:
		return "screen"
	case lsysPoolName:
		return "nat pool"
	case lsysRuleSetName:
		return "nat rule-set"
	}
	return "nat rule"
}

// lsysGlobalName reports whether a reference names something every logical
// system shares: an address literal, "any" or a predefined application.
func lsysGlobalName(kind lsysKind, s string) bool {
	switch kind {
	case lsysAddressRef:
		return s == "any" || isAddressLiteral(s)
	case lsysApplicationRef:
		return s == AnyApplication || s == JunosDefaultsApplication || IsBuiltinApplication(s)
	}
	return false
}

// lsysMangle gives the stored name of a name of logical system name.
func lsysMangle(name string) func(lsysKind, string) string {
	return func(kind lsysKind, s string) string {
		if lsysGlobalName(kind, s) {
			return s
		}
		return name + "." + s
	}
}

// lsysUnmangle gives the name logical system name uses for a stored name.
func lsysUnmangle(name string) func(lsysKind, string) string {
	prefix := name + "."
	return func(_ lsysKind, s string) string { return strings.TrimPrefix(s, prefix) }
}

func lsysRenameMap[V any](m map[string]V, f func(k string, v V) (string, V)) map[string]V {
	if m == nil {
		return nil
	}
	out := make(map[string]V, len(m))
	for k, v := range m {
		nk, nv := f(k, v)
		out[nk] = nv
	}
	return out
}

// lsysRename passes every name the logical system objects of c hold through
// f. It replaces the maps and slices it changes and leaves the ones that c
// was copied from alone. A list that Normalize keeps sorted stays sorted.
func (c *Config) lsysRename(f func(lsysKind, string) string) {
	g := func(kind lsysKind, s string) string {
		if s == "" {
			return s
		}
		return f(kind, s)
	}
	list := func(kind lsysKind, in []string) []string {
		if in == nil {
			return nil
		}
		out := make([]string, len(in))
		for i, s := range in {
			out[i] = g(kind, s)
		}
		sort.Strings(out)
		return out
	}
	if c.Zones != nil {
		zones := make([]string, len(c.Zones))
		for i, z := range c.Zones {
			zones[i] = g(lsysZoneName, z)
		}
		c.Zones = zones
	}
	c.Interfaces = lsysRenameMap(c.Interfaces, func(k, v string) (string, string) {
		return k, g(lsysZoneName, v)
	})
	c.ZoneProtections = lsysRenameMap(c.ZoneProtections, func(k string, v ZoneProtection) (string, ZoneProtection) {
		v.AllowedSources = list(lsysAddressRef, v.AllowedSources)
		return g(lsysZoneName, k), v
	})
	c.ZoneScreens = lsysRenameMap(c.ZoneScreens, func(k, v string) (string, string) {
		return g(lsysZoneName, k), g(lsysScreenName, v)
	})
	c.ScreenProfiles = lsysRenameMap(c.ScreenProfiles, func(k string, v *ScreenProfile) (string, *ScreenProfile) {
		return g(lsysScreenName, k), v
	})
	c.AddressBooks = lsysRenameMap(c.AddressBooks, func(k string, v []string) (string, []string) {
		return g(lsysAddressName, k), list(lsysAddressRef, v)
	})
	c.NamedAddresses = lsysRenameMap(c.NamedAddresses, func(k string, v NamedAddress) (string, NamedAddress) {
		return g(lsysAddressName, k), v
	})
	c.AddressSets = lsysRenameMap(c.AddressSets, func(k string, v AddressSet) (string, AddressSet) {
		return g(lsysAddressName, k), AddressSet{Members: list(lsysAddressRef, v.Members)}
	})
	c.Applications = lsysRenameMap(c.Applications, func(k string, v Application) (string, Application) {
		return g(lsysApplicationName, k), v
	})
	c.ApplicationSets = lsysRenameMap(c.ApplicationSets, func(k string, v ApplicationSet) (string, ApplicationSet) {
		return g(lsysApplicationName, k), ApplicationSet{Members: list(lsysApplicationRef, v.Members)}
	})
	c.NATPools = lsysRenameMap(c.NATPools, func(k string, v NATPool) (string, NATPool) {
		return g(lsysPoolName, k), v
	})
	c.NATRuleSets = lsysRenameMap(c.NATRuleSets, func(k string, v *NATRuleSet) (string, *NATRuleSet) {
		if i := strings.IndexByte(k, '/'); i >= 0 {
			k = k[:i+1] + g(lsysRuleSetName, k[i+1:])
		}
		if v == nil {
			return k, nil
		}
		nv := *v
		nv.Name = g(lsysRuleSetName, v.Name)
		nv.FromZone = g(lsysZoneName, v.FromZone)
		nv.ToZone = g(lsysZoneName, v.ToZone)
		return k, &nv
	})
	if c.NATRules != nil {
		rules := make([]NATRule, len(c.NATRules))
		for i, n := range c.NATRules {
			n.Name = g(lsysNATRuleName, n.Name)
			n.RuleSet = g(lsysRuleSetName, n.RuleSet)
			n.FromZone = g(lsysZoneName, n.FromZone)
			n.ToZone = g(lsysZoneName, n.ToZone)
			n.InternalZone = g(lsysZoneName, n.InternalZone)
			n.ExternalZone = g(lsysZoneName, n.ExternalZone)
			n.Application = g(lsysApplicationRef, n.Application)
			n.SourceAddressBook = g(lsysAddressRef, n.SourceAddressBook)
			n.DestinationAddressBook = g(lsysAddressRef, n.DestinationAddressBook)
			n.TranslateSourcePool = g(lsysPoolName, n.TranslateSourcePool)
			n.TranslateDestinationPool = g(lsysPoolName, n.TranslateDestinationPool)
			rules[i] = n
		}
		c.NATRules = rules
	}
	if c.Policies != nil {
		policies := make([]Policy, len(c.Policies))
		for i, p := range c.Policies {
			p.FromZone = g(lsysZoneName, p.FromZone)
			p.ToZone = g(lsysZoneName, p.ToZone)
			p.Application = g(lsysApplicationRef, p.Application)
			p.SourceAddressBook = g(lsysAddressRef, p.SourceAddressBook)
			p.DestinationAddressBook = g(lsysAddressRef, p.DestinationAddressBook)
			p.SourceAddressRefs = list(lsysAddressRef, p.SourceAddressRefs)
			p.DestinationAddressRefs = list(lsysAddressRef, p.DestinationAddressRefs)
			policies[i] = p
		}
		c.Policies = policies
	}
}

func lsysSplitMap[V any](m map[string]V, take func(k string, v V) bool) (keep, out map[string]V) {
	keep = make(map[string]V, len(m))
	out = map[string]V{}
	for k, v := range m {
		if take(k, v) {
			out[k] = v
		} else {
			keep[k] = v
		}
	}
	return keep, out
}

// lsysSplit divides c by the logical system that owns each object: keep is c
// without the objects of the logical systems take accepts, and part holds
// those objects and nothing else. c itself is left as it is.
func (c Config) lsysSplit(take func(owner string) bool) (keep, part Config) {
	keep = c
	byKey := func(k string) bool { return take(c.LogicalSystemOf(k)) }
	keep.Zones, part.Zones = nil, nil
	for _, z := range c.Zones {
		if byKey(z) {
			part.Zones = append(part.Zones, z)
		} else {
			keep.Zones = append(keep.Zones, z)
		}
	}
	keep.Interfaces, part.Interfaces = lsysSplitMap(c.Interfaces, func(_, zone string) bool { return byKey(zone) })
	keep.ZoneProtections, part.ZoneProtections = lsysSplitMap(c.ZoneProtections, func(k string, _ ZoneProtection) bool { return byKey(k) })
	keep.ZoneScreens, part.ZoneScreens = lsysSplitMap(c.ZoneScreens, func(k, _ string) bool { return byKey(k) })
	keep.ScreenProfiles, part.ScreenProfiles = lsysSplitMap(c.ScreenProfiles, func(k string, _ *ScreenProfile) bool { return byKey(k) })
	keep.AddressBooks, part.AddressBooks = lsysSplitMap(c.AddressBooks, func(k string, _ []string) bool { return byKey(k) })
	keep.NamedAddresses, part.NamedAddresses = lsysSplitMap(c.NamedAddresses, func(k string, _ NamedAddress) bool { return byKey(k) })
	keep.AddressSets, part.AddressSets = lsysSplitMap(c.AddressSets, func(k string, _ AddressSet) bool { return byKey(k) })
	keep.Applications, part.Applications = lsysSplitMap(c.Applications, func(k string, _ Application) bool { return byKey(k) })
	keep.ApplicationSets, part.ApplicationSets = lsysSplitMap(c.ApplicationSets, func(k string, _ ApplicationSet) bool { return byKey(k) })
	keep.NATPools, part.NATPools = lsysSplitMap(c.NATPools, func(k string, _ NATPool) bool { return byKey(k) })
	keep.NATRuleSets, part.NATRuleSets = lsysSplitMap(c.NATRuleSets, func(k string, v *NATRuleSet) bool {
		if v != nil {
			return byKey(v.Name)
		}
		return byKey(k[strings.IndexByte(k, '/')+1:])
	})
	keep.NATRules, part.NATRules = nil, nil
	for _, n := range c.NATRules {
		if byKey(n.Name) {
			part.NATRules = append(part.NATRules, n)
		} else {
			keep.NATRules = append(keep.NATRules, n)
		}
	}
	keep.Policies, part.Policies = nil, nil
	for _, p := range c.Policies {
		if byKey(p.FromZone) {
			part.Policies = append(part.Policies, p)
		} else {
			keep.Policies = append(keep.Policies, p)
		}
	}
	return keep, part
}

// lsysPart returns the logical system objects of c and nothing else.
func (c Config) lsysPart() Config {
	return Config{
		Zones: c.Zones, Interfaces: c.Interfaces, ZoneProtections: c.ZoneProtections,
		ZoneScreens: c.ZoneScreens, ScreenProfiles: c.ScreenProfiles,
		AddressBooks: c.AddressBooks, NamedAddresses: c.NamedAddresses, AddressSets: c.AddressSets,
		Applications: c.Applications, ApplicationSets: c.ApplicationSets,
		NATPools: c.NATPools, NATRuleSets: c.NATRuleSets, NATRules: c.NATRules, Policies: c.Policies,
	}
}

// lsysPartNames describes the objects of a part, sorted.
func (c Config) lsysPartNames() []string {
	var out []string
	add := func(kind, name string) { out = append(out, fmt.Sprintf("%s %q", kind, name)) }
	for _, z := range c.Zones {
		add("zone", z)
	}
	for iface, zone := range c.Interfaces {
		add("zone", zone+"\" interface \""+iface)
	}
	for k := range c.ZoneProtections {
		add("zone protection", k)
	}
	for k := range c.ZoneScreens {
		add("zone screen", k)
	}
	for k := range c.ScreenProfiles {
		add("screen", k)
	}
	for k := range c.AddressBooks {
		add("address-book", k)
	}
	for k := range c.NamedAddresses {
		add("address", k)
	}
	for k := range c.AddressSets {
		add("address-set", k)
	}
	for k := range c.Applications {
		add("application", k)
	}
	for k := range c.ApplicationSets {
		add("application-set", k)
	}
	for k := range c.NATPools {
		add("nat pool", k)
	}
	for _, v := range c.NATRuleSets {
		if v != nil {
			add("nat rule-set", v.Name)
		}
	}
	for _, n := range c.NATRules {
		add("nat rule", n.Name)
	}
	for _, p := range c.Policies {
		add("policy", p.Key())
	}
	sort.Strings(out)
	return out
}

func lsysMergeMap[V any](dst *map[string]V, src map[string]V) {
	if len(src) == 0 {
		return
	}
	if *dst == nil {
		*dst = make(map[string]V, len(src))
	}
	for k, v := range src {
		(*dst)[k] = v
	}
}

// lsysMerge adds the objects of part to c. Zones, policies and NAT rules end
// up grouped by owner, the root system first and the logical systems in name
// order, which is the order RenderSet writes them in. The order within one
// owner is kept.
func (c *Config) lsysMerge(part Config) {
	lsysMergeMap(&c.Interfaces, part.Interfaces)
	lsysMergeMap(&c.ZoneProtections, part.ZoneProtections)
	lsysMergeMap(&c.ZoneScreens, part.ZoneScreens)
	lsysMergeMap(&c.ScreenProfiles, part.ScreenProfiles)
	lsysMergeMap(&c.AddressBooks, part.AddressBooks)
	lsysMergeMap(&c.NamedAddresses, part.NamedAddresses)
	lsysMergeMap(&c.AddressSets, part.AddressSets)
	lsysMergeMap(&c.Applications, part.Applications)
	lsysMergeMap(&c.ApplicationSets, part.ApplicationSets)
	lsysMergeMap(&c.NATPools, part.NATPools)
	lsysMergeMap(&c.NATRuleSets, part.NATRuleSets)
	zones := append(append([]string(nil), c.Zones...), part.Zones...)
	sort.SliceStable(zones, func(i, j int) bool { return c.LogicalSystemOf(zones[i]) < c.LogicalSystemOf(zones[j]) })
	c.Zones = zones
	rules := append(append([]NATRule(nil), c.NATRules...), part.NATRules...)
	sort.SliceStable(rules, func(i, j int) bool {
		return c.LogicalSystemOf(rules[i].Name) < c.LogicalSystemOf(rules[j].Name)
	})
	c.NATRules = rules
	policies := append(append([]Policy(nil), c.Policies...), part.Policies...)
	sort.SliceStable(policies, func(i, j int) bool {
		return c.LogicalSystemOf(policies[i].FromZone) < c.LogicalSystemOf(policies[j].FromZone)
	})
	c.Policies = policies
	if len(c.Zones) == 0 {
		c.Zones = nil
	}
	if len(c.NATRules) == 0 {
		c.NATRules = nil
	}
	if len(c.Policies) == 0 {
		c.Policies = nil
	}
}

func cloneStaticRoutes(in []StaticRoute) []StaticRoute {
	if len(in) == 0 {
		return nil
	}
	out := make([]StaticRoute, len(in))
	for i, r := range in {
		r.NextHops = append([]string(nil), r.NextHops...)
		out[i] = r
	}
	return out
}

// LogicalSystemConfig returns the configuration of logical system name as the
// logical system sees it: its own objects under their own names in an
// otherwise default configuration. Changing the result does not change c.
func (c Config) LogicalSystemConfig(name string) Config {
	_, part := c.lsysSplit(func(owner string) bool { return owner == name })
	part.lsysRename(lsysUnmangle(name))
	sub := NewDefault()
	sub.Zones, sub.Interfaces, sub.ZoneProtections = part.Zones, part.Interfaces, part.ZoneProtections
	sub.ZoneScreens, sub.ScreenProfiles = part.ZoneScreens, part.ScreenProfiles
	sub.AddressBooks, sub.NamedAddresses, sub.AddressSets = part.AddressBooks, part.NamedAddresses, part.AddressSets
	sub.Applications, sub.ApplicationSets = part.Applications, part.ApplicationSets
	sub.NATPools, sub.NATRuleSets, sub.NATRules, sub.Policies = part.NATPools, part.NATRuleSets, part.NATRules, part.Policies
	sub = sub.Clone()
	if inst := c.lsysInstancePtr(name); inst != nil && len(inst.StaticRoutes) > 0 {
		sub.Routing = &RoutingConfig{StaticRoutes: cloneStaticRoutes(inst.StaticRoutes)}
	}
	return sub
}

// lsysReplace stores sub as the configuration of logical system name.
func (c *Config) lsysReplace(name string, sub Config) {
	keep, _ := c.lsysSplit(func(owner string) bool { return owner == name })
	part := sub.lsysPart()
	part.lsysRename(lsysMangle(name))
	keep.lsysMerge(part)
	if inst := keep.lsysInstancePtr(name); inst != nil {
		inst.StaticRoutes = nil
		if sub.Routing != nil {
			inst.StaticRoutes = cloneStaticRoutes(sub.Routing.StaticRoutes)
		}
	}
	*c = keep
}

// lsysHeld is what lsysDetach takes out of a configuration.
type lsysHeld struct {
	systems   map[string]*LogicalSystem
	part      Config
	instances map[string]*RoutingInstance
	vrfs      map[string]VRFSpec
	ifaceVRFs map[string]string
}

// lsysDetach returns c as the root system alone: without the objects of the
// logical systems, their routing instances and the logical systems
// themselves. A command of the root system runs on that, so that it can
// neither change nor delete what a logical system owns. c is left as it is.
func (c Config) lsysDetach() (Config, lsysHeld) {
	root, part := c.lsysSplit(func(owner string) bool { return owner != "" })
	held := lsysHeld{
		systems: c.LogicalSystems, part: part,
		instances: map[string]*RoutingInstance{}, vrfs: map[string]VRFSpec{}, ifaceVRFs: map[string]string{},
	}
	root.LogicalSystems = nil
	if c.Routing != nil {
		r := *c.Routing
		if c.Routing.RoutingInstances != nil {
			r.RoutingInstances = map[string]*RoutingInstance{}
			for name, inst := range c.Routing.RoutingInstances {
				if c.isLsysInstance(name) {
					held.instances[name] = inst
				} else {
					r.RoutingInstances[name] = inst
				}
			}
		}
		root.Routing = &r
	}
	root.VRFs = make(map[string]VRFSpec, len(c.VRFs))
	root.lsysTables = map[int]bool{}
	for name, vrf := range c.VRFs {
		if c.isLsysInstance(name) {
			held.vrfs[name] = vrf
			root.lsysTables[vrf.Table] = true
		} else {
			root.VRFs[name] = vrf
		}
	}
	root.InterfaceVRFs = make(map[string]string, len(c.InterfaceVRFs))
	for iface, vrf := range c.InterfaceVRFs {
		if c.isLsysInstance(vrf) {
			held.ifaceVRFs[iface] = vrf
		} else {
			root.InterfaceVRFs[iface] = vrf
		}
	}
	return root, held
}

// lsysAttach puts back what lsysDetach took out. It fails when the root
// system has meanwhile configured something that belongs to a logical system.
func (c *Config) lsysAttach(held lsysHeld) error {
	c.lsysTables = nil
	c.LogicalSystems = held.systems
	if _, stray := c.lsysSplit(func(owner string) bool { return owner != "" }); len(stray.lsysPartNames()) > 0 {
		what := stray.lsysPartNames()[0]
		owner := c.LogicalSystemOf(what[strings.IndexByte(what, '"')+1:])
		return fmt.Errorf("%s belongs to logical system %q: configure it under \"logical-systems %s\"", what, owner, owner)
	}
	const use = "use \"logical-systems %s\" to change it"
	for name := range held.instances {
		if c.Routing != nil && c.Routing.RoutingInstances[name] != nil {
			return fmt.Errorf("routing-instance %q is the routing table of logical system %q: "+use, name, c.LogicalSystemOf(name), c.LogicalSystemOf(name))
		}
	}
	for name := range held.vrfs {
		if _, ok := c.VRFs[name]; ok {
			return fmt.Errorf("vrf %q is the routing table of logical system %q: "+use, name, c.LogicalSystemOf(name), c.LogicalSystemOf(name))
		}
	}
	for iface, vrf := range held.ifaceVRFs {
		owner := c.LogicalSystemOf(vrf)
		if other, ok := c.InterfaceVRFs[iface]; ok {
			return fmt.Errorf("interface %q belongs to logical system %q and cannot be in vrf %q", iface, owner, other)
		}
		if zone, ok := c.Interfaces[iface]; ok {
			return fmt.Errorf("interface %q belongs to logical system %q and cannot be in zone %q of the root system", iface, owner, zone)
		}
	}
	if len(held.instances) > 0 {
		lsysMergeMap(&c.ensureRouting().RoutingInstances, held.instances)
	}
	lsysMergeMap(&c.VRFs, held.vrfs)
	lsysMergeMap(&c.InterfaceVRFs, held.ifaceVRFs)
	c.lsysMerge(held.part)
	return nil
}

func isLsysKeyword(s string) bool {
	return len(s) >= 2 && strings.HasPrefix(lsysKeyword, s)
}

// lsysApply runs one configuration command. fn is the command as the root
// system of a configuration without logical systems runs it. A command under
// "logical-systems <name>" runs on the configuration of that logical system,
// and any other on the root system alone.
func (c *Config) lsysApply(verb string, args []string, fn func(*Config, []string) error) error {
	if len(args) > 0 && isLsysKeyword(args[0]) {
		return c.lsysCommand(verb, args[1:], fn)
	}
	if len(c.LogicalSystems) == 0 {
		return fn(c, args)
	}
	root, held := c.lsysDetach()
	if err := fn(&root, args); err != nil {
		return err
	}
	if err := root.lsysAttach(held); err != nil {
		return err
	}
	*c = root
	return nil
}

func (c *Config) lsysCommand(verb string, args []string, fn func(*Config, []string) error) error {
	usage := fmt.Errorf("usage: %s logical-systems <name> [interfaces <interface> unit <unit> | table <id> | security ... | applications ... | routing-options static ...]", verb)
	if len(args) == 0 {
		if verb != "delete" {
			return usage
		}
		for _, name := range c.LogicalSystemNames() {
			c.lsysRemove(name)
		}
		return nil
	}
	name, rest := args[0], args[1:]
	if err := validLogicalSystemName(name); err != nil {
		return err
	}
	_, exists := c.LogicalSystems[name]
	if !exists && verb != "set" {
		return fmt.Errorf("logical system %q is not defined", name)
	}
	if len(rest) == 0 {
		switch verb {
		case "set":
			return c.lsysCreate(name)
		case "delete":
			c.lsysRemove(name)
			return nil
		}
		return usage
	}
	kw, err := resolveKeyword(rest[0], "interfaces", "table", "security", "applications", "routing-options")
	if err != nil {
		return fmt.Errorf("logical-systems %s: %v (%s)", name, err, lsysObjectsRoot)
	}
	switch kw {
	case "interfaces", "table":
		if verb != "set" && verb != "delete" {
			return usage
		}
		if !exists {
			if err := c.lsysCreate(name); err != nil {
				return err
			}
		}
		if kw == "table" {
			return c.lsysTable(verb, name, rest[1:])
		}
		return c.lsysInterfaces(verb, name, rest[1:])
	}
	if !exists {
		if err := c.lsysCreatable(name); err != nil {
			return err
		}
	}
	rest = append([]string{kw}, rest[1:]...)
	sub := c.LogicalSystemConfig(name)
	if err := fn(&sub, rest); err != nil {
		return err
	}
	if err := lsysSubCheck(name, sub); err != nil {
		return err
	}
	if !exists {
		if err := c.lsysCreate(name); err != nil {
			return err
		}
	}
	c.lsysReplace(name, sub)
	return nil
}

// lsysCreatable reports why logical system name cannot be created: something
// of the root system already carries a name it would own.
func (c Config) lsysCreatable(name string) error {
	if err := validLogicalSystemName(name); err != nil {
		return err
	}
	if _, ok := c.LogicalSystems[name]; ok {
		return nil
	}
	probe := c
	probe.LogicalSystems = map[string]*LogicalSystem{name: {}}
	if _, part := probe.lsysSplit(func(owner string) bool { return owner == name }); len(part.lsysPartNames()) > 0 {
		return fmt.Errorf("logical system %q cannot be created: %s of the root system has a name that starts with %q", name, part.lsysPartNames()[0], name+".")
	}
	if c.Routing != nil && c.Routing.RoutingInstances[lsysInstance(name)] != nil {
		return fmt.Errorf("logical system %q cannot be created: routing-instance %q exists", name, lsysInstance(name))
	}
	if _, ok := c.VRFs[lsysInstance(name)]; ok {
		return fmt.Errorf("logical system %q cannot be created: vrf %q exists", name, lsysInstance(name))
	}
	return nil
}

func (c *Config) lsysCreate(name string) error {
	if _, ok := c.LogicalSystems[name]; ok {
		return nil
	}
	if err := c.lsysCreatable(name); err != nil {
		return err
	}
	systems := make(map[string]*LogicalSystem, len(c.LogicalSystems)+1)
	for k, v := range c.LogicalSystems {
		systems[k] = v
	}
	systems[name] = &LogicalSystem{}
	c.LogicalSystems = systems
	if c.ensureRouting().RoutingInstances == nil {
		c.Routing.RoutingInstances = map[string]*RoutingInstance{}
	}
	inst := lsysInstance(name)
	c.Routing.RoutingInstances[inst] = &RoutingInstance{Name: inst, InstanceType: "vrf", Table: c.lsysFreeTable()}
	c.syncRoutingInstanceVRF(inst)
	return nil
}

// lsysFreeTable returns the lowest routing table no VRF and no WAN link uses.
func (c Config) lsysFreeTable() int {
	used := map[int]bool{}
	for _, v := range c.VRFs {
		used[v.Table] = true
	}
	if c.Routing != nil {
		for _, link := range c.Routing.WANLinks {
			used[link.Table] = true
		}
	}
	for i := 1; i <= 65535; i++ {
		if !used[i] {
			return i
		}
	}
	return 65535
}

// lsysRemove deletes logical system name and everything it owns.
func (c *Config) lsysRemove(name string) {
	keep, _ := c.lsysSplit(func(owner string) bool { return owner == name })
	inst := lsysInstance(name)
	if keep.Routing != nil && keep.Routing.RoutingInstances != nil {
		delete(keep.Routing.RoutingInstances, inst)
		if len(keep.Routing.RoutingInstances) == 0 {
			keep.Routing.RoutingInstances = nil
		}
	}
	delete(keep.VRFs, inst)
	for iface, vrf := range keep.InterfaceVRFs {
		if vrf == inst {
			delete(keep.InterfaceVRFs, iface)
		}
	}
	systems := map[string]*LogicalSystem{}
	for k, v := range c.LogicalSystems {
		if k != name {
			systems[k] = v
		}
	}
	keep.LogicalSystems = systems
	if len(systems) == 0 {
		keep.LogicalSystems = nil
	}
	*c = keep
}

func (c *Config) lsysTable(verb, name string, args []string) error {
	if verb == "delete" {
		return fmt.Errorf("logical-systems %s: the table cannot be deleted; set another one", name)
	}
	if len(args) != 1 {
		return fmt.Errorf("usage: set logical-systems %s table <1-65535>", name)
	}
	table, err := strconv.Atoi(args[0])
	if err != nil || table < 1 || table > 65535 {
		return fmt.Errorf("logical-systems %s: table must be 1..65535", name)
	}
	inst := lsysInstance(name)
	for other, vrf := range c.VRFs {
		if other != inst && vrf.Table == table {
			return fmt.Errorf("logical-systems %s: table %d is the table of vrf %q", name, table, other)
		}
	}
	if c.Routing != nil {
		for link, wan := range c.Routing.WANLinks {
			if wan.Table == table {
				return fmt.Errorf("logical-systems %s: table %d is the table of wan link %v", name, table, link)
			}
		}
	}
	c.Routing.RoutingInstances[inst].Table = table
	c.syncRoutingInstanceVRF(inst)
	return nil
}

// lsysLogicalInterface parses "<interface> unit <unit>".
func lsysLogicalInterface(args []string) (string, error) {
	if len(args) != 3 {
		return "", fmt.Errorf("want <interface> unit <unit>")
	}
	if kw, err := resolveKeyword(args[1], "unit"); err != nil || kw != "unit" {
		return "", fmt.Errorf("want <interface> unit <unit>")
	}
	if !ifaceRe.MatchString(args[0]) {
		return "", fmt.Errorf("invalid interface name %q", args[0])
	}
	unit, err := strconv.Atoi(args[2])
	if err != nil || unit < 0 {
		return "", fmt.Errorf("invalid unit %q", args[2])
	}
	return logicalUnitName(args[0], unit), nil
}

// lsysInterfaceUnit is the reverse of logicalUnitName.
func lsysInterfaceUnit(logical string) (string, int) {
	if i := strings.LastIndexByte(logical, '.'); i > 0 {
		if unit, err := strconv.Atoi(logical[i+1:]); err == nil && unit > 0 && logical[i+1] != '0' && logical[i+1] != '+' {
			return logical[:i], unit
		}
	}
	return logical, 0
}

func (c *Config) lsysInterfaces(verb, name string, args []string) error {
	inst := c.Routing.RoutingInstances[lsysInstance(name)]
	if verb == "delete" && len(args) <= 1 {
		var left []string
		for _, iface := range inst.Interfaces {
			if parent, _ := lsysInterfaceUnit(iface); len(args) == 1 && parent != args[0] {
				left = append(left, iface)
				continue
			}
			delete(c.InterfaceVRFs, iface)
		}
		if len(args) == 1 && len(left) == len(inst.Interfaces) {
			return fmt.Errorf("logical-systems %s: interface %q is not one of its interfaces", name, args[0])
		}
		inst.Interfaces = left
		return nil
	}
	logical, err := lsysLogicalInterface(args)
	if err != nil {
		return fmt.Errorf("usage: %s logical-systems %s interfaces <interface> unit <unit> (%v)", verb, name, err)
	}
	at := -1
	for i, iface := range inst.Interfaces {
		if iface == logical {
			at = i
		}
	}
	if verb == "delete" {
		if at < 0 {
			return fmt.Errorf("logical-systems %s: interface %q is not one of its interfaces", name, logical)
		}
		inst.Interfaces = append(append([]string(nil), inst.Interfaces[:at]...), inst.Interfaces[at+1:]...)
		delete(c.InterfaceVRFs, logical)
		return nil
	}
	if at >= 0 {
		return nil
	}
	if vrf, ok := c.InterfaceVRFs[logical]; ok {
		if owner := c.InterfaceLogicalSystem(logical); owner != "" {
			return fmt.Errorf("logical-systems %s: interface %q belongs to logical system %q", name, logical, owner)
		}
		return fmt.Errorf("logical-systems %s: interface %q is in vrf %q", name, logical, vrf)
	}
	if zone, ok := c.Interfaces[logical]; ok && c.LogicalSystemOf(zone) != name {
		return fmt.Errorf("logical-systems %s: interface %q is in zone %q; take it out of the zone first", name, logical, zone)
	}
	inst.Interfaces = append(append([]string(nil), inst.Interfaces...), logical)
	sort.Strings(inst.Interfaces)
	if c.InterfaceVRFs == nil {
		c.InterfaceVRFs = map[string]string{}
	}
	c.InterfaceVRFs[logical] = lsysInstance(name)
	return nil
}

// lsysSubCheck rejects what a logical system cannot hold. sub is the
// configuration of logical system name under its own names.
func lsysSubCheck(name string, sub Config) error {
	where := "logical-systems " + name + ": "
	for _, z := range sub.Zones {
		if z == LocalZone {
			return fmt.Errorf(where+"zone %q is the firewall itself and belongs to the root system", z)
		}
	}
	for _, p := range sub.Policies {
		switch {
		case p.FromZone == LocalZone || p.ToZone == LocalZone:
			return fmt.Errorf(where+"policy %s: traffic to and from the firewall itself is controlled by the root system", p.Key())
		case p.Inspect:
			return fmt.Errorf(where+"policy %s: inspection is not available in a logical system", p.Key())
		case p.SchedulerName != "":
			return fmt.Errorf(where+"policy %s: schedulers are not available in a logical system", p.Key())
		}
	}
	for _, n := range sub.NATRules {
		for _, zone := range []string{n.FromZone, n.ToZone, n.InternalZone, n.ExternalZone} {
			if zone == LocalZone {
				return fmt.Errorf(where+"nat rule %q: the zone %q belongs to the root system", n.Name, zone)
			}
		}
	}
	for addr, v := range sub.NamedAddresses {
		if len(v.DNSNames) > 0 {
			return fmt.Errorf(where+"address %q: dns-name is not available in a logical system", addr)
		}
	}
	addressName := func(n string) error {
		if n == "any" || isAddressLiteral(n) {
			return fmt.Errorf(where+"address name %q is reserved", n)
		}
		return nil
	}
	for _, n := range sortedKeys(sub.AddressBooks) {
		if err := addressName(n); err != nil {
			return err
		}
	}
	for _, n := range sortedKeys(sub.NamedAddresses) {
		if err := addressName(n); err != nil {
			return err
		}
	}
	for _, n := range sortedKeys(sub.AddressSets) {
		if err := addressName(n); err != nil {
			return err
		}
	}
	applicationName := func(n string) error {
		if n == AnyApplication || n == JunosDefaultsApplication || IsBuiltinApplication(n) {
			return fmt.Errorf(where+"application name %q is a predefined application", n)
		}
		return nil
	}
	for _, n := range sortedKeys(sub.Applications) {
		if err := applicationName(n); err != nil {
			return err
		}
	}
	for _, n := range sortedKeys(sub.ApplicationSets) {
		if err := applicationName(n); err != nil {
			return err
		}
	}
	rest := sub
	if sub.Routing != nil {
		for _, r := range sub.Routing.StaticRoutes {
			switch {
			case r.NextTable != "":
				return fmt.Errorf(where+"route %s: next-table is not available in a logical system", r.Prefix)
			case r.BFD:
				return fmt.Errorf(where+"route %s: bfd is not available in a logical system", r.Prefix)
			}
		}
		routing := *sub.Routing
		routing.StaticRoutes = nil
		// Configuring a route fills in the defaults of the routing daemon,
		// which a logical system has no statement to change.
		routing.FRR = FRRConfig{}
		rest.Routing = &routing
		if routing.empty() {
			rest.Routing = nil
		}
	}
	empty := NewDefault()
	rest.Zones, rest.Interfaces, rest.ZoneProtections = nil, empty.Interfaces, empty.ZoneProtections
	rest.ZoneScreens, rest.ScreenProfiles = empty.ZoneScreens, empty.ScreenProfiles
	rest.AddressBooks, rest.NamedAddresses, rest.AddressSets = empty.AddressBooks, empty.NamedAddresses, empty.AddressSets
	rest.Applications, rest.ApplicationSets = empty.Applications, empty.ApplicationSets
	rest.NATPools, rest.NATRuleSets, rest.NATRules, rest.Policies = empty.NATPools, empty.NATRuleSets, nil, nil
	defaults := lsysDefaultLines()
	for _, line := range strings.Split(rest.renderSet(), "\n") {
		if line != "" && !defaults[line] {
			_, path, _ := strings.Cut(line, " ")
			return fmt.Errorf(where+"%q is configured in the root system (%s)", path, lsysObjectsRoot)
		}
	}
	return nil
}

var (
	lsysDefaultOnce sync.Once
	lsysDefaultSet  map[string]bool
)

// lsysDefaultLines returns the set lines of a configuration nobody changed.
func lsysDefaultLines() map[string]bool {
	lsysDefaultOnce.Do(func() {
		lsysDefaultSet = stringSet(strings.Split(NewDefault().renderSet(), "\n"))
	})
	return lsysDefaultSet
}

// RenderSet returns the configuration as set commands. The statements of a
// logical system follow those of the root system, under
// "logical-systems <name>" and with the names the logical system uses.
func (c Config) RenderSet() string {
	if c.lsysLocal {
		var b strings.Builder
		for _, line := range c.lsysLocalLines() {
			b.WriteString(line + "\n")
		}
		return b.String()
	}
	if len(c.LogicalSystems) == 0 {
		return c.renderSet()
	}
	root, _ := c.lsysDetach()
	root.lsysTables = nil
	var b strings.Builder
	b.WriteString(root.renderSet())
	for _, name := range c.LogicalSystemNames() {
		fmt.Fprintf(&b, "set logical-systems %s\n", name)
		for _, iface := range c.LogicalSystemInterfaces(name) {
			parent, unit := lsysInterfaceUnit(iface)
			fmt.Fprintf(&b, "set logical-systems %s interfaces %s unit %d\n", name, parent, unit)
		}
		if table := c.LogicalSystemTable(name); table > 0 {
			fmt.Fprintf(&b, "set logical-systems %s table %d\n", name, table)
		}
		for _, line := range c.LogicalSystemConfig(name).lsysLocalLines() {
			verb, path, _ := strings.Cut(line, " ")
			fmt.Fprintf(&b, "%s logical-systems %s %s\n", verb, name, path)
		}
	}
	return b.String()
}

// lsysLocalLines returns the set commands of c, the configuration of a
// logical system under its own names, without the statements that only the
// root system sets.
func (c Config) lsysLocalLines() []string {
	defaults := lsysDefaultLines()
	var out []string
	for _, line := range strings.Split(c.renderSet(), "\n") {
		if line == "" || defaults[line] {
			continue
		}
		// The set format of static routes comes with the defaults of the
		// routing daemon, which is the one of the root system.
		if _, path, _ := strings.Cut(line, " "); strings.HasPrefix(path, "routing ") {
			continue
		}
		out = append(out, line)
	}
	return out
}

// LogicalSystemView returns c as one system shows it. For the root system,
// which name "" stands for, that is c without what the logical systems own;
// their names, interfaces and routing instances stay, since the root system
// sets them. For a logical system it is LogicalSystemConfig, which RenderSet
// then writes as the logical system enters it.
func (c Config) LogicalSystemView(name string) Config {
	if name == "" {
		if len(c.LogicalSystems) == 0 {
			return c
		}
		root, _ := c.lsysSplit(func(owner string) bool { return owner != "" })
		return root
	}
	view := c.LogicalSystemConfig(name)
	view.lsysLocal = true
	return view
}

// ReplaceLogicalSystem stores sub, the configuration of logical system name
// under its own names, in place of what the logical system has in c. Its
// interfaces and its routing table are left as they are.
func (c *Config) ReplaceLogicalSystem(name string, sub Config) error {
	if _, ok := c.LogicalSystems[name]; !ok {
		return fmt.Errorf("logical system %q is not defined", name)
	}
	if err := lsysSubCheck(name, sub); err != nil {
		return err
	}
	// An interface of another system would be taken from its zone there.
	given := stringSet(c.LogicalSystemInterfaces(name))
	for _, iface := range sortedKeys(sub.Interfaces) {
		if !given[iface] {
			return fmt.Errorf("logical-systems %s: zone %q: interface %q is not an interface of the logical system (the root system gives it with \"set logical-systems %s interfaces <interface> unit <unit>\")", name, sub.Interfaces[iface], iface, name)
		}
	}
	next := c.Clone()
	next.lsysReplace(name, sub)
	*c = next
	return nil
}

// DiffOutsideLogicalSystem returns the difference from c to other in what
// logical system name does not own: the root system, the other logical
// systems, and the interfaces and routing table of name. It is "" when other
// differs from c in the configuration of name alone.
func (c Config) DiffOutsideLogicalSystem(other Config, name string) string {
	probe := other.Clone()
	if _, ok := probe.LogicalSystems[name]; ok {
		probe.lsysReplace(name, c.LogicalSystemConfig(name))
	}
	return Diff(c, probe)
}

// LogicalSystemLocalText returns text with the names of the objects of
// logical system name as the logical system spells them.
func LogicalSystemLocalText(name, text string) string {
	if name == "" || !strings.Contains(text, name+".") {
		return text
	}
	prefix := name + "."
	var b strings.Builder
	for i := 0; i < len(text); {
		if strings.HasPrefix(text[i:], prefix) && (i == 0 || !lsysNameByte(text[i-1])) {
			i += len(prefix)
			// The name that follows is one word, whatever it holds.
			for i < len(text) && lsysNameByte(text[i]) {
				b.WriteByte(text[i])
				i++
			}
			continue
		}
		b.WriteByte(text[i])
		i++
	}
	return b.String()
}

func lsysNameByte(c byte) bool {
	return c == '.' || c == '_' || c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// Validate checks the configuration. With logical systems it also checks that
// each of them is complete and that nothing crosses from one system into
// another.
func (c Config) Validate() error {
	if len(c.LogicalSystems) == 0 {
		return c.validateSystemScopes(c.validate())
	}
	if err := c.validateLogicalSystems(); err != nil {
		return err
	}
	if err := c.validate(); err != nil {
		return err
	}
	root, _ := c.lsysSplit(func(owner string) bool { return owner != "" })
	if err := root.validate(); err != nil {
		return fmt.Errorf("%v%s", err, lsysOutsideSuffix)
	}
	return c.validateSystemScopes(nil)
}

func (c Config) validateLogicalSystems() error {
	if len(c.LogicalSystems) > lsysMaxSystems {
		return fmt.Errorf("%d logical systems are configured, more than the %d the firewall holds", len(c.LogicalSystems), lsysMaxSystems)
	}
	assigned := map[string]string{}
	for _, name := range c.LogicalSystemNames() {
		if err := validLogicalSystemName(name); err != nil {
			return err
		}
		where := "logical-systems " + name + ": "
		inst := c.lsysInstancePtr(name)
		if inst == nil {
			return fmt.Errorf(where+"routing-instance %q is missing", lsysInstance(name))
		}
		if inst.InstanceType != "vrf" || inst.Table < 1 {
			return fmt.Errorf(where+"routing-instance %q must be a vrf with a table", lsysInstance(name))
		}
		if vrf, ok := c.VRFs[lsysInstance(name)]; !ok || vrf.Table != inst.Table {
			return fmt.Errorf(where+"vrf %q does not match its routing-instance", lsysInstance(name))
		}
		for _, iface := range inst.Interfaces {
			if c.InterfaceVRFs[iface] != lsysInstance(name) {
				return fmt.Errorf(where+"interface %q is in vrf %q", iface, c.InterfaceVRFs[iface])
			}
			if zone, ok := c.Interfaces[iface]; ok && c.LogicalSystemOf(zone) != name {
				return fmt.Errorf(where+"interface %q is in zone %q, which is outside the logical system", iface, zone)
			}
			assigned[iface] = name
		}
	}
	// A bridged or bonded interface forwards outside the routing table that
	// keeps the logical system apart.
	for _, name := range sortedKeys(c.BridgeDomains) {
		if bd := c.BridgeDomains[name]; bd != nil {
			for _, member := range bd.Members {
				if owner := assigned[member]; owner != "" {
					return fmt.Errorf("interface %q belongs to logical system %q and cannot be a member of bridge-domain %q", member, owner, name)
				}
			}
		}
	}
	for _, name := range sortedKeys(c.Bonds) {
		for _, member := range c.Bonds[name].Members {
			if owner := assigned[member]; owner != "" {
				return fmt.Errorf("interface %q belongs to logical system %q and cannot be a member of bond %q", member, owner, name)
			}
		}
	}
	for iface, vrf := range c.InterfaceVRFs {
		if c.isLsysInstance(vrf) && assigned[iface] != c.LogicalSystemOf(vrf) {
			return fmt.Errorf("interface %q is in vrf %q, which is the table of logical system %q: use \"set logical-systems %s interfaces\"", iface, vrf, c.LogicalSystemOf(vrf), c.LogicalSystemOf(vrf))
		}
	}
	for _, name := range c.LogicalSystemNames() {
		where := "logical-systems " + name + ": "
		_, part := c.lsysSplit(func(owner string) bool { return owner == name })
		var bad error
		unmangle, mangle := lsysUnmangle(name), lsysMangle(name)
		part.lsysRename(func(kind lsysKind, s string) string {
			if bad == nil && mangle(kind, unmangle(kind, s)) != s {
				bad = fmt.Errorf(where+"%s %q is not one of its own", kind, s)
			}
			return s
		})
		if bad != nil {
			return bad
		}
		for _, iface := range sortedKeys(part.Interfaces) {
			if assigned[iface] != name {
				return fmt.Errorf(where+"zone %q: interface %q is not an interface of the logical system (the root system gives it with \"set logical-systems %s interfaces <interface> unit <unit>\")", c.LogicalSystemLocalName(part.Interfaces[iface]), iface, name)
			}
		}
		for _, z := range part.Zones {
			if len(z) > lsysMaxZoneName {
				return fmt.Errorf(where+"zone name %q is too long (%d characters with the logical system, at most %d)", c.LogicalSystemLocalName(z), len(z), lsysMaxZoneName)
			}
		}
		for _, p := range part.Policies {
			if key := p.CommentKey(); len(key) > lsysMaxPolicyKey {
				return fmt.Errorf(where+"policy %s: the zone and policy names are too long (%d characters with the logical system, at most %d)", p.Name, len(key), lsysMaxPolicyKey)
			}
		}
		for _, n := range part.NATRules {
			if len(n.Name) > lsysMaxNATName {
				return fmt.Errorf(where+"nat rule name %q is too long (%d characters with the logical system, at most %d)", c.LogicalSystemLocalName(n.Name), len(n.Name), lsysMaxNATName)
			}
		}
		if err := lsysSubCheck(name, c.LogicalSystemConfig(name)); err != nil {
			return err
		}
	}
	return nil
}

// lsysPath splits the tokens of a set path into the logical system it is
// under, if any, and the path within that system.
func lsysPath(tokens []string) (string, []string) {
	if len(tokens) >= 2 && tokens[0] == lsysKeyword {
		return tokens[1], tokens[2:]
	}
	return "", tokens
}
