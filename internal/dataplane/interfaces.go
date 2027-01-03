package dataplane

import (
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/akam1o/arca-firewall/internal/config"
)

// HostInterfaceArgs keeps creation during reconciliation and HA promotion in sync.
func HostInterfaceArgs(linux string) []string {
	args := []string{"create", "host-interface"}
	// "default" delegates to VPP (TPACKET_V3 on 26.10).
	if os.Getenv("ARCA_VPP_AF_PACKET") != "default" {
		args = append(args, "v2")
	}
	// Without the Linux qdisc a busy NIC makes sendto() fail, and VPP sends
	// the rest of the TX ring only with the next packet for the interface.
	return append(args, "name", linux, "qdisc-bypass-disable")
}

type interfacePlan struct {
	Name        string
	Kind        string // host, bond, tunnel
	LinuxIf     string
	MTU         int
	BondMode    string
	Members     []string
	Source      string
	Destination string
	Protocol    string
	Addrs       []string
	Subs        []*subinterfacePlan
}

type subinterfacePlan struct {
	Name   string
	Parent string
	SubID  int
	VLANID int
	MTU    int
	Addrs  []string
}

func unitAddrList(unit *config.InterfaceUnit) []string {
	if unit == nil {
		return nil
	}
	var out []string
	fams := make([]string, 0, len(unit.Families))
	for fam := range unit.Families {
		fams = append(fams, fam)
	}
	sort.Strings(fams)
	for _, fam := range fams {
		addrs := append([]string(nil), unit.Families[fam]...)
		sort.Strings(addrs)
		out = append(out, addrs...)
	}
	return out
}

func addPlanAddrs(plan *interfacePlan, ic *config.InterfaceConfig, unit *config.InterfaceUnit) {
	plan.Addrs = append(plan.Addrs, unitAddrList(unit)...)
}

func unitAddresses(ic *config.InterfaceConfig) []string {
	if ic == nil {
		return nil
	}
	var out []string
	for _, num := range sortedUnitNumbers(ic) {
		u := ic.Units[num]
		if u == nil {
			continue
		}
		fams := make([]string, 0, len(u.Families))
		for fam := range u.Families {
			fams = append(fams, fam)
		}
		sort.Strings(fams)
		for _, fam := range fams {
			addrs := append([]string(nil), u.Families[fam]...)
			sort.Strings(addrs)
			out = append(out, addrs...)
		}
	}
	return out
}

func sortedUnitNumbers(ic *config.InterfaceConfig) []int {
	if ic == nil {
		return nil
	}
	nums := make([]int, 0, len(ic.Units))
	for n := range ic.Units {
		nums = append(nums, n)
	}
	sort.Ints(nums)
	return nums
}

func logicalUnitName(parent string, unit int) string {
	if unit == 0 {
		return parent
	}
	return parent + "." + strconv.Itoa(unit)
}

func planKind(name string, cfg config.Config) string {
	if _, ok := cfg.Bonds[name]; ok {
		return "bond"
	}
	if strings.HasPrefix(name, "ae") || strings.HasPrefix(name, "bond") {
		return "bond"
	}
	if strings.HasPrefix(name, "st") {
		return "tunnel"
	}
	return "host"
}

func hostLinuxIf(name string, ic *config.InterfaceConfig) string {
	if ic != nil && ic.HostInterface != "" {
		return ic.HostInterface
	}
	if strings.HasPrefix(name, "host-") {
		return strings.TrimPrefix(name, "host-")
	}
	if strings.Contains(name, "/") {
		return ""
	}
	return name
}

func buildInterfacePlans(cfg config.Config) []*interfacePlan {
	plans := map[string]*interfacePlan{}
	ensure := func(name string) *interfacePlan {
		if p, ok := plans[name]; ok {
			return p
		}
		p := &interfacePlan{Name: name, Kind: planKind(name, cfg)}
		plans[name] = p
		return p
	}
	// Explicit integrated interface configurations (skip VLAN logical names;
	// they are handled as subinterfaces below).
	for name, ic := range cfg.InterfaceConfigs {
		if ic == nil {
			continue
		}
		if _, isVLAN := cfg.VLANs[name]; isVLAN || strings.Contains(name, ".") {
			continue
		}
		p := ensure(name)
		p.MTU = ic.MTU
		if p.Kind == "host" {
			p.LinuxIf = hostLinuxIf(name, ic)
		}
		if ic.Tunnel != nil {
			p.Kind = "tunnel"
			p.Source = ic.Tunnel.Source
			p.Destination = ic.Tunnel.Destination
			p.Protocol = ic.Tunnel.Protocol
		}
		for _, num := range sortedUnitNumbers(ic) {
			u := ic.Units[num]
			if u == nil {
				continue
			}
			if num == 0 && u.VLANID == 0 {
				addPlanAddrs(p, ic, u)
				continue
			}
			sub := &subinterfacePlan{
				Name:   logicalUnitName(name, num),
				Parent: name,
				SubID:  num,
				VLANID: u.VLANID,
				MTU:    ic.MTU,
				Addrs:  unitAddrList(u),
			}
			p.Subs = append(p.Subs, sub)
		}
	}
	// Bond definitions (both legacy and aggregated ethernet).
	for name, bond := range cfg.Bonds {
		p := ensure(name)
		p.Kind = "bond"
		p.BondMode = bond.Mode
		if p.BondMode == "" {
			p.BondMode = "active"
		}
		for _, m := range bond.Members {
			found := false
			for _, existing := range p.Members {
				if existing == m {
					found = true
				}
			}
			if !found {
				p.Members = append(p.Members, m)
			}
			mp := ensure(m)
			if mp.Kind == "bond" {
				// A member name matching ae/bond is still a member host
				// interface only if explicitly configured as an aggregate.
				if _, isBond := cfg.Bonds[m]; !isBond {
					mp.Kind = "host"
				}
			}
			if mp.LinuxIf == "" && mp.Kind == "host" {
				mp.LinuxIf = hostLinuxIf(m, cfg.InterfaceConfigs[m])
			}
		}
	}
	// Existing zone-assigned host-* interfaces should also be restored after
	// VPP restarts.
	for name := range cfg.Interfaces {
		if _, isVLAN := cfg.VLANs[name]; isVLAN || strings.Contains(name, ".") {
			continue
		}
		if _, ok := plans[name]; ok {
			continue
		}
		if strings.HasPrefix(name, "host-") || strings.HasPrefix(name, "ae") || strings.HasPrefix(name, "st") {
			p := ensure(name)
			if p.Kind == "host" {
				p.LinuxIf = hostLinuxIf(name, cfg.InterfaceConfigs[name])
			}
		}
	}
	// Legacy VLAN entries map to subinterfaces under their parent.
	for name, v := range cfg.VLANs {
		parent := ensure(v.Parent)
		if parent.Kind == "host" && parent.LinuxIf == "" {
			parent.LinuxIf = hostLinuxIf(v.Parent, cfg.InterfaceConfigs[v.Parent])
		}
		subID := v.Unit
		if subID == 0 {
			if v.Junos && v.Unit == 0 {
				subID = v.ID
			} else if idx := strings.LastIndex(name, "."); idx >= 0 {
				if n, err := strconv.Atoi(name[idx+1:]); err == nil {
					subID = n
				}
			}
			if subID == 0 {
				subID = v.ID
			}
		}
		if subID == 0 {
			subID = v.ID
		}
		var existing *subinterfacePlan
		for _, s := range parent.Subs {
			if s.Name == name {
				existing = s
				break
			}
		}
		if existing == nil {
			sub := &subinterfacePlan{Name: name, Parent: v.Parent, SubID: subID, VLANID: v.ID}
			if ic := cfg.InterfaceConfigs[name]; ic != nil {
				sub.MTU = ic.MTU
				sub.Addrs = unitAddresses(ic)
			}
			parent.Subs = append(parent.Subs, sub)
		} else if existing.VLANID == 0 {
			existing.VLANID = v.ID
		}
	}
	// Ensure every subinterface parent plan exists (including parents only
	// referenced by InterfaceConfigs units).
	for _, p := range plans {
		for _, s := range p.Subs {
			if s.Parent == "" {
				s.Parent = p.Name
			}
		}
	}
	names := make([]string, 0, len(plans))
	for name := range plans {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]*interfacePlan, 0, len(names))
	for _, name := range names {
		out = append(out, plans[name])
	}
	return out
}

func parseInterfaceNames(out string) map[string]bool {
	names := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		if fields[2] != "up" && fields[2] != "down" {
			continue
		}
		names[fields[0]] = true
	}
	return names
}

func (d *VPPDataPlane) showInterfaceNames() (map[string]bool, error) {
	out, err := d.vppctl("show", "interface")
	if err != nil {
		return nil, err
	}
	return parseInterfaceNames(out), nil
}

func benignVPPError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "already exists") || strings.Contains(msg, "already present") || strings.Contains(msg, "already has") || strings.Contains(msg, "exists")
}

var addressConflict = regexp.MustCompile(`failed to add (\S+) (?:on \S+ )?which conflicts with (\S+) for interface (\S+)$`)

// addressAlreadySet reports whether VPP refused an address because the
// interface already has it. VPP words that as a conflict between the prefix
// and itself on the same interface.
func addressAlreadySet(out, name, addr string) bool {
	m := addressConflict.FindStringSubmatch(strings.TrimSpace(out))
	if m == nil || m[3] != name {
		return false
	}
	want, err := netip.ParsePrefix(addr)
	if err != nil {
		return false
	}
	for _, reported := range m[1:3] {
		if got, err := netip.ParsePrefix(reported); err != nil || got != want {
			return false
		}
	}
	return true
}

// addInterfaceAddress gives an interface an address. An address the interface
// already has is left alone; a conflict with another prefix or another
// interface of the same table is an error.
func (d *VPPDataPlane) addInterfaceAddress(name, addr string) error {
	out, err := d.vppctl("set", "interface", "ip", "address", name, addr)
	if err == nil && addressAlreadySet(out, name, addr) {
		return nil
	}
	if err := commandError(out, err); err != nil && !benignVPPError(err) {
		return err
	}
	return nil
}

func (d *VPPDataPlane) vppCommand(args ...string) error {
	out, err := d.vppctl(args...)
	if err := commandError(out, err); err != nil && !benignVPPError(err) {
		return err
	}
	return nil
}

func (d *VPPDataPlane) ensureTunnelInterface(name, src, dst string) error {
	if _, exists := d.interfaceIndexByName(name); exists {
		return nil
	}
	out, err := d.vppctl("create", "ipip", "tunnel", "src", src, "dst", dst)
	if err := commandError(out, err); err != nil && !benignVPPError(err) {
		return fmt.Errorf("create tunnel %s: %w", name, err)
	}
	renamed := false
	if idx, ok := d.findIPIPTunnel(src, dst); ok {
		if cur, ok := d.interfaceNameByIndex(idx); ok && cur != "" && cur != name {
			if err := d.vppCommand("set", "interface", "name", cur, name); err != nil {
				return fmt.Errorf("rename tunnel %s to %s: %w", cur, name, err)
			}
			renamed = true
		} else if cur == name {
			renamed = true
		}
	}
	if !renamed {
		// Best-effort fallback for the first IPIP tunnel created by VPP.
		_ = d.vppCommand("set", "interface", "name", "ipip0", name)
	}
	return nil
}

// bondVPPMode maps the configured LACP mode to the VPP bond mode and to the
// member option of "bond add". VPP has no per-bond LACP activity setting:
// "passive" is a member option, and a static aggregate ("on") is an xor bond.
func bondVPPMode(mode string) (vppMode string, passive bool, err error) {
	switch mode {
	case "", "active":
		return "lacp", false, nil
	case "passive":
		return "lacp", true, nil
	case "on":
		return "xor", false, nil
	}
	return "", false, fmt.Errorf("lacp mode %q has no VPP bond mode (want active, passive or on)", mode)
}

func trailingID(name string) int {
	i := len(name)
	for i > 0 && name[i-1] >= '0' && name[i-1] <= '9' {
		i--
	}
	if i == len(name) {
		return 0
	}
	n, err := strconv.Atoi(name[i:])
	if err != nil {
		return 0
	}
	return n
}

// reconcileInterfaces creates/restores configured VPP interfaces, addresses,
// MTU, VLAN subinterfaces, aggregates, tunnels and bridge domains before policy
// is loaded.
func (d *VPPDataPlane) reconcileInterfaces(cfg config.Config) error {
	return d.reconcileInterfacesWithPrevious(cfg, config.Config{})
}

func (d *VPPDataPlane) reconcileInterfacesWithPrevious(cfg, previous config.Config) error {
	// The tables exist before an interface is moved into one, and an
	// interface is moved before it gets an address: VPP installs the
	// connected routes in the table the interface is in at that moment.
	if err := d.ensureFIBTables(cfg); err != nil {
		return err
	}
	binder, err := d.newVRFBinder(cfg, previous)
	if err != nil {
		return err
	}
	plans := buildInterfacePlans(cfg)
	if len(plans) == 0 {
		return binder.bindRest()
	}
	live, err := d.showInterfaceNames()
	if err != nil {
		return fmt.Errorf("show interface: %w", err)
	}
	available := map[string]bool{}
	for name := range live {
		available[name] = true
	}
	// Pass 1: create base interfaces in dependency-friendly order.
	for _, p := range plans {
		if p.Kind == "host" {
			if available[p.Name] {
				continue
			}
			linux := p.LinuxIf
			if linux == "" {
				linux = hostLinuxIf(p.Name, cfg.InterfaceConfigs[p.Name])
			}
			if linux == "" {
				continue
			}
			_, _ = d.run("ip", "link", "set", linux, "up")
			if err := d.vppCommand(HostInterfaceArgs(linux)...); err != nil && !benignVPPError(err) {
				return fmt.Errorf("create host-interface %s: %w", linux, err)
			}
			defaultName := "host-" + linux
			if p.Name != defaultName {
				if err := d.vppCommand("set", "interface", "name", defaultName, p.Name); err != nil && !benignVPPError(err) {
					return fmt.Errorf("rename %s to %s: %w", defaultName, p.Name, err)
				}
			}
			available[p.Name] = true
			binder.forget(p.Name)
		}
	}
	for _, p := range plans {
		if p.Kind == "bond" {
			mode, passive, err := bondVPPMode(p.BondMode)
			if err != nil {
				return fmt.Errorf("bond %s: %w", p.Name, err)
			}
			if old, ok := previous.Bonds[p.Name]; ok && available[p.Name] {
				oldMode, oldPassive, err := bondVPPMode(old.Mode)
				switch {
				case err != nil || oldMode != mode:
					// VPP fixes the bond mode at creation, so the aggregate is recreated.
					if err := d.vppCommand("delete", "bond", p.Name); err != nil {
						return fmt.Errorf("recreate bond %s for lacp mode %s: %w", p.Name, p.BondMode, err)
					}
					delete(available, p.Name)
					for _, s := range p.Subs {
						delete(available, s.Name)
					}
				case oldPassive != passive:
					// Active/passive is a per-member setting; detach so pass 2 re-adds with the new one.
					for _, m := range old.Members {
						if err := d.vppCommand("bond", "del", m); err != nil {
							return fmt.Errorf("bond del %s for lacp mode %s: %w", m, p.BondMode, err)
						}
					}
				}
			}
			if available[p.Name] {
				continue
			}
			id := trailingID(p.Name)
			if err := d.vppCommand("create", "bond", "mode", mode, "id", strconv.Itoa(id)); err != nil && !benignVPPError(err) {
				return fmt.Errorf("create bond %s: %w", p.Name, err)
			}
			actual := "BondEthernet" + strconv.Itoa(id)
			if actual != p.Name {
				if err := d.vppCommand("set", "interface", "name", actual, p.Name); err != nil && !benignVPPError(err) {
					return fmt.Errorf("rename %s to %s: %w", actual, p.Name, err)
				}
			}
			available[p.Name] = true
			binder.forget(p.Name)
			for _, s := range p.Subs {
				binder.forget(s.Name)
			}
		}
	}
	for _, p := range plans {
		if p.Kind == "tunnel" {
			if available[p.Name] {
				continue
			}
			if p.Source == "" || p.Destination == "" {
				continue
			}
			if err := d.ensureTunnelInterface(p.Name, p.Source, p.Destination); err != nil {
				return err
			}
			available[p.Name] = true
			binder.forget(p.Name)
		}
	}
	// Pass 2: configure base interfaces and aggregate members.
	for _, p := range plans {
		if !available[p.Name] {
			continue
		}
		if p.Kind == "bond" {
			members := append([]string(nil), p.Members...)
			sort.Strings(members)
			_, passive, err := bondVPPMode(p.BondMode)
			if err != nil {
				return fmt.Errorf("bond %s: %w", p.Name, err)
			}
			for _, m := range members {
				args := []string{"bond", "add", p.Name, m}
				if passive {
					args = append(args, "passive")
				}
				if err := d.vppCommand(args...); err != nil && !benignVPPError(err) {
					return fmt.Errorf("bond add %s %s: %w", p.Name, m, err)
				}
			}
		}
		if p.MTU > 0 {
			if err := d.vppCommand("set", "interface", "mtu", "packet", strconv.Itoa(p.MTU), p.Name); err != nil {
				return fmt.Errorf("set mtu %s: %w", p.Name, err)
			}
		}
		if err := binder.bind(p.Name); err != nil {
			return err
		}
		addrs := append([]string(nil), p.Addrs...)
		sort.Strings(addrs)
		for _, addr := range addrs {
			if err := d.addInterfaceAddress(p.Name, addr); err != nil {
				return fmt.Errorf("set address %s %s: %w", p.Name, addr, err)
			}
		}
		if err := d.vppCommand("set", "interface", "state", p.Name, "up"); err != nil && !benignVPPError(err) {
			return fmt.Errorf("set state %s: %w", p.Name, err)
		}
	}
	// Pass 3: create/configure subinterfaces after parents and bonds exist.
	for _, p := range plans {
		if !available[p.Name] {
			continue
		}
		for _, s := range p.Subs {
			if !available[s.Name] {
				args := []string{"create", "sub-interfaces", s.Parent, strconv.Itoa(s.SubID)}
				if s.VLANID != 0 && s.VLANID != s.SubID {
					args = append(args, "dot1q", strconv.Itoa(s.VLANID), "exact-match")
				}
				if err := d.vppCommand(args...); err != nil && !benignVPPError(err) {
					return fmt.Errorf("create subinterface %s: %w", s.Name, err)
				}
				available[s.Name] = true
				binder.forget(s.Name)
			}
			if err := binder.bind(s.Name); err != nil {
				return err
			}
			if s.MTU > 0 {
				if err := d.vppCommand("set", "interface", "mtu", "packet", strconv.Itoa(s.MTU), s.Name); err != nil && !benignVPPError(err) {
					return fmt.Errorf("set mtu %s: %w", s.Name, err)
				}
			}
			addrs := append([]string(nil), s.Addrs...)
			sort.Strings(addrs)
			for _, addr := range addrs {
				if err := d.addInterfaceAddress(s.Name, addr); err != nil {
					return fmt.Errorf("set address %s %s: %w", s.Name, addr, err)
				}
			}
			if err := d.vppCommand("set", "interface", "state", s.Name, "up"); err != nil && !benignVPPError(err) {
				return fmt.Errorf("set state %s: %w", s.Name, err)
			}
		}
	}
	if err := binder.bindRest(); err != nil {
		return err
	}
	if err := d.reconcileBridgeDomains(cfg, previous); err != nil {
		return err
	}
	return nil
}

func bridgeMembership(cfg config.Config) map[string]int {
	out := map[string]int{}
	for _, bd := range cfg.BridgeDomains {
		if bd == nil {
			continue
		}
		for _, member := range bd.Members {
			out[member] = bd.DomainID
		}
	}
	return out
}

// reconcileBridgeDomains attaches bridge-domain members in VPP and detaches
// interfaces that were removed from a previously committed bridge domain.
// Each bridge domain is provisioned as a separate VPP L2 bridge, preserving
// VLAN isolation when members are dot1q subinterfaces.
func (d *VPPDataPlane) reconcileBridgeDomains(cfg, previous config.Config) error {
	desired := bridgeMembership(cfg)
	old := bridgeMembership(previous)
	for member, oldID := range old {
		if newID, ok := desired[member]; ok && newID == oldID {
			continue
		}
		if err := d.vppCommand("set", "interface", "l3", member); err != nil && !benignVPPError(err) {
			return fmt.Errorf("detach bridge member %s: %w", member, err)
		}
	}
	type attach struct {
		member string
		id     int
	}
	attaches := make([]attach, 0, len(desired))
	for member, id := range desired {
		attaches = append(attaches, attach{member: member, id: id})
	}
	sort.Slice(attaches, func(i, j int) bool {
		if attaches[i].id != attaches[j].id {
			return attaches[i].id < attaches[j].id
		}
		return attaches[i].member < attaches[j].member
	})
	for _, a := range attaches {
		if err := d.vppCommand("set", "interface", "l2", "bridge", a.member, strconv.Itoa(a.id)); err != nil && !benignVPPError(err) {
			return fmt.Errorf("attach bridge member %s to domain %d: %w", a.member, a.id, err)
		}
	}
	return nil
}

// RecoverInterfaces restores configured interfaces and zone/policy bindings
// after a VPP restart. It is a no-op while all managed interfaces and the VPP
// plugin configuration are already present.
func (d *VPPDataPlane) RecoverInterfaces(cfg config.Config) error {
	plans := buildInterfacePlans(cfg)
	if len(plans) == 0 && len(fibTables(cfg)) == 0 {
		return d.reconcileBridgeDomains(cfg, config.Config{})
	}
	live, err := d.showInterfaceNames()
	if err != nil {
		return fmt.Errorf("show interface: %w", err)
	}
	missing := false
	for _, p := range plans {
		if !live[p.Name] {
			missing = true
		}
		for _, s := range p.Subs {
			if !live[s.Name] {
				missing = true
			}
		}
	}
	wgMissing := false
	for _, wg := range cfg.ActiveWireGuardInterfaces() {
		if !live[wg.Name] {
			wgMissing = true
			missing = true
		}
	}
	pluginOK := true
	out, err := d.vppctl("arca-fw", "show", "rules")
	if err != nil || !strings.Contains(out, "STATS") {
		pluginOK = false
	}
	if !missing && pluginOK && !d.missingFIBTable(cfg) {
		return nil
	}
	// VPP has lost its state: nothing this data plane created or installed
	// is there any more, so the tables are created again and the next route
	// synchronization installs every route.
	d.fibTables = nil
	d.routedPrefixes = nil
	d.routeResync = true
	if err := d.reconcileInterfacesWithPrevious(cfg, config.Config{}); err != nil {
		return err
	}
	if wgMissing {
		if err := d.reconcileWireGuard(cfg, config.Config{}); err != nil {
			return err
		}
	}
	if missing || !pluginOK {
		if d.ConfigPath == "" {
			d.ConfigPath = "/run/arca-firewall/vpp.conf"
		}
		if err := d.loadVPPConfig(d.ConfigPath, RenderVPPConfig(cfg)); err != nil {
			return err
		}
	}
	return nil
}
