package dataplane

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"math"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/routing"
)

// VPPDataPlane applies transit policies and NAT through the VPP arca-fw
// plugin, and management (to-zone local) policies through the Linux nftables
// management plane.
type VPPDataPlane struct {
	binary               *VPPBinaryMonitor
	lease                *writeSocket
	blocks               *writeSocket
	flows                *writeSocket
	delta                *writeSocket
	VppctlPath           string
	VtyshPath            string
	NftPath              string
	ConntrackPath        string
	ConfigPath           string
	FailClosedConfigPath string
	// Runner is replaceable in tests. If nil, commands are executed directly.
	Runner             func(name string, args ...string) ([]byte, error)
	ipsecDirty         bool
	routedPrefixes     map[string]map[string]routePath
	routeSyncErr       error
	routeResync        bool
	fibTables          map[int]bool
	appliedConfig      config.Config
	policyRoutes       []routing.PolicyRoute
	policyRoutesSynced bool
	hasApplied         bool
	nat64Applied       bool
	npt66Applied       bool
}

// NewVPPDataPlane returns the production VPP + Linux management data plane.
func NewVPPDataPlane() *VPPDataPlane {
	return &VPPDataPlane{
		binary:               NewVPPSocketMonitor("/run/vpp/api.sock"),
		lease:                &writeSocket{path: "/run/vpp/api.sock"},
		blocks:               &writeSocket{path: "/run/vpp/api.sock"},
		flows:                &writeSocket{path: "/run/vpp/api.sock"},
		delta:                &writeSocket{path: "/run/vpp/api.sock"},
		VppctlPath:           "vppctl",
		VtyshPath:            "vtysh",
		NftPath:              "nft",
		ConntrackPath:        "conntrack",
		ConfigPath:           "/run/arca-firewall/vpp.conf",
		FailClosedConfigPath: "/run/arca-firewall/vpp-failclosed.conf",
	}
}

func (d *VPPDataPlane) Close() error {
	if d.flows != nil {
		d.flows.close()
	}
	if d.delta != nil {
		d.delta.close()
	}
	if d.blocks != nil {
		d.blocks.close()
	}
	if d.lease != nil {
		d.lease.close()
	}
	if d.binary != nil {
		return d.binary.Close()
	}
	return nil
}

func (d *VPPDataPlane) run(name string, args ...string) ([]byte, error) {
	return d.runLine(name, commandLine{args: args})
}

// redactedValue replaces a secret wherever a command is reported.
const redactedValue = "********"

// commandLine is a command's arguments together with the positions of the
// ones that carry secrets. Those values reach the program unchanged and are
// replaced in the error built for a failed command and in whatever the
// program printed.
type commandLine struct {
	args   []string
	secret []int
}

func newCommandLine(args ...string) commandLine {
	return commandLine{args: args}
}

func (c commandLine) add(args ...string) commandLine {
	c.args = append(c.args, args...)
	return c
}

func (c commandLine) addSecret(value string) commandLine {
	c.secret = append(c.secret, len(c.args))
	c.args = append(c.args, value)
	return c
}

// shown returns the arguments with the secret ones replaced.
func (c commandLine) shown() []string {
	out := append([]string(nil), c.args...)
	for _, i := range c.secret {
		if i >= 0 && i < len(out) {
			out[i] = redactedValue
		}
	}
	return out
}

// scrub replaces the secret argument values in text printed by the command.
func (c commandLine) scrub(text string) string {
	for _, i := range c.secret {
		if i >= 0 && i < len(c.args) && c.args[i] != "" {
			text = strings.ReplaceAll(text, c.args[i], redactedValue)
		}
	}
	return text
}

func (d *VPPDataPlane) runLine(name string, line commandLine) ([]byte, error) {
	if d.Runner != nil {
		out, err := d.Runner(name, line.args...)
		if len(line.secret) == 0 {
			return out, err
		}
		if err != nil {
			err = fmt.Errorf("%s", line.scrub(err.Error()))
		}
		return []byte(line.scrub(string(out))), err
	}
	cmd := exec.Command(name, line.args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if len(line.secret) > 0 {
		out = []byte(line.scrub(string(out)))
	}
	if err != nil {
		return out, fmt.Errorf("%s %s: %v: %s", name, strings.Join(line.shown(), " "), err, line.scrub(strings.TrimSpace(stderr.String())))
	}
	return out, nil
}

func (d *VPPDataPlane) loadVPPConfig(path, text string) error {
	return d.loadVPPConfigMode(path, text, false)
}

// loadVPPConfigMode writes the plugin configuration and loads it with either
// the full `load` command or the incremental `update` command. Incremental
// updates preserve unaffected sessions, NAT port claims and rule/NAT counters.
func (d *VPPDataPlane) loadVPPConfigMode(path, text string, incremental bool) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(text), 0644); err != nil {
		return err
	}
	action := "load"
	if incremental {
		action = "update"
	}
	out, err := d.run(d.VppctlPath, "arca-fw", action, path)
	if err != nil {
		return err
	}
	trimmed := strings.TrimSpace(string(out))
	if trimmed != "OK" {
		return fmt.Errorf("vpp arca-fw %s failed: %s", action, trimmed)
	}
	return nil
}

func (d *VPPDataPlane) applyLocal(cfg, previous config.Config) error {
	ruleset := RenderLocalRuleset(cfg)
	tmp, err := os.CreateTemp("", "arca-fw-local-*.nft")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.WriteString(ruleset); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if _, err := d.run(d.NftPath, "-f", name); err != nil {
		return err
	}
	oldMarks := localPermitMarks(previous)
	newMarks := localPermitMarks(cfg)
	for mark := range oldMarks {
		if _, ok := newMarks[mark]; !ok {
			_, _ = d.run(d.ConntrackPath, "-D", "-f", "ipv4", "-m", fmt.Sprintf("%d", mark))
		}
	}
	return nil
}

// Apply reconciles IPsec tunnels/profiles, loads the VPP plugin configuration
// and management-plane rules.
func (d *VPPDataPlane) Apply(cfg, previous config.Config) error {
	if err := d.applyRouting(cfg, previous); err != nil {
		d.ipsecDirty = true
		return err
	}
	if err := d.reconcileInterfacesWithPrevious(cfg, previous); err != nil {
		d.ipsecDirty = true
		return err
	}
	if err := d.reconcileWireGuard(cfg, previous); err != nil {
		d.ipsecDirty = true
		return err
	}
	if err := d.reconcileNAT64(cfg, previous); err != nil {
		d.ipsecDirty = true
		return err
	}
	if err := d.reconcileNPTv6(cfg, previous); err != nil {
		d.ipsecDirty = true
		return err
	}
	if err := d.reconcileIPsec(cfg, previous); err != nil {
		d.ipsecDirty = true
		return err
	}
	if err := d.bindLateInterfaces(cfg, previous); err != nil {
		d.ipsecDirty = true
		return err
	}
	if err := d.removeFIBTables(cfg, previous); err != nil {
		d.ipsecDirty = true
		return err
	}
	if err := d.loadVPPConfigMode(d.ConfigPath, RenderVPPConfig(cfg), d.hasApplied); err != nil {
		d.ipsecDirty = true
		return err
	}
	if err := d.applyLocal(cfg, previous); err != nil {
		d.ipsecDirty = true
		return err
	}
	d.appliedConfig = cfg.Clone()
	d.policyRoutesSynced = false
	d.hasApplied = true
	d.ipsecDirty = false
	return nil
}

// SyncPolicyRoutes re-renders the VPP plugin configuration with the effective
// policy-based routes selected from current WAN health. Sessions remain pinned
// to the table stored when they were created.
func (d *VPPDataPlane) SyncPolicyRoutes(routes []routing.PolicyRoute) error {
	d.policyRoutesSynced = true
	d.policyRoutes = append([]routing.PolicyRoute(nil), routes...)
	if !d.hasApplied {
		return nil
	}
	path := d.ConfigPath
	if path == "" {
		path = "/run/arca-firewall/vpp.conf"
	}
	return d.loadVPPConfigMode(path, RenderVPPConfigWithPolicyRoutes(d.appliedConfig, d.policyRoutes), true)
}

// InstallFailClosed clears all VPP forwarding policy so transit traffic is
// denied until the committed configuration is restored.
func (d *VPPDataPlane) InstallFailClosed() error {
	text := fmt.Sprintf("FLOW %d %d %d %d %d\n",
		config.DefaultSessionLimit, config.DefaultTCPEstablished, config.DefaultTCPUnreplied,
		config.DefaultUDPTimeout, config.DefaultICMPTimeout)
	return d.loadVPPConfig(d.FailClosedConfigPath, text)
}

// ClearFailClosed is a no-op; the next Apply installs the real policy.
func (d *VPPDataPlane) ClearFailClosed() error {
	return nil
}

func localPermitMarks(cfg config.Config) map[uint32]config.Policy {
	out := map[uint32]config.Policy{}
	for _, p := range cfg.Policies {
		if p.Inactive {
			continue
		}
		if p.ToZone == config.LocalZone && p.Action == "permit" {
			out[p.Mark()] = p
		}
	}
	return out
}

func vppZones(cfg config.Config) map[string]bool {
	zones := map[string]bool{}
	for _, p := range cfg.Policies {
		if p.Inactive {
			continue
		}
		if p.ToZone != config.LocalZone {
			zones[p.FromZone] = true
			zones[p.ToZone] = true
		}
	}
	for _, n := range cfg.NATRules {
		if n.Kind == "static" {
			zones[n.InternalZone] = true
			zones[n.ExternalZone] = true
		} else {
			zones[n.FromZone] = true
			zones[n.ToZone] = true
		}
	}
	for _, p := range cfg.EffectiveIPsecProfiles() {
		zones[p.Zone] = true
	}
	for _, wg := range cfg.ActiveWireGuardInterfaces() {
		zones[wg.Zone] = true
	}
	return zones
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func cidrCSV(addr, book string, books map[string][]string) string {
	if addr != "" {
		return vppPrefix(addr)
	}
	if book != "" {
		return constraintCSV(books[book], true)
	}
	return "any"
}

// A CLI host literal must render identically before and after Config.Normalize
// on daemon restart. Translation targets remain plain addresses.
func vppPrefix(s string) string {
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()).String()
	}
	return s
}

func constraintCSV(entries []string, constrained bool) string {
	if !constrained {
		return "any"
	}
	if len(entries) == 0 {
		return "none"
	}
	prefixes := make([]string, len(entries))
	for i, s := range entries {
		prefixes[i] = vppPrefix(s)
	}
	return strings.Join(prefixes, ",")
}

func renderQoSLines(b *strings.Builder, cfg config.Config) {
	if cfg.QoS == nil || cfg.QoS.Empty() {
		return
	}
	q := cfg.QoS
	lineRate := q.LineRate
	if lineRate <= 0 {
		lineRate = config.DefaultQoSLineRate
	}
	fmt.Fprintf(b, "QOS_LINE %d\n", lineRate)
	defaultClass := q.DefaultForwardingClass
	if defaultClass == "" {
		defaultClass = "best-effort"
	}
	fmt.Fprintf(b, "QOS_DEFAULT %s\n", defaultClass)
	classNames := make([]string, 0, len(q.ForwardingClasses))
	for name := range q.ForwardingClasses {
		classNames = append(classNames, name)
	}
	sort.Strings(classNames)
	hasDefault := false
	for _, name := range classNames {
		if name == defaultClass {
			hasDefault = true
		}
		fc := q.ForwardingClasses[name]
		if fc == nil {
			continue
		}
		dscp := -1
		if fc.DSCP != nil {
			dscp = *fc.DSCP
		}
		fmt.Fprintf(b, "QOS_CLASS %s %d %d %d %d %d %d %d %d\n",
			name, fc.Queue, fc.Priority, dscp, fc.Rate, fc.Burst,
			fc.PoliceRate, fc.PoliceBurst, fc.QueueLimit)
	}
	if !hasDefault {
		fmt.Fprintf(b, "QOS_CLASS %s 0 0 -1 0 0 0 0 %d\n", defaultClass, config.DefaultQoSQueueLimit)
	}
	clNames := make([]string, 0, len(q.Classifiers))
	for name := range q.Classifiers {
		clNames = append(clNames, name)
	}
	sort.Strings(clNames)
	for _, name := range clNames {
		cl := q.Classifiers[name]
		if cl == nil {
			continue
		}
		proto := cl.Protocol
		if proto == "" {
			proto = "any"
		}
		src := cl.SourceAddress
		if src == "" {
			src = "any"
		}
		dst := cl.DestinationAddress
		if dst == "" {
			dst = "any"
		}
		dscp := -1
		if cl.DSCP != nil {
			dscp = *cl.DSCP
		}
		fmt.Fprintf(b, "QOS_CLASSIFIER %s %s %d %s %s %d %s\n",
			name, proto, cl.DestinationPort, src, dst, dscp, cl.ForwardingClass)
	}
}

// RenderVPPConfig renders the configuration consumed by the VPP arca-fw plugin
// using the current time for schedules.
func RenderVPPConfig(cfg config.Config) string {
	return RenderVPPConfigAt(cfg, time.Now())
}

// RenderVPPConfigAt renders the VPP plugin configuration at a specific time.
func RenderVPPConfigAt(cfg config.Config, now time.Time) string {
	m := routing.NewWANMonitor()
	return renderVPPConfigAt(cfg, now, m.EffectivePolicyRoutes(cfg))
}

// RenderVPPConfigWithPolicyRoutes renders the VPP plugin configuration with
// explicit effective policy-based routes.
func RenderVPPConfigWithPolicyRoutes(cfg config.Config, routes []routing.PolicyRoute) string {
	return renderVPPConfigAt(cfg, time.Now(), routes)
}

func renderVPPConfigAt(cfg config.Config, now time.Time, pbrRoutes []routing.PolicyRoute) string {
	var b strings.Builder
	fmt.Fprintf(&b, "FLOW %d %d %d %d %d\n",
		cfg.Flow.SessionLimit, cfg.Flow.TCPEstablished, cfg.Flow.TCPUnreplied,
		cfg.Flow.UDPTimeout, cfg.Flow.ICMPTimeout)
	inlineIPS := cfg.Suricata.Enabled && cfg.Suricata.Mode == config.SuricataModeInline
	if inlineIPS {
		sock := cfg.Suricata.VerdictSocket
		if sock == "" {
			sock = config.DefaultSuricata().VerdictSocket
		}
		timeout := cfg.Suricata.InspectionTimeout
		if timeout <= 0 {
			timeout = config.DefaultSuricata().InspectionTimeout
		}
		fmt.Fprintf(&b, "INLINE_SOCKET %s\nINLINE_TIMEOUT_MS %d\nINLINE_FAILURE %s\n", sock, timeout, cfg.Suricata.EffectiveFailurePolicy())
	}

	renderQoSLines(&b, cfg)
	renderLogicalSystemLines(&b, cfg)

	protectZones := make([]string, 0, len(cfg.ZoneProtections))
	for z := range cfg.ZoneProtections {
		protectZones = append(protectZones, z)
	}
	sort.Strings(protectZones)
	for _, zone := range protectZones {
		p := cfg.ZoneProtections[zone]
		anti := 0
		if p.AntiSpoof {
			anti = 1
		}
		allowed := cfg.ZoneProtectionAllowedCIDRs(zone)
		allowedCSV := "any"
		if len(allowed) > 0 {
			allowedCSV = strings.Join(allowed, ",")
		} else if p.AntiSpoof {
			allowedCSV = "none"
		}
		fmt.Fprintf(&b, "ZONE_PROTECT %s %d %d %d %d %d %d %s\n",
			zone, p.MaxSessions, p.SessionRate, p.SessionBurst,
			p.PacketRate, p.PacketBurst, anti, allowedCSV)
	}

	screenZones := make([]string, 0, len(cfg.ZoneScreens))
	for z := range cfg.ZoneScreens {
		screenZones = append(screenZones, z)
	}
	sort.Strings(screenZones)
	for _, zone := range screenZones {
		profile := cfg.ZoneScreens[zone]
		p := cfg.ScreenProfiles[profile]
		if p == nil {
			continue
		}
		flags := 0
		if p.TCPLand {
			flags |= 1
		}
		if p.TCPWinNuke {
			flags |= 2
		}
		if p.TCPSync {
			flags |= 4
		}
		if p.ICMPPingOfDeath {
			flags |= 8
		}
		if p.ICMPFragment {
			flags |= 16
		}
		if p.ICMPLarge {
			flags |= 32
		}
		if p.IPSourceRouteOption {
			flags |= 64
		}
		if p.IPTearDrop {
			flags |= 128
		}
		if p.IPUnknownProtocol {
			flags |= 256
		}
		if p.IPSpoofing {
			flags |= 512
		}
		fmt.Fprintf(&b, "SCREEN %s %s %d %d %d %d %d\n",
			zone, profile, p.TCPSynFloodAttack, p.ICMPIPSweepThreshold,
			p.UDPFloodThreshold, flags, boolInt(p.TCPLand || p.TCPSynFloodAttack > 0 || p.UDPFloodThreshold > 0 || p.ICMPIPSweepThreshold > 0))
	}

	zones := vppZones(cfg)
	profiles := cfg.EffectiveIPsecProfiles()
	ifaces := make([]string, 0, len(cfg.Interfaces))
	for name := range cfg.Interfaces {
		ifaces = append(ifaces, name)
	}
	sort.Strings(ifaces)
	emitted := map[string]bool{}
	for _, iface := range ifaces {
		zone := cfg.Interfaces[iface]
		if !zones[zone] {
			continue
		}
		emitted[iface] = true
		if table := cfg.InterfaceVRFTable(iface); table > 0 {
			fmt.Fprintf(&b, "IFACE %s %s %d\n", iface, zone, table)
		} else {
			fmt.Fprintf(&b, "IFACE %s %s\n", iface, zone)
		}
	}
	for _, p := range profiles {
		if emitted[p.TunnelInterface()] {
			continue
		}
		emitted[p.TunnelInterface()] = true
		fmt.Fprintf(&b, "IFACE %s %s\n", p.TunnelInterface(), p.Zone)
	}
	for _, wg := range cfg.ActiveWireGuardInterfaces() {
		if !zones[wg.Zone] {
			continue
		}
		fmt.Fprintf(&b, "IFACE %s %s\n", wg.Name, wg.Zone)
	}
	for _, p := range profiles {
		fmt.Fprintf(&b, "IPSEC_LOCAL %s %s\n", p.LocalAddress, p.RemoteAddress)
	}
	bdNames := make([]string, 0, len(cfg.BridgeDomains))
	for name := range cfg.BridgeDomains {
		bdNames = append(bdNames, name)
	}
	sort.Strings(bdNames)
	for _, name := range bdNames {
		bd := cfg.BridgeDomains[name]
		if bd == nil || bd.DomainID == 0 {
			continue
		}
		members := append([]string(nil), bd.Members...)
		sort.Strings(members)
		if len(members) == 0 {
			fmt.Fprintf(&b, "BRIDGE %s %d\n", name, bd.DomainID)
		} else {
			fmt.Fprintf(&b, "BRIDGE %s %d %s\n", name, bd.DomainID, strings.Join(members, ","))
		}
	}

	for _, pr := range pbrRoutes {
		from := pr.FromZone
		if from == "" {
			from = "any"
		}
		src := "any"
		if pr.Sources != nil {
			if len(pr.Sources) == 0 {
				src = "none"
			} else {
				src = strings.Join(pr.Sources, ",")
			}
		}
		dst := "any"
		if pr.Destinations != nil {
			if len(pr.Destinations) == 0 {
				dst = "none"
			} else {
				dst = strings.Join(pr.Destinations, ",")
			}
		}
		proto := pr.Protocol
		if proto == "" {
			proto = "any"
		}
		fmt.Fprintf(&b, "PBR %s %s %s %s %d %d\n", from, src, dst, proto, pr.DestinationPort, pr.Table)
	}

	cgnatNames := make([]string, 0, len(cfg.CGNATRules))
	for name := range cfg.CGNATRules {
		cgnatNames = append(cgnatNames, name)
	}
	sort.Strings(cgnatNames)
	for _, name := range cgnatNames {
		r := cfg.CGNATRules[name]
		if r == nil {
			continue
		}
		inStart, inEnd, outStart, outEnd, err := r.Ranges()
		if err != nil {
			continue
		}
		from := r.FromZone
		if from == "" {
			from = "any"
		}
		to := r.ToZone
		if to == "" {
			to = "any"
		}
		fmt.Fprintf(&b, "CGNAT %s %s %s %s %s %s %s %d\n", name, from, to, inStart, inEnd, outStart, outEnd, r.BlockSize)
	}

	for _, p := range cfg.Policies {
		if !cfg.PolicyActiveAt(p, now) || p.ToZone == config.LocalZone {
			continue
		}
		apps := cfg.UniquePolicyAppMatches(p)
		srcEntries, srcConstrained := cfg.PolicySourceCIDRs(p)
		dstEntries, dstConstrained := cfg.PolicyDestinationCIDRs(p)
		src := constraintCSV(srcEntries, srcConstrained)
		dst := constraintCSV(dstEntries, dstConstrained)
		for _, app := range apps {
			proto := app.Protocol
			if proto == "" {
				proto = "any"
			}
			// A tenth field makes the rule depend on the identified
			// application. Rules without one keep the nine fields every
			// plugin version reads.
			dynamic := ""
			if app.DynamicApplication != "" {
				dynamic = " " + app.DynamicApplication
			}
			fmt.Fprintf(&b, "RULE %s %s %s %s %s %d %s %s%s\n",
				p.FromZone, p.ToZone, p.CommentKey(), p.Action, proto, app.DestinationPort, src, dst, dynamic)
		}
		if inlineIPS && p.Inspect && p.Action == "permit" {
			fmt.Fprintf(&b, "INSPECT_RULE %s\n", p.CommentKey())
		}
	}

	for _, n := range cfg.NATRules {
		switch n.Kind {
		case "static":
			fmt.Fprintf(&b, "STATIC %s %s %s %s %s\n",
				n.Name, n.InternalZone, n.ExternalZone, n.InternalAddress, n.ExternalAddress)
		case "snat":
			src := cidrCSV(n.SourceAddress, n.SourceAddressBook, cfg.AddressBooks)
			dst := cidrCSV(n.DestinationAddress, n.DestinationAddressBook, cfg.AddressBooks)
			for _, app := range cfg.UniqueNATAppMatches(n) {
				proto := app.Protocol
				if proto == "" {
					proto = "any"
				}
				portStart, portEnd := cfg.SNATPortRange(n)
				if n.TranslateSourceInterface {
					fmt.Fprintf(&b, "SNAT_IFACE %s %s %s %s %d %s %s %d %d\n",
						n.Name, n.FromZone, n.ToZone, proto, app.DestinationPort,
						src, dst, portStart, portEnd)
				} else if n.TranslateSourcePool != "" {
					pool := cfg.NATPools[n.TranslateSourcePool]
					fmt.Fprintf(&b, "SNAT_POOL %s %s %s %s %d %s %s %s %d %d\n",
						n.Name, n.FromZone, n.ToZone, proto, app.DestinationPort,
						src, dst, strings.Join(pool.Addresses, ","), portStart, portEnd)
				} else {
					fmt.Fprintf(&b, "SNAT %s %s %s %s %d %s %s %s %d %d\n",
						n.Name, n.FromZone, n.ToZone, proto, app.DestinationPort,
						src, dst, n.TranslateSource, portStart, portEnd)
				}
			}
		case "dnat":
			src := cidrCSV(n.SourceAddress, n.SourceAddressBook, cfg.AddressBooks)
			dst := cidrCSV(n.DestinationAddress, n.DestinationAddressBook, cfg.AddressBooks)
			for _, app := range cfg.UniqueNATAppMatches(n) {
				proto := app.Protocol
				if proto == "" {
					proto = "any"
				}
				fmt.Fprintf(&b, "DNAT %s %s %s %s %d %s %s %s %d\n",
					n.Name, n.FromZone, n.ToZone, proto, app.DestinationPort,
					src, dst, cfg.EffectiveNATDestination(n), n.TranslatePort)
			}
		case "twice", "hairpin":
			src := cidrCSV(n.SourceAddress, n.SourceAddressBook, cfg.AddressBooks)
			dst := cidrCSV(n.DestinationAddress, n.DestinationAddressBook, cfg.AddressBooks)
			portStart, portEnd := cfg.SNATPortRange(n)
			for _, app := range cfg.UniqueNATAppMatches(n) {
				proto := app.Protocol
				if proto == "" {
					proto = "any"
				}
				fmt.Fprintf(&b, "TWICE %s %s %s %s %d %s %s %s %s %d %d %d\n",
					n.Name, n.FromZone, n.ToZone, proto, app.DestinationPort,
					src, dst, n.TranslateSource, n.TranslateDestination, n.TranslatePort,
					portStart, portEnd)
			}
		}
	}
	return b.String()
}

// renderLogicalSystemLines names the logical systems with their session
// limits, then the zones of each. The plugin counts the sessions of a
// system, holds it to its maximum, keeps what the others have reserved
// free, and drops packets between zones of different systems. A zone that
// no line names belongs to the root system.
func renderLogicalSystemLines(b *strings.Builder, cfg config.Config) {
	root := cfg.SystemResourceLimit("", config.ResourceSession)
	if len(cfg.LogicalSystems) == 0 && root == (config.ResourceLimit{}) {
		return
	}
	fmt.Fprintf(b, "LSYS %s %d %d\n", RootLogicalSystem, root.Maximum, root.Reserved)
	for _, name := range cfg.LogicalSystemNames() {
		limit := cfg.SystemResourceLimit(name, config.ResourceSession)
		fmt.Fprintf(b, "LSYS %s %d %d\n", name, limit.Maximum, limit.Reserved)
	}
	zones := vppZones(cfg)
	for zone := range cfg.ZoneProtections {
		zones[zone] = true
	}
	for zone := range cfg.ZoneScreens {
		zones[zone] = true
	}
	names := make([]string, 0, len(zones))
	for zone := range zones {
		if cfg.LogicalSystemOf(zone) != "" {
			names = append(names, zone)
		}
	}
	sort.Strings(names)
	for _, zone := range names {
		fmt.Fprintf(b, "ZONE_LSYS %s %s\n", zone, cfg.LogicalSystemOf(zone))
	}
}

type vppStats struct {
	DefaultDrops      uint64
	SessionLimitDrops uint64
	NATFailures       uint64
	ActiveSessions    int
	SessionLimit      int
}

// ZoneCounterKey returns the counter map key for a per-zone drop reason.
func ZoneCounterKey(zone, reason string) string {
	return "zone:" + zone + ":" + reason
}

// RootLogicalSystem is the name the data plane gives the root system. No
// logical system can be called that.
const RootLogicalSystem = "root"

// The per-system values of the data plane, as LogicalSystemCounterKey names
// them, in the order the plugin prints them.
var LogicalSystemCounters = []string{"sessions", "maximum", "reserved", "limit-drops", "pool-drops", "isolation-drops"}

// LogicalSystemCounterKey returns the counter map key for a value of a
// logical system, or of the root system when lsys is "".
func LogicalSystemCounterKey(lsys, what string) string {
	if lsys == "" {
		lsys = RootLogicalSystem
	}
	return "lsys:" + lsys + ":" + what
}

func parseVPPShowRules(output string) (map[string]uint64, vppStats, bool) {
	result := map[string]uint64{}
	var st vppStats
	haveStats := false
	sc := bufio.NewScanner(strings.NewReader(output))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "RULE":
			if len(fields) != 3 {
				continue
			}
			hits, err := strconv.ParseUint(fields[2], 10, 64)
			if err != nil {
				continue
			}
			// A policy with several applications is one row for each.
			key := fields[1]
			result[RuleCommentPrefix+key] += hits
			result[DenyCommentPrefix+key] += hits
		case "NAT":
			if len(fields) != 3 {
				continue
			}
			attempts, err := strconv.ParseUint(fields[2], 10, 64)
			if err != nil {
				continue
			}
			result[NATCommentPrefix+fields[1]] = attempts
		case "ZONE":
			if len(fields) != 7 {
				continue
			}
			zone := fields[1]
			sess, _ := strconv.ParseUint(fields[2], 10, 64)
			rate, _ := strconv.ParseUint(fields[3], 10, 64)
			pkt, _ := strconv.ParseUint(fields[4], 10, 64)
			spoof, _ := strconv.ParseUint(fields[5], 10, 64)
			result[ZoneCounterKey(zone, "session-limit-drops")] = sess
			result[ZoneCounterKey(zone, "rate-drops")] = rate
			result[ZoneCounterKey(zone, "packet-drops")] = pkt
			result[ZoneCounterKey(zone, "spoof-drops")] = spoof
		case "SCREEN":
			if len(fields) != 3 {
				continue
			}
			drops, err := strconv.ParseUint(fields[2], 10, 64)
			if err != nil {
				continue
			}
			result[ZoneCounterKey(fields[1], "screen-drops")] = drops
		case "LSYS":
			if len(fields) != 2+len(LogicalSystemCounters) {
				continue
			}
			values := make([]uint64, len(LogicalSystemCounters))
			ok := true
			for i := range values {
				v, err := strconv.ParseUint(fields[2+i], 10, 64)
				ok = ok && err == nil
				values[i] = v
			}
			if !ok {
				continue
			}
			for i, what := range LogicalSystemCounters {
				result["lsys:"+fields[1]+":"+what] = values[i]
			}
		case "STATS":
			if len(fields) != 6 {
				continue
			}
			def, _ := strconv.ParseUint(fields[1], 10, 64)
			lim, _ := strconv.ParseUint(fields[2], 10, 64)
			natf, _ := strconv.ParseUint(fields[3], 10, 64)
			active, _ := strconv.Atoi(fields[4])
			limit, _ := strconv.Atoi(fields[5])
			st = vppStats{DefaultDrops: def, SessionLimitDrops: lim, NATFailures: natf, ActiveSessions: active, SessionLimit: limit}
			haveStats = true
			result[DefaultDropComment] = def
		}
	}
	return result, st, haveStats
}

// Counters merges VPP plugin rule/NAT/stat counters with Linux management
// plane nftables counters.
func (d *VPPDataPlane) Counters() (map[string]uint64, error) {
	out, err := d.run(d.VppctlPath, "arca-fw", "show", "rules")
	if err != nil {
		return nil, err
	}
	result, _, _ := parseVPPShowRules(string(out))
	if nftOut, err := d.run(d.NftPath, "-j", "list", "table", "inet", LocalManagementTable); err == nil {
		if local, err := ParseCounters(nftOut); err == nil {
			for k, v := range local {
				result[k] = v
			}
		}
	}
	return result, nil
}

// ConntrackStats returns VPP session table usage and NAT failure counters.
func (d *VPPDataPlane) ConntrackStats() (ConntrackStats, error) {
	if d.binary != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if st, err := d.binary.Stats(ctx); err == nil {
			return ConntrackStats{Count: int(st.Sessions), Max: st.SessionLimit, InsertFailed: st.NATFailures, Drop: st.SessionLimitDrops + st.NATFailures}, nil
		}
	}
	out, err := d.run(d.VppctlPath, "arca-fw", "show", "rules")
	if err != nil {
		return ConntrackStats{}, err
	}
	_, st, ok := parseVPPShowRules(string(out))
	if !ok {
		return ConntrackStats{}, fmt.Errorf("missing STATS line from vpp arca-fw show rules")
	}
	return ConntrackStats{
		Count:        st.ActiveSessions,
		Max:          st.SessionLimit,
		InsertFailed: st.NATFailures,
		Drop:         st.SessionLimitDrops + st.NATFailures,
		EarlyDrop:    0,
	}, nil
}

func (d *VPPDataPlane) transitSessions() ([]Session, error) {
	if d.binary != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if rows, err := d.binary.Sessions(ctx); err == nil {
			return rows, nil
		}
	}
	out, err := d.run(d.VppctlPath, "arca-fw", "show", "sessions")
	if err != nil {
		return nil, err
	}
	return parseVPPSessions(string(out)), nil
}

// Sessions returns VPP plugin sessions plus Linux management-plane sessions.
func (d *VPPDataPlane) Sessions(cfg config.Config) ([]Session, error) {
	sessions, err := d.transitSessions()
	if err != nil {
		return nil, err
	}
	if ctOut, err := d.run(d.ConntrackPath, "-L"); err == nil {
		sessions = append(sessions, parseLocalConntrack(string(ctOut), localPermitMarks(cfg))...)
	}
	sort.Slice(sessions, func(i, j int) bool {
		if sessions[i].Rule != sessions[j].Rule {
			return sessions[i].Rule < sessions[j].Rule
		}
		if sessions[i].Src != sessions[j].Src {
			return sessions[i].Src < sessions[j].Src
		}
		return sessions[i].SrcPort < sessions[j].SrcPort
	})
	return sessions, nil
}

func parseVPPSessions(output string) []Session {
	var sessions []Session
	sc := bufio.NewScanner(strings.NewReader(output))
	port := func(s string) string {
		if s == "-" {
			return ""
		}
		return s
	}
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 || fields[0] != "SESSION" || (len(fields) != 12 && len(fields) != 14 && len(fields) != 15) {
			continue
		}
		expires, err := strconv.Atoi(fields[11])
		if err != nil {
			continue
		}
		sess := Session{
			Protocol:     fields[1],
			Src:          fields[2],
			SrcPort:      port(fields[3]),
			Dst:          fields[4],
			DstPort:      port(fields[5]),
			TransSrc:     fields[6],
			TransSrcPort: port(fields[7]),
			TransDst:     fields[8],
			TransDstPort: port(fields[9]),
			Rule:         strings.ReplaceAll(fields[10], "|", "/"),
			Expires:      expires,
		}
		if len(fields) >= 14 {
			sess.Packets, _ = strconv.ParseUint(fields[12], 10, 64)
			sess.Bytes, _ = strconv.ParseUint(fields[13], 10, 64)
		}
		if len(fields) == 15 {
			// "pending" until the application is identified, its name after.
			if fields[14] == "pending" {
				sess.Identifying = true
			} else if _, ok := config.LookupDynamicApplication(fields[14]); ok {
				sess.Application = fields[14]
			} else {
				continue
			}
		}
		sessions = append(sessions, sess)
	}
	return sessions
}

// DrainEvents returns and clears session start/close events from the plugin.
func (d *VPPDataPlane) DrainEvents() ([]SessionEvent, error) {
	out, err := d.run(d.VppctlPath, "arca-fw", "drain", "events")
	if err != nil {
		return nil, err
	}
	return parseVPPEvents(string(out)), nil
}

func parseVPPEvents(output string) []SessionEvent {
	var events []SessionEvent
	sc := bufio.NewScanner(strings.NewReader(output))
	port := func(s string) string {
		if s == "-" {
			return ""
		}
		return s
	}
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 || fields[0] != "EVENT" || (len(fields) != 15 && len(fields) != 16) {
			continue
		}
		application := ""
		if len(fields) == 16 {
			application = fields[15]
		}
		seq, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		ts, _ := strconv.ParseInt(fields[14], 10, 64)
		reason := fields[13]
		if reason == "-" {
			reason = ""
		}
		events = append(events, SessionEvent{
			Seq:          seq,
			Kind:         fields[2],
			Protocol:     fields[3],
			Src:          fields[4],
			SrcPort:      port(fields[5]),
			Dst:          fields[6],
			DstPort:      port(fields[7]),
			TransSrc:     fields[8],
			TransSrcPort: port(fields[9]),
			TransDst:     fields[10],
			TransDstPort: port(fields[11]),
			Rule:         strings.ReplaceAll(fields[12], "|", "/"),
			Reason:       reason,
			Timestamp:    ts,
			Application:  application,
		})
	}
	return events
}

// SyncSessions applies an incremental session delta (SYNC upserts and DEL
// removals) without replacing unrelated sessions.
func (d *VPPDataPlane) SyncSessions(text string) error {
	rows, err := parseSessionDeltas(text)
	if err != nil || len(rows) == 0 {
		return err
	}
	if d.delta != nil {
		d.delta.mu.Lock()
		defer d.delta.mu.Unlock()
		if sent, err := d.delta.syncLocked(rows); sent {
			return err
		}
	}
	tmp, err := os.CreateTemp("", "arca-fw-session-delta-*.txt")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.WriteString(text); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	out, err := d.run(d.VppctlPath, "arca-fw", "sync", "sessions", name)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(out)) != "OK" {
		return fmt.Errorf("vpp arca-fw sync sessions failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// SetLease sets the data plane lease deadline used for HA fencing. Seconds
// equal to zero makes the lease active but expired.
// A negative value disables lease enforcement entirely (standalone mode).
func (d *VPPDataPlane) SetLease(seconds int) error {
	if seconds > math.MaxInt32 {
		return fmt.Errorf("VPP lease exceeds signed 32-bit seconds: %d", seconds)
	}
	if d.lease != nil {
		if attempted, err := d.lease.setLease(int32(max(seconds, -1))); attempted {
			return err
		}
	}
	arg := strconv.Itoa(seconds)
	if seconds < 0 {
		arg = "off"
	}
	out, err := d.run(d.VppctlPath, "arca-fw", "lease", arg)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(out)) != "OK" {
		return fmt.Errorf("vpp arca-fw lease failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// ExportSessions returns the active session snapshot text for HA sync.
func (d *VPPDataPlane) ExportSessions() (string, error) {
	out, err := d.run(d.VppctlPath, "arca-fw", "export", "sessions")
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// ImportSessions replaces the session table with a snapshot from the active node.
func (d *VPPDataPlane) ImportSessions(text string) error {
	if strings.TrimSpace(text) == "" {
		text = "END\n"
	}
	tmp, err := os.CreateTemp("", "arca-fw-sessions-*.txt")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.WriteString(text); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	out, err := d.run(d.VppctlPath, "arca-fw", "import", "sessions", name)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(out)) != "OK" {
		return fmt.Errorf("vpp arca-fw import sessions failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func parseLocalConntrack(output string, permit map[uint32]config.Policy) []Session {
	var sessions []Session
	sc := bufio.NewScanner(strings.NewReader(output))
	for sc.Scan() {
		fields := strings.Fields(strings.TrimSpace(sc.Text()))
		if len(fields) < 5 {
			continue
		}
		proto := fields[0]
		expires, err := strconv.Atoi(fields[2])
		if err != nil {
			continue
		}
		var src, dst, sport, dport, replySrc, replyDst, replySport, replyDport string
		var srcN, dstN, sportN, dportN int
		var mark uint32
		haveMark := false
		for _, f := range fields[3:] {
			switch {
			case strings.HasPrefix(f, "src="):
				v := strings.TrimPrefix(f, "src=")
				if srcN == 0 {
					src = v
				} else if srcN == 1 {
					replySrc = v
				}
				srcN++
			case strings.HasPrefix(f, "dst="):
				v := strings.TrimPrefix(f, "dst=")
				if dstN == 0 {
					dst = v
				} else if dstN == 1 {
					replyDst = v
				}
				dstN++
			case strings.HasPrefix(f, "sport="):
				v := strings.TrimPrefix(f, "sport=")
				if sportN == 0 {
					sport = v
				} else if sportN == 1 {
					replySport = v
				}
				sportN++
			case strings.HasPrefix(f, "dport="):
				v := strings.TrimPrefix(f, "dport=")
				if dportN == 0 {
					dport = v
				} else if dportN == 1 {
					replyDport = v
				}
				dportN++
			case strings.HasPrefix(f, "mark="):
				v, err := strconv.ParseUint(strings.TrimPrefix(f, "mark="), 10, 32)
				if err == nil {
					mark = uint32(v)
					haveMark = true
				}
			}
		}
		if !haveMark {
			continue
		}
		p, ok := permit[mark]
		if !ok {
			continue
		}
		transSrc, transSrcPort := src, sport
		if replyDst != "" && (replyDst != src || replyDport != sport) {
			transSrc, transSrcPort = replyDst, replyDport
		}
		transDst, transDstPort := dst, dport
		if replySrc != "" && (replySrc != dst || replySport != dport) {
			transDst, transDstPort = replySrc, replySport
		}
		sessions = append(sessions, Session{
			Protocol: proto, Src: src, SrcPort: sport, Dst: dst, DstPort: dport,
			TransSrc: transSrc, TransSrcPort: transSrcPort,
			TransDst: transDst, TransDstPort: transDstPort,
			Mark: mark, Rule: p.Key(), Expires: expires,
		})
	}
	return sessions
}
