package dataplane

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/routing"
)

func routingEnabled(cfg config.Config) bool {
	return cfg.Routing != nil && cfg.Routing.FRR.Enabled
}

func renderFRRForApply(cfg config.Config) string {
	if routingEnabled(cfg) {
		return routing.RenderFRRConfig(cfg)
	}
	hostname := cfg.Hostname
	if hostname == "" {
		hostname = "arca-firewall"
	}
	return "frr defaults traditional\nhostname " + hostname + "\nlog syslog informational\nservice integrated-vtysh-config\n!\n"
}

// applyRouting writes the FRR configuration and reloads FRR when the managed
// config file content changes.
func (d *VPPDataPlane) applyRouting(cfg, previous config.Config) error {
	enabled := routingEnabled(cfg)
	prevEnabled := routingEnabled(previous)
	if !enabled && !prevEnabled {
		return nil
	}
	frr := config.FRRConfig{ConfigFile: config.DefaultFRRConfigFile, ReloadCommand: config.DefaultFRRReloadCommand}
	if cfg.Routing != nil {
		frr = cfg.Routing.FRR
	}
	if !enabled && previous.Routing != nil {
		frr = previous.Routing.FRR
	}
	if frr.ConfigFile == "" {
		frr.ConfigFile = config.DefaultFRRConfigFile
	}
	if frr.ReloadCommand == "" {
		frr.ReloadCommand = config.DefaultFRRReloadCommand
	}
	text := renderFRRForApply(cfg)
	if existing, err := os.ReadFile(frr.ConfigFile); err == nil && string(existing) == text {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(frr.ConfigFile), 0755); err != nil {
		return fmt.Errorf("create frr config dir: %w", err)
	}
	tmp := frr.ConfigFile + ".tmp"
	if err := os.WriteFile(tmp, []byte(text), 0600); err != nil {
		return fmt.Errorf("write frr config: %w", err)
	}
	if err := os.Rename(tmp, frr.ConfigFile); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("install frr config: %w", err)
	}
	out, err := d.run(frr.ReloadCommand, "--reload", frr.ConfigFile)
	if err != nil {
		return fmt.Errorf("reload frr: %w", err)
	}
	_ = out
	return nil
}

// ReadRoutes queries FRR via vtysh and parses selected BGP/OSPF/ISIS routes.
func (d *VPPDataPlane) ReadRoutes() ([]routing.RouteEntry, error) {
	vtysh := d.VtyshPath
	if vtysh == "" {
		vtysh = "vtysh"
	}
	out4, err := d.run(vtysh, "-c", "show ip route json")
	if err != nil {
		return nil, fmt.Errorf("vtysh show ip route json: %w", err)
	}
	out6, err := d.run(vtysh, "-c", "show ipv6 route json")
	if err != nil {
		return nil, fmt.Errorf("vtysh show ipv6 route json: %w", err)
	}
	return routing.ParseFRRRoutes(out4, out6)
}

// SyncRoutes reconciles dynamic routes managed by arca-firewall into the VPP
// FIB. Only prefixes previously managed by this data plane instance are
// removed when withdrawn.
func (d *VPPDataPlane) SyncRoutes(routes []routing.RouteEntry) error {
	if d.routedPrefixes == nil {
		d.routedPrefixes = map[string]string{}
	}
	desired := map[string]string{}
	for _, r := range routes {
		if r.Prefix == "" || r.Interface == "" {
			continue
		}
		desired[r.Prefix] = r.Interface
	}
	for prefix, iface := range d.routedPrefixes {
		newIface, ok := desired[prefix]
		if !ok || newIface != iface {
			_, _ = d.vppctl("ip", "route", "del", prefix, "via", iface)
			delete(d.routedPrefixes, prefix)
		}
	}
	prefixes := make([]string, 0, len(desired))
	for p := range desired {
		prefixes = append(prefixes, p)
	}
	sort.Strings(prefixes)
	for _, prefix := range prefixes {
		iface := desired[prefix]
		if d.routedPrefixes[prefix] == iface {
			continue
		}
		_, _ = d.vppctl("ip", "route", "del", prefix, "via", iface)
		out, err := d.vppctl("ip", "route", "add", prefix, "via", iface)
		if err := commandError(out, err); err != nil {
			return fmt.Errorf("sync route %s via %s: %w", prefix, iface, err)
		}
		d.routedPrefixes[prefix] = iface
	}
	return nil
}
