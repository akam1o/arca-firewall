package dataplane

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

// Capability describes a local prerequisite, not end-to-end service health.
type Capability struct {
	Name      string `json:"name" xml:"name"`
	Setting   string `json:"setting" xml:"setting"`
	Required  bool   `json:"required" xml:"required"`
	Available bool   `json:"available" xml:"available"`
	Reason    string `json:"reason" xml:"reason"`
}

// Only issue read-only queries, with a bound even if a CLI stops responding.
func (d *VPPDataPlane) probe(name string, args ...string) ([]byte, error) {
	if d.Runner != nil {
		return d.Runner(name, args...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 100 * time.Millisecond
	return cmd.Output()
}

func loadedPlugins(data []byte) map[string]bool {
	plugins := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.HasSuffix(fields[0], ".") || !strings.HasSuffix(fields[1], "_plugin.so") {
			continue
		}
		if _, err := strconv.Atoi(strings.TrimSuffix(fields[0], ".")); err == nil {
			plugins[fields[1]] = true
		}
	}
	return plugins
}

// Versions are the versions that the running VPP reports.
type Versions struct {
	// VPP is the version of the running VPP.
	VPP string
	// Plugin is the version in the registration of arca_fw_plugin.so, which is
	// the VPP version the plugin was built for. It is empty when the plugin
	// is not loaded.
	Plugin string
}

func vppVersion(data []byte) string {
	fields := strings.Fields(string(data))
	if len(fields) < 2 || fields[0] != "vpp" {
		return ""
	}
	return strings.TrimPrefix(fields[1], "v")
}

func pluginVersion(data []byte, file string) string {
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && strings.HasSuffix(fields[0], ".") && fields[1] == file {
			return fields[2]
		}
	}
	return ""
}

// Versions asks the running VPP for its version and for the version of the
// firewall plugin, with the two read-only queries the capability probes use.
func (d *VPPDataPlane) Versions() (Versions, error) {
	out, err := d.probe(d.VppctlPath, "show", "version")
	if err != nil {
		return Versions{}, err
	}
	v := Versions{VPP: vppVersion(out)}
	if out, err := d.probe(d.VppctlPath, "show", "plugins"); err == nil {
		v.Plugin = pluginVersion(out, "arca_fw_plugin.so")
	}
	return v, nil
}

// Capabilities checks the loaded plugin list once. Validation skips expensive
// optional probes when their corresponding setting is absent.
func (d *VPPDataPlane) Capabilities(cfg config.Config, all bool) []Capability {
	out, err := d.probe(d.VppctlPath, "show", "plugins")
	plugins := loadedPlugins(out)
	var rows []Capability
	plugin := func(name, setting, file string, required bool) {
		row := Capability{Name: name, Setting: setting, Required: required}
		switch {
		case err != nil || len(plugins) == 0:
			row.Reason = "cannot read VPP plugin list (vppctl show plugins)"
		case !plugins[file]:
			row.Reason = file + " not loaded"
		default:
			row.Available = true
			row.Reason = file + " loaded"
		}
		rows = append(rows, row)
	}
	var host, bond bool
	for _, p := range buildInterfacePlans(cfg) {
		host = host || p.Kind == "host"
		bond = bond || p.Kind == "bond"
	}
	plugin("firewall", "security policies", "arca_fw_plugin.so", true)
	plugin("AF_PACKET", "interfaces", "af_packet_plugin.so", host)
	plugin("LACP", "interfaces aggregated-ether-options", "lacp_plugin.so", bond)
	plugin("IKEv2", "security ipsec", "ikev2_plugin.so", len(cfg.EffectiveIPsecProfiles()) > 0 || cfg.IPsecLocalKey != "")
	plugin("WireGuard", "security wireguard", "wireguard_plugin.so", len(cfg.ActiveWireGuardInterfaces()) > 0)
	plugin("NAT64", "security nat64", "nat64_plugin.so", cfg.NAT64 != nil)
	if all || len(cfg.NPTv6Bindings) > 0 {
		// NAT66 alone does not implement the NPT66 binding command.
		help, err := d.probe(d.VppctlPath, "help", "set", "npt66", "binding")
		text := strings.ToLower(strings.TrimSpace(string(help)))
		ok := err == nil && strings.Contains(text, "npt66") && strings.Contains(text, "binding") && !strings.Contains(text, "unknown")
		reason := "set npt66 binding unavailable"
		if ok {
			reason = "set npt66 binding registered"
		}
		rows = append(rows, Capability{"NPTv6", "security nptv6", len(cfg.NPTv6Bindings) > 0, ok, reason})
	}
	if all || routingEnabled(cfg) {
		rows = append(rows, d.frrCapability(cfg))
	}
	return rows
}

func (d *VPPDataPlane) frrCapability(cfg config.Config) Capability {
	row := Capability{Name: "FRR", Setting: "routing frr enabled", Required: routingEnabled(cfg)}
	reload := config.DefaultFRRReloadCommand
	r := cfg.Routing
	if r != nil && r.FRR.ReloadCommand != "" {
		reload = r.FRR.ReloadCommand
	}
	var missing []string
	if err := config.CheckCommandFile(reload); err != nil {
		missing = append(missing, "routing frr reload-command "+reload+" "+err.Error())
	}
	out, err := d.probe(d.VtyshPath, "-c", "show daemons")
	if err != nil {
		missing = append(missing, "vtysh -c 'show daemons' failed")
	} else {
		up := map[string]bool{}
		for _, daemon := range strings.Fields(string(out)) {
			up[daemon] = true
		}
		need := func(daemon string) {
			if !up[daemon] {
				missing = append(missing, daemon+" not running")
			}
		}
		need("zebra")
		if r != nil {
			bfd := r.BFD != nil && r.BFD.Enabled
			if len(r.StaticRoutes) > 0 {
				need("staticd")
				for _, route := range r.StaticRoutes {
					bfd = bfd || route.BFD
				}
			}
			if r.BGP != nil && r.BGP.LocalAS != 0 {
				need("bgpd")
				for _, n := range r.BGP.Neighbors {
					bfd = bfd || n.BFD
				}
			}
			if r.OSPF != nil && (r.OSPF.RouterID != "" || len(r.OSPF.Interfaces) > 0) {
				need("ospfd")
				for _, i := range r.OSPF.Interfaces {
					bfd = bfd || i.BFD
				}
			}
			if bfd {
				need("bfdd")
			}
		}
	}
	row.Available = len(missing) == 0
	row.Reason = strings.Join(missing, ", ")
	if row.Available {
		row.Reason = "reload command executable; required daemons reachable"
	}
	return row
}
