package dataplane

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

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
	return d.writeRouting(cfg, previous, false)
}

func (d *VPPDataPlane) writeRouting(cfg, previous config.Config, force bool) error {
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
	if existing, err := os.ReadFile(frr.ConfigFile); !force && err == nil && string(existing) == text {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(frr.ConfigFile), 0755); err != nil {
		return fmt.Errorf("create frr config dir: %w", err)
	}
	// A fixed temporary name could be pre-created as a symbolic link by
	// whoever may write to the FRR directory; CreateTemp never follows one.
	f, err := os.CreateTemp(filepath.Dir(frr.ConfigFile), ".frr-conf-*")
	if err != nil {
		return fmt.Errorf("write frr config: %w", err)
	}
	tmp := f.Name()
	_, err = f.WriteString(text)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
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

type routePath struct {
	NextHop    string
	Interface  string
	Table      int
	Weight     int
	Preference int
	// Lookup paths look the destination up again in LookupTable.
	Lookup      bool
	LookupTable int
}

func routePathsForEntry(r routing.RouteEntry) []routePath {
	if len(r.Paths) > 0 {
		out := make([]routePath, 0, len(r.Paths))
		for _, p := range r.Paths {
			table := p.Table
			if table == 0 {
				table = r.Table
			}
			out = append(out, routePath{
				NextHop: p.NextHop, Interface: p.Interface, Table: table,
				Weight: p.Weight, Preference: p.Preference,
				Lookup: p.Lookup, LookupTable: p.LookupTable,
			})
		}
		return out
	}
	if r.Interface == "" && r.NextHop == "" {
		return nil
	}
	return []routePath{{NextHop: r.NextHop, Interface: r.Interface, Table: r.Table}}
}

func routePathKey(p routePath) string {
	key := fmt.Sprintf("%s|%s|%d|%d|%d", p.NextHop, p.Interface, p.Table, p.Weight, p.Preference)
	if p.Lookup {
		key += fmt.Sprintf("|lookup:%d", p.LookupTable)
	}
	return key
}

func routePathArgs(verb, prefix string, p routePath) []string {
	args := []string{"ip", "route", verb, prefix}
	if p.Table > 0 {
		args = append(args, "table", strconv.Itoa(p.Table))
	}
	args = append(args, "via")
	if p.Lookup {
		node := "ip4-lookup-in-table"
		if strings.Contains(prefix, ":") {
			node = "ip6-lookup-in-table"
		}
		return append(args, node, strconv.Itoa(p.LookupTable))
	}
	if p.NextHop != "" {
		args = append(args, p.NextHop)
	}
	if p.Interface != "" {
		args = append(args, p.Interface)
	} else if p.Table > 0 {
		// VPP resolves a next hop without an interface in the main table
		// unless told which table to use.
		args = append(args, "next-hop-table", strconv.Itoa(p.Table))
	}
	if p.Weight > 0 {
		args = append(args, "weight", strconv.Itoa(p.Weight))
	}
	if p.Preference > 0 {
		args = append(args, "preference", strconv.Itoa(p.Preference))
	}
	return args
}

// vppRejection returns the reason VPP gave for refusing a command. vppctl
// exits 0 either way; VPP reports a refused command as its registered path,
// which is a leading part of the words sent, followed by ": " and the reason.
func vppRejection(args []string, out string) error {
	line, _, _ := strings.Cut(strings.TrimSpace(out), "\n")
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "unknown input `") {
		return fmt.Errorf("%s", line)
	}
	for n := len(args); n > 0; n-- {
		if strings.HasPrefix(line, strings.Join(args[:n], " ")+": ") {
			return fmt.Errorf("%s", line)
		}
	}
	return nil
}

const maxRouteSyncErrors = 5

// nonexistentTable is the reason "ip route" gives for a FIB table that was
// never created (vnet/ip/lookup.c).
const nonexistentTable = "Nonexistent table id"

// SyncRoutes reconciles routes managed by arca-firewall into the VPP FIB.
// Each route may carry multiple ECMP paths; next-hop IP, output interface and
// optional VRF table are passed to VPP. Only paths previously managed by this
// data plane instance are removed on withdrawal. A path VPP refuses is not
// recorded as installed: the remaining paths are still applied, the refusals
// are returned and the path is tried again on the next call. Once VPP reports
// that a table does not exist, the other paths into it are not sent.
func (d *VPPDataPlane) SyncRoutes(routes []routing.RouteEntry) error {
	if d.routedPrefixes == nil {
		d.routedPrefixes = map[string]map[string]routePath{}
	}
	desired := map[string]map[string]routePath{}
	for _, r := range routes {
		if r.Prefix == "" {
			continue
		}
		for _, p := range routePathsForEntry(r) {
			if p.Interface == "" && p.NextHop == "" && !p.Lookup {
				continue
			}
			if desired[r.Prefix] == nil {
				desired[r.Prefix] = map[string]routePath{}
			}
			desired[r.Prefix][routePathKey(p)] = p
		}
	}
	// Remove obsolete paths.
	for prefix, oldPaths := range d.routedPrefixes {
		newPaths := desired[prefix]
		for key, p := range oldPaths {
			if _, ok := newPaths[key]; ok {
				continue
			}
			_, _ = d.vppctl(routePathArgs("del", prefix, p)...)
			delete(oldPaths, key)
		}
		if len(oldPaths) == 0 {
			delete(d.routedPrefixes, prefix)
		}
	}
	prefixes := make([]string, 0, len(desired))
	for p := range desired {
		prefixes = append(prefixes, p)
	}
	sort.Strings(prefixes)
	var failures []string
	missingTable := map[int]error{}
	for _, prefix := range prefixes {
		keys := make([]string, 0, len(desired[prefix]))
		for key := range desired[prefix] {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if _, ok := d.routedPrefixes[prefix][key]; ok {
				continue
			}
			p := desired[prefix][key]
			args := routePathArgs("add", prefix, p)
			shown := strings.Join(args[3:], " ")
			if err := missingTable[p.Table]; err != nil {
				failures = append(failures, fmt.Sprintf("sync route %s: %v", shown, err))
				continue
			}
			_, _ = d.vppctl(routePathArgs("del", prefix, p)...)
			out, err := d.vppctl(args...)
			if err == nil {
				err = vppRejection(args, out)
				if err != nil && p.Table > 0 && strings.Contains(err.Error(), nonexistentTable) {
					missingTable[p.Table] = err
				}
			}
			if err := commandError(out, err); err != nil {
				failures = append(failures, fmt.Sprintf("sync route %s: %v", shown, err))
				continue
			}
			if d.routedPrefixes[prefix] == nil {
				d.routedPrefixes[prefix] = map[string]routePath{}
			}
			d.routedPrefixes[prefix][key] = p
		}
	}
	d.routeSyncErr = nil
	d.routeResync = false
	if len(failures) > 0 {
		shown := failures
		if len(shown) > maxRouteSyncErrors {
			shown = append(append([]string{}, shown[:maxRouteSyncErrors]...), fmt.Sprintf("and %d more", len(failures)-maxRouteSyncErrors))
		}
		d.routeSyncErr = fmt.Errorf("%s", strings.Join(shown, "; "))
	}
	return d.routeSyncErr
}

// RouteResyncNeeded reports whether VPP has lost the routes this data plane
// installed, so that SyncRoutes has to run although no route changed.
func (d *VPPDataPlane) RouteResyncNeeded() bool {
	return d.routeResync
}

// RouteSyncError returns the refusals of the last SyncRoutes call, or nil when
// every requested path is installed.
func (d *VPPDataPlane) RouteSyncError() error {
	return d.routeSyncErr
}
