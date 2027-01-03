package daemon

import (
	"fmt"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/routing"
)

func routingEnabled(cfg config.Config) bool {
	return cfg.Routing != nil && cfg.Routing.FRR.Enabled
}

// PollRouting reads routes learned by FRR and synchronizes changes into the
// VPP data plane. Learned/withdrawn/changed routes are logged and counted.
func (e *Engine) PollRouting() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pollRoutingLocked()
}

// staticRouteEntries returns the static routes of the main table and of each
// routing instance. A next hop is resolved against the interfaces of the
// route's own instance only.
func staticRouteEntries(cfg config.Config) []routing.RouteEntry {
	if cfg.Routing == nil {
		return nil
	}
	out := staticRouteTableEntries(cfg, "", 0, cfg.Routing.StaticRoutes)
	names := make([]string, 0, len(cfg.Routing.RoutingInstances))
	for name := range cfg.Routing.RoutingInstances {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if inst := cfg.Routing.RoutingInstances[name]; inst != nil {
			out = append(out, staticRouteTableEntries(cfg, name, inst.Table, inst.StaticRoutes)...)
		}
	}
	return out
}

func staticRouteTableEntries(cfg config.Config, vrf string, table int, routes []config.StaticRoute) []routing.RouteEntry {
	var out []routing.RouteEntry
	for _, sr := range routes {
		entry := routing.RouteEntry{Prefix: sr.Prefix, Protocol: "static", Metric: sr.Distance, Table: table}
		for _, nh := range sr.EffectiveNextHops() {
			entry.Paths = append(entry.Paths, routing.RoutePath{NextHop: nh, Interface: cfg.ResolveNextHopInterface(vrf, nh)})
		}
		if sr.NextTable != "" {
			// Validation has already resolved the table name.
			if target, _, err := cfg.RoutingTableID(sr.NextTable); err == nil {
				entry.Paths = append(entry.Paths, routing.RoutePath{Lookup: true, LookupTable: target})
			}
		}
		if len(entry.Paths) == 0 {
			continue
		}
		entry.NextHop = entry.Paths[0].NextHop
		entry.Interface = entry.Paths[0].Interface
		out = append(out, entry)
	}
	return out
}

// assignDynamicRouteTables puts each route FRR learned into the table of the
// routing instance its output interface belongs to. FRR runs a single
// instance and reports every route in one table.
func assignDynamicRouteTables(cfg config.Config, routes []routing.RouteEntry) {
	if len(cfg.InterfaceVRFs) == 0 {
		return
	}
	for i := range routes {
		r := &routes[i]
		if r.Table != 0 {
			continue
		}
		iface := r.Interface
		if len(r.Paths) > 0 {
			iface = r.Paths[0].Interface
		}
		r.Table = cfg.InterfaceVRFTable(iface)
	}
}

// applyRouteContext fills in the zone of each path and the table the path is
// installed in. A path without a table of its own is in the route's table.
func applyRouteContext(cfg config.Config, routes []routing.RouteEntry) {
	for i := range routes {
		r := &routes[i]
		if len(r.Paths) == 0 && (r.Interface != "" || r.NextHop != "") {
			r.Paths = []routing.RoutePath{{NextHop: r.NextHop, Interface: r.Interface}}
		}
		for j := range r.Paths {
			p := &r.Paths[j]
			p.Zone = cfg.Interfaces[p.Interface]
			if p.Table == 0 {
				p.Table = r.Table
			}
		}
		if len(r.Paths) > 0 {
			r.NextHop = r.Paths[0].NextHop
			r.Interface = r.Paths[0].Interface
			r.Zone = r.Paths[0].Zone
		} else {
			r.Zone = cfg.Interfaces[r.Interface]
		}
	}
}

// mergeRoutes returns the dynamic routes followed by the static routes whose
// table has no dynamic route for the same prefix.
func mergeRoutes(dynamic, static []routing.RouteEntry) []routing.RouteEntry {
	seen := map[string]bool{}
	out := make([]routing.RouteEntry, 0, len(dynamic)+len(static))
	for _, r := range dynamic {
		if r.Prefix == "" {
			continue
		}
		seen[r.Key()] = true
		out = append(out, r)
	}
	for _, r := range static {
		if r.Prefix == "" || seen[r.Key()] {
			continue
		}
		seen[r.Key()] = true
		out = append(out, r)
	}
	return out
}

// mergeWANRoutes adds the WAN default routes. An explicit route for the same
// prefix in the same table wins; the per-link tables keep their own default
// route so PBR and pinned sessions still have one.
func mergeWANRoutes(routes, wan []routing.RouteEntry) []routing.RouteEntry {
	seen := map[string]bool{}
	for _, r := range routes {
		seen[r.Key()] = true
	}
	for _, wr := range wan {
		if wr.Prefix == "" || seen[wr.Key()] {
			continue
		}
		seen[wr.Key()] = true
		routes = append(routes, wr)
	}
	return routes
}

func (e *Engine) pollRoutingLocked() {
	cfg := e.activeConfigLocked()
	staticRoutes := staticRouteEntries(cfg)
	var wanRoutes []routing.RouteEntry
	if e.WANMonitor != nil {
		wanRoutes = e.WANMonitor.RouteEntries(cfg)
	}
	var routes []routing.RouteEntry
	if routingEnabled(cfg) {
		dynamic, err := e.DP.ReadRoutes()
		if err != nil {
			if e.RoutingError != err.Error() {
				e.Logger.Printf("routing read routes: %v", err)
			}
			e.RoutingError = err.Error()
			return
		}
		assignDynamicRouteTables(cfg, dynamic)
		routes = mergeRoutes(dynamic, staticRoutes)
	} else {
		routes = mergeRoutes(nil, staticRoutes)
	}
	routes = mergeWANRoutes(routes, wanRoutes)
	if len(routes) == 0 {
		if len(e.RouteTable.Entries()) > 0 {
			_, withdrawn, _ := e.RouteTable.Update(nil)
			for _, r := range withdrawn {
				e.RouteChangesTotal++
				e.Logger.Printf("routing withdrawn prefix=%s protocol=%s next-hop=%s interface=%s zone=%s table=%d",
					r.Prefix, r.Protocol, r.NextHop, r.Interface, r.Zone, r.Table)
			}
			if err := e.DP.SyncRoutes(nil); err != nil {
				e.RoutingError = err.Error()
				e.Logger.Printf("routing sync routes: %v", err)
			} else {
				e.RoutingError = ""
			}
		} else {
			e.RoutingError = ""
		}
		return
	}
	applyRouteContext(cfg, routes)
	learned, withdrawn, changed := e.RouteTable.Update(routes)
	previousError := e.RoutingError
	e.RoutingError = ""
	for _, r := range learned {
		e.RouteChangesTotal++
		e.Logger.Printf("routing learned prefix=%s protocol=%s next-hop=%s interface=%s zone=%s table=%d",
			r.Prefix, r.Protocol, r.NextHop, r.Interface, r.Zone, r.Table)
	}
	for _, r := range withdrawn {
		e.RouteChangesTotal++
		e.Logger.Printf("routing withdrawn prefix=%s protocol=%s next-hop=%s interface=%s zone=%s table=%d",
			r.Prefix, r.Protocol, r.NextHop, r.Interface, r.Zone, r.Table)
	}
	for _, r := range changed {
		e.RouteChangesTotal++
		e.Logger.Printf("routing changed prefix=%s protocol=%s next-hop=%s interface=%s zone=%s table=%d",
			r.Prefix, r.Protocol, r.NextHop, r.Interface, r.Zone, r.Table)
	}
	if cfg.Routing != nil && cfg.Routing.FRR.DisableRouteSync {
		return
	}
	resync := false
	if dp, ok := e.DP.(interface{ RouteResyncNeeded() bool }); ok {
		resync = dp.RouteResyncNeeded()
	}
	if len(learned)+len(withdrawn)+len(changed) == 0 && !resync {
		// Paths the data plane refused stay reported until a later sync installs them.
		if dp, ok := e.DP.(interface{ RouteSyncError() error }); ok {
			if err := dp.RouteSyncError(); err != nil {
				e.RoutingError = err.Error()
			}
		}
		return
	}
	if err := e.DP.SyncRoutes(e.RouteTable.Entries()); err != nil {
		e.RoutingError = err.Error()
		if e.RoutingError != previousError {
			e.Logger.Printf("routing sync routes: %v", err)
		}
	}
}

func (e *Engine) showRoutingLocked() (string, error) {
	cfg := e.activeConfigLocked()
	var b strings.Builder
	if cfg.Routing == nil {
		return "Routing: disabled\n", nil
	}
	r := cfg.Routing
	state := "disabled"
	if r.FRR.Enabled {
		state = "enabled"
	}
	fmt.Fprintf(&b, "Routing: %s\n", state)
	fmt.Fprintf(&b, "FRR config: %s (reload %s, route sync %v)\n", r.FRR.ConfigFile, r.FRR.ReloadCommand, !r.FRR.DisableRouteSync)
	if r.BGP != nil {
		fmt.Fprintf(&b, "BGP: local-as=%d router-id=%s neighbors=%d networks=%d\n",
			r.BGP.LocalAS, r.BGP.RouterID, len(r.BGP.Neighbors), len(r.BGP.Networks))
	} else {
		b.WriteString("BGP: disabled\n")
	}
	if r.OSPF != nil {
		fmt.Fprintf(&b, "OSPF: router-id=%s interfaces=%d\n", r.OSPF.RouterID, len(r.OSPF.Interfaces))
	} else {
		b.WriteString("OSPF: disabled\n")
	}
	if r.BFD != nil {
		fmt.Fprintf(&b, "BFD: enabled=%v min-rx=%dms min-tx=%dms multiplier=%d\n",
			r.BFD.Enabled, r.BFD.MinRX, r.BFD.MinTX, r.BFD.Multiplier)
	} else {
		b.WriteString("BFD: disabled\n")
	}
	entries := e.routeRowsLocked(cfg)
	fmt.Fprintf(&b, "Routes: %d (changes=%d)\n", len(entries), e.RouteChangesTotal)
	if e.RoutingError != "" {
		fmt.Fprintf(&b, "Routing error: %s\n", e.RoutingError)
	}
	if len(entries) > 0 {
		w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "PREFIX\tPROTOCOL\tNEXT-HOP\tINTERFACE\tZONE\tTABLE\tMETRIC")
		for _, rt := range entries {
			writeRouteRows(w, cfg, rt)
		}
		w.Flush()
	}
	if len(r.WANLinks) > 0 || len(r.PolicyBasedRoutes) > 0 {
		wanText, _ := e.showWANLocked()
		b.WriteString(wanText)
	}
	return b.String(), nil
}

// routeRowsLocked returns the synchronized routes and the configured static
// routes that are not among them, sorted by prefix and table.
func (e *Engine) routeRowsLocked(cfg config.Config) []routing.RouteEntry {
	rows := append([]routing.RouteEntry(nil), e.RouteTable.Entries()...)
	seen := map[string]bool{}
	for _, r := range rows {
		seen[r.Key()] = true
	}
	staticEntries := staticRouteEntries(cfg)
	applyRouteContext(cfg, staticEntries)
	for _, r := range staticEntries {
		if !seen[r.Key()] {
			rows = append(rows, r)
			seen[r.Key()] = true
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Prefix != rows[j].Prefix {
			return rows[i].Prefix < rows[j].Prefix
		}
		return rows[i].Table < rows[j].Table
	})
	return rows
}

// writeRouteRows writes one line per path of r. A path that looks the
// destination up in another table shows that table as its next hop.
func writeRouteRows(w *tabwriter.Writer, cfg config.Config, r routing.RouteEntry) {
	paths := r.Paths
	if len(paths) == 0 {
		paths = []routing.RoutePath{{NextHop: r.NextHop, Interface: r.Interface, Zone: r.Zone, Table: r.Table}}
	}
	for _, p := range paths {
		zone := p.Zone
		if zone == "" {
			zone = cfg.Interfaces[p.Interface]
		}
		if zone == "" {
			zone = "-"
		}
		nh := p.NextHop
		if p.Lookup {
			nh = "next-table:" + cfg.RoutingTableName(p.LookupTable, strings.Contains(r.Prefix, ":"))
		}
		if nh == "" {
			nh = "-"
		}
		iface := p.Interface
		if iface == "" {
			iface = "-"
		}
		table := p.Table
		if table == 0 {
			table = r.Table
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%d\n", r.Prefix, r.Protocol, nh, iface, zone, table, r.Metric)
	}
}

func sortedProtocols(counts map[string]int) []string {
	out := make([]string, 0, len(counts))
	for p := range counts {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}
