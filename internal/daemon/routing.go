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

func staticRouteEntries(cfg config.Config) []routing.RouteEntry {
	if cfg.Routing == nil || len(cfg.Routing.StaticRoutes) == 0 {
		return nil
	}
	var out []routing.RouteEntry
	for _, sr := range cfg.Routing.StaticRoutes {
		hops := sr.EffectiveNextHops()
		if len(hops) == 0 {
			continue
		}
		entry := routing.RouteEntry{Prefix: sr.Prefix, Protocol: "static", Metric: sr.Distance}
		for _, nh := range hops {
			iface := cfg.ResolveNextHopInterface(nh)
			entry.Paths = append(entry.Paths, routing.RoutePath{NextHop: nh, Interface: iface})
		}
		entry.NextHop = entry.Paths[0].NextHop
		entry.Interface = entry.Paths[0].Interface
		out = append(out, entry)
	}
	return out
}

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
				p.Table = cfg.InterfaceVRFTable(p.Interface)
			}
		}
		if len(r.Paths) > 0 {
			r.NextHop = r.Paths[0].NextHop
			r.Interface = r.Paths[0].Interface
			r.Zone = r.Paths[0].Zone
			r.Table = r.Paths[0].Table
		} else {
			r.Zone = cfg.Interfaces[r.Interface]
			r.Table = cfg.InterfaceVRFTable(r.Interface)
		}
	}
}

func mergeRoutes(dynamic, static []routing.RouteEntry) []routing.RouteEntry {
	seen := map[string]bool{}
	out := make([]routing.RouteEntry, 0, len(dynamic)+len(static))
	for _, r := range dynamic {
		if r.Prefix == "" {
			continue
		}
		seen[r.Prefix] = true
		out = append(out, r)
	}
	for _, r := range static {
		if r.Prefix == "" || seen[r.Prefix] {
			continue
		}
		seen[r.Prefix] = true
		out = append(out, r)
	}
	return out
}

func mergeWANRoutes(routes, wan []routing.RouteEntry) []routing.RouteEntry {
	if len(wan) == 0 {
		return routes
	}
	index := map[string]int{}
	for i, r := range routes {
		index[r.Prefix] = i
	}
	for _, wr := range wan {
		if wr.Prefix == "" {
			continue
		}
		if i, ok := index[wr.Prefix]; ok {
			// Keep the explicit route's main-table path but retain per-WAN
			// table routes so PBR/pinned sessions still have a default route.
			for _, p := range wr.Paths {
				if p.Table == 0 {
					continue
				}
				found := false
				for _, ep := range routes[i].Paths {
					if ep.Table == p.Table && ep.Interface == p.Interface && ep.NextHop == p.NextHop {
						found = true
						break
					}
				}
				if !found {
					routes[i].Paths = append(routes[i].Paths, p)
				}
			}
			continue
		}
		index[wr.Prefix] = len(routes)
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
				e.Logger.Printf("routing withdrawn prefix=%s protocol=%s next-hop=%s interface=%s zone=%s",
					r.Prefix, r.Protocol, r.NextHop, r.Interface, r.Zone)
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
		e.Logger.Printf("routing learned prefix=%s protocol=%s next-hop=%s interface=%s zone=%s",
			r.Prefix, r.Protocol, r.NextHop, r.Interface, r.Zone)
	}
	for _, r := range withdrawn {
		e.RouteChangesTotal++
		e.Logger.Printf("routing withdrawn prefix=%s protocol=%s next-hop=%s interface=%s zone=%s",
			r.Prefix, r.Protocol, r.NextHop, r.Interface, r.Zone)
	}
	for _, r := range changed {
		e.RouteChangesTotal++
		e.Logger.Printf("routing changed prefix=%s protocol=%s next-hop=%s interface=%s zone=%s",
			r.Prefix, r.Protocol, r.NextHop, r.Interface, r.Zone)
	}
	if cfg.Routing != nil && cfg.Routing.FRR.DisableRouteSync {
		return
	}
	if len(learned)+len(withdrawn)+len(changed) == 0 {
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
	entries := append([]routing.RouteEntry(nil), e.RouteTable.Entries()...)
	seen := map[string]bool{}
	for _, r := range entries {
		seen[r.Prefix] = true
	}
	staticEntries := staticRouteEntries(cfg)
	applyRouteContext(cfg, staticEntries)
	for _, r := range staticEntries {
		if !seen[r.Prefix] {
			entries = append(entries, r)
			seen[r.Prefix] = true
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Prefix < entries[j].Prefix })
	fmt.Fprintf(&b, "Routes: %d (changes=%d)\n", len(entries), e.RouteChangesTotal)
	if e.RoutingError != "" {
		fmt.Fprintf(&b, "Routing error: %s\n", e.RoutingError)
	}
	if len(entries) > 0 {
		w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "PREFIX\tPROTOCOL\tNEXT-HOP\tINTERFACE\tZONE\tMETRIC")
		for _, rt := range entries {
			zone := rt.Zone
			if zone == "" {
				zone = "-"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\n", rt.Prefix, rt.Protocol, rt.NextHop, rt.Interface, zone, rt.Metric)
		}
		w.Flush()
	}
	if len(r.WANLinks) > 0 || len(r.PolicyBasedRoutes) > 0 {
		wanText, _ := e.showWANLocked()
		b.WriteString(wanText)
	}
	return b.String(), nil
}

func sortedProtocols(counts map[string]int) []string {
	out := make([]string, 0, len(counts))
	for p := range counts {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}
