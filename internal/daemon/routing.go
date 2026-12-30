package daemon

import (
	"fmt"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/akam1o/arca-firewall/internal/config"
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

func (e *Engine) pollRoutingLocked() {
	cfg := e.activeConfigLocked()
	if !routingEnabled(cfg) {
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
	routes, err := e.DP.ReadRoutes()
	if err != nil {
		if e.RoutingError != err.Error() {
			e.Logger.Printf("routing read routes: %v", err)
		}
		e.RoutingError = err.Error()
		return
	}
	for i := range routes {
		routes[i].Zone = cfg.Interfaces[routes[i].Interface]
	}
	learned, withdrawn, changed := e.RouteTable.Update(routes)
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
	if len(learned)+len(withdrawn)+len(changed) == 0 {
		return
	}
	if cfg.Routing.FRR.DisableRouteSync {
		return
	}
	if err := e.DP.SyncRoutes(e.RouteTable.Entries()); err != nil {
		e.RoutingError = err.Error()
		e.Logger.Printf("routing sync routes: %v", err)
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
	entries := e.RouteTable.Entries()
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
