package routing

import (
	"fmt"
	"sort"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

// PolicyRoute is the effective policy-based route rendered into the VPP
// plugin after WAN health selection. Table is the VPP FIB table of the chosen
// WAN link.
type PolicyRoute struct {
	Name            string
	FromZone        string
	Sources         []string
	Destinations    []string
	Protocol        string
	DestinationPort int
	Table           int
	WANLink         string
	Interface       string
	Gateway         string
}

// WANState tracks health monitoring state for one WAN link.
type WANState struct {
	Name                 string
	Interface            string
	Gateway              string
	Probe                string
	Table                int
	Priority             int
	Disabled             bool
	Healthy              bool
	ConsecutiveFailures  int
	ConsecutiveSuccesses int
	LastProbe            time.Time
	LastSuccess          time.Time
	LastError            string
	Probes               uint64
	Failures             uint64
}

// WANMonitor maintains WAN link health using an injected probe function.
type WANMonitor struct {
	states map[string]*WANState
}

// NewWANMonitor returns an empty WAN health monitor.
func NewWANMonitor() *WANMonitor {
	return &WANMonitor{states: map[string]*WANState{}}
}

func (m *WANMonitor) ensureState() map[string]*WANState {
	if m.states == nil {
		m.states = map[string]*WANState{}
	}
	return m.states
}

// Poll runs due health probes and updates health state. It returns true when a
// link's health state changed or configured links were added/removed.
func (m *WANMonitor) Poll(cfg config.Config, now time.Time, probe func(config.WANLink) error) bool {
	states := m.ensureState()
	changed := false
	configured := map[string]bool{}
	var links []config.WANLink
	if cfg.Routing != nil {
		links = append(links, cfg.Routing.WANLinks...)
	}
	for _, link := range links {
		configured[link.Name] = true
		st := states[link.Name]
		if st == nil {
			st = &WANState{Name: link.Name}
			states[link.Name] = st
			changed = true
		}
		wasHealthy := st.Healthy
		st.Interface = link.Interface
		st.Gateway = link.Gateway
		st.Probe = link.Probe
		st.Table = link.Table
		st.Priority = link.Priority
		st.Disabled = link.Disabled
		if link.Disabled {
			st.Healthy = false
			st.LastError = "disabled"
			if wasHealthy != st.Healthy {
				changed = true
			}
			continue
		}
		if link.Probe == "" {
			st.Healthy = true
			st.LastError = ""
			if wasHealthy != st.Healthy {
				changed = true
			}
			continue
		}
		interval := time.Duration(link.Interval) * time.Second
		if !st.LastProbe.IsZero() && interval > 0 && now.Sub(st.LastProbe) < interval {
			continue
		}
		initial := st.LastProbe.IsZero()
		st.LastProbe = now
		st.Probes++
		var err error
		if probe != nil {
			err = probe(link)
		}
		if err == nil {
			st.ConsecutiveSuccesses++
			st.ConsecutiveFailures = 0
			st.LastSuccess = now
			st.LastError = ""
			successThreshold := link.SuccessThreshold
			if successThreshold < 1 {
				successThreshold = config.DefaultWANSuccessThreshold
			}
			if !st.Healthy && (initial || st.ConsecutiveSuccesses >= successThreshold) {
				st.Healthy = true
			}
		} else {
			st.Failures++
			st.ConsecutiveFailures++
			st.ConsecutiveSuccesses = 0
			st.LastError = err.Error()
			failureThreshold := link.FailureThreshold
			if failureThreshold < 1 {
				failureThreshold = config.DefaultWANFailureThreshold
			}
			if st.Healthy && st.ConsecutiveFailures >= failureThreshold {
				st.Healthy = false
			}
		}
		if wasHealthy != st.Healthy {
			changed = true
		}
	}
	for name := range states {
		if !configured[name] {
			delete(states, name)
			changed = true
		}
	}
	return changed
}

// States returns a sorted copy of WAN states.
func (m *WANMonitor) States() []WANState {
	states := m.ensureState()
	out := make([]WANState, 0, len(states))
	for _, st := range states {
		out = append(out, *st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// State returns a copy of a named WAN state.
func (m *WANMonitor) State(name string) (WANState, bool) {
	states := m.ensureState()
	st, ok := states[name]
	if !ok {
		return WANState{}, false
	}
	return *st, true
}

func (m *WANMonitor) linkHealthy(link config.WANLink) bool {
	if link.Disabled {
		return false
	}
	if st, ok := m.ensureState()[link.Name]; ok {
		return st.Healthy
	}
	// Before the first poll, an unprobed link is usable; a probed link is
	// optimistically usable until the first probe reports failure.
	return true
}

// HealthyWAN selects preferred when healthy, otherwise the best-priority
// healthy enabled WAN link of the same address family.
func (m *WANMonitor) HealthyWAN(cfg config.Config, preferred string) (config.WANLink, bool) {
	if cfg.Routing == nil {
		return config.WANLink{}, false
	}
	var pref *config.WANLink
	for i := range cfg.Routing.WANLinks {
		if cfg.Routing.WANLinks[i].Name == preferred {
			l := cfg.Routing.WANLinks[i]
			pref = &l
			break
		}
	}
	if pref == nil {
		return config.WANLink{}, false
	}
	if !pref.Disabled && m.linkHealthy(*pref) {
		return *pref, true
	}
	family := pref.Family()
	candidates := make([]config.WANLink, 0, len(cfg.Routing.WANLinks))
	for _, link := range cfg.Routing.WANLinks {
		if link.Name == pref.Name || link.Disabled || link.Family() != family {
			continue
		}
		if m.linkHealthy(link) {
			candidates = append(candidates, link)
		}
	}
	if len(candidates) == 0 {
		return config.WANLink{}, false
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Priority != candidates[j].Priority {
			return candidates[i].Priority < candidates[j].Priority
		}
		return candidates[i].Name < candidates[j].Name
	})
	return candidates[0], true
}

// BestHealthyWAN returns the best-priority healthy enabled WAN link for family
// (4 or 6).
func (m *WANMonitor) BestHealthyWAN(cfg config.Config, family int) (config.WANLink, bool) {
	if cfg.Routing == nil {
		return config.WANLink{}, false
	}
	var candidates []config.WANLink
	for _, link := range cfg.Routing.WANLinks {
		if link.Disabled || link.Family() != family || !m.linkHealthy(link) {
			continue
		}
		candidates = append(candidates, link)
	}
	if len(candidates) == 0 {
		return config.WANLink{}, false
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Priority != candidates[j].Priority {
			return candidates[i].Priority < candidates[j].Priority
		}
		return candidates[i].Name < candidates[j].Name
	})
	return candidates[0], true
}

// EffectivePolicyRoutes resolves enabled PBR rules to healthy WAN tables in
// configuration order.
func (m *WANMonitor) EffectivePolicyRoutes(cfg config.Config) []PolicyRoute {
	if cfg.Routing == nil {
		return nil
	}
	var out []PolicyRoute
	for _, rule := range cfg.Routing.PolicyBasedRoutes {
		if rule.Disabled {
			continue
		}
		link, ok := m.HealthyWAN(cfg, rule.WANLink)
		if !ok {
			continue
		}
		sources, destinations := cfg.WANPolicyRouteCIDRs(rule)
		out = append(out, PolicyRoute{
			Name:            rule.Name,
			FromZone:        rule.FromZone,
			Sources:         sources,
			Destinations:    destinations,
			Protocol:        rule.Protocol,
			DestinationPort: rule.DestinationPort,
			Table:           link.Table,
			WANLink:         link.Name,
			Interface:       link.Interface,
			Gateway:         link.Gateway,
		})
	}
	return out
}

// RouteEntries builds default-route entries for each WAN link table and the
// main table's active WAN per address family. Per-WAN table routes remain
// installed even when a link is unhealthy so established sessions pinned to
// that WAN keep their return path until they expire.
func (m *WANMonitor) RouteEntries(cfg config.Config) []RouteEntry {
	if cfg.Routing == nil {
		return nil
	}
	var out []RouteEntry
	for _, family := range []int{4, 6} {
		prefix := "0.0.0.0/0"
		if family == 6 {
			prefix = "::/0"
		}
		var paths []RoutePath
		best, haveBest := m.BestHealthyWAN(cfg, family)
		if haveBest {
			paths = append(paths, RoutePath{
				NextHop: best.Gateway, Interface: best.Interface,
				Zone: cfg.Interfaces[best.Interface], Table: 0,
				Preference: best.Priority,
			})
		}
		links := make([]config.WANLink, 0, len(cfg.Routing.WANLinks))
		for _, link := range cfg.Routing.WANLinks {
			if link.Disabled || link.Family() != family {
				continue
			}
			links = append(links, link)
		}
		sort.Slice(links, func(i, j int) bool {
			if links[i].Priority != links[j].Priority {
				return links[i].Priority < links[j].Priority
			}
			return links[i].Name < links[j].Name
		})
		for _, link := range links {
			paths = append(paths, RoutePath{
				NextHop: link.Gateway, Interface: link.Interface,
				Zone: cfg.Interfaces[link.Interface], Table: link.Table,
				Preference: link.Priority,
			})
		}
		if len(paths) == 0 {
			continue
		}
		entry := RouteEntry{Prefix: prefix, Protocol: "wan", Paths: paths}
		entry.NextHop = paths[0].NextHop
		entry.Interface = paths[0].Interface
		entry.Zone = paths[0].Zone
		entry.Table = paths[0].Table
		out = append(out, entry)
	}
	return out
}

// PolicyRouteSignature returns a stable string for change detection.
func PolicyRouteSignature(routes []PolicyRoute) string {
	var b []byte
	for _, r := range routes {
		b = append(b, fmt.Sprintf("%s|%s|%v|%v|%s|%d|%d|%s;", r.Name, r.FromZone, r.Sources, r.Destinations, r.Protocol, r.DestinationPort, r.Table, r.WANLink)...)
	}
	return string(b)
}

// RouteEntriesSignature returns a stable string for WAN route change detection.
func RouteEntriesSignature(entries []RouteEntry) string {
	var b []byte
	for _, r := range entries {
		b = append(b, fmt.Sprintf("%s|%s;", r.Prefix, r.Protocol)...)
		for _, p := range r.Paths {
			b = append(b, fmt.Sprintf("%s,%s,%d,%d;", p.NextHop, p.Interface, p.Table, p.Preference)...)
		}
	}
	return string(b)
}
