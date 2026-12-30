package config

import (
	"fmt"
	"sort"
	"strings"
)

// ZoneProtection holds per-zone DoS thresholds and source spoofing protection.
type ZoneProtection struct {
	MaxSessions    int      `json:"max_sessions,omitempty"`
	SessionRate    int      `json:"session_rate,omitempty"`
	SessionBurst   int      `json:"session_burst,omitempty"`
	PacketRate     int      `json:"packet_rate,omitempty"`
	PacketBurst    int      `json:"packet_burst,omitempty"`
	AntiSpoof      bool     `json:"anti_spoof,omitempty"`
	AllowedSources []string `json:"allowed_sources,omitempty"`
}

// validateZoneProtection validates per-zone protection settings.
func (c Config) validateZoneProtection() error {
	zones := map[string]bool{}
	for _, z := range c.Zones {
		zones[z] = true
	}
	for zone, p := range c.ZoneProtections {
		if !zones[zone] {
			return fmt.Errorf("zone protection references undefined zone %q", zone)
		}
		if p.MaxSessions < 0 {
			return fmt.Errorf("zone %q: max-sessions must be positive", zone)
		}
		if p.SessionRate < 0 || p.SessionBurst < 0 || p.PacketRate < 0 || p.PacketBurst < 0 {
			return fmt.Errorf("zone %q: rate and burst values must be positive", zone)
		}
		if p.SessionBurst > 0 && p.SessionRate == 0 {
			return fmt.Errorf("zone %q: session-burst requires session-rate", zone)
		}
		if p.PacketBurst > 0 && p.PacketRate == 0 {
			return fmt.Errorf("zone %q: packet-burst requires packet-rate", zone)
		}
		if p.AntiSpoof && len(p.AllowedSources) == 0 {
			return fmt.Errorf("zone %q: anti-spoof requires at least one allowed-source", zone)
		}
		for _, src := range p.AllowedSources {
			if isAddressLiteral(src) {
				continue
			}
			if !c.addressRefExists(src) {
				return fmt.Errorf("zone %q: invalid or undefined allowed-source %q", zone, src)
			}
		}
	}
	return nil
}

// ZoneProtectionAllowedCIDRs resolves the allowed source prefixes for zone.
func (c Config) ZoneProtectionAllowedCIDRs(zone string) []string {
	p, ok := c.ZoneProtections[zone]
	if !ok {
		return nil
	}
	var out []string
	var refs []string
	for _, src := range p.AllowedSources {
		if isAddressLiteral(src) {
			out = append(out, normalizeCIDR(src))
		} else {
			refs = append(refs, src)
		}
	}
	out = append(out, c.ResolveAddressRefs(refs)...)
	return normalizeAndDedupeCIDRs(out)
}

// RenderZoneProtectionSet renders per-zone protection set commands.
func (c Config) RenderZoneProtectionSet() string {
	if len(c.ZoneProtections) == 0 {
		return ""
	}
	var b strings.Builder
	names := sortedKeys(c.ZoneProtectionsKeys())
	for _, zone := range names {
		p := c.ZoneProtections[zone]
		base := "set security zones security-zone " + zone + " protection "
		if p.MaxSessions > 0 {
			fmt.Fprintf(&b, "%smax-sessions %d\n", base, p.MaxSessions)
		}
		if p.SessionRate > 0 {
			fmt.Fprintf(&b, "%ssession-rate %d\n", base, p.SessionRate)
		}
		if p.SessionBurst > 0 {
			fmt.Fprintf(&b, "%ssession-burst %d\n", base, p.SessionBurst)
		}
		if p.PacketRate > 0 {
			fmt.Fprintf(&b, "%spacket-rate %d\n", base, p.PacketRate)
		}
		if p.PacketBurst > 0 {
			fmt.Fprintf(&b, "%spacket-burst %d\n", base, p.PacketBurst)
		}
		if p.AntiSpoof {
			fmt.Fprintf(&b, "%santi-spoof\n", base)
		}
		sources := append([]string(nil), p.AllowedSources...)
		sort.Strings(sources)
		for _, src := range sources {
			fmt.Fprintf(&b, "%sallowed-source %s\n", base, src)
		}
	}
	return b.String()
}

// ZoneProtectionsKeys returns the keys of ZoneProtections.
func (c Config) ZoneProtectionsKeys() map[string]ZoneProtection {
	if c.ZoneProtections == nil {
		return map[string]ZoneProtection{}
	}
	return c.ZoneProtections
}

func (c *Config) setZoneProtection(zone string, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: set security zones security-zone %s protection <max-sessions|session-rate|session-burst|packet-rate|packet-burst> <n> | anti-spoof | allowed-source <cidr|name>", zone)
	}
	if c.ZoneProtections == nil {
		c.ZoneProtections = map[string]ZoneProtection{}
	}
	p := c.ZoneProtections[zone]
	key, err := resolveKeyword(args[0], "max-sessions", "session-rate", "session-burst", "packet-rate", "packet-burst", "anti-spoof", "allowed-source")
	if err != nil {
		return err
	}
	switch key {
	case "max-sessions", "session-rate", "session-burst", "packet-rate", "packet-burst":
		if len(args) != 2 {
			return fmt.Errorf("%s requires a value", key)
		}
		n, err := parseIntRange(args[1], 1, 100000000, key)
		if err != nil {
			return err
		}
		switch key {
		case "max-sessions":
			p.MaxSessions = n
		case "session-rate":
			p.SessionRate = n
		case "session-burst":
			p.SessionBurst = n
		case "packet-rate":
			p.PacketRate = n
		case "packet-burst":
			p.PacketBurst = n
		}
	case "anti-spoof":
		if len(args) != 1 {
			return fmt.Errorf("anti-spoof takes no value")
		}
		p.AntiSpoof = true
	case "allowed-source":
		if len(args) != 2 {
			return fmt.Errorf("allowed-source requires an address, CIDR or address-book name")
		}
		val := args[1]
		if isAddressLiteral(val) {
			val = normalizeCIDR(val)
		} else if !identRe.MatchString(val) {
			return fmt.Errorf("invalid allowed-source %q", val)
		}
		found := false
		for _, s := range p.AllowedSources {
			if s == val {
				found = true
			}
		}
		if !found {
			p.AllowedSources = append(p.AllowedSources, val)
			sort.Strings(p.AllowedSources)
		}
	}
	c.ZoneProtections[zone] = p
	return nil
}

func (c *Config) deleteZoneProtection(zone string, args []string) error {
	if len(args) == 0 {
		delete(c.ZoneProtections, zone)
		return nil
	}
	p, ok := c.ZoneProtections[zone]
	if !ok {
		return fmt.Errorf("zone %q has no protection configuration", zone)
	}
	key, err := resolveKeyword(args[0], "max-sessions", "session-rate", "session-burst", "packet-rate", "packet-burst", "anti-spoof", "allowed-source")
	if err != nil {
		return err
	}
	switch key {
	case "max-sessions", "session-rate", "session-burst", "packet-rate", "packet-burst":
		if len(args) != 1 {
			return fmt.Errorf("%s takes no value in delete", key)
		}
		switch key {
		case "max-sessions":
			p.MaxSessions = 0
		case "session-rate":
			p.SessionRate = 0
		case "session-burst":
			p.SessionBurst = 0
		case "packet-rate":
			p.PacketRate = 0
		case "packet-burst":
			p.PacketBurst = 0
		}
	case "anti-spoof":
		if len(args) != 1 {
			return fmt.Errorf("anti-spoof takes no value in delete")
		}
		p.AntiSpoof = false
	case "allowed-source":
		if len(args) != 2 {
			return fmt.Errorf("delete allowed-source requires a value")
		}
		target := args[1]
		if isAddressLiteral(target) {
			target = normalizeCIDR(target)
		}
		var keep []string
		for _, s := range p.AllowedSources {
			if s != target {
				keep = append(keep, s)
			}
		}
		p.AllowedSources = keep
	}
	if p.MaxSessions == 0 && p.SessionRate == 0 && p.SessionBurst == 0 &&
		p.PacketRate == 0 && p.PacketBurst == 0 && !p.AntiSpoof && len(p.AllowedSources) == 0 {
		delete(c.ZoneProtections, zone)
	} else {
		c.ZoneProtections[zone] = p
	}
	return nil
}
