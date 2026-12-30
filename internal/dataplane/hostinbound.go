package dataplane

import (
	"github.com/akam1o/arca-firewall/internal/config"
)

type hostInboundSpec struct {
	Protocol string
	Port     int
}

func hostInboundSpecs(h config.HostInboundTraffic) ([]hostInboundSpec, bool) {
	var out []hostInboundSpec
	add := func(proto string, port int) {
		for _, s := range out {
			if s.Protocol == proto && s.Port == port {
				return
			}
		}
		out = append(out, hostInboundSpec{Protocol: proto, Port: port})
	}
	for _, svc := range h.SystemServices {
		switch svc {
		case "all":
			return nil, true
		case "ssh":
			add("tcp", 22)
		case "telnet":
			add("tcp", 23)
		case "http":
			add("tcp", 80)
		case "https":
			add("tcp", 443)
		case "netconf":
			add("tcp", 830)
		case "snmp":
			add("udp", 161)
		case "dns":
			add("udp", 53)
			add("tcp", 53)
		case "ntp":
			add("udp", 123)
		case "dhcp":
			add("udp", 67)
			add("udp", 68)
		case "ping":
			add("icmp", 0)
			add("icmpv6", 0)
		case "traceroute":
			add("udp", 33434)
		}
	}
	for _, proto := range h.Protocols {
		switch proto {
		case "all":
			return nil, true
		case "tcp":
			add("tcp", 0)
		case "udp":
			add("udp", 0)
		case "icmp":
			add("icmp", 0)
		case "icmpv6":
			add("icmpv6", 0)
		case "esp":
			add("esp", 0)
		case "gre":
			add("gre", 0)
		case "ospf":
			add("ospf", 0)
		case "bgp":
			add("tcp", 179)
		}
	}
	return out, false
}

// hostInboundIntersect returns the policy applications that are also allowed
// by the source zone's host-inbound-traffic configuration. An unconfigured
// zone keeps the pre-v0.27 behavior (no extra restriction).
func hostInboundIntersect(cfg config.Config, zone string, app config.AppMatch) ([]config.AppMatch, bool) {
	h, ok := cfg.ZoneHostInbound[zone]
	if !ok || h.Empty() {
		return []config.AppMatch{app}, true
	}
	specs, wildcard := hostInboundSpecs(h)
	if wildcard {
		return []config.AppMatch{app}, true
	}
	proto := app.Protocol
	if proto == "" {
		proto = "any"
	}
	if proto == "any" {
		out := make([]config.AppMatch, 0, len(specs))
		for _, sp := range specs {
			out = append(out, config.AppMatch{Protocol: sp.Protocol, DestinationPort: sp.Port})
		}
		return out, len(out) > 0
	}
	if proto == "tcp" || proto == "udp" {
		if app.DestinationPort != 0 {
			for _, sp := range specs {
				if sp.Protocol == proto && (sp.Port == 0 || sp.Port == app.DestinationPort) {
					return []config.AppMatch{app}, true
				}
			}
			return nil, false
		}
		var out []config.AppMatch
		for _, sp := range specs {
			if sp.Protocol != proto {
				continue
			}
			if sp.Port == 0 {
				return []config.AppMatch{app}, true
			}
			out = append(out, config.AppMatch{Protocol: sp.Protocol, DestinationPort: sp.Port})
		}
		return out, len(out) > 0
	}
	for _, sp := range specs {
		if sp.Protocol == proto && sp.Port == 0 {
			return []config.AppMatch{app}, true
		}
	}
	return nil, false
}
