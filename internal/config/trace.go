package config

import (
	"fmt"
	"net"
	"time"
)

// TraceQuery describes a flow to trace through policy and NAT prediction.
type TraceQuery struct {
	InInterface     string
	FromZone        string
	ToZone          string
	Protocol        string
	Source          string
	SourcePort      int
	Destination     string
	DestinationPort int
	Time            time.Time
}

// TraceResult is the predicted forwarding decision for a traced flow.
type TraceResult struct {
	InInterface     string
	FromZone        string
	ToZone          string
	Protocol        string
	Source          string
	SourcePort      int
	Destination     string
	DestinationPort int
	SpoofDropped    bool
	Action          string
	Rule            string
	Reason          string
	// Candidates are the policies the flow may end up under once its
	// application is identified; see MatchResult.
	Candidates                []string
	NATRule                   string
	NATKind                   string
	TranslatedSource          string
	TranslatedSourcePort      int
	TranslatedDestination     string
	TranslatedDestinationPort int
}

func (c Config) natRuleMatchesAddress(addr, book string, ip net.IP) bool {
	if addr != "" {
		return ipInCIDR(ip, addr)
	}
	if book != "" {
		return ipInEntries(ip, c.ResolveAddressRefs([]string{book}))
	}
	return true
}

func (c Config) natRuleMatchesFlow(n NATRule, fromZone, toZone, proto string, dport int, src, dst net.IP) bool {
	if n.FromZone != fromZone || n.ToZone != toZone {
		return false
	}
	matchedApp := false
	for _, app := range c.NATAppMatches(n) {
		if appMatchesFlow(app, FlowQuery{Protocol: proto, DestinationPort: dport}) {
			matchedApp = true
			break
		}
	}
	if !matchedApp {
		return false
	}
	return c.natRuleMatchesAddress(n.SourceAddress, n.SourceAddressBook, src) &&
		c.natRuleMatchesAddress(n.DestinationAddress, n.DestinationAddressBook, dst)
}

// TraceFlow predicts anti-spoofing, NAT and policy decisions for a flow.
func (c Config) TraceFlow(q TraceQuery) (TraceResult, error) {
	res := TraceResult{
		InInterface:               q.InInterface,
		FromZone:                  q.FromZone,
		ToZone:                    q.ToZone,
		Protocol:                  q.Protocol,
		Source:                    q.Source,
		SourcePort:                q.SourcePort,
		Destination:               q.Destination,
		DestinationPort:           q.DestinationPort,
		TranslatedSource:          q.Source,
		TranslatedSourcePort:      q.SourcePort,
		TranslatedDestination:     q.Destination,
		TranslatedDestinationPort: q.DestinationPort,
	}
	switch q.Protocol {
	case "tcp", "udp", "icmp", "icmpv6", "esp", "any":
	default:
		return res, fmt.Errorf("unsupported protocol %q", q.Protocol)
	}
	if (q.Protocol == "tcp" || q.Protocol == "udp") && (q.DestinationPort < 1 || q.DestinationPort > 65535) {
		return res, fmt.Errorf("destination-port 1..65535 is required for %s", q.Protocol)
	}
	srcIP := net.ParseIP(q.Source)
	dstIP := net.ParseIP(q.Destination)
	if srcIP == nil {
		return res, fmt.Errorf("invalid source address %q", q.Source)
	}
	if dstIP == nil {
		return res, fmt.Errorf("invalid destination address %q", q.Destination)
	}
	zones := map[string]bool{}
	for _, z := range c.Zones {
		zones[z] = true
	}
	if q.InInterface != "" {
		zone, ok := c.Interfaces[q.InInterface]
		if !ok {
			return res, fmt.Errorf("interface %q is not assigned to a zone", q.InInterface)
		}
		if res.FromZone != "" && res.FromZone != zone {
			return res, fmt.Errorf("interface %q is in zone %q, not %q", q.InInterface, zone, res.FromZone)
		}
		res.FromZone = zone
	}
	if res.FromZone == "" {
		return res, fmt.Errorf("from-zone or in-interface is required")
	}
	if res.ToZone == "" {
		return res, fmt.Errorf("to-zone is required")
	}
	if !zones[res.FromZone] {
		return res, fmt.Errorf("undefined from-zone %q", res.FromZone)
	}
	if res.ToZone != LocalZone && !zones[res.ToZone] {
		return res, fmt.Errorf("undefined to-zone %q", res.ToZone)
	}
	now := q.Time
	if now.IsZero() {
		now = time.Now()
	}
	if p, ok := c.ZoneProtections[res.FromZone]; ok && p.AntiSpoof {
		allowed := c.ZoneProtectionAllowedCIDRs(res.FromZone)
		if !ipInEntries(srcIP, allowed) {
			res.SpoofDropped = true
			res.Action = "deny"
			res.Reason = "source address blocked by zone anti-spoof protection"
			return res, nil
		}
	}
	// Pre-policy DNAT/static inbound prediction for IPv4.
	policyDst := q.Destination
	policyDport := q.DestinationPort
	if srcIP.To4() != nil && dstIP.To4() != nil {
		for _, n := range c.NATRules {
			switch n.Kind {
			case "dnat", "twice", "hairpin":
				if n.FromZone != res.FromZone || !c.natRuleMatchesFlow(n, n.FromZone, n.ToZone, q.Protocol, q.DestinationPort, srcIP, dstIP) {
					continue
				}
				res.NATRule = n.Name
				res.NATKind = n.Kind
				policyDst = c.effectiveNATDestination(n)
				if n.TranslatePort != 0 {
					policyDport = n.TranslatePort
				}
				res.TranslatedDestination = policyDst
				res.TranslatedDestinationPort = policyDport
			case "static":
				if res.FromZone != n.ExternalZone || q.Destination != n.ExternalAddress {
					continue
				}
				res.NATRule = n.Name
				res.NATKind = "static"
				policyDst = n.InternalAddress
				res.TranslatedDestination = policyDst
			}
			if res.NATRule != "" {
				break
			}
		}
	}
	match := c.MatchFlow(FlowQuery{
		FromZone: res.FromZone, ToZone: res.ToZone, Protocol: q.Protocol,
		Source: q.Source, Destination: policyDst, DestinationPort: policyDport, Time: now,
	})
	res.Action = match.Action
	if match.Winner != nil || match.Pending {
		res.Rule = match.RuleName()
	}
	res.Candidates = match.Candidates
	res.Reason = match.Reason
	if match.Action != "permit" {
		return res, nil
	}
	// Post-policy SNAT/static outbound prediction for IPv4.
	if srcIP.To4() != nil && dstIP.To4() != nil {
		for _, n := range c.NATRules {
			switch n.Kind {
			case "snat":
				if !c.natRuleMatchesFlow(n, res.FromZone, res.ToZone, q.Protocol, q.DestinationPort, srcIP, dstIP) {
					continue
				}
				res.NATRule = n.Name
				res.NATKind = "snat"
				if n.TranslateSourceInterface {
					res.TranslatedSource = TraceSourceInterface
				} else if n.TranslateSourcePool != "" {
					pool := c.NATPools[n.TranslateSourcePool]
					if len(pool.Addresses) > 0 {
						res.TranslatedSource = pool.Addresses[0]
					}
				} else {
					res.TranslatedSource = n.TranslateSource
				}
				res.TranslatedSourcePort = 0
			case "twice", "hairpin":
				if !c.natRuleMatchesFlow(n, res.FromZone, res.ToZone, q.Protocol, q.DestinationPort, srcIP, dstIP) {
					continue
				}
				res.NATRule = n.Name
				res.NATKind = n.Kind
				res.TranslatedSource = n.TranslateSource
				res.TranslatedSourcePort = 0
			case "static":
				if res.FromZone != n.InternalZone || res.ToZone != n.ExternalZone || q.Source != n.InternalAddress {
					continue
				}
				res.NATRule = n.Name
				res.NATKind = "static"
				res.TranslatedSource = n.ExternalAddress
			}
			if res.NATRule != "" {
				break
			}
		}
	}
	return res, nil
}
