package daemon

import (
	"sort"
	"strconv"
	"strings"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/dataplane"
)

// impactSessions converts active data-plane sessions into flows for policy
// change impact analysis, resolving zones from the committed policy or rule key.
func impactSessions(committed config.Config, sessions []dataplane.Session) []config.ImpactSession {
	out := make([]config.ImpactSession, 0, len(sessions))
	for _, s := range sessions {
		fromZone, toZone := "", ""
		if p, ok := committed.FindPolicy(s.Rule); ok {
			fromZone, toZone = p.FromZone, p.ToZone
		} else if parts := strings.Split(s.Rule, "|"); len(parts) >= 2 {
			fromZone, toZone = parts[0], parts[1]
		}
		if fromZone == "" || toZone == "" || s.Src == "" || s.Dst == "" {
			continue
		}
		dst := s.Dst
		dstPort := s.DstPort
		if s.TransDst != "" && (s.TransDst != s.Dst || s.TransDstPort != s.DstPort) {
			dst = s.TransDst
			dstPort = s.TransDstPort
		}
		port := 0
		if dstPort != "" {
			port, _ = strconv.Atoi(dstPort)
		}
		proto := strings.ToLower(strings.TrimSpace(s.Protocol))
		if proto == "" {
			proto = "any"
		}
		out = append(out, config.ImpactSession{
			Protocol: proto, Source: s.Src, SourcePort: s.SrcPort,
			Destination: dst, DestinationPort: port,
			FromZone: fromZone, ToZone: toZone, Rule: s.PolicyName(),
			DynamicApplication: s.Application,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		ak := a.Protocol + "|" + a.FromZone + "|" + a.ToZone + "|" + a.Source + "|" + a.SourcePort + "|" + a.Destination + "|" + strconv.Itoa(a.DestinationPort) + "|" + a.Rule
		bk := b.Protocol + "|" + b.FromZone + "|" + b.ToZone + "|" + b.Source + "|" + b.SourcePort + "|" + b.Destination + "|" + strconv.Itoa(b.DestinationPort) + "|" + b.Rule
		return ak < bk
	})
	return out
}
