package daemon

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/dataplane"
	"github.com/akam1o/arca-firewall/internal/webui"
)

func traceDecision(res config.TraceResult) webui.TraceDecision {
	return webui.TraceDecision{
		Action: res.Action, Rule: res.Rule, Reason: res.Reason,
		NATRule: res.NATRule, NATKind: res.NATKind,
		TranslatedSource: res.TranslatedSource, TranslatedSourcePort: res.TranslatedSourcePort,
		TranslatedDestination: res.TranslatedDestination, TranslatedDestinationPort: res.TranslatedDestinationPort,
		SpoofDropped: res.SpoofDropped,
	}
}

func traceSessionMatches(q webui.TraceQuery, s dataplane.Session) bool {
	if q.Protocol != "" && q.Protocol != "any" && !strings.EqualFold(s.Protocol, q.Protocol) {
		return false
	}
	if q.Source != "" && s.Src != q.Source && s.TransSrc != q.Source {
		return false
	}
	if q.Destination != "" && s.Dst != q.Destination && s.TransDst != q.Destination {
		return false
	}
	if q.SourcePort != 0 && s.SrcPort != strconv.Itoa(q.SourcePort) && s.TransSrcPort != strconv.Itoa(q.SourcePort) {
		return false
	}
	if q.DestinationPort != 0 && s.DstPort != strconv.Itoa(q.DestinationPort) && s.TransDstPort != strconv.Itoa(q.DestinationPort) {
		return false
	}
	return true
}

func traceEventMatches(q webui.TraceQuery, proto, src, sport, dst, dport string) bool {
	if q.Protocol != "" && q.Protocol != "any" && !strings.EqualFold(proto, q.Protocol) {
		return false
	}
	if q.Source != "" && src != q.Source {
		return false
	}
	if q.Destination != "" && dst != q.Destination {
		return false
	}
	if q.SourcePort != 0 && sport != strconv.Itoa(q.SourcePort) {
		return false
	}
	if q.DestinationPort != 0 && dport != strconv.Itoa(q.DestinationPort) {
		return false
	}
	return true
}

// WebTrace traces a flow through committed and candidate policy/NAT decisions
// and correlates matching sessions, session events, alerts and audit entries.
func (e *Engine) WebTrace(author string, q webui.TraceQuery) (webui.TraceResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.denyLogicalSystemUserLocked(author); err != nil {
		return webui.TraceResult{}, err
	}
	cfg := e.Committed.Clone()
	candidate := e.Candidate.Clone()
	if cfg.Hostname == "" {
		// no-op; keep config normalized below
	}
	cfg.EnsureDefaults()
	cfg.Normalize()
	candidate.EnsureDefaults()
	candidate.Normalize()
	q.Protocol = strings.ToLower(strings.TrimSpace(q.Protocol))
	if q.Protocol == "" {
		q.Protocol = "tcp"
	}
	q.FromZone = strings.TrimSpace(q.FromZone)
	q.ToZone = strings.TrimSpace(q.ToZone)
	q.Source = strings.TrimSpace(q.Source)
	q.Destination = strings.TrimSpace(q.Destination)
	if q.FromZone == "" || q.ToZone == "" {
		return webui.TraceResult{}, fmt.Errorf("from-zone and to-zone are required")
	}
	now := e.now()
	cq := config.TraceQuery{
		FromZone: q.FromZone, ToZone: q.ToZone, Protocol: q.Protocol,
		Source: q.Source, SourcePort: q.SourcePort,
		Destination: q.Destination, DestinationPort: q.DestinationPort, Time: now,
	}
	committedRes, err := cfg.TraceFlow(cq)
	if err != nil {
		return webui.TraceResult{}, err
	}
	candidateRes, err := candidate.TraceFlow(cq)
	if err != nil {
		return webui.TraceResult{}, err
	}
	out := webui.TraceResult{
		Query: q, Committed: traceDecision(committedRes), Candidate: traceDecision(candidateRes),
	}
	sessions, err := e.DP.Sessions(cfg)
	if err != nil {
		return webui.TraceResult{}, err
	}
	for _, s := range sessions {
		if !traceSessionMatches(q, s) {
			continue
		}
		from, to := sessionZones(s.Rule)
		row := webui.Session{
			ID: sessionWebID(s.Protocol, s.Src, s.SrcPort, s.Dst, s.DstPort), Protocol: s.Protocol,
			Src: s.Src, SrcPort: s.SrcPort, Dst: s.Dst, DstPort: s.DstPort,
			TransSrc: s.TransSrc, TransSrcPort: s.TransSrcPort,
			TransDst: s.TransDst, TransDstPort: s.TransDstPort,
			FromZone: from, ToZone: to, Rule: s.PolicyName(),
			Application: s.DynamicApplication(),
			Reason:      sessionReason(cfg, s), Expires: s.Expires,
			Packets: s.Packets, Bytes: s.Bytes,
		}
		out.Sessions = append(out.Sessions, row)
	}
	for _, ev := range e.RecentEvents {
		if !traceEventMatches(q, ev.Protocol, ev.Src, ev.SrcPort, ev.Dst, ev.DstPort) {
			continue
		}
		ts := ""
		if ev.Timestamp > 0 {
			ts = time.Unix(ev.Timestamp, 0).UTC().Format(time.RFC3339)
		}
		out.RelatedEvents = append(out.RelatedEvents, webui.TraceEvent{
			Kind: "session-" + strings.ToLower(ev.Kind), Time: ts,
			Protocol: ev.Protocol, Source: ev.Src, SourcePort: ev.SrcPort,
			Destination: ev.Dst, DestinationPort: ev.DstPort,
			Rule: ev.Rule, Reason: ev.Reason,
		})
	}
	for _, alert := range e.SuricataAlerts {
		if q.Source != "" && alert.SrcIP != q.Source {
			continue
		}
		if q.Destination != "" && alert.DstIP != q.Destination {
			continue
		}
		if q.DestinationPort != 0 && alert.DstPort != q.DestinationPort {
			continue
		}
		if q.SourcePort != 0 && alert.SrcPort != q.SourcePort {
			continue
		}
		out.RelatedEvents = append(out.RelatedEvents, webui.TraceEvent{
			Kind: "suricata-alert", Time: alert.Timestamp,
			Protocol: strings.ToLower(alert.Proto),
			Source:   alert.SrcIP, SourcePort: strconv.Itoa(alert.SrcPort),
			Destination: alert.DstIP, DestinationPort: strconv.Itoa(alert.DstPort),
			Detail: alert.Signature,
		})
	}
	needles := []string{}
	if committedRes.Rule != "" {
		needles = append(needles, committedRes.Rule)
	}
	if committedRes.NATRule != "" {
		needles = append(needles, committedRes.NATRule)
	}
	if q.Source != "" {
		needles = append(needles, q.Source)
	}
	if q.Destination != "" {
		needles = append(needles, q.Destination)
	}
	auditCount := 0
	for i := len(e.AuditLog) - 1; i >= 0 && auditCount < 10; i-- {
		a := e.AuditLog[i]
		match := false
		for _, n := range needles {
			if n != "" && strings.Contains(a.Detail, n) {
				match = true
				break
			}
		}
		if !match {
			continue
		}
		out.RelatedEvents = append(out.RelatedEvents, webui.TraceEvent{
			Kind: "audit", Time: a.Timestamp.Format(time.RFC3339),
			Detail: fmt.Sprintf("%s %s %s: %s", a.Author, a.Action, a.Outcome, a.Detail),
		})
		auditCount++
	}
	sort.SliceStable(out.RelatedEvents, func(i, j int) bool {
		return out.RelatedEvents[i].Time > out.RelatedEvents[j].Time
	})
	return out, nil
}
