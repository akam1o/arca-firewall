package daemon

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/dataplane"
	"github.com/akam1o/arca-firewall/internal/netconf"
)

type policyRow struct {
	Key         string `json:"key" xml:"key"`
	FromZone    string `json:"from_zone" xml:"from_zone"`
	ToZone      string `json:"to_zone" xml:"to_zone"`
	Match       string `json:"match" xml:"match"`
	Action      string `json:"action" xml:"action"`
	Status      string `json:"status" xml:"status"`
	Hits        uint64 `json:"hits" xml:"hits"`
	Description string `json:"description,omitempty" xml:"description,omitempty"`
	Scheduler   string `json:"scheduler,omitempty" xml:"scheduler,omitempty"`
	LogInit     bool   `json:"log_session_init,omitempty" xml:"log_session_init,omitempty"`
	LogClose    bool   `json:"log_session_close,omitempty" xml:"log_session_close,omitempty"`
	Diagnostic  string `json:"diagnostic,omitempty" xml:"diagnostic,omitempty"`
	ShadowedBy  string `json:"shadowed_by,omitempty" xml:"shadowed_by,omitempty"`
}

type policyFilter struct {
	FromZone string
	ToZone   string
	Detail   bool
}

func parsePolicyFilter(args []string) (policyFilter, error) {
	var f policyFilter
	for i := 0; i < len(args); {
		kw, err := resolveToken(args[i], "detail", "from-zone", "from", "to-zone", "to")
		if err != nil {
			return f, err
		}
		switch kw {
		case "detail":
			f.Detail = true
			i++
		case "from-zone", "from":
			if i+1 >= len(args) {
				return f, fmt.Errorf("missing value for %s", kw)
			}
			f.FromZone = args[i+1]
			i += 2
		case "to-zone", "to":
			if i+1 >= len(args) {
				return f, fmt.Errorf("missing value for %s", kw)
			}
			f.ToZone = args[i+1]
			i += 2
		}
	}
	return f, nil
}

func (e *Engine) policyRows(mode string, filter policyFilter) ([]policyRow, error) {
	cfg := e.activeConfigLocked()
	if mode == "configure" {
		cfg = e.Candidate
	}
	counters, err := e.DP.Counters()
	if err != nil {
		return nil, err
	}
	hitsByKey := map[string]uint64{}
	for _, p := range cfg.Policies {
		prefix := dataplane.RuleCommentPrefix
		if p.Action == "deny" {
			prefix = dataplane.DenyCommentPrefix
		}
		hitsByKey[p.Key()] = counters[prefix+p.CommentKey()]
	}
	diags := cfg.PolicyDiagnostics(hitsByKey, e.now())
	diagByKey := map[string]config.PolicyDiagnostic{}
	for _, d := range diags {
		diagByKey[d.Key] = d
	}
	var rows []policyRow
	for _, p := range cfg.Policies {
		if filter.FromZone != "" && p.FromZone != filter.FromZone {
			continue
		}
		if filter.ToZone != "" && p.ToZone != filter.ToZone {
			continue
		}
		status := "active"
		if p.Inactive {
			status = "inactive"
		}
		d := diagByKey[p.Key()]
		rows = append(rows, policyRow{
			Key: p.Key(), FromZone: p.FromZone, ToZone: p.ToZone,
			Match: cfg.PolicyMatchText(p), Action: p.Action, Status: status,
			Hits: hitsByKey[p.Key()], Description: p.Description, Scheduler: p.SchedulerName,
			LogInit: p.LogSessionInit, LogClose: p.LogSessionClose,
			Diagnostic: d.Status, ShadowedBy: d.ShadowedBy,
		})
	}
	return rows, nil
}

func (e *Engine) showPoliciesLocked(mode string, args []string) (string, error) {
	filter, err := parsePolicyFilter(args)
	if err != nil {
		return "", err
	}
	rows, err := e.policyRows(mode, filter)
	if err != nil {
		return "", err
	}
	cfg := e.activeConfigLocked()
	if mode == "configure" {
		cfg = e.Candidate
	}
	counters, err := e.DP.Counters()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	if filter.Detail {
		for _, r := range rows {
			fmt.Fprintf(&b, "Policy: %s\n", r.Key)
			fmt.Fprintf(&b, "  From-zone: %s\n  To-zone: %s\n", r.FromZone, r.ToZone)
			fmt.Fprintf(&b, "  Match: %s\n  Action: %s\n  Status: %s\n  Hits: %d\n", r.Match, r.Action, r.Status, r.Hits)
			if r.Description != "" {
				fmt.Fprintf(&b, "  Description: %s\n", r.Description)
			}
			if r.Scheduler != "" {
				fmt.Fprintf(&b, "  Scheduler: %s\n", r.Scheduler)
			}
			if r.LogInit || r.LogClose {
				var logs []string
				if r.LogInit {
					logs = append(logs, "session-init")
				}
				if r.LogClose {
					logs = append(logs, "session-close")
				}
				fmt.Fprintf(&b, "  Log: %s\n", strings.Join(logs, ","))
			}
			if r.Diagnostic != "" {
				fmt.Fprintf(&b, "  Diagnostic: %s", r.Diagnostic)
				if r.ShadowedBy != "" {
					fmt.Fprintf(&b, " (shadowed by %s)", r.ShadowedBy)
				}
				b.WriteString("\n")
			}
		}
		if len(rows) == 0 {
			b.WriteString("No matching policies.\n")
		}
	} else {
		w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "POLICY\tFROM\tTO\tMATCH\tACTION\tSTATUS\tHITS")
		for _, r := range rows {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%d\n", r.Key, r.FromZone, r.ToZone, r.Match, r.Action, r.Status, r.Hits)
		}
		w.Flush()
	}
	_ = cfg
	// The data plane counts these for the firewall as a whole.
	if e.scope == nil || e.scope.lsys == "" {
		fmt.Fprintf(&b, "Default transit drops: %d\n", counters[dataplane.DefaultDropComment])
		fmt.Fprintf(&b, "Management default drops: %d\n", counters[dataplane.InputDropComment])
	}
	if st, err := e.DP.ConntrackStats(); err == nil {
		fmt.Fprintf(&b, "Session table: %d/%d\n", st.Count, st.Max)
		fmt.Fprintf(&b, "Session table full drops: %d\n", st.TableFullDrops())
	}
	return b.String(), nil
}

type sessionFilter struct {
	Mode      string // "", "summary", "top-talkers"
	Limit     int
	Protocol  string
	SrcPrefix *net.IPNet
	DstPrefix *net.IPNet
	SrcPort   int
	DstPort   int
	// Application is the dynamic application the sessions are shown as.
	Application string
}

func parsePrefixFilter(s string) (*net.IPNet, error) {
	if ip := net.ParseIP(s); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}, nil
		}
		return &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}, nil
	}
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		return nil, fmt.Errorf("invalid prefix %q", s)
	}
	return n, nil
}

func parseSessionFilter(args []string) (sessionFilter, error) {
	f := sessionFilter{Limit: 10}
	for i := 0; i < len(args); {
		kw, err := resolveToken(args[i], "summary", "top-talkers", "top", "source-prefix", "src-prefix", "destination-prefix", "dst-prefix", "source-port", "src-port", "destination-port", "dst-port", "protocol", "proto", "limit", "dynamic-application")
		if err != nil {
			return f, err
		}
		switch kw {
		case "summary":
			f.Mode = "summary"
			i++
		case "top-talkers", "top":
			f.Mode = "top-talkers"
			i++
			if i < len(args) {
				if n, err := strconv.Atoi(args[i]); err == nil && n > 0 {
					f.Limit = n
					i++
				}
			}
		case "limit":
			if i+1 >= len(args) {
				return f, fmt.Errorf("missing value for limit")
			}
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n <= 0 {
				return f, fmt.Errorf("limit must be a positive integer")
			}
			f.Limit = n
			i += 2
		case "source-prefix", "src-prefix":
			if i+1 >= len(args) {
				return f, fmt.Errorf("missing prefix")
			}
			n, err := parsePrefixFilter(args[i+1])
			if err != nil {
				return f, err
			}
			f.SrcPrefix = n
			i += 2
		case "destination-prefix", "dst-prefix":
			if i+1 >= len(args) {
				return f, fmt.Errorf("missing prefix")
			}
			n, err := parsePrefixFilter(args[i+1])
			if err != nil {
				return f, err
			}
			f.DstPrefix = n
			i += 2
		case "source-port", "src-port":
			if i+1 >= len(args) {
				return f, fmt.Errorf("missing port")
			}
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n < 1 || n > 65535 {
				return f, fmt.Errorf("source-port must be 1..65535")
			}
			f.SrcPort = n
			i += 2
		case "destination-port", "dst-port":
			if i+1 >= len(args) {
				return f, fmt.Errorf("missing port")
			}
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n < 1 || n > 65535 {
				return f, fmt.Errorf("destination-port must be 1..65535")
			}
			f.DstPort = n
			i += 2
		case "protocol", "proto":
			if i+1 >= len(args) {
				return f, fmt.Errorf("missing protocol")
			}
			p, err := resolveToken(args[i+1], "tcp", "udp", "icmp", "icmpv6", "esp")
			if err != nil {
				return f, err
			}
			f.Protocol = p
			i += 2
		case "dynamic-application":
			if i+1 >= len(args) {
				return f, fmt.Errorf("missing application")
			}
			if err := checkQueryApplication(args[i+1]); err != nil {
				return f, err
			}
			f.Application = args[i+1]
			i += 2
		}
	}
	return f, nil
}

func (f sessionFilter) match(s dataplane.Session) bool {
	if f.Protocol != "" && s.Protocol != f.Protocol {
		return false
	}
	if f.SrcPrefix != nil {
		ip := net.ParseIP(s.Src)
		if ip == nil || !f.SrcPrefix.Contains(ip) {
			return false
		}
	}
	if f.DstPrefix != nil {
		ip := net.ParseIP(s.Dst)
		if ip == nil || !f.DstPrefix.Contains(ip) {
			return false
		}
	}
	if f.SrcPort > 0 && s.SrcPort != strconv.Itoa(f.SrcPort) {
		return false
	}
	if f.DstPort > 0 && s.DstPort != strconv.Itoa(f.DstPort) {
		return false
	}
	if f.Application != "" && s.DynamicApplication() != f.Application {
		return false
	}
	return true
}

func (e *Engine) filteredSessions(args []string) ([]dataplane.Session, sessionFilter, config.Config, error) {
	f, err := parseSessionFilter(args)
	if err != nil {
		return nil, f, config.Config{}, err
	}
	cfg := e.activeConfigLocked()
	sessions, err := e.DP.Sessions(cfg)
	if err != nil {
		return nil, f, cfg, err
	}
	var out []dataplane.Session
	for _, s := range sessions {
		if f.match(s) {
			out = append(out, s)
		}
	}
	return out, f, cfg, nil
}

func (e *Engine) showSessionsLocked(args []string) (string, error) {
	sessions, f, cfg, err := e.filteredSessions(args)
	if err != nil {
		return "", err
	}
	if f.Mode == "summary" {
		type agg struct {
			sessions, packets, bytes uint64
		}
		byKey := map[string]*agg{}
		for _, s := range sessions {
			key := s.PolicyName() + "|" + s.Protocol
			a := byKey[key]
			if a == nil {
				a = &agg{}
				byKey[key] = a
			}
			a.sessions++
			a.packets += s.Packets
			a.bytes += s.Bytes
		}
		if len(byKey) == 0 {
			return "No active sessions.", nil
		}
		keys := make([]string, 0, len(byKey))
		for k := range byKey {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var b strings.Builder
		w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "RULE\tPROTOCOL\tSESSIONS\tPACKETS\tBYTES")
		for _, k := range keys {
			parts := strings.SplitN(k, "|", 2)
			a := byKey[k]
			fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%d\n", parts[0], parts[1], a.sessions, a.packets, a.bytes)
		}
		w.Flush()
		return b.String(), nil
	}
	if f.Mode == "top-talkers" {
		type agg struct {
			source   string
			sessions int
			packets  uint64
			bytes    uint64
		}
		bySrc := map[string]*agg{}
		for _, s := range sessions {
			a := bySrc[s.Src]
			if a == nil {
				a = &agg{source: s.Src}
				bySrc[s.Src] = a
			}
			a.sessions++
			a.packets += s.Packets
			a.bytes += s.Bytes
		}
		if len(bySrc) == 0 {
			return "No active sessions.", nil
		}
		list := make([]*agg, 0, len(bySrc))
		for _, a := range bySrc {
			list = append(list, a)
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].bytes != list[j].bytes {
				return list[i].bytes > list[j].bytes
			}
			if list[i].packets != list[j].packets {
				return list[i].packets > list[j].packets
			}
			return list[i].source < list[j].source
		})
		if f.Limit > 0 && len(list) > f.Limit {
			list = list[:f.Limit]
		}
		var b strings.Builder
		w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "SOURCE\tSESSIONS\tPACKETS\tBYTES")
		for _, a := range list {
			fmt.Fprintf(w, "%s\t%d\t%d\t%d\n", a.source, a.sessions, a.packets, a.bytes)
		}
		w.Flush()
		return b.String(), nil
	}
	if len(sessions) == 0 {
		return "No active sessions.", nil
	}
	// The application column appears once a session has one, so a firewall
	// without a policy on dynamic-application keeps the table it had.
	applications := false
	for _, s := range sessions {
		applications = applications || s.DynamicApplication() != ""
	}
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	if applications {
		fmt.Fprintln(w, "SOURCE\tDESTINATION\tTRANSLATED SOURCE\tTRANSLATED DESTINATION\tPROTOCOL\tRULE\tAPPLICATION\tEXPIRES\tPACKETS\tBYTES\tREASON")
	} else {
		fmt.Fprintln(w, "SOURCE\tDESTINATION\tTRANSLATED SOURCE\tTRANSLATED DESTINATION\tPROTOCOL\tRULE\tEXPIRES\tPACKETS\tBYTES\tREASON")
	}
	for _, s := range sessions {
		rule := s.PolicyName()
		if applications {
			application := s.DynamicApplication()
			if application == "" {
				application = "-"
			}
			rule += "\t" + application
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%ds\t%d\t%d\t%s\n",
			formatEndpoint(s.Src, s.SrcPort),
			formatEndpoint(s.Dst, s.DstPort),
			formatEndpoint(s.TransSrc, s.TransSrcPort),
			formatEndpoint(s.TransDst, s.TransDstPort),
			s.Protocol, rule, s.Expires, s.Packets, s.Bytes, sessionReason(cfg, s))
	}
	w.Flush()
	return b.String(), nil
}

func parseTraceArgs(args []string) (config.TraceQuery, error) {
	q := config.TraceQuery{}
	for i := 0; i < len(args); {
		kw, err := resolveToken(args[i], "in-interface", "interface", "from-zone", "from", "to-zone", "to", "protocol", "proto", "source", "source-address", "source-port", "destination", "destination-address", "destination-port")
		if err != nil {
			return q, err
		}
		if i+1 >= len(args) {
			return q, fmt.Errorf("missing value for %s", kw)
		}
		val := args[i+1]
		i += 2
		switch kw {
		case "in-interface", "interface":
			q.InInterface = val
		case "from-zone", "from":
			q.FromZone = val
		case "to-zone", "to":
			q.ToZone = val
		case "protocol", "proto":
			q.Protocol = val
		case "source", "source-address":
			q.Source = val
		case "source-port":
			n, err := strconv.Atoi(val)
			if err != nil || n < 1 || n > 65535 {
				return q, fmt.Errorf("source-port must be 1..65535")
			}
			q.SourcePort = n
		case "destination", "destination-address":
			q.Destination = val
		case "destination-port":
			n, err := strconv.Atoi(val)
			if err != nil || n < 1 || n > 65535 {
				return q, fmt.Errorf("destination-port must be 1..65535")
			}
			q.DestinationPort = n
		}
	}
	return q, nil
}

func (e *Engine) showPacketTraceLocked(args []string, mode string) (string, error) {
	q, err := parseTraceArgs(args)
	if err != nil {
		return "", err
	}
	q.Time = e.now()
	cfg := e.activeConfigLocked()
	if mode == "configure" {
		cfg = e.Candidate
	}
	res, err := cfg.TraceFlow(q)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Trace: in-interface=%s from-zone=%s to-zone=%s protocol=%s source=%s destination=%s\n",
		orDash(res.InInterface), res.FromZone, res.ToZone, res.Protocol,
		formatEndpoint(res.Source, portString(res.SourcePort)), formatEndpoint(res.Destination, portString(res.DestinationPort)))
	if res.SpoofDropped {
		b.WriteString("Anti-spoof: dropped\n")
	} else {
		b.WriteString("Anti-spoof: ok\n")
	}
	fmt.Fprintf(&b, "Predicted action: %s\n", res.Action)
	rule := res.Rule
	if rule == "" && len(res.Candidates) > 0 {
		// The first packet decides between these by its application.
		rule = strings.Join(res.Candidates, " or ")
	}
	if rule == "" {
		rule = "(none)"
	}
	fmt.Fprintf(&b, "Applied rule: %s\n", rule)
	fmt.Fprintf(&b, "Reason: %s\n", res.Reason)
	// A session keeps the address it was given, so any address is accepted
	// for a rule that translates to the address of the output interface.
	interfaceNAT := res.TranslatedSource == config.TraceSourceInterface
	if res.NATRule != "" {
		if interfaceNAT && mode != "configure" {
			res.TranslatedSource = e.traceSourceNATInterfaceLocked(cfg, res.ToZone)
		}
		fmt.Fprintf(&b, "NAT prediction: rule=%s kind=%s source=%s destination=%s\n",
			res.NATRule, res.NATKind,
			formatEndpoint(res.TranslatedSource, portString(res.TranslatedSourcePort)),
			formatEndpoint(res.TranslatedDestination, portString(res.TranslatedDestinationPort)))
	} else {
		b.WriteString("NAT prediction: none\n")
	}
	observed := "(none)"
	observedMatch := "no active session"
	sessions, err := e.DP.Sessions(cfg)
	if err == nil {
		for _, s := range sessions {
			if s.Protocol != res.Protocol || s.Src != res.Source || s.Dst != res.Destination {
				continue
			}
			if res.DestinationPort > 0 && s.DstPort != strconv.Itoa(res.DestinationPort) {
				continue
			}
			if res.SourcePort > 0 && s.SrcPort != strconv.Itoa(res.SourcePort) {
				continue
			}
			observed = fmt.Sprintf("rule=%s translated-source=%s translated-destination=%s expires=%ds packets=%d bytes=%d",
				s.PolicyName(), formatEndpoint(s.TransSrc, s.TransSrcPort),
				formatEndpoint(s.TransDst, s.TransDstPort), s.Expires, s.Packets, s.Bytes)
			if application := s.DynamicApplication(); application != "" {
				observed += " application=" + application
			}
			// A trace does not know the application, so an identified
			// session agrees with it under any of the candidates.
			rule := s.PolicyName() == res.Rule
			for _, candidate := range res.Candidates {
				rule = rule || s.Rule == candidate
			}
			match := rule &&
				(s.TransSrc == "" || s.TransSrc == res.TranslatedSource || interfaceNAT) &&
				(s.TransDst == "" || s.TransDst == res.TranslatedDestination)
			if match {
				observedMatch = "yes"
			} else {
				observedMatch = "no (observed session differs from prediction)"
			}
			break
		}
	}
	fmt.Fprintf(&b, "Observed session: %s\n", observed)
	fmt.Fprintf(&b, "Observed match: %s\n", observedMatch)
	return b.String(), nil
}

// traceSourceNATInterfaceLocked names the address of source-nat interface
// for a packet that leaves to the zone. Only a zone with one interface tells
// the output interface without a route lookup, and only the data plane knows
// the address of that interface.
func (e *Engine) traceSourceNATInterfaceLocked(cfg config.Config, zone string) string {
	dp, ok := e.DP.(interface {
		SourceNATInterfaces() (dataplane.SourceNATInterfaceStatus, error)
	})
	if !ok || len(cfg.ZoneInterfaces()[zone]) != 1 {
		return config.TraceSourceInterface
	}
	st, err := dp.SourceNATInterfaces()
	if err != nil {
		return config.TraceSourceInterface
	}
	for _, row := range st.Interfaces {
		if row.Interface == cfg.ZoneInterfaces()[zone][0] && row.Zone == zone && row.Address != "" {
			return row.Address
		}
	}
	return config.TraceSourceInterface
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func portString(p int) string {
	if p <= 0 {
		return ""
	}
	return strconv.Itoa(p)
}

func (e *Engine) showTelemetryLocked(mode string) (string, error) {
	cfg := e.activeConfigLocked()
	if mode == "configure" {
		cfg = e.Candidate
	}
	var b strings.Builder
	if cfg.Telemetry == nil || (cfg.Telemetry.IPFIX == nil && cfg.Telemetry.Syslog == nil) {
		return "Telemetry: disabled\n", nil
	}
	b.WriteString("Telemetry: enabled\n")
	if p := cfg.Telemetry.IPFIX; p != nil {
		fmt.Fprintf(&b, "IPFIX: collector=%s:%d protocol=%s source-id=%d interval=%ds\n",
			p.Collector, p.Port, p.Protocol, p.SourceID, p.Interval)
	} else {
		b.WriteString("IPFIX: disabled\n")
	}
	if s := cfg.Telemetry.Syslog; s != nil {
		fmt.Fprintf(&b, "Syslog: host=%s:%d protocol=%s facility=%s\n",
			s.Host, s.Port, s.Protocol, s.Facility)
	} else {
		b.WriteString("Syslog: disabled\n")
	}
	return b.String(), nil
}

// extractDisplayFormat removes | no-more and extracts | display json|xml.
func extractDisplayFormat(tokens []string) ([]string, string) {
	out := make([]string, 0, len(tokens))
	format := ""
	for i := 0; i < len(tokens); {
		if i+1 < len(tokens) && tokens[i] == "|" && tokens[i+1] == "no-more" {
			i += 2
			continue
		}
		if i+2 < len(tokens) && tokens[i] == "|" && tokens[i+1] == "display" && (tokens[i+2] == "json" || tokens[i+2] == "xml") {
			format = tokens[i+2]
			i += 3
			continue
		}
		out = append(out, tokens[i])
		i++
	}
	return out, format
}

type natRow struct {
	Name        string `json:"name" xml:"name"`
	Kind        string `json:"kind" xml:"kind"`
	Zones       string `json:"zones" xml:"zones"`
	Match       string `json:"match" xml:"match"`
	Translation string `json:"translation" xml:"translation"`
	Attempts    uint64 `json:"attempts" xml:"attempts"`
}

type sessionRow struct {
	Source                    string `json:"source" xml:"source"`
	SourcePort                string `json:"source_port,omitempty" xml:"source_port,omitempty"`
	Destination               string `json:"destination" xml:"destination"`
	DestinationPort           string `json:"destination_port,omitempty" xml:"destination_port,omitempty"`
	TranslatedSource          string `json:"translated_source,omitempty" xml:"translated_source,omitempty"`
	TranslatedSourcePort      string `json:"translated_source_port,omitempty" xml:"translated_source_port,omitempty"`
	TranslatedDestination     string `json:"translated_destination,omitempty" xml:"translated_destination,omitempty"`
	TranslatedDestinationPort string `json:"translated_destination_port,omitempty" xml:"translated_destination_port,omitempty"`
	Protocol                  string `json:"protocol" xml:"protocol"`
	Rule                      string `json:"rule" xml:"rule"`
	DynamicApplication        string `json:"dynamic_application,omitempty" xml:"dynamic_application,omitempty"`
	Expires                   int    `json:"expires" xml:"expires"`
	Packets                   uint64 `json:"packets" xml:"packets"`
	Bytes                     uint64 `json:"bytes" xml:"bytes"`
	Reason                    string `json:"reason,omitempty" xml:"reason,omitempty"`
}

type addressBookRow struct {
	Name  string `json:"name" xml:"name"`
	Type  string `json:"type" xml:"type"`
	Entry string `json:"entry" xml:"entry"`
}

type applicationRow struct {
	Name     string `json:"name" xml:"name"`
	Protocol string `json:"protocol" xml:"protocol"`
	Port     int    `json:"port,omitempty" xml:"port,omitempty"`
	Builtin  bool   `json:"builtin,omitempty" xml:"builtin,omitempty"`
}

type zoneProtectionRow struct {
	Zone         string   `json:"zone" xml:"zone"`
	MaxSessions  int      `json:"max_sessions,omitempty" xml:"max_sessions,omitempty"`
	SessionRate  int      `json:"session_rate,omitempty" xml:"session_rate,omitempty"`
	SessionBurst int      `json:"session_burst,omitempty" xml:"session_burst,omitempty"`
	PacketRate   int      `json:"packet_rate,omitempty" xml:"packet_rate,omitempty"`
	PacketBurst  int      `json:"packet_burst,omitempty" xml:"packet_burst,omitempty"`
	AntiSpoof    bool     `json:"anti_spoof,omitempty" xml:"anti_spoof,omitempty"`
	Allowed      []string `json:"allowed_sources,omitempty" xml:"allowed_sources,omitempty"`
	SessionDrops uint64   `json:"session_limit_drops" xml:"session_limit_drops"`
	RateDrops    uint64   `json:"rate_drops" xml:"rate_drops"`
	PacketDrops  uint64   `json:"packet_drops" xml:"packet_drops"`
	SpoofDrops   uint64   `json:"spoof_drops" xml:"spoof_drops"`
}

func formatStructured(v any, root, item, format string) (string, error) {
	if format == "json" {
		if rv := reflect.ValueOf(v); rv.Kind() == reflect.Slice && rv.IsNil() {
			return "[]\n", nil
		}
		data, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return "", err
		}
		return string(data) + "\n", nil
	}
	if format == "xml" {
		var data []byte
		var err error
		switch items := v.(type) {
		case []policyRow:
			data, err = xml.MarshalIndent(struct {
				XMLName xml.Name    `xml:"policies"`
				Items   []policyRow `xml:"policy"`
			}{Items: items}, "", "  ")
		case []sessionRow:
			data, err = xml.MarshalIndent(struct {
				XMLName xml.Name     `xml:"sessions"`
				Items   []sessionRow `xml:"session"`
			}{Items: items}, "", "  ")
		case []natRow:
			data, err = xml.MarshalIndent(struct {
				XMLName xml.Name `xml:"nat-rules"`
				Items   []natRow `xml:"nat-rule"`
			}{Items: items}, "", "  ")
		case []addressBookRow:
			data, err = xml.MarshalIndent(struct {
				XMLName xml.Name         `xml:"address-books"`
				Items   []addressBookRow `xml:"entry"`
			}{Items: items}, "", "  ")
		case []applicationRow:
			data, err = xml.MarshalIndent(struct {
				XMLName xml.Name         `xml:"applications"`
				Items   []applicationRow `xml:"application"`
			}{Items: items}, "", "  ")
		case []zoneProtectionRow:
			data, err = xml.MarshalIndent(struct {
				XMLName xml.Name            `xml:"zone-protections"`
				Items   []zoneProtectionRow `xml:"zone-protection"`
			}{Items: items}, "", "  ")
		default:
			data, err = xml.MarshalIndent(v, "", "  ")
		}
		if err != nil {
			return "", err
		}
		return string(data) + "\n", nil
	}
	return "", fmt.Errorf("unsupported display format %q", format)
}

func (e *Engine) showStructuredLocked(tokens []string, mode string, ctx []string, format string) (string, error) {
	if len(tokens) < 2 {
		return "", fmt.Errorf("unsupported structured show command")
	}
	tokens = append([]string(nil), tokens...)
	kw, err := resolveToken(tokens[1], "configuration", "security", "system")
	if err != nil {
		return "", err
	}
	tokens[1] = kw
	if kw == "configuration" {
		if len(tokens) > 2 {
			return "", fmt.Errorf("| display %s shows the whole configuration; it is not available with a path (use | display set)", format)
		}
		cfg := e.activeConfigLocked()
		if mode == "configure" {
			cfg = e.Candidate
		}
		cfg = cfg.RedactedClone()
		if format == "json" {
			data, err := cfg.Marshal()
			if err != nil {
				return "", err
			}
			return string(data), nil
		}
		data, err := xml.MarshalIndent(netconf.ConfigToXML(cfg), "", "  ")
		if err != nil {
			return "", err
		}
		return string(data) + "\n", nil
	}
	if kw == "system" && len(tokens) >= 3 {
		sub, err := resolveToken(tokens[2], "telemetry", "status", "events", "capabilities")
		if err != nil {
			return "", err
		}
		tokens[2] = sub
		if sub == "capabilities" && len(tokens) == 3 {
			return e.showCapabilitiesLocked(mode, format)
		}
		if sub == "telemetry" {
			cfg := e.activeConfigLocked()
			if mode == "configure" {
				cfg = e.Candidate
			}
			return formatStructured(cfg.Telemetry, "telemetry", "telemetry", format)
		}
		return "", fmt.Errorf("structured output not supported for %q", strings.Join(tokens, " "))
	}
	if kw != "security" || len(tokens) < 3 {
		return "", fmt.Errorf("unsupported structured show command")
	}
	sub, err := resolveToken(tokens[2], "policies", "policy-diagnostics", "flow", "nat", "address-book", "applications", "zones")
	if err != nil {
		return "", err
	}
	tokens[2] = sub
	switch sub {
	case "policies":
		if len(tokens) >= 4 && tokens[3] == "diagnostics" {
			rows, err := e.policyRows(mode, policyFilter{})
			if err != nil {
				return "", err
			}
			return formatStructured(rows, "policies", "policy", format)
		}
		filter, err := parsePolicyFilter(tokens[3:])
		if err != nil {
			return "", err
		}
		rows, err := e.policyRows(mode, filter)
		if err != nil {
			return "", err
		}
		return formatStructured(rows, "policies", "policy", format)
	case "policy-diagnostics":
		rows, err := e.policyRows(mode, policyFilter{})
		if err != nil {
			return "", err
		}
		return formatStructured(rows, "policies", "policy", format)
	case "flow":
		if len(tokens) < 4 {
			return "", fmt.Errorf("usage: show security flow session | trace ...")
		}
		fsub, err := resolveToken(tokens[3], "session", "trace")
		if err != nil {
			return "", err
		}
		if fsub == "trace" {
			return "", fmt.Errorf("structured output not supported for packet trace")
		}
		sessions, _, cfg, err := e.filteredSessions(tokens[4:])
		if err != nil {
			return "", err
		}
		rows := make([]sessionRow, 0, len(sessions))
		for _, s := range sessions {
			rows = append(rows, sessionRow{
				Source: s.Src, SourcePort: s.SrcPort, Destination: s.Dst, DestinationPort: s.DstPort,
				TranslatedSource: s.TransSrc, TranslatedSourcePort: s.TransSrcPort,
				TranslatedDestination: s.TransDst, TranslatedDestinationPort: s.TransDstPort,
				Protocol: s.Protocol, Rule: s.PolicyName(), DynamicApplication: s.DynamicApplication(), Expires: s.Expires,
				Packets: s.Packets, Bytes: s.Bytes, Reason: sessionReason(cfg, s),
			})
		}
		return formatStructured(rows, "sessions", "session", format)
	case "nat":
		cfg := e.activeConfigLocked()
		counters, err := e.DP.Counters()
		if err != nil {
			return "", err
		}
		rows := make([]natRow, 0, len(cfg.NATRules))
		for _, n := range cfg.NATRules {
			zones := n.FromZone + "->" + n.ToZone
			if n.Kind == "static" {
				zones = n.ExternalZone + "<->" + n.InternalZone
			}
			rows = append(rows, natRow{
				Name: n.Name, Kind: n.Kind, Zones: zones,
				Match: cfg.NATMatchText(n), Translation: cfg.NATTranslationText(n),
				Attempts: counters[dataplane.NATCommentPrefix+n.Name],
			})
		}
		return formatStructured(rows, "nat-rules", "nat-rule", format)
	case "address-book":
		cfg := e.activeConfigLocked()
		var rows []addressBookRow
		for _, name := range sortedMapKeys(cfg.NamedAddresses) {
			a := cfg.NamedAddresses[name]
			for _, entry := range a.Addresses {
				rows = append(rows, addressBookRow{Name: name, Type: "address", Entry: entry})
			}
			for _, dns := range a.DNSNames {
				rows = append(rows, addressBookRow{Name: name, Type: "dns-name", Entry: dns + " -> " + strings.Join(cfg.DNSResolved[dns], ",")})
			}
		}
		for _, name := range sortedMapKeys(cfg.AddressSets) {
			rows = append(rows, addressBookRow{Name: name, Type: "address-set", Entry: strings.Join(cfg.AddressSets[name].Members, ",")})
		}
		for _, name := range sortedMapKeys(cfg.AddressBooks) {
			for _, entry := range cfg.AddressBooks[name] {
				rows = append(rows, addressBookRow{Name: name, Type: "address-book", Entry: entry})
			}
		}
		return formatStructured(rows, "address-books", "entry", format)
	case "applications":
		cfg := e.activeConfigLocked()
		var rows []applicationRow
		for _, name := range sortedMapKeys(cfg.Applications) {
			a := cfg.Applications[name]
			rows = append(rows, applicationRow{Name: name, Protocol: a.Protocol, Port: a.DestinationPort})
		}
		for _, name := range config.BuiltinApplications() {
			a, _ := cfg.LookupApplication(name)
			rows = append(rows, applicationRow{Name: name, Protocol: a.Protocol, Port: a.DestinationPort, Builtin: true})
		}
		return formatStructured(rows, "applications", "application", format)
	case "zones":
		cfg := e.activeConfigLocked()
		counters, err := e.DP.Counters()
		if err != nil {
			return "", err
		}
		zoneSet := map[string]bool{}
		for _, z := range cfg.Zones {
			zoneSet[z] = true
		}
		for z := range cfg.ZoneProtections {
			zoneSet[z] = true
		}
		var rows []zoneProtectionRow
		zones := make([]string, 0, len(zoneSet))
		for z := range zoneSet {
			zones = append(zones, z)
		}
		sort.Strings(zones)
		for _, z := range zones {
			p := cfg.ZoneProtections[z]
			rows = append(rows, zoneProtectionRow{
				Zone: z, MaxSessions: p.MaxSessions, SessionRate: p.SessionRate, SessionBurst: p.SessionBurst,
				PacketRate: p.PacketRate, PacketBurst: p.PacketBurst, AntiSpoof: p.AntiSpoof,
				Allowed:      cfg.ZoneProtectionAllowedCIDRs(z),
				SessionDrops: counters[dataplane.ZoneCounterKey(z, "session-limit-drops")],
				RateDrops:    counters[dataplane.ZoneCounterKey(z, "rate-drops")],
				PacketDrops:  counters[dataplane.ZoneCounterKey(z, "packet-drops")],
				SpoofDrops:   counters[dataplane.ZoneCounterKey(z, "spoof-drops")],
			})
		}
		return formatStructured(rows, "zone-protections", "zone-protection", format)
	}
	return "", fmt.Errorf("structured output not supported for %q", strings.Join(tokens, " "))
}

func sortedMapKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

const showServicesUsage = "usage: show services application-identification statistics applications | counter"

// showServicesLocked answers show services application-identification. The
// data plane counts for the firewall as a whole, not per logical system.
func (e *Engine) showServicesLocked(args []string) (string, error) {
	if len(args) == 0 {
		return "", fmt.Errorf("%s", showServicesUsage)
	}
	if _, err := resolveToken(args[0], "application-identification"); err != nil {
		return "", fmt.Errorf("unknown show services command: %v\n%s", err, showServicesUsage)
	}
	if len(args) < 2 {
		return "", fmt.Errorf("%s", showServicesUsage)
	}
	what, err := resolveToken(args[1], "statistics", "counter")
	if err != nil {
		return "", fmt.Errorf("unknown show services application-identification command: %v\n%s", err, showServicesUsage)
	}
	if what == "statistics" {
		if len(args) != 3 {
			return "", fmt.Errorf("%s", showServicesUsage)
		}
		if _, err := resolveToken(args[2], "applications"); err != nil {
			return "", fmt.Errorf("unknown show services application-identification statistics command: %v\n%s", err, showServicesUsage)
		}
	} else if len(args) != 2 {
		return "", fmt.Errorf("%s", showServicesUsage)
	}
	dp, ok := e.DP.(interface {
		ApplicationIdentification() (dataplane.ApplicationIdentificationStatus, error)
	})
	if !ok {
		return "", fmt.Errorf("the data plane does not identify applications")
	}
	st, err := dp.ApplicationIdentification()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	if what == "statistics" {
		w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "APPLICATION\tSESSIONS")
		for _, a := range st.Applications {
			fmt.Fprintf(w, "%s\t%d\n", a.Name, a.Sessions)
		}
		w.Flush()
		return b.String(), nil
	}
	b.WriteString("Application identification counters:\n")
	fmt.Fprintf(&b, "  sessions-being-identified: %d\n", st.Pending)
	fmt.Fprintf(&b, "  sessions-closed-by-policy-after-identification: %d\n", st.Denied)
	fmt.Fprintf(&b, "  tcp-packets-without-syn-dropped: %d\n", st.NoSynDrops)
	fmt.Fprintf(&b, "  out-of-order-data-dropped: %d\n", st.OutOfOrderDrops)
	fmt.Fprintf(&b, "  fragments-dropped: %d\n", st.FragmentDrops)
	return b.String(), nil
}
