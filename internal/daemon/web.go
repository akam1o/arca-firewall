package daemon

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/dataplane"
	"github.com/akam1o/arca-firewall/internal/webui"
)

func candidateHashLocked(cfg config.Config) string {
	sum := sha256.Sum256([]byte(cfg.RenderSet()))
	return fmt.Sprintf("%x", sum)
}

func (e *Engine) roleForAuthorLocked(author string) (string, bool) {
	role, _, enabled, err := e.resolveAuthorLocked(author)
	if err != nil {
		return "read-only", true
	}
	return role, enabled
}

func sessionWebID(proto, src, sport, dst, dport string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{proto, src, sport, dst, dport}, "|")))
	return fmt.Sprintf("%x", sum[:8])
}

func sessionZones(rule string) (string, string) {
	parts := strings.SplitN(rule, "/", 3)
	if len(parts) >= 2 {
		return parts[0], parts[1]
	}
	return "", ""
}

func findNATRule(cfg config.Config, s dataplane.Session) *config.NATRule {
	from, to := sessionZones(s.Rule)
	if from != "" && to != "" {
		dport, _ := strconv.Atoi(s.DstPort)
		sport, _ := strconv.Atoi(s.SrcPort)
		if res, err := cfg.TraceFlow(config.TraceQuery{
			FromZone: from, ToZone: to, Protocol: s.Protocol,
			Source: s.Src, SourcePort: sport, Destination: s.Dst, DestinationPort: dport,
		}); err == nil && res.NATRule != "" {
			for i := range cfg.NATRules {
				if cfg.NATRules[i].Name == res.NATRule {
					return &cfg.NATRules[i]
				}
			}
		}
	}
	for i := range cfg.NATRules {
		n := &cfg.NATRules[i]
		if s.TransSrc != "" && (n.TranslateSource == s.TransSrc || n.TranslateSourcePool != "" || n.TranslateSourceInterface) {
			return n
		}
		if s.TransDst != "" && n.TranslateDestination == s.TransDst {
			return n
		}
		if n.Kind == "static" && ((s.TransSrc == n.ExternalAddress) || (s.Src == n.ExternalAddress)) {
			return n
		}
	}
	return nil
}

// WebSnapshot returns the read-only snapshot used by the Web UI. Secrets in
// candidate/committed set output are redacted on the server.
func (e *Engine) WebSnapshot(author string) (webui.Snapshot, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.denyLogicalSystemUserLocked(author); err != nil {
		return webui.Snapshot{}, err
	}
	cfg := e.activeConfigLocked()
	committed := e.Committed.Clone()
	candidate := e.Candidate.Clone()
	now := e.now()

	role, rbacEnabled := e.roleForAuthorLocked(author)
	hostname := cfg.Hostname
	if hostname == "" {
		hostname = "(unset)"
	}
	snap := webui.Snapshot{
		RBACEnabled:   rbacEnabled,
		Role:          role,
		LockOwner:     e.lockOwner,
		Candidate:     redactSecrets(candidate.RenderSet()),
		Committed:     redactSecrets(committed.RenderSet()),
		Diff:          config.Diff(committed, candidate),
		CandidateHash: candidateHashLocked(candidate),
		CommittedHash: candidateHashLocked(committed),
	}
	snap.System = webui.System{
		Hostname: hostname, Version: e.Version,
		ConfigStatus: "committed", LockOwner: e.lockOwner,
		RBACEnabled: rbacEnabled, Role: role,
		FailClosed: e.FailClosed, LastError: e.LastError,
	}
	snap.Dashboard.Hostname = hostname
	snap.Dashboard.Version = e.Version
	if e.HAStatus != nil {
		text, enabled, active := e.HAStatus()
		snap.System.HAEnabled, snap.System.HAStatus = enabled, text
		snap.Dashboard.HAEnabled, snap.Dashboard.HAStatus = enabled, text
		if enabled {
			if active {
				snap.System.HARole = "active"
			} else {
				snap.System.HARole = "standby"
			}
			snap.Dashboard.HARole = snap.System.HARole
		}
	}
	if e.Pending != nil {
		remaining := int(e.Pending.Deadline.Sub(now).Seconds())
		if remaining < 0 {
			remaining = 0
		}
		p := &webui.Pending{Minutes: e.Pending.Minutes, Deadline: e.Pending.Deadline, RemainingSeconds: remaining}
		snap.Pending = p
		snap.System.Pending = p
		snap.System.ConfigStatus = "confirmed commit pending"
	}

	counters, _ := e.DP.Counters()
	if counters == nil {
		counters = map[string]uint64{}
	}
	hitsByKey := map[string]uint64{}
	policyByKey := map[string]config.Policy{}
	zoneSet := map[string]bool{}
	for _, z := range cfg.Zones {
		zoneSet[z] = true
	}
	for _, p := range cfg.Policies {
		prefix := dataplane.RuleCommentPrefix
		if p.Action == "deny" {
			prefix = dataplane.DenyCommentPrefix
		}
		hits := counters[prefix+p.CommentKey()]
		hitsByKey[p.Key()] = hits
		policyByKey[p.Key()] = p
		if p.Action == "permit" && !p.Inactive {
			snap.Dashboard.PermitHits += hits
		} else if p.Action == "deny" && !p.Inactive {
			snap.Dashboard.DenyHits += hits
		}
		zoneSet[p.FromZone] = true
		if p.ToZone != "" {
			zoneSet[p.ToZone] = true
		}
	}
	diagByKey := map[string]config.PolicyDiagnostic{}
	for _, d := range cfg.PolicyDiagnostics(hitsByKey, now) {
		diagByKey[d.Key] = d
	}
	for _, p := range cfg.Policies {
		status := "active"
		if p.Inactive {
			status = "inactive"
		}
		d := diagByKey[p.Key()]
		snap.Policies = append(snap.Policies, webui.Policy{
			Key: p.Key(), FromZone: p.FromZone, ToZone: p.ToZone,
			Match: cfg.PolicyMatchText(p), Action: p.Action, Status: status,
			Hits: hitsByKey[p.Key()], Description: p.Description, Scheduler: p.SchedulerName,
			Diagnostic: d.Status, ShadowedBy: d.ShadowedBy,
		})
	}
	for _, n := range cfg.NATRules {
		zones := n.FromZone + "->" + n.ToZone
		if n.Kind == "static" {
			zones = n.ExternalZone + "<->" + n.InternalZone
		}
		snap.NATRules = append(snap.NATRules, webui.NATRule{
			Name: n.Name, Kind: n.Kind, Zones: zones,
			Match: cfg.NATMatchText(n), Translation: cfg.NATTranslationText(n),
			Attempts: counters[dataplane.NATCommentPrefix+n.Name],
		})
	}
	// Address book and global named address data for the structured editors.
	bookNames := make([]string, 0, len(cfg.AddressBooks))
	for name := range cfg.AddressBooks {
		bookNames = append(bookNames, name)
	}
	sort.Strings(bookNames)
	for _, name := range bookNames {
		entries := append([]string(nil), cfg.AddressBooks[name]...)
		sort.Strings(entries)
		snap.AddressBooks = append(snap.AddressBooks, webui.AddressBook{Name: name, Entries: entries})
	}
	namedNames := make([]string, 0, len(cfg.NamedAddresses))
	for name := range cfg.NamedAddresses {
		namedNames = append(namedNames, name)
	}
	sort.Strings(namedNames)
	for _, name := range namedNames {
		na := cfg.NamedAddresses[name]
		addrs := append([]string(nil), na.Addresses...)
		dns := append([]string(nil), na.DNSNames...)
		sort.Strings(addrs)
		sort.Strings(dns)
		snap.NamedAddresses = append(snap.NamedAddresses, webui.NamedAddress{Name: name, Addresses: addrs, DNSNames: dns})
	}
	// Candidate policy/NAT rows for structured order/NAT editors.
	for _, p := range candidate.Policies {
		status := "active"
		if p.Inactive {
			status = "inactive"
		}
		snap.CandidatePolicies = append(snap.CandidatePolicies, webui.Policy{
			Key: p.Key(), FromZone: p.FromZone, ToZone: p.ToZone,
			Match: candidate.PolicyMatchText(p), Action: p.Action, Status: status,
			Description: p.Description, Scheduler: p.SchedulerName,
		})
	}
	for _, n := range candidate.NATRules {
		zones := n.FromZone + "->" + n.ToZone
		if n.Kind == "static" {
			zones = n.ExternalZone + "<->" + n.InternalZone
		}
		snap.CandidateNATRules = append(snap.CandidateNATRules, webui.NATRule{
			Name: n.Name, Kind: n.Kind, Zones: zones,
			Match: candidate.NATMatchText(n), Translation: candidate.NATTranslationText(n),
		})
	}

	sessions, err := e.DP.Sessions(cfg)
	if err != nil {
		return webui.Snapshot{}, err
	}
	activeIDs := map[string]bool{}
	topBySrc := map[string]*webui.TopSource{}
	for _, s := range sessions {
		id := sessionWebID(s.Protocol, s.Src, s.SrcPort, s.Dst, s.DstPort)
		activeIDs[id] = true
		from, to := sessionZones(s.Rule)
		row := webui.Session{
			ID: id, Protocol: s.Protocol,
			Src: s.Src, SrcPort: s.SrcPort, Dst: s.Dst, DstPort: s.DstPort,
			TransSrc: s.TransSrc, TransSrcPort: s.TransSrcPort,
			TransDst: s.TransDst, TransDstPort: s.TransDstPort,
			FromZone: from, ToZone: to, Rule: s.PolicyName(),
			Application: s.DynamicApplication(),
			Reason:      sessionReason(cfg, s), Expires: s.Expires,
			Packets: s.Packets, Bytes: s.Bytes,
		}
		if p, ok := policyByKey[s.Rule]; ok && !s.Identifying {
			row.PolicyAction = p.Action
			row.PolicyMatch = cfg.PolicyMatchText(p)
		}
		if n := findNATRule(cfg, s); n != nil {
			row.NATRule = n.Name
			row.NATKind = n.Kind
			row.NATMatch = cfg.NATMatchText(*n)
			row.NATTranslation = cfg.NATTranslationText(*n)
		}
		snap.Sessions = append(snap.Sessions, row)
		snap.Dashboard.TrafficPackets += s.Packets
		snap.Dashboard.TrafficBytes += s.Bytes
		top := topBySrc[s.Src]
		if top == nil {
			top = &webui.TopSource{Source: s.Src}
			topBySrc[s.Src] = top
		}
		top.Sessions++
		top.Packets += s.Packets
		top.Bytes += s.Bytes
	}
	// Recently ended sessions from close events (active sessions take precedence).
	ended := map[string]webui.Session{}
	for _, ev := range e.RecentEvents {
		if ev.Kind != "CLOSE" {
			continue
		}
		id := sessionWebID(ev.Protocol, ev.Src, ev.SrcPort, ev.Dst, ev.DstPort)
		if activeIDs[id] {
			continue
		}
		from, to := sessionZones(ev.Rule)
		ended[id] = webui.Session{
			ID: id, Protocol: ev.Protocol,
			Src: ev.Src, SrcPort: ev.SrcPort, Dst: ev.Dst, DstPort: ev.DstPort,
			TransSrc: ev.TransSrc, TransSrcPort: ev.TransSrcPort,
			TransDst: ev.TransDst, TransDstPort: ev.TransDstPort,
			FromZone: from, ToZone: to, Rule: ev.Rule,
			Application: ev.Application,
			Reason:      ev.Reason, Ended: true, EndedReason: ev.Reason,
		}
	}
	endedKeys := make([]string, 0, len(ended))
	for k := range ended {
		endedKeys = append(endedKeys, k)
	}
	sort.Strings(endedKeys)
	for _, k := range endedKeys {
		snap.Sessions = append(snap.Sessions, ended[k])
	}
	topList := make([]webui.TopSource, 0, len(topBySrc))
	for _, t := range topBySrc {
		topList = append(topList, *t)
	}
	sort.Slice(topList, func(i, j int) bool {
		if topList[i].Bytes != topList[j].Bytes {
			return topList[i].Bytes > topList[j].Bytes
		}
		if topList[i].Packets != topList[j].Packets {
			return topList[i].Packets > topList[j].Packets
		}
		return topList[i].Source < topList[j].Source
	})
	if len(topList) > 5 {
		topList = topList[:5]
	}
	snap.Dashboard.TopSources = topList
	snap.Dashboard.SessionsActive = len(sessions)
	snap.Dashboard.SessionLimit = cfg.Flow.SessionLimit
	if snap.Dashboard.SessionLimit > 0 {
		snap.Dashboard.SessionUtilization = float64(len(sessions)) / float64(snap.Dashboard.SessionLimit) * 100
	}
	snap.Dashboard.DefaultDrops = counters[dataplane.DefaultDropComment]
	snap.Dashboard.SuricataAlerts = len(e.SuricataAlerts)
	snap.Dashboard.SuricataBlocks = len(e.SuricataBlocked)
	snap.Dashboard.SuricataFlowBlocks = len(e.SuricataFlowBlocks)
	snap.Dashboard.ThreatFeeds = len(cfg.ThreatFeeds)
	for name, feed := range cfg.ThreatFeeds {
		if st := e.ThreatFeeds[name]; st != nil && st.URL == feed.URL {
			snap.Dashboard.ThreatEntries += len(st.Entries)
		}
	}

	// Zone matrix.
	zones := make([]string, 0, len(zoneSet))
	for z := range zoneSet {
		zones = append(zones, z)
	}
	sort.Strings(zones)
	type pairCount struct{ permit, total int }
	counts := map[string]pairCount{}
	for _, p := range cfg.Policies {
		if p.Inactive {
			continue
		}
		k := p.FromZone + "/" + p.ToZone
		c := counts[k]
		c.total++
		if p.Action == "permit" {
			c.permit++
		}
		counts[k] = c
	}
	for _, from := range zones {
		if from == config.LocalZone {
			continue
		}
		for _, to := range zones {
			c := counts[from+"/"+to]
			snap.ZoneMatrix = append(snap.ZoneMatrix, webui.ZonePair{
				From: from, To: to, PermitRules: c.permit, TotalRules: c.total,
			})
		}
	}
	ifaces := make([]string, 0, len(cfg.Interfaces))
	for name := range cfg.Interfaces {
		ifaces = append(ifaces, name)
	}
	sort.Strings(ifaces)
	for _, name := range ifaces {
		snap.Interfaces = append(snap.Interfaces, webui.Interface{Name: name, Zone: cfg.Interfaces[name]})
	}
	// Recent audit entries (newest first).
	start := len(e.AuditLog) - 50
	if start < 0 {
		start = 0
	}
	for i := len(e.AuditLog) - 1; i >= start; i-- {
		a := e.AuditLog[i]
		snap.Audit = append(snap.Audit, webui.AuditEntry{
			Seq: a.Seq, Timestamp: a.Timestamp, Author: a.Author,
			Action: a.Action, Outcome: a.Outcome, Detail: a.Detail,
		})
	}
	// Candidate impact analysis (diff/impact review before commit).
	impact := config.AnalyzePolicyImpact(committed, candidate, impactSessions(committed, sessions), now)
	snap.Impact = redactSecrets(impact.Render())
	return snap, nil
}

func (e *Engine) webRBACRequiredLocked() error {
	cfg := e.activeConfigLocked()
	if cfg.RBAC == nil || !cfg.RBAC.Enabled {
		return fmt.Errorf("web configuration changes require RBAC to be enabled")
	}
	return nil
}

// WebLock acquires the shared configuration lock for a Web UI session.
func (e *Engine) WebLock(owner, author string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.webRBACRequiredLocked(); err != nil {
		e.appendAuditLocked(author, "configure", "error", err.Error())
		return err
	}
	if err := e.authorizeLocked(author, "configure"); err != nil {
		e.appendAuditLocked(author, "configure", "error", err.Error())
		return err
	}
	if err := e.acquireLockLocked(owner); err != nil {
		e.appendAuditLocked(author, "configure", "error", err.Error())
		return err
	}
	e.appendAuditLocked(author, "configure", "ok", "web lock acquired")
	return nil
}

// WebUnlock releases the shared configuration lock held by a Web UI session.
func (e *Engine) WebUnlock(owner, author string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lockOwner == owner {
		e.lockOwner = ""
		e.lockSince = time.Time{}
		e.appendAuditLocked(author, "exit", "ok", "web lock released")
		return nil
	}
	if e.lockOwner == "" {
		return nil
	}
	err := fmt.Errorf("configuration is locked by %s", e.lockOwner)
	e.appendAuditLocked(author, "exit", "error", err.Error())
	return err
}

// WebApply applies SRX-style set/delete commands to the candidate for a Web UI
// session. It requires RBAC to be enabled, an operator/admin role and the lock.
func (e *Engine) WebApply(owner, author, content string) (string, error) {
	if strings.TrimSpace(content) == "" {
		return "", fmt.Errorf("no candidate commands provided")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.webRBACRequiredLocked(); err != nil {
		e.appendAuditLocked(author, "load merge", "error", err.Error())
		return "", err
	}
	if err := e.checkLockLocked(owner); err != nil {
		e.appendAuditLocked(author, "load merge", "error", err.Error())
		return "", err
	}
	if err := e.authorizeLocked(author, "load"); err != nil {
		e.appendAuditLocked(author, "load merge", "error", err.Error())
		return "", err
	}
	next := e.Candidate.Clone()
	var restore *config.SecretRestorer
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		text := line
		if config.HoldsMaskedSecret(line) {
			if restore == nil {
				restore = e.secretRestorerLocked()
			}
			var err error
			if text, err = unmask(restore, line); err != nil {
				e.appendAuditLocked(author, "load merge", "error", redactSecrets(line)+": "+err.Error())
				return "", errors.New(redactSecrets(line + ": " + err.Error()))
			}
		}
		if err := next.ApplyConfigLine(text); err != nil {
			e.appendAuditLocked(author, "load merge", "error", redactSecrets(content)+": "+err.Error())
			return "", errors.New(redactSecrets(line + ": " + err.Error()))
		}
	}
	next.EnsureDefaults()
	next.Normalize()
	e.Candidate = next
	e.appendAuditLocked(author, "load merge", "ok", "web candidate edit")
	return "load complete", nil
}

// WebCheck validates the candidate (authorized as validate, not commit).
func (e *Engine) WebCheck(owner, author, expectedHash string) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.webRBACRequiredLocked(); err != nil {
		e.appendAuditLocked(author, "validate", "error", err.Error())
		return "", err
	}
	if err := e.checkLockLocked(owner); err != nil {
		e.appendAuditLocked(author, "validate", "error", err.Error())
		return "", err
	}
	if err := e.authorizeLocked(author, "validate"); err != nil {
		e.appendAuditLocked(author, "validate", "error", err.Error())
		return "", err
	}
	if expectedHash != "" && expectedHash != candidateHashLocked(e.Candidate) {
		err := fmt.Errorf("candidate changed since comparison")
		e.appendAuditLocked(author, "validate", "error", err.Error())
		return "", err
	}
	if err := e.validateCommitLocked(e.Candidate); err != nil {
		msg := fmt.Sprintf("configuration check failed: %v", err)
		e.appendAuditLocked(author, "validate", "error", msg)
		return "", fmt.Errorf("%s", msg)
	}
	e.appendAuditLocked(author, "validate", "ok", "web commit check")
	return "configuration check succeeds", nil
}

// WebCommit applies a Web UI commit action after verifying the candidate hash
// that was reviewed/compared.
func (e *Engine) WebCommit(owner, author, action string, minutes int, expectedHash string) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.webRBACRequiredLocked(); err != nil {
		e.appendAuditLocked(author, "commit", "error", err.Error())
		return "", err
	}
	if err := e.checkLockLocked(owner); err != nil {
		e.appendAuditLocked(author, "commit", "error", err.Error())
		return "", err
	}
	if err := e.authorizeLocked(author, "commit"); err != nil {
		e.appendAuditLocked(author, "commit", "error", err.Error())
		return "", err
	}
	if expectedHash == "" || expectedHash != candidateHashLocked(e.Candidate) {
		err := fmt.Errorf("candidate changed since comparison")
		e.appendAuditLocked(author, "commit", "error", err.Error())
		return "", err
	}
	var tokens []string
	detail := "web commit"
	switch action {
	case "commit":
		tokens = []string{"commit"}
		if e.Pending != nil {
			detail = "web commit confirm"
		}
	case "confirm":
		if e.Pending == nil {
			err := fmt.Errorf("no pending confirmed commit")
			e.appendAuditLocked(author, "commit", "error", err.Error())
			return "", err
		}
		tokens = []string{"commit"}
		detail = "web commit confirm"
	case "confirmed":
		if minutes <= 0 || minutes > 1440 {
			err := fmt.Errorf("confirm-timeout must be 1..1440 minutes")
			e.appendAuditLocked(author, "commit", "error", err.Error())
			return "", err
		}
		tokens = []string{"commit", "confirmed", strconv.Itoa(minutes)}
		detail = fmt.Sprintf("web commit confirmed %d minutes", minutes)
	default:
		err := fmt.Errorf("unknown commit action %q", action)
		e.appendAuditLocked(author, "commit", "error", err.Error())
		return "", err
	}
	out, err := e.commitLocked(tokens, author)
	if err != nil {
		e.appendAuditLocked(author, "commit", "error", detail+": "+err.Error())
		return "", err
	}
	e.appendAuditLocked(author, "commit", "ok", detail)
	return out, nil
}
