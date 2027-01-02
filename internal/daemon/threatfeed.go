package daemon

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/dataplane"
	"github.com/akam1o/arca-firewall/internal/suricata"
	"github.com/akam1o/arca-firewall/internal/threatfeed"
)

// ThreatFeedState holds the last good entries and update status for one feed.
type ThreatFeedState struct {
	URL         string    `json:"url,omitempty"`
	Entries     []string  `json:"entries,omitempty"`
	UpdatedAt   time.Time `json:"updated_at,omitempty"`
	LastAttempt time.Time `json:"last_attempt,omitempty"`
	LastError   string    `json:"last_error,omitempty"`
	Updates     uint64    `json:"updates,omitempty"`
	Failures    uint64    `json:"failures,omitempty"`
}

// SuricataFlowBlock is one active inline-IPS flow block.
type SuricataFlowBlock struct {
	Block dataplane.FlowBlock
	Until time.Time
}

func (e *Engine) allBlockedSourcesLocked() []string {
	cfg := e.activeConfigLocked()
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for ip := range e.SuricataBlocked {
		add(ip)
	}
	for name, feed := range cfg.ThreatFeeds {
		st := e.ThreatFeeds[name]
		if st == nil || st.URL != feed.URL {
			continue
		}
		for _, entry := range st.Entries {
			add(entry)
		}
	}
	sort.Strings(out)
	return out
}

func (e *Engine) syncBlockedSourcesLocked() error {
	err := e.DP.SetBlockedSources(e.allBlockedSourcesLocked())
	e.sourceSyncPending = err != nil
	return err
}

func flowBlockKey(b dataplane.FlowBlock) string {
	return fmt.Sprintf("%s|%s|%d|%s|%d", b.Proto, b.Src, b.SrcPort, b.Dst, b.DstPort)
}

func suricataProtoName(s string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "any":
		return "any", true
	case "tcp", "6":
		return "tcp", true
	case "udp", "17":
		return "udp", true
	case "icmp", "1":
		return "icmp", true
	case "icmpv6", "58":
		return "icmpv6", true
	default:
		return "", false
	}
}

func flowBlockFromAlert(alert suricata.Alert) (dataplane.FlowBlock, bool) {
	src := net.ParseIP(alert.SrcIP)
	dst := net.ParseIP(alert.DstIP)
	if src == nil || dst == nil {
		return dataplane.FlowBlock{}, false
	}
	if (src.To4() == nil) != (dst.To4() == nil) {
		return dataplane.FlowBlock{}, false
	}
	proto, ok := suricataProtoName(alert.Proto)
	if !ok {
		return dataplane.FlowBlock{}, false
	}
	block := dataplane.FlowBlock{Proto: proto, Src: src.String(), Dst: dst.String()}
	if proto == "tcp" || proto == "udp" {
		block.SrcPort = alert.SrcPort
		block.DstPort = alert.DstPort
	}
	return block, true
}

func (e *Engine) syncFlowBlocksLocked() (err error) {
	defer func() { e.flowSyncPending = err != nil }()
	cfg := e.activeConfigLocked()
	if !cfg.Suricata.Enabled || cfg.Suricata.Mode != config.SuricataModeIPS {
		e.SuricataFlowBlocks = map[string]SuricataFlowBlock{}
		return e.DP.SetFlowBlocks(nil)
	}
	keys := make([]string, 0, len(e.SuricataFlowBlocks))
	for k := range e.SuricataFlowBlocks {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	blocks := make([]dataplane.FlowBlock, 0, len(keys))
	for _, k := range keys {
		blocks = append(blocks, e.SuricataFlowBlocks[k].Block)
	}
	return e.DP.SetFlowBlocks(blocks)
}

func (e *Engine) syncInspectionPolicyLocked() {
	cfg := e.activeConfigLocked()
	inlineOrIPS := cfg.Suricata.Mode == config.SuricataModeIPS || cfg.Suricata.Mode == config.SuricataModeInline
	drop := cfg.Suricata.Enabled && inlineOrIPS &&
		cfg.Suricata.EffectiveFailurePolicy() == config.SuricataFailureDrop && !e.SuricataInspectionOK
	if e.suricataPolicySet && drop == e.suricataPolicyDrop {
		return
	}
	if err := e.DP.SetInspectionPolicy(drop); err != nil {
		// A lost reply leaves the applied state unknown, even if the next
		// health report switches back to the previously acknowledged policy.
		e.suricataPolicySet = false
		e.Logger.Printf("suricata sync inspection policy: %v", err)
		return
	}
	e.suricataPolicySet = true
	e.suricataPolicyDrop = drop
}

func (e *Engine) syncRuntimeLocked() {
	e.syncInspectionPolicyLocked()
	e.syncVerdictServerLocked()
	if err := e.syncBlockedSourcesLocked(); err != nil {
		e.Logger.Printf("suricata/threat-feed sync blocklist: %v", err)
	}
	if err := e.syncFlowBlocksLocked(); err != nil {
		e.Logger.Printf("suricata sync flow blocks: %v", err)
	}
	e.syncSNMPLocked()
	e.syncDHCPRuntimeLocked()
	e.syncFlowTraceLocked()
	e.pollWANLocked()
}

// SetSuricataInspectionHealth records whether the Suricata EVE inspection
// source is available and applies the configured IPS failure policy.
func (e *Engine) SetSuricataInspectionHealth(ok bool, reason string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.SuricataInspectionOK == ok && e.SuricataInspectionReason == reason {
		e.syncInspectionPolicyLocked()
		return
	}
	was := e.SuricataInspectionOK
	e.SuricataInspectionOK = ok
	e.SuricataInspectionReason = reason
	if ok {
		if !was {
			e.Logger.Printf("suricata inspection available")
		}
	} else {
		e.SuricataInspectionFailures++
		e.Logger.Printf("suricata inspection unavailable: %s", reason)
	}
	e.syncInspectionPolicyLocked()
}

// PollThreatFeeds refreshes due threat feeds and retains the last good entries
// when a download or parse fails.
func (e *Engine) PollThreatFeeds() {
	e.mu.Lock()
	cfg := e.activeConfigLocked()
	now := e.now()
	type feedJob struct {
		name string
		url  string
	}
	var jobs []feedJob
	for name, feed := range cfg.ThreatFeeds {
		interval := time.Duration(feed.Interval) * time.Second
		if interval <= 0 {
			interval = time.Hour
		}
		st := e.ThreatFeeds[name]
		if st != nil && st.URL == feed.URL && !st.LastAttempt.IsZero() && now.Sub(st.LastAttempt) < interval {
			continue
		}
		jobs = append(jobs, feedJob{name: name, url: feed.URL})
	}
	fetch := e.FeedFetch
	if fetch == nil {
		fetch = threatfeed.Fetch
	}
	e.mu.Unlock()

	type feedResult struct {
		name    string
		url     string
		entries []string
		err     error
	}
	results := make([]feedResult, 0, len(jobs))
	for _, job := range jobs {
		res := feedResult{name: job.name, url: job.url}
		data, err := fetch(job.url)
		if err == nil {
			res.entries, err = threatfeed.Parse(data)
		}
		res.err = err
		results = append(results, res)
	}
	if len(results) == 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	cfg = e.activeConfigLocked()
	now = e.now()
	changed := false
	for _, res := range results {
		feed, ok := cfg.ThreatFeeds[res.name]
		if !ok || feed.URL != res.url {
			continue
		}
		if e.ThreatFeeds == nil {
			e.ThreatFeeds = map[string]*ThreatFeedState{}
		}
		st := e.ThreatFeeds[res.name]
		if st == nil {
			st = &ThreatFeedState{}
			e.ThreatFeeds[res.name] = st
		}
		if st.URL != "" && st.URL != res.url {
			// The entries came from the previous URL.
			st.Entries = nil
			st.UpdatedAt = time.Time{}
		}
		st.URL = res.url
		st.LastAttempt = now
		changed = true
		if res.err != nil {
			st.Failures++
			st.LastError = res.err.Error()
			e.Logger.Printf("threat-feed %s update failed (retaining %d entries): %v", res.name, len(st.Entries), res.err)
			continue
		}
		st.Entries = append([]string(nil), res.entries...)
		st.UpdatedAt = now
		st.LastError = ""
		st.Updates++
		e.Logger.Printf("threat-feed %s updated: %d entries", res.name, len(st.Entries))
	}
	if !changed {
		return
	}
	if err := e.persistLocked(); err != nil {
		e.Logger.Printf("persist threat-feed state: %v", err)
	}
	if err := e.syncBlockedSourcesLocked(); err != nil {
		e.Logger.Printf("threat-feed sync blocklist: %v", err)
	}
}

func formatFeedTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format(time.RFC3339)
}
