package webui

import "time"

// Session is one active or recently ended session shown in the Web UI.
type Session struct {
	ID             string `json:"id"`
	Protocol       string `json:"protocol"`
	Src            string `json:"src"`
	SrcPort        string `json:"src_port,omitempty"`
	Dst            string `json:"dst"`
	DstPort        string `json:"dst_port,omitempty"`
	TransSrc       string `json:"trans_src,omitempty"`
	TransSrcPort   string `json:"trans_src_port,omitempty"`
	TransDst       string `json:"trans_dst,omitempty"`
	TransDstPort   string `json:"trans_dst_port,omitempty"`
	FromZone       string `json:"from_zone,omitempty"`
	ToZone         string `json:"to_zone,omitempty"`
	Rule           string `json:"rule,omitempty"`
	Application    string `json:"application,omitempty"`
	Reason         string `json:"reason,omitempty"`
	PolicyAction   string `json:"policy_action,omitempty"`
	PolicyMatch    string `json:"policy_match,omitempty"`
	NATRule        string `json:"nat_rule,omitempty"`
	NATKind        string `json:"nat_kind,omitempty"`
	NATMatch       string `json:"nat_match,omitempty"`
	NATTranslation string `json:"nat_translation,omitempty"`
	Expires        int    `json:"expires"`
	Packets        uint64 `json:"packets"`
	Bytes          uint64 `json:"bytes"`
	Ended          bool   `json:"ended,omitempty"`
	EndedReason    string `json:"ended_reason,omitempty"`
}

// Policy is one running policy rule.
type Policy struct {
	Key         string `json:"key"`
	FromZone    string `json:"from_zone"`
	ToZone      string `json:"to_zone"`
	Match       string `json:"match"`
	Action      string `json:"action"`
	Status      string `json:"status"`
	Hits        uint64 `json:"hits"`
	Description string `json:"description,omitempty"`
	Scheduler   string `json:"scheduler,omitempty"`
	Diagnostic  string `json:"diagnostic,omitempty"`
	ShadowedBy  string `json:"shadowed_by,omitempty"`
}

// NATRule is one running NAT rule.
type NATRule struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Zones       string `json:"zones"`
	Match       string `json:"match"`
	Translation string `json:"translation"`
	Attempts    uint64 `json:"attempts"`
}

// ZonePair is one cell of the zone matrix. PermitRules counts enabled permit
// rules; TotalRules counts all enabled rules in the pair.
type ZonePair struct {
	From        string `json:"from"`
	To          string `json:"to"`
	PermitRules int    `json:"permit_rules"`
	TotalRules  int    `json:"total_rules"`
}

// Interface is one configured interface and its zone.
type Interface struct {
	Name string `json:"name"`
	Zone string `json:"zone"`
}

// Pending describes a confirmed commit waiting for confirmation.
type Pending struct {
	Minutes          int       `json:"minutes"`
	Deadline         time.Time `json:"deadline"`
	RemainingSeconds int       `json:"remaining_seconds"`
}

// AuditEntry is a recent audit log entry.
type AuditEntry struct {
	Seq       uint64    `json:"seq"`
	Timestamp time.Time `json:"timestamp"`
	Author    string    `json:"author,omitempty"`
	Action    string    `json:"action"`
	Outcome   string    `json:"outcome"`
	Detail    string    `json:"detail,omitempty"`
}

// TopSource is one dashboard top-talker entry.
type TopSource struct {
	Source   string `json:"source"`
	Sessions int    `json:"sessions"`
	Packets  uint64 `json:"packets"`
	Bytes    uint64 `json:"bytes"`
}

// Dashboard holds the monitoring summary.
type Dashboard struct {
	Hostname           string      `json:"hostname"`
	Version            string      `json:"version,omitempty"`
	HAEnabled          bool        `json:"ha_enabled"`
	HARole             string      `json:"ha_role,omitempty"`
	HAStatus           string      `json:"ha_status,omitempty"`
	SessionsActive     int         `json:"sessions_active"`
	SessionLimit       int         `json:"session_limit"`
	SessionUtilization float64     `json:"session_utilization"`
	PermitHits         uint64      `json:"permit_hits"`
	DenyHits           uint64      `json:"deny_hits"`
	DefaultDrops       uint64      `json:"default_drops"`
	TrafficPackets     uint64      `json:"traffic_packets"`
	TrafficBytes       uint64      `json:"traffic_bytes"`
	SuricataAlerts     int         `json:"suricata_alerts"`
	SuricataBlocks     int         `json:"suricata_blocks"`
	SuricataFlowBlocks int         `json:"suricata_flow_blocks"`
	ThreatFeeds        int         `json:"threat_feeds"`
	ThreatEntries      int         `json:"threat_entries"`
	TopSources         []TopSource `json:"top_sources,omitempty"`
}

// System holds device and configuration status.
type System struct {
	Hostname     string   `json:"hostname"`
	Version      string   `json:"version,omitempty"`
	HAEnabled    bool     `json:"ha_enabled"`
	HARole       string   `json:"ha_role,omitempty"`
	HAStatus     string   `json:"ha_status,omitempty"`
	ConfigStatus string   `json:"config_status"`
	Pending      *Pending `json:"pending,omitempty"`
	LockOwner    string   `json:"lock_owner,omitempty"`
	RBACEnabled  bool     `json:"rbac_enabled"`
	Role         string   `json:"role"`
	FailClosed   bool     `json:"fail_closed"`
	LastError    string   `json:"last_error,omitempty"`
}

// AddressBook is one address book entry set shown in the Web UI editor.
type AddressBook struct {
	Name    string   `json:"name"`
	Entries []string `json:"entries,omitempty"`
}

// NamedAddress is one global named address entry shown in the Web UI editor.
type NamedAddress struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses,omitempty"`
	DNSNames  []string `json:"dns_names,omitempty"`
}

// TraceQuery describes a flow to trace from the Web UI or API.
type TraceQuery struct {
	FromZone        string `json:"from_zone"`
	ToZone          string `json:"to_zone"`
	Protocol        string `json:"protocol"`
	Source          string `json:"source"`
	SourcePort      int    `json:"source_port,omitempty"`
	Destination     string `json:"destination"`
	DestinationPort int    `json:"destination_port,omitempty"`
}

// TraceDecision is one policy/NAT decision (committed or candidate).
type TraceDecision struct {
	Action                    string `json:"action"`
	Rule                      string `json:"rule,omitempty"`
	Reason                    string `json:"reason,omitempty"`
	NATRule                   string `json:"nat_rule,omitempty"`
	NATKind                   string `json:"nat_kind,omitempty"`
	TranslatedSource          string `json:"translated_source,omitempty"`
	TranslatedSourcePort      int    `json:"translated_source_port,omitempty"`
	TranslatedDestination     string `json:"translated_destination,omitempty"`
	TranslatedDestinationPort int    `json:"translated_destination_port,omitempty"`
	SpoofDropped              bool   `json:"spoof_dropped,omitempty"`
}

// TraceEvent is a related session event, alert or audit entry.
type TraceEvent struct {
	Kind            string `json:"kind"`
	Time            string `json:"time,omitempty"`
	Protocol        string `json:"protocol,omitempty"`
	Source          string `json:"source,omitempty"`
	SourcePort      string `json:"source_port,omitempty"`
	Destination     string `json:"destination,omitempty"`
	DestinationPort string `json:"destination_port,omitempty"`
	Rule            string `json:"rule,omitempty"`
	Reason          string `json:"reason,omitempty"`
	Detail          string `json:"detail,omitempty"`
}

// TraceResult is the result of tracing one flow through policy/NAT and
// correlating active/ended sessions and related events.
type TraceResult struct {
	Query         TraceQuery    `json:"query"`
	Committed     TraceDecision `json:"committed"`
	Candidate     TraceDecision `json:"candidate"`
	Sessions      []Session     `json:"sessions,omitempty"`
	RelatedEvents []TraceEvent  `json:"related_events,omitempty"`
	Error         string        `json:"error,omitempty"`
}

// Snapshot is the server-side view used by the Web UI and JSON API.
type Snapshot struct {
	System            System         `json:"system"`
	Dashboard         Dashboard      `json:"dashboard"`
	Sessions          []Session      `json:"sessions"`
	Policies          []Policy       `json:"policies"`
	NATRules          []NATRule      `json:"nat_rules"`
	ZoneMatrix        []ZonePair     `json:"zone_matrix"`
	Interfaces        []Interface    `json:"interfaces"`
	AddressBooks      []AddressBook  `json:"address_books,omitempty"`
	NamedAddresses    []NamedAddress `json:"named_addresses,omitempty"`
	CandidatePolicies []Policy       `json:"candidate_policies,omitempty"`
	CandidateNATRules []NATRule      `json:"candidate_nat_rules,omitempty"`
	Impact            string         `json:"impact,omitempty"`
	Candidate         string         `json:"candidate"`
	Committed         string         `json:"committed"`
	Diff              string         `json:"diff"`
	CandidateHash     string         `json:"candidate_hash"`
	CommittedHash     string         `json:"committed_hash"`
	Pending           *Pending       `json:"pending,omitempty"`
	RBACEnabled       bool           `json:"rbac_enabled"`
	Role              string         `json:"role"`
	LockOwner         string         `json:"lock_owner,omitempty"`
	Audit             []AuditEntry   `json:"audit,omitempty"`
}
