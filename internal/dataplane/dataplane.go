// Package dataplane applies arca-firewall policy to the VPP arca-fw plugin
// (transit forwarding and NAT) and to the Linux management plane.
package dataplane

import (
	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/routing"
)

const (
	RuleCommentPrefix     = "arca-rule:"
	DenyCommentPrefix     = "arca-deny:"
	NATCommentPrefix      = "arca-nat:"
	DefaultDropComment    = "arca-default-drop"
	InputDropComment      = "arca-input-default-drop"
	ManagementDropComment = "arca-mgmt-source-drop"

	LocalManagementTable = "arca_fw_local"

	// LocalOutMark marks conntrack entries for connections originated by the
	// firewall management plane so their replies are accepted without a rule.
	LocalOutMark uint32 = 0x1
)

// DataPlane is the interface used by the daemon.
type DataPlane interface {
	Apply(cfg, previous config.Config) error
	InstallFailClosed() error
	ClearFailClosed() error
	Counters() (map[string]uint64, error)
	Sessions(cfg config.Config) ([]Session, error)
	ConntrackStats() (ConntrackStats, error)
	DrainEvents() ([]SessionEvent, error)
	SetLease(seconds int) error
	ExportSessions() (string, error)
	ImportSessions(text string) error
	SyncSessions(text string) error
	IPsecStatus(details bool) (string, error)
	SetBlockedSources(sources []string) error
	SetFlowBlocks(blocks []FlowBlock) error
	SetInspectionPolicy(drop bool) error
	ReadRoutes() ([]routing.RouteEntry, error)
	SyncRoutes(routes []routing.RouteEntry) error
	SyncPolicyRoutes(routes []routing.PolicyRoute) error
}

// FlowBlock identifies a 5-tuple to drop in the data plane.
type FlowBlock struct {
	Proto   string
	Src     string
	SrcPort int
	Dst     string
	DstPort int
}

// SessionEvent is a session start/close event emitted by the data plane.
type SessionEvent struct {
	Seq          uint64
	Kind         string // START or CLOSE
	Protocol     string
	Src          string
	SrcPort      string
	Dst          string
	DstPort      string
	TransSrc     string
	TransSrcPort string
	TransDst     string
	TransDstPort string
	Rule         string
	Reason       string
	Timestamp    int64
	// Application is what the session was identified as, "" when its policy
	// does not depend on the application.
	Application string
}

// ConntrackStats reports session table usage and translation failures.
type ConntrackStats struct {
	Count        int
	Max          int
	InsertFailed uint64
	Drop         uint64
	EarlyDrop    uint64
}

// TableFullDrops returns the recorded drops caused by an untrackable new flow.
func (s ConntrackStats) TableFullDrops() uint64 {
	if s.Drop > s.InsertFailed {
		return s.Drop - s.InsertFailed
	}
	return 0
}

// TranslationFailures returns the recorded NAT translation failures.
func (s ConntrackStats) TranslationFailures() uint64 {
	return s.InsertFailed
}

// Session is one active session matched to an active policy.
type Session struct {
	Protocol     string
	Src          string
	SrcPort      string
	Dst          string
	DstPort      string
	TransSrc     string
	TransSrcPort string
	TransDst     string
	TransDstPort string
	Mark         uint32
	Rule         string
	Expires      int
	Packets      uint64
	Bytes        uint64
	// Application is what the session was identified as. While Identifying
	// is set the application is not known yet and Rule names the first policy
	// the session may end up under, not one it has been permitted by.
	Application string
	Identifying bool
}
