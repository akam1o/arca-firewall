// Package daemon implements the arca-firewalld configuration engine, commit
// workflow, persistence and Unix socket API.
package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/akam1o/arca-firewall/internal/auth"
	"github.com/akam1o/arca-firewall/internal/buildinfo"
	"github.com/akam1o/arca-firewall/internal/capture"
	"github.com/akam1o/arca-firewall/internal/cli"
	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/dataplane"
	"github.com/akam1o/arca-firewall/internal/dhcp"
	"github.com/akam1o/arca-firewall/internal/pki"
	"github.com/akam1o/arca-firewall/internal/routing"
	"github.com/akam1o/arca-firewall/internal/schema"
	"github.com/akam1o/arca-firewall/internal/snmp"
	"github.com/akam1o/arca-firewall/internal/suricata"
	"github.com/akam1o/arca-firewall/internal/telemetry"
)

// PendingCommit is a confirmed commit waiting for confirmation.
//
// Previous is the last confirmed configuration, which the deadline returns
// to; it stays the same however often the confirmed commit is repeated.
// Applied is the configuration in operation. The candidate can move on from
// Applied while the confirmation is pending; nothing of it is in operation
// until the next commit.
type PendingCommit struct {
	Deadline  time.Time     `json:"deadline"`
	Minutes   int           `json:"minutes"`
	Previous  config.Config `json:"previous"`
	Applied   config.Config `json:"applied"`
	Author    string        `json:"author,omitempty"`
	AppliedAt time.Time     `json:"applied_at,omitzero"`
}

type persistentState struct {
	Committed   config.Config               `json:"committed"`
	Candidate   config.Config               `json:"candidate"`
	Pending     *PendingCommit              `json:"pending,omitempty"`
	Revisions   []Revision                  `json:"revisions,omitempty"`
	AuditLog    []AuditEntry                `json:"audit_log,omitempty"`
	AuditSeq    uint64                      `json:"audit_seq,omitempty"`
	ThreatFeeds map[string]*ThreatFeedState `json:"threat_feeds,omitempty"`
	DHCP        *dhcp.Snapshot              `json:"dhcp,omitempty"`
}

// Engine owns all configuration state.
type Engine struct {
	mu         sync.Mutex
	ConfigPath string
	StatePath  string
	RescuePath string
	DP         dataplane.DataPlane
	Logger     *log.Logger
	Version    string
	// BuildCommit is the commit the daemon was built from; empty when unknown.
	BuildCommit string
	// clients holds what each CLI connection reported about its program.
	clients map[string]ClientInfo
	// execOwner is the session of the command being executed. It is set and
	// read with mu held.
	execOwner string
	// DNSLookup resolves dns-name address-book entries; nil uses net.LookupHost.
	DNSLookup func(host string) ([]string, error)
	// Now returns the current time; nil uses time.Now.
	Now func() time.Time
	// confirmUnit is the length of one `commit confirmed` minute; zero uses
	// time.Minute.
	confirmUnit time.Duration
	// HAStatus optionally reports HA state for status output and metrics.
	HAStatus           func() (text string, enabled bool, active bool)
	HASyncState        func() string
	authSvc            *auth.Service
	externalIdentities map[string]externalIdentity
	snmpAgent          *snmp.Agent
	IfacesConfPath     string
	CaptureDir         string
	CaptureRunner      capture.Runner
	// Syslog and IPFIX are configured from the active telemetry settings.
	Syslog          *telemetry.SyslogSender
	IPFIX           *telemetry.IPFIXExporter
	RecentEvents    []dataplane.SessionEvent
	Committed       config.Config
	Candidate       config.Config
	Pending         *PendingCommit
	FailClosed      bool
	LastError       string
	timer           *time.Timer
	timerDeadline   time.Time
	lastNATFailures uint64
	lastDynamicSig  string
	flowTrace       *flowTracer
	flowTraceSig    string
	Revisions       []Revision
	AuditLog        []AuditEntry
	auditSeq        uint64

	SuricataAlerts               []suricata.Alert
	SuricataAlertCounts          map[string]uint64
	SuricataBlocked              map[string]time.Time
	SuricataBlocksTotal          uint64
	SuricataFlowBlocks           map[string]SuricataFlowBlock
	SuricataFlowBlocksTotal      uint64
	SuricataInspectionOK         bool
	SuricataInspectionReason     string
	SuricataInspectionFailures   uint64
	SuricataVerdictServer        *suricata.VerdictServer
	verdictServerSig             string
	SuricataVerdictRequests      uint64
	SuricataVerdictAllows        uint64
	SuricataVerdictDrops         uint64
	SuricataVerdictFailures      uint64
	SuricataVerdictTimeouts      uint64
	SuricataVerdictLatencyLastMs float64
	SuricataVerdictLatencyMaxMs  float64
	SuricataBlockLatencyLastMs   float64
	SuricataBlockLatencyMaxMs    float64
	SuricataBlockLatencyCount    uint64
	SuricataBlockLatencySumMs    float64
	VerdictEvaluator             suricata.VerdictEvaluator
	suricataPolicyDrop           bool
	suricataPolicySet            bool
	sourceSyncPending            bool
	flowSyncPending              bool
	ThreatFeeds                  map[string]*ThreatFeedState
	FeedFetch                    func(url string) ([]byte, error)
	RouteTable                   *routing.RouteTable
	RoutingError                 string
	RouteChangesTotal            uint64
	WANMonitor                   *routing.WANMonitor
	DHCPRuntime                  *dhcp.Runtime
	dhcpRestore                  *dhcp.Snapshot
	PKIManager                   *pki.Manager
	LastPKIReport                pki.Report
	pkiReloaders                 []pkiReloader
	PKIReloads                   uint64
	PKIReloadError               string
	PKIVPNReconnects             uint64
	PKIVPNError                  string
	PKIVPNReconnect              func(config.Config) error
	WANProber                    func(config.WANLink) error
	WANError                     string
	lastWANSignature             string

	lockOwner string
	lockSince time.Time
	// exclusiveOwner is the session that holds the lock through configure
	// exclusive: the uncommitted changes are discarded when it leaves.
	exclusiveOwner string
	// sessions holds the CLI connections that are open, and private the
	// candidates of those in configure private.
	sessions map[string]bool
	private  map[string]*privateSession
	// privateNow is the private session whose candidate stands in Candidate
	// for the command being executed; sharedCandidate is the shared candidate
	// meanwhile.
	privateNow      *privateSession
	sharedCandidate *config.Config
	// applySeq counts the commits that put a configuration into operation.
	applySeq uint64
	// execLsys is the logical system the user of the command being executed
	// is bound to, and scope the system a show command is limited to while
	// it runs.
	execLsys string
	scope    *showScope
}

// NewEngine loads persisted state and applies the active configuration. It
// installs a fail-closed forwarding rule before restoring policy.
func NewEngine(configPath, statePath string, dp dataplane.DataPlane, logger *log.Logger) (*Engine, error) {
	if logger == nil {
		logger = log.New(os.Stderr, "arca-firewalld: ", log.LstdFlags)
	}
	e := &Engine{
		ConfigPath:           configPath,
		StatePath:            statePath,
		DP:                   dp,
		Logger:               logger,
		Committed:            config.NewDefault(),
		Candidate:            config.NewDefault(),
		SuricataAlertCounts:  map[string]uint64{},
		SuricataBlocked:      map[string]time.Time{},
		SuricataFlowBlocks:   map[string]SuricataFlowBlock{},
		SuricataInspectionOK: true,
		ThreatFeeds:          map[string]*ThreatFeedState{},
		RouteTable:           routing.NewRouteTable(),
		WANMonitor:           routing.NewWANMonitor(),
		DHCPRuntime:          dhcp.NewRuntime(),
		PKIManager:           pki.NewManager(),
	}
	if e.RescuePath == "" {
		e.RescuePath = filepath.Join(filepath.Dir(statePath), "rescue.json")
	}
	e.externalIdentities = map[string]externalIdentity{}
	e.authSvc = auth.NewService(e.ConfigForSync)
	e.snmpAgent = snmp.NewAgent(e.SNMPData)
	e.IfacesConfPath = "/etc/arca-firewall/vpp-ifaces.conf"
	e.CaptureDir = "/var/lib/arca-firewall/captures"
	if e.DNSLookup == nil {
		e.DNSLookup = func(host string) ([]string, error) {
			return net.DefaultResolver.LookupHost(context.Background(), host)
		}
	}
	if e.Now == nil {
		e.Now = time.Now
	}
	e.restrictSecretFiles()
	if err := e.load(); err != nil {
		e.Logger.Printf("warning: loading state: %v", err)
	}
	for _, problem := range e.Committed.CommitProblems() {
		e.Logger.Printf("warning: stored configuration: %s", problem)
	}
	e.resolveConfigDNS(&e.Committed, nil)
	if e.Pending != nil {
		e.resolveConfigDNS(&e.Pending.Applied, e.Committed.DNSResolved)
		e.resolveConfigDNS(&e.Pending.Previous, e.Committed.DNSResolved)
	}
	e.resolveConfigDNS(&e.Candidate, e.Committed.DNSResolved)
	e.ensureRevisionSeeded()
	var startupErr error
	if err := e.DP.InstallFailClosed(); err != nil {
		e.Logger.Printf("error: install fail-closed rule: %v", err)
		e.LastError = "install fail-closed: " + err.Error()
		startupErr = err
	} else {
		e.FailClosed = true
	}
	now := time.Now()
	switch {
	case e.Pending != nil && !now.Before(e.Pending.Deadline):
		e.Logger.Printf("confirmed commit expired while daemon was stopped; restoring committed configuration")
		if err := e.DP.Apply(e.Committed, e.Committed); err != nil {
			e.Logger.Printf("CRITICAL: restore committed configuration failed: %v; forwarding stopped", err)
			e.LastError = "restore committed failed: " + err.Error()
			startupErr = err
		} else {
			e.clearFailClosedLocked()
		}
		e.Pending = nil
		e.Candidate = e.Committed.Clone()
		_ = e.persistLocked()
	case e.Pending != nil:
		remaining := time.Until(e.Pending.Deadline)
		e.Logger.Printf("resuming confirmed commit, %.0fs remaining", remaining.Seconds())
		if err := e.DP.Apply(e.Pending.Applied, e.Committed); err != nil {
			e.Logger.Printf("CRITICAL: applying pending confirmed configuration failed: %v; forwarding stopped", err)
			e.LastError = "apply pending failed: " + err.Error()
			startupErr = err
		} else {
			e.clearFailClosedLocked()
		}
		// Resume the rollback deadline even if applying the pending config failed;
		// the rollback will restore the committed configuration at the deadline.
		e.schedulePendingLocked()
	default:
		if err := e.DP.Apply(e.Committed, e.Committed); err != nil {
			e.Logger.Printf("CRITICAL: applying committed configuration failed: %v; forwarding stopped", err)
			e.LastError = "apply committed failed: " + err.Error()
			startupErr = err
		} else {
			e.clearFailClosedLocked()
		}
	}
	if st, err := e.DP.ConntrackStats(); err == nil {
		e.lastNATFailures = st.TranslationFailures()
	}
	e.lastDynamicSig = dynamicSignature(e.activeConfigLocked(), e.now())
	e.configureTelemetryLocked()
	if startupErr != nil {
		return e, fmt.Errorf("startup data plane apply failed: %w", startupErr)
	}
	e.syncRuntimeLocked()
	return e, nil
}

// CheckNATFailures logs newly observed kernel NAT translation failures.
func (e *Engine) CheckNATFailures() {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, err := e.DP.ConntrackStats()
	if err != nil {
		return
	}
	cur := st.TranslationFailures()
	if cur > e.lastNATFailures {
		e.Logger.Printf("NAT translation failure: %d new failure(s) (conntrack insert_failed=%d)", cur-e.lastNATFailures, cur)
	}
	e.lastNATFailures = cur
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func cloneStringMap(in map[string][]string) map[string][]string {
	out := make(map[string][]string, len(in))
	for k, v := range in {
		out[k] = append([]string(nil), v...)
	}
	return out
}

// resolveConfigDNS resolves all configured dns-name entries into cfg.DNSResolved.
// On lookup failure it keeps the previous resolution for that name if present.
func (e *Engine) resolveConfigDNS(cfg *config.Config, previous map[string][]string) {
	old := cfg.DNSResolved
	resolved := map[string][]string{}
	for _, name := range cfg.DNSNames() {
		ips, err := e.DNSLookup(name)
		if err != nil || len(ips) == 0 {
			if prev, ok := old[name]; ok && len(prev) > 0 {
				resolved[name] = append([]string(nil), prev...)
			} else if prev, ok := previous[name]; ok && len(prev) > 0 {
				resolved[name] = append([]string(nil), prev...)
			}
			if err != nil {
				e.Logger.Printf("dns lookup %s failed: %v", name, err)
			}
			continue
		}
		seen := map[string]bool{}
		var clean []string
		for _, ip := range ips {
			if ip == "" || seen[ip] {
				continue
			}
			seen[ip] = true
			clean = append(clean, ip)
		}
		sort.Strings(clean)
		resolved[name] = clean
	}
	cfg.DNSResolved = resolved
}

func dynamicSignature(cfg config.Config, now time.Time) string {
	var b strings.Builder
	for _, name := range cfg.DNSNames() {
		fmt.Fprintf(&b, "dns:%s=%s;", name, strings.Join(cfg.DNSResolved[name], ","))
	}
	for _, p := range cfg.Policies {
		if p.Inactive || p.SchedulerName == "" {
			continue
		}
		fmt.Fprintf(&b, "sched:%s=%t;", p.Key(), cfg.PolicyScheduledActive(p, now))
	}
	return b.String()
}

// RecoverInterfaces asks a data plane that manages VPP interfaces to restore
// configured interfaces and zone bindings after a VPP restart. Data planes
// that do not implement recovery are ignored.
func (e *Engine) RecoverInterfaces() {
	e.mu.Lock()
	defer e.mu.Unlock()
	r, ok := e.DP.(interface{ RecoverInterfaces(config.Config) error })
	if !ok {
		return
	}
	if err := r.RecoverInterfaces(e.activeConfigLocked()); err != nil {
		e.Logger.Printf("interface recovery: %v", err)
	}
}

// RefreshDynamic re-resolves DNS names and reapplies the active configuration
// when DNS results or schedule state change.
func (e *Engine) RefreshDynamic() {
	e.mu.Lock()
	defer e.mu.Unlock()
	active := e.activeConfigLocked()
	next := active.Clone()
	e.resolveConfigDNS(&next, active.DNSResolved)
	now := e.now()
	sig := dynamicSignature(next, now)
	if sig == e.lastDynamicSig {
		return
	}
	previous := active.Clone()
	if err := e.DP.Apply(next, previous); err != nil {
		e.Logger.Printf("dynamic update apply failed: %v", err)
		return
	}
	e.Committed.DNSResolved = cloneStringMap(next.DNSResolved)
	if e.Pending != nil {
		e.Pending.Applied.DNSResolved = cloneStringMap(next.DNSResolved)
	}
	e.lastDynamicSig = sig
	e.LastError = ""
}

func (e *Engine) configureTelemetryLocked() {
	cfg := e.activeConfigLocked()
	e.Syslog = nil
	e.IPFIX = nil
	if cfg.Telemetry == nil {
		return
	}
	if s := cfg.Telemetry.Syslog; s != nil {
		proto := s.Protocol
		if proto == "" {
			proto = "udp"
		}
		e.Syslog = &telemetry.SyslogSender{
			Network:      proto,
			Address:      net.JoinHostPort(s.Host, strconv.Itoa(s.Port)),
			FacilityCode: config.SyslogFacilityCode(s.Facility),
			AppName:      "arca-firewall",
		}
	}
	if p := cfg.Telemetry.IPFIX; p != nil {
		proto := p.Protocol
		if proto == "" {
			proto = "udp"
		}
		e.IPFIX = &telemetry.IPFIXExporter{
			Collector:      p.Collector,
			Port:           p.Port,
			Protocol:       proto,
			SourceID:       uint32(p.SourceID),
			ExportInterval: p.Interval,
		}
	}
}

// ExportTelemetry exports current sessions to the configured IPFIX collector.
func (e *Engine) ExportTelemetry() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.IPFIX == nil {
		return
	}
	sessions, err := e.DP.Sessions(e.activeConfigLocked())
	if err != nil {
		e.Logger.Printf("ipfix session query failed: %v", err)
		return
	}
	if err := e.IPFIX.Export(sessions, e.now()); err != nil {
		e.Logger.Printf("ipfix export failed: %v", err)
	}
}

func (e *Engine) load() error {
	data, err := os.ReadFile(e.StatePath)
	if err == nil {
		var st persistentState
		if err := json.Unmarshal(data, &st); err != nil {
			return fmt.Errorf("parse %s: %w", e.StatePath, err)
		}
		st.Committed.EnsureDefaults()
		st.Committed.Normalize()
		st.Candidate.EnsureDefaults()
		st.Candidate.Normalize()
		if st.Pending != nil {
			st.Pending.Previous.EnsureDefaults()
			st.Pending.Previous.Normalize()
			st.Pending.Applied.EnsureDefaults()
			st.Pending.Applied.Normalize()
		}
		e.Committed = st.Committed
		e.Candidate = st.Candidate
		e.Pending = st.Pending
		e.Revisions = st.Revisions
		e.AuditLog = st.AuditLog
		e.auditSeq = st.AuditSeq
		if st.ThreatFeeds != nil {
			e.ThreatFeeds = st.ThreatFeeds
		}
		if st.DHCP != nil {
			e.dhcpRestore = st.DHCP
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}
	cfgData, err := os.ReadFile(e.ConfigPath)
	if err == nil {
		cfg, err := config.Parse(cfgData)
		if err != nil {
			return fmt.Errorf("parse %s: %w", e.ConfigPath, err)
		}
		e.Committed = cfg
		e.Candidate = cfg.Clone()
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (e *Engine) persistLocked() error {
	return e.persistFilesLocked(true)
}

func (e *Engine) persistFilesLocked(writeConfig bool) error {
	feedCopy := make(map[string]*ThreatFeedState, len(e.ThreatFeeds))
	for k, v := range e.ThreatFeeds {
		if v == nil {
			continue
		}
		cp := *v
		cp.Entries = append([]string(nil), v.Entries...)
		feedCopy[k] = &cp
	}
	var dhcpSnap *dhcp.Snapshot
	if e.DHCPRuntime != nil {
		snap := e.DHCPRuntime.Snapshot()
		if len(snap.ServerLeases) > 0 || len(snap.PDPrefixes) > 0 {
			dhcpSnap = &snap
		}
	}
	candidate := e.Candidate
	if e.sharedCandidate != nil {
		candidate = *e.sharedCandidate
	}
	st := persistentState{Committed: e.Committed, Candidate: candidate, Pending: e.Pending, Revisions: e.Revisions, AuditLog: e.AuditLog, AuditSeq: e.auditSeq, ThreatFeeds: feedCopy, DHCP: dhcpSnap}
	if err := os.MkdirAll(filepath.Dir(e.StatePath), 0750); err != nil {
		return err
	}
	// State includes up to 100 complete revisions. Avoid a second pass
	// indenting the entire history on each commit. The operator-facing
	// configuration below keeps its existing formatting.
	tmp := e.StatePath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	err = json.NewEncoder(f).Encode(st)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err := os.Rename(tmp, e.StatePath); err != nil {
		return err
	}
	if !writeConfig {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(e.ConfigPath), 0750); err != nil {
		return err
	}
	cfgData, err := e.Committed.Marshal()
	if err != nil {
		return err
	}
	return atomicWrite(e.ConfigPath, cfgData, 0600)
}

// atomicWrite replaces path with data. The mode is set explicitly because a
// leftover temporary file keeps the mode it was created with.
func atomicWrite(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	err = f.Chmod(mode)
	if err == nil {
		_, err = f.Write(data)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// restrictSecretFiles removes group and other access from the configuration
// and state files, which hold credentials, left by releases that wrote the
// configuration world-readable.
func (e *Engine) restrictSecretFiles() {
	for _, path := range []string{e.ConfigPath, e.StatePath} {
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 == 0 {
			continue
		}
		if err := os.Chmod(path, 0600); err != nil {
			e.Logger.Printf("warning: restricting %s: %v", path, err)
			continue
		}
		e.Logger.Printf("restricted %s to mode 0600 (was %04o)", path, info.Mode().Perm())
	}
}

func (e *Engine) clearFailClosedLocked() {
	if err := e.DP.ClearFailClosed(); err != nil {
		e.Logger.Printf("warning: clearing fail-closed rule: %v", err)
	} else {
		e.FailClosed = false
	}
}

func (e *Engine) activeConfigLocked() config.Config {
	if e.scope != nil {
		return e.scope.active
	}
	if e.Pending != nil {
		return e.Pending.Applied
	}
	return e.Committed
}

// compareCandidateLocked is show | compare: the candidate against the
// configuration in operation. While a confirmed commit is pending that is
// the applied configuration, so the output holds the later edits only.
func (e *Engine) compareCandidateLocked() string {
	if p := e.privateNow; p != nil {
		return e.comparePrivateLocked(p)
	}
	diff := config.Diff(e.activeConfigLocked(), e.Candidate)
	if diff == "" {
		return "No changes."
	}
	if e.Pending != nil {
		diff = strings.Replace(diff, "--- committed\n", "--- running, confirmation pending\n", 1)
	}
	return diff
}

// candidateChangedLocked reports whether the candidate holds changes that no
// commit has put into operation.
func (e *Engine) candidateChangedLocked() bool {
	if p := e.privateNow; p != nil {
		return config.Diff(p.Base, e.Candidate) != ""
	}
	return config.Diff(e.activeConfigLocked(), e.Candidate) != ""
}

// applyWithRestore applies next. On failure it restores previous; if restore
// fails too it installs the fail-closed forwarding rule and logs a critical
// error.
func (e *Engine) applyWithRestore(next, previous config.Config) error {
	if err := e.DP.Apply(next, previous); err != nil {
		e.Logger.Printf("apply failed: %v; restoring previous configuration", err)
		if rerr := e.DP.Apply(previous, previous); rerr != nil {
			e.installFailClosedLocked(rerr.Error())
			return fmt.Errorf("apply failed: %v; restore failed: %v", err, rerr)
		}
		e.Logger.Printf("previous configuration restored after apply failure")
		return fmt.Errorf("apply failed: %v (previous configuration restored)", err)
	}
	e.LastError = ""
	e.clearFailClosedLocked()
	return nil
}

func (e *Engine) installFailClosedLocked(reason string) {
	e.Logger.Printf("CRITICAL: stopping forwarding: %s", reason)
	e.LastError = "forwarding stopped: " + reason
	if err := e.DP.InstallFailClosed(); err != nil {
		e.Logger.Printf("CRITICAL: install fail-closed rule failed: %v", err)
	} else {
		e.FailClosed = true
	}
}

func (e *Engine) confirmMinute() time.Duration {
	if e.confirmUnit > 0 {
		return e.confirmUnit
	}
	return time.Minute
}

func (e *Engine) schedulePendingLocked() {
	if e.Pending == nil {
		return
	}
	deadline := e.Pending.Deadline
	if e.timer != nil && e.timerDeadline.Equal(deadline) {
		return
	}
	if e.timer != nil {
		e.timer.Stop()
	}
	e.timerDeadline = deadline
	delay := time.Until(deadline)
	if delay < 0 {
		delay = 0
	}
	e.timer = time.AfterFunc(delay, func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.Pending == nil || !e.Pending.Deadline.Equal(deadline) {
			return
		}
		if e.candidateChangedLocked() {
			e.Logger.Printf("confirmed commit deadline reached; discarding the uncommitted changes of the candidate")
		}
		e.Logger.Printf("confirmed commit deadline reached; rolling back to committed configuration")
		if err := e.rollbackActiveLocked(); err != nil {
			e.Logger.Printf("CRITICAL: automatic rollback failed: %v", err)
		}
	})
}

func (e *Engine) rollbackActiveLocked() error {
	if e.Pending == nil {
		return nil
	}
	target := e.Pending.Previous
	e.resolveConfigDNS(&target, e.Pending.Applied.DNSResolved)
	previous := e.Pending.Applied
	if err := e.DP.Apply(target, previous); err != nil {
		e.installFailClosedLocked("rollback apply failed: " + err.Error())
		e.Pending = nil
		if e.timer != nil {
			e.timer.Stop()
			e.timer = nil
		}
		e.Candidate = e.Committed.Clone()
		_ = e.persistLocked()
		return err
	}
	e.Pending = nil
	if e.timer != nil {
		e.timer.Stop()
		e.timer = nil
	}
	e.Candidate = e.Committed.Clone()
	e.lastDynamicSig = dynamicSignature(e.activeConfigLocked(), e.now())
	e.configureTelemetryLocked()
	e.clearFailClosedLocked()
	e.syncRuntimeLocked()
	_ = e.persistLocked()
	return nil
}

// PollEvents drains session start/close events from the data plane and logs them.
func (e *Engine) PollEvents() {
	e.mu.Lock()
	defer e.mu.Unlock()
	events, err := e.DP.DrainEvents()
	if err != nil {
		return
	}
	for _, ev := range events {
		ep := func(ip, port string) string {
			if port == "" {
				return ip
			}
			return ip + ":" + port
		}
		// Only a session under a policy that matches on dynamic-application
		// carries one, and its lines end with it.
		application := ""
		if ev.Application != "" {
			application = " application=" + ev.Application
		}
		if ev.Kind == "START" {
			e.Logger.Printf("session start rule=%s proto=%s source=%s destination=%s translated-source=%s translated-destination=%s%s",
				ev.Rule, ev.Protocol, ep(ev.Src, ev.SrcPort), ep(ev.Dst, ev.DstPort),
				ep(ev.TransSrc, ev.TransSrcPort), ep(ev.TransDst, ev.TransDstPort), application)
		} else {
			e.Logger.Printf("session close rule=%s proto=%s source=%s destination=%s reason=%s%s",
				ev.Rule, ev.Protocol, ep(ev.Src, ev.SrcPort), ep(ev.Dst, ev.DstPort), ev.Reason, application)
		}
		if p, ok := e.activeConfigLocked().FindPolicy(ev.Rule); ok {
			if ev.Kind == "START" && p.LogSessionInit {
				e.Logger.Printf("session-init rule=%s proto=%s source=%s destination=%s%s",
					ev.Rule, ev.Protocol, ep(ev.Src, ev.SrcPort), ep(ev.Dst, ev.DstPort), application)
			}
			if ev.Kind != "START" && p.LogSessionClose {
				e.Logger.Printf("session-close rule=%s proto=%s source=%s destination=%s reason=%s%s",
					ev.Rule, ev.Protocol, ep(ev.Src, ev.SrcPort), ep(ev.Dst, ev.DstPort), ev.Reason, application)
			}
		}
		if e.Syslog != nil {
			msg := fmt.Sprintf("session event=%s rule=%s proto=%s source=%s destination=%s translated-source=%s translated-destination=%s reason=%s%s",
				ev.Kind, ev.Rule, ev.Protocol, ep(ev.Src, ev.SrcPort), ep(ev.Dst, ev.DstPort),
				ep(ev.TransSrc, ev.TransSrcPort), ep(ev.TransDst, ev.TransDstPort), ev.Reason, application)
			ts := e.now()
			if ev.Timestamp > 0 {
				ts = time.Unix(ev.Timestamp, 0)
			}
			if err := e.Syslog.Send(msg, ts); err != nil {
				e.Logger.Printf("syslog send failed: %v", err)
			}
		}
		if e.flowTrace != nil {
			e.recordFlowTraceLocked(fmt.Sprintf("%s proto=%s source=%s:%s destination=%s:%s rule=%s reason=%s%s",
				ev.Kind, ev.Protocol, ev.Src, ev.SrcPort, ev.Dst, ev.DstPort, ev.Rule, ev.Reason, application))
		}
		e.RecentEvents = append(e.RecentEvents, ev)
	}
	if len(e.RecentEvents) > 200 {
		e.RecentEvents = e.RecentEvents[len(e.RecentEvents)-200:]
	}
}

const backupFormat = "arca-firewall-backup"
const backupVersion = 1

type backupBundle struct {
	Format         string        `json:"format"`
	Version        int           `json:"version"`
	ProductVersion string        `json:"product_version,omitempty"`
	CreatedAt      string        `json:"created_at"`
	Checksum       string        `json:"checksum"`
	Config         config.Config `json:"config"`
}

func (e *Engine) backupLocked() (string, error) {
	cfg := e.Committed.Clone()
	data, err := cfg.Marshal()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	bundle := backupBundle{
		Format:         backupFormat,
		Version:        backupVersion,
		ProductVersion: e.Version,
		CreatedAt:      time.Now().UTC().Format(time.RFC3339),
		Checksum:       fmt.Sprintf("%x", sum),
		Config:         cfg,
	}
	out, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return "", err
	}
	return string(out) + "\n", nil
}

// SetLease sets the data plane HA lease.
func (e *Engine) SetLease(seconds int) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.DP.SetLease(seconds)
}

// ExportSessions returns the active session snapshot for HA synchronization.
func (e *Engine) ExportSessions() (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.DP.ExportSessions()
}

// ImportSessions replaces local sessions with a synchronized snapshot.
func (e *Engine) ImportSessions(text string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.DP.ImportSessions(text)
}

// SyncSessions applies an incremental session synchronization delta.
func (e *Engine) SyncSessions(text string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.DP.SyncSessions(text)
}

// GetDatastore returns a copy of the named configuration datastore
// ("running" or "candidate").
func (e *Engine) GetDatastore(name string) (config.Config, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	switch name {
	case "running":
		return e.Committed.Clone(), nil
	case "candidate":
		return e.Candidate.Clone(), nil
	default:
		return config.Config{}, fmt.Errorf("unknown datastore %q", name)
	}
}

// AcquireLock takes the shared configuration lock for owner.
func (e *Engine) AcquireLock(owner string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if owner == "" {
		return fmt.Errorf("lock owner is required")
	}
	if e.lockOwner != "" && e.lockOwner != owner {
		return fmt.Errorf("configuration is locked by %s", e.lockOwner)
	}
	if e.lockOwner == "" {
		e.lockOwner = owner
		e.lockSince = time.Now()
	}
	return nil
}

// ReleaseLock releases the shared configuration lock held by owner.
func (e *Engine) ReleaseLock(owner string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lockOwner == "" {
		return fmt.Errorf("configuration is not locked")
	}
	if e.lockOwner != owner {
		return fmt.Errorf("configuration is locked by %s", e.lockOwner)
	}
	e.lockOwner = ""
	e.lockSince = time.Time{}
	if e.exclusiveOwner == owner {
		e.exclusiveOwner = ""
	}
	return nil
}

// LockHolder returns the current configuration lock owner (empty if unlocked).
func (e *Engine) LockHolder() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lockOwner
}

func (e *Engine) acquireLockLocked(owner string) error {
	if owner == "" {
		return fmt.Errorf("lock owner is required")
	}
	if e.lockOwner != "" && e.lockOwner != owner {
		return fmt.Errorf("configuration is locked by %s", e.lockOwner)
	}
	if e.lockOwner == "" {
		e.lockOwner = owner
		e.lockSince = time.Now()
	}
	return nil
}

func (e *Engine) checkLockLocked(owner string) error {
	if e.privateNow != nil {
		// The lock guards the shared candidate and the commit. A private
		// candidate is edited without it.
		return nil
	}
	if e.lockOwner != "" && e.lockOwner != owner {
		return fmt.Errorf("configuration is locked by %s", e.lockOwner)
	}
	return nil
}

// AllowedManagementSources returns configured management source restrictions.
func (e *Engine) AllowedManagementSources() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	cfg := e.activeConfigLocked()
	if cfg.Management == nil {
		return nil
	}
	return append([]string(nil), cfg.Management.AllowedSources...)
}

// SetCandidate replaces the candidate configuration after validation.
func (e *Engine) SetCandidate(owner string, cfg config.Config) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.checkLockLocked(owner); err != nil {
		return err
	}
	return e.setCandidateLocked(cfg)
}

// EditCandidateAs keeps NETCONF read-modify-write under one lock. A concurrent
// edit must not disappear between reading the base and storing the merged tree.
func (e *Engine) EditCandidateAs(owner, author string, edit func(config.Config) (config.Config, error)) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.authorizeLocked(author, "set"); err != nil {
		return err
	}
	if err := e.checkLockLocked(owner); err != nil {
		return err
	}
	cfg, err := edit(e.Candidate.Clone())
	if err != nil {
		return err
	}
	return e.setCandidateLocked(cfg)
}

func (e *Engine) setCandidateLocked(cfg config.Config) error {
	cfg.EnsureDefaults()
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return err
	}
	e.Candidate = cfg.Clone()
	return nil
}

// ValidateCandidate validates the candidate configuration without applying it.
func (e *Engine) ValidateCandidate() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.validateCommitLocked(e.Candidate)
}

func (e *Engine) validateCommitLocked(cfg config.Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := cfg.ValidateCommit(); err != nil {
		return err
	}
	var missing []string
	for _, row := range e.capabilitiesLocked(cfg, false) {
		if row.Required && !row.Available {
			missing = append(missing, row.Setting+": "+row.Reason)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing dependencies: %s", strings.Join(missing, "; "))
	}
	return e.validatePKILocked(cfg)
}

// Commit applies and commits the candidate configuration.
func (e *Engine) Commit(owner string) error {
	return e.CommitAs(owner, owner)
}

// CommitAs applies and commits the candidate configuration recording author.
func (e *Engine) CommitAs(owner, author string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.checkLockLocked(owner); err != nil {
		return err
	}
	if err := e.authorizeLocked(author, "commit"); err != nil {
		return err
	}
	_, err := e.commitLocked([]string{"commit"}, author)
	if err != nil {
		e.appendAuditLocked(author, "commit", "error", err.Error())
	} else {
		e.appendAuditLocked(author, "commit", "ok", "commit")
	}
	return err
}

// CommitConfirmed applies the candidate configuration with a rollback deadline.
func (e *Engine) CommitConfirmed(owner string, minutes int) error {
	return e.CommitConfirmedAs(owner, owner, minutes)
}

// CommitConfirmedAs applies the candidate with a rollback deadline recording author.
func (e *Engine) CommitConfirmedAs(owner, author string, minutes int) error {
	if minutes <= 0 || minutes > 1440 {
		return fmt.Errorf("confirm-timeout must be 1..1440 minutes")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.checkLockLocked(owner); err != nil {
		return err
	}
	if err := e.authorizeLocked(author, "commit"); err != nil {
		return err
	}
	_, err := e.commitLocked([]string{"commit", "confirmed", strconv.Itoa(minutes)}, author)
	if err != nil {
		e.appendAuditLocked(author, "commit", "error", err.Error())
	} else {
		e.appendAuditLocked(author, "commit", "ok", "commit confirmed")
	}
	return err
}

// DiscardCandidate resets the candidate configuration to the running config.
func (e *Engine) DiscardCandidate(owner string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.checkLockLocked(owner); err != nil {
		return err
	}
	e.Candidate = e.activeConfigLocked().Clone()
	return nil
}

// CancelCommit cancels a pending confirmed commit by rolling back.
func (e *Engine) CancelCommit(owner string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.checkLockLocked(owner); err != nil {
		return err
	}
	if e.Pending == nil {
		return fmt.Errorf("no pending confirmed commit")
	}
	return e.rollbackActiveLocked()
}

// SuricataSettings returns the active Suricata integration settings.
func (e *Engine) SuricataSettings() config.SuricataConfig {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.activeConfigLocked().Suricata
}

const suricataAlertLimit = 200

// HandleSuricataAlert records a Suricata alert and applies IDS source blocks or
// inline IPS flow blocks according to the configured mode.
func (e *Engine) HandleSuricataAlert(alert suricata.Alert) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	cfg := e.activeConfigLocked()
	if !cfg.Suricata.Enabled {
		return nil
	}
	if len(e.SuricataAlerts) >= suricataAlertLimit {
		copy(e.SuricataAlerts, e.SuricataAlerts[1:])
		e.SuricataAlerts = e.SuricataAlerts[:suricataAlertLimit-1]
	}
	e.SuricataAlerts = append(e.SuricataAlerts, alert)
	key := alert.Signature + "\x00" + alert.Category + "\x00" + strconv.Itoa(alert.Severity)
	if e.SuricataAlertCounts == nil {
		e.SuricataAlertCounts = map[string]uint64{}
	}
	e.SuricataAlertCounts[key]++
	e.Logger.Printf("suricata alert signature=%q sid=%d severity=%d category=%q src=%s dst=%s action=%s",
		alert.Signature, alert.SignatureID, alert.Severity, alert.Category, alert.SrcIP, alert.DstIP, alert.Action)
	now := e.now()
	expiry := now.Add(time.Duration(cfg.Suricata.BlockTimeout) * time.Second)
	flowChanged := false
	sourceChanged := false
	if cfg.Suricata.Mode == config.SuricataModeIPS {
		if block, ok := flowBlockFromAlert(alert); ok {
			if e.SuricataFlowBlocks == nil {
				e.SuricataFlowBlocks = map[string]SuricataFlowBlock{}
			}
			fk := flowBlockKey(block)
			if _, exists := e.SuricataFlowBlocks[fk]; !exists {
				e.SuricataFlowBlocksTotal++
				e.Logger.Printf("suricata ips block flow %s %s:%d -> %s:%d for %ds",
					block.Proto, block.Src, block.SrcPort, block.Dst, block.DstPort, cfg.Suricata.BlockTimeout)
			}
			e.SuricataFlowBlocks[fk] = SuricataFlowBlock{Block: block, Until: expiry}
			flowChanged = true
		}
	}
	if cfg.Suricata.BlockAlerts && net.ParseIP(alert.SrcIP) != nil {
		if e.SuricataBlocked == nil {
			e.SuricataBlocked = map[string]time.Time{}
		}
		if _, exists := e.SuricataBlocked[alert.SrcIP]; !exists {
			e.SuricataBlocksTotal++
			e.Logger.Printf("suricata block source %s for %ds", alert.SrcIP, cfg.Suricata.BlockTimeout)
		}
		e.SuricataBlocked[alert.SrcIP] = expiry
		sourceChanged = true
	}
	var syncErr error
	if sourceChanged {
		if err := e.syncBlockedSourcesLocked(); err != nil {
			e.Logger.Printf("suricata sync blocklist: %v", err)
			syncErr = err
		}
	}
	if flowChanged {
		if err := e.syncFlowBlocksLocked(); err != nil {
			e.Logger.Printf("suricata sync flow blocks: %v", err)
			syncErr = errors.Join(syncErr, err)
		}
	}
	if syncErr != nil {
		return syncErr
	}
	if flowChanged || sourceChanged {
		ts, err := time.Parse(time.RFC3339Nano, alert.Timestamp)
		if err != nil {
			// Suricata EVE uses numeric offsets without the RFC 3339 colon.
			ts, err = time.Parse("2006-01-02T15:04:05.999999999-0700", alert.Timestamp)
		}
		if err == nil {
			latency := e.now().Sub(ts)
			if latency < 0 {
				latency = 0
			}
			ms := float64(latency) / float64(time.Millisecond)
			e.SuricataBlockLatencyLastMs = ms
			if ms > e.SuricataBlockLatencyMaxMs {
				e.SuricataBlockLatencyMaxMs = ms
			}
			e.SuricataBlockLatencyCount++
			e.SuricataBlockLatencySumMs += ms
		}
	}
	return nil
}

// ExpireSuricataBlocks removes expired automatic source and flow blocks.
func (e *Engine) ExpireSuricataBlocks() {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	sourceChanged := false
	for ip, until := range e.SuricataBlocked {
		if !now.Before(until) {
			delete(e.SuricataBlocked, ip)
			sourceChanged = true
			e.Logger.Printf("suricata unblock source %s (timeout)", ip)
		}
	}
	flowChanged := false
	for k, fb := range e.SuricataFlowBlocks {
		if !now.Before(fb.Until) {
			delete(e.SuricataFlowBlocks, k)
			flowChanged = true
			e.Logger.Printf("suricata ips unblock flow %s %s:%d -> %s:%d (timeout)",
				fb.Block.Proto, fb.Block.Src, fb.Block.SrcPort, fb.Block.Dst, fb.Block.DstPort)
		}
	}
	// Rebuild from current state after expiry; never replay stale additions.
	if sourceChanged || e.sourceSyncPending {
		if err := e.syncBlockedSourcesLocked(); err != nil {
			e.Logger.Printf("suricata sync blocklist: %v", err)
		}
	}
	if flowChanged || e.flowSyncPending {
		if err := e.syncFlowBlocksLocked(); err != nil {
			e.Logger.Printf("suricata sync flow blocks: %v", err)
		}
	}
}

// ConfigForSync returns the committed configuration for HA synchronization.// ConfigForSync returns the committed configuration for HA synchronization.
func (e *Engine) ConfigForSync() config.Config {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.Committed.Clone()
}

// SyncConfig applies a configuration received from the active HA peer.
func (e *Engine) SyncConfig(cfg config.Config) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	cfg.EnsureDefaults()
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return err
	}
	curData, err := e.Committed.Marshal()
	if err != nil {
		return err
	}
	newData, err := cfg.Marshal()
	if err != nil {
		return err
	}
	if string(curData) == string(newData) {
		return nil
	}
	previousActive := e.activeConfigLocked()
	if err := e.applyWithRestore(cfg, previousActive); err != nil {
		return err
	}
	e.Committed = cfg.Clone()
	e.externalIdentities = map[string]externalIdentity{}
	e.Candidate = cfg.Clone()
	if e.timer != nil {
		e.timer.Stop()
		e.timer = nil
	}
	e.Pending = nil
	e.syncRuntimeLocked()
	if err := e.persistLocked(); err != nil {
		return err
	}
	e.Logger.Printf("configuration synchronized from HA peer")
	return nil
}

// Backup returns the committed configuration as a portable JSON backup bundle.
func (e *Engine) Backup() (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.backupLocked()
}

// Restore validates and atomically applies a configuration backup bundle.
func (e *Engine) Restore(content string) (string, error) {
	return e.RestoreFor("", content)
}

// RestoreFor is Restore with a configuration lock owner.
func (e *Engine) RestoreFor(owner, content string) (string, error) {
	return e.RestoreForAuthor(owner, owner, content)
}

// RestoreForAuthor is Restore with lock owner and author for RBAC/audit/history.
func (e *Engine) RestoreForAuthor(owner, author, content string) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.checkLockLocked(owner); err != nil {
		return "", err
	}
	if err := e.authorizeLocked(author, "restore"); err != nil {
		e.appendAuditLocked(author, "restore", "error", err.Error())
		return "", err
	}
	if err := e.checkPendingDirectLocked(); err != nil {
		return "", err
	}
	var bundle backupBundle
	if err := json.Unmarshal([]byte(content), &bundle); err != nil {
		return "", fmt.Errorf("parse backup: %w", err)
	}
	if bundle.Format != backupFormat {
		return "", fmt.Errorf("unsupported backup format %q", bundle.Format)
	}
	if bundle.Version != backupVersion {
		return "", fmt.Errorf("unsupported backup version %d", bundle.Version)
	}
	cfg := bundle.Config
	cfg.EnsureDefaults()
	cfg.Normalize()
	data, err := cfg.Marshal()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	checksumOK := fmt.Sprintf("%x", sum) == bundle.Checksum
	if !checksumOK {
		// Backups from v0.1-v0.8 predate the suricata section (and v0.1-v0.5
		// predate schema_version); verify against the legacy layouts.
		for _, schema := range []int{1, 0} {
			legacyData, lerr := cfg.MarshalLegacy(schema)
			if lerr != nil {
				continue
			}
			legacySum := sha256.Sum256(legacyData)
			if fmt.Sprintf("%x", legacySum) == bundle.Checksum {
				checksumOK = true
				break
			}
		}
	}
	if !checksumOK {
		return "", fmt.Errorf("backup checksum mismatch")
	}
	if err := e.validateCommitLocked(cfg); err != nil {
		return "", fmt.Errorf("backup configuration invalid: %w", err)
	}
	previousActive := e.activeConfigLocked()
	e.resolveConfigDNS(&cfg, previousActive.DNSResolved)
	if err := e.applyWithRestore(cfg, previousActive); err != nil {
		return "", err
	}
	e.Committed = cfg.Clone()
	e.externalIdentities = map[string]externalIdentity{}
	e.Candidate = cfg.Clone()
	if e.timer != nil {
		e.timer.Stop()
		e.timer = nil
	}
	e.Pending = nil
	e.configureTelemetryLocked()
	e.syncRuntimeLocked()
	e.appendRevisionLocked(author, "restore backup")
	if err := e.persistLocked(); err != nil {
		return "", fmt.Errorf("persist state: %w", err)
	}
	e.appendAuditLocked(author, "restore", "ok", "configuration restored from backup")
	e.Logger.Printf("configuration restored from backup")
	return "restore complete", nil
}

// Metrics renders Prometheus text metrics for the active configuration.
func (e *Engine) Metrics() (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	cfg := e.activeConfigLocked()
	counters, err := e.DP.Counters()
	if err != nil {
		return "", err
	}
	stats, _ := e.DP.ConntrackStats()
	version := e.Version
	if version == "" {
		version = "dev"
	}
	esc := func(v string) string {
		v = strings.ReplaceAll(v, "\\", "\\\\")
		v = strings.ReplaceAll(v, "\"", "\\\"")
		v = strings.ReplaceAll(v, "\n", "\\n")
		return v
	}
	var b strings.Builder
	b.WriteString("# HELP arca_firewall_build_info Build information.\n")
	b.WriteString("# TYPE arca_firewall_build_info gauge\n")
	fmt.Fprintf(&b, "arca_firewall_build_info{version=\"%s\"} 1\n", esc(version))
	b.WriteString("# HELP arca_firewall_policy_hits_total Per-policy matched packet count.\n")
	b.WriteString("# TYPE arca_firewall_policy_hits_total counter\n")
	var permitTotal, denyTotal uint64
	for _, p := range cfg.Policies {
		if p.Inactive {
			continue
		}
		prefix := dataplane.RuleCommentPrefix
		if p.Action == "deny" {
			prefix = dataplane.DenyCommentPrefix
		}
		hits := counters[prefix+p.CommentKey()]
		if p.Action == "permit" {
			permitTotal += hits
		} else {
			denyTotal += hits
		}
		fmt.Fprintf(&b, "arca_firewall_policy_hits_total{rule=\"%s\",from_zone=\"%s\",to_zone=\"%s\",action=\"%s\"} %d\n",
			esc(p.Key()), esc(p.FromZone), esc(p.ToZone), esc(p.Action), hits)
	}
	b.WriteString("# HELP arca_firewall_policy_decisions_total Total permit/deny rule matches.\n")
	b.WriteString("# TYPE arca_firewall_policy_decisions_total counter\n")
	fmt.Fprintf(&b, "arca_firewall_policy_decisions_total{action=\"permit\"} %d\n", permitTotal)
	fmt.Fprintf(&b, "arca_firewall_policy_decisions_total{action=\"deny\"} %d\n", denyTotal)
	b.WriteString("# TYPE arca_firewall_default_drops_total counter\n")
	fmt.Fprintf(&b, "arca_firewall_default_drops_total %d\n", counters[dataplane.DefaultDropComment])
	zoneMetricReasons := []string{"session-limit-drops", "rate-drops", "packet-drops", "spoof-drops", "screen-drops"}
	zoneMetricNames := map[string]string{
		"session-limit-drops": "session_limit",
		"rate-drops":          "rate_limit",
		"packet-drops":        "packet_rate",
		"spoof-drops":         "spoof",
		"screen-drops":        "screen",
	}
	for _, reason := range zoneMetricReasons {
		for _, zone := range sortedZoneCounterZones(counters, reason) {
			fmt.Fprintf(&b, "arca_firewall_zone_drops_total{zone=\"%s\",reason=\"%s\"} %d\n",
				esc(zone), zoneMetricNames[reason], counters[dataplane.ZoneCounterKey(zone, reason)])
		}
	}
	b.WriteString("# TYPE arca_firewall_management_default_drops_total counter\n")
	fmt.Fprintf(&b, "arca_firewall_management_default_drops_total %d\n", counters[dataplane.InputDropComment])
	b.WriteString("# TYPE arca_firewall_session_limit_drops_total counter\n")
	fmt.Fprintf(&b, "arca_firewall_session_limit_drops_total %d\n", stats.TableFullDrops())
	b.WriteString("# TYPE arca_firewall_nat_translation_failures_total counter\n")
	fmt.Fprintf(&b, "arca_firewall_nat_translation_failures_total %d\n", stats.TranslationFailures())
	b.WriteString("# TYPE arca_firewall_sessions_active gauge\n")
	fmt.Fprintf(&b, "arca_firewall_sessions_active %d\n", stats.Count)
	b.WriteString("# TYPE arca_firewall_sessions_limit gauge\n")
	fmt.Fprintf(&b, "arca_firewall_sessions_limit %d\n", stats.Max)
	b.WriteString(logicalSystemMetrics(cfg, counters))
	if ds, ok := e.DP.(interface {
		DatapathStats() (dataplane.DatapathStats, error)
	}); ok {
		if st, err := ds.DatapathStats(); err == nil {
			b.WriteString("# TYPE arca_firewall_vpp_workers gauge\n")
			fmt.Fprintf(&b, "arca_firewall_vpp_workers %d\n", st.Workers)
			b.WriteString("# TYPE arca_firewall_vpp_session_shards gauge\n")
			fmt.Fprintf(&b, "arca_firewall_vpp_session_shards %d\n", st.Shards)
			b.WriteString("# TYPE arca_firewall_vpp_packets_total counter\n")
			fmt.Fprintf(&b, "arca_firewall_vpp_packets_total %d\n", st.Packets)
			b.WriteString("# TYPE arca_firewall_vpp_lock_acquisitions_total counter\n")
			fmt.Fprintf(&b, "arca_firewall_vpp_lock_acquisitions_total %d\n", st.LockAcquisitions)
			b.WriteString("# TYPE arca_firewall_vpp_lock_waits_total counter\n")
			fmt.Fprintf(&b, "arca_firewall_vpp_lock_waits_total %d\n", st.LockWaits)
			b.WriteString("# TYPE arca_firewall_vpp_lock_wait_seconds_total counter\n")
			fmt.Fprintf(&b, "arca_firewall_vpp_lock_wait_seconds_total %.6f\n", float64(st.LockWaitMicros)/1e6)
			b.WriteString("# TYPE arca_firewall_vpp_inline_checks_total counter\n")
			fmt.Fprintf(&b, "arca_firewall_vpp_inline_checks_total %d\n", st.InlineChecks)
			b.WriteString("# TYPE arca_firewall_vpp_inline_allows_total counter\n")
			fmt.Fprintf(&b, "arca_firewall_vpp_inline_allows_total %d\n", st.InlineAllows)
			b.WriteString("# TYPE arca_firewall_vpp_inline_drops_total counter\n")
			fmt.Fprintf(&b, "arca_firewall_vpp_inline_drops_total %d\n", st.InlineDrops)
			b.WriteString("# TYPE arca_firewall_vpp_inline_queue_drops_total counter\n")
			fmt.Fprintf(&b, "arca_firewall_vpp_inline_queue_drops_total %d\n", st.InlineQueueDrops)
			if len(st.WorkerPackets) > 0 {
				b.WriteString("# TYPE arca_firewall_vpp_worker_packets_total counter\n")
				workers := make([]int, 0, len(st.WorkerPackets))
				for w := range st.WorkerPackets {
					workers = append(workers, w)
				}
				sort.Ints(workers)
				for _, w := range workers {
					fmt.Fprintf(&b, "arca_firewall_vpp_worker_packets_total{worker=\"%d\"} %d\n", w, st.WorkerPackets[w])
				}
			}
		}
	}
	b.WriteString("# TYPE arca_firewall_ipsec_profiles gauge\n")
	fmt.Fprintf(&b, "arca_firewall_ipsec_profiles %d\n", len(cfg.EffectiveIPsecProfiles()))
	wireguardIfaces := cfg.ActiveWireGuardInterfaces()
	wireguardPeers := 0
	for _, wg := range wireguardIfaces {
		wireguardPeers += len(wg.ActivePeers())
	}
	b.WriteString("# TYPE arca_firewall_wireguard_interfaces gauge\n")
	fmt.Fprintf(&b, "arca_firewall_wireguard_interfaces %d\n", len(wireguardIfaces))
	b.WriteString("# TYPE arca_firewall_wireguard_peers gauge\n")
	fmt.Fprintf(&b, "arca_firewall_wireguard_peers %d\n", wireguardPeers)
	b.WriteString("# TYPE arca_firewall_ike_remote_access_clients gauge\n")
	activeRA := 0
	for _, ra := range cfg.IKERemoteAccesses {
		if ra != nil && !ra.Revoked && !ra.Disabled {
			activeRA++
		}
	}
	fmt.Fprintf(&b, "arca_firewall_ike_remote_access_clients %d\n", activeRA)
	b.WriteString("# TYPE arca_firewall_nat64_enabled gauge\n")
	nat64Enabled := 0
	if cfg.NAT64 != nil {
		nat64Enabled = 1
	}
	fmt.Fprintf(&b, "arca_firewall_nat64_enabled %d\n", nat64Enabled)
	b.WriteString("# TYPE arca_firewall_nptv6_bindings gauge\n")
	fmt.Fprintf(&b, "arca_firewall_nptv6_bindings %d\n", len(cfg.NPTv6Bindings))
	b.WriteString("# TYPE arca_firewall_cgnat_rules gauge\n")
	fmt.Fprintf(&b, "arca_firewall_cgnat_rules %d\n", len(cfg.CGNATRules))
	b.WriteString("# TYPE arca_firewall_suricata_alerts_total counter\n")
	keys := make([]string, 0, len(e.SuricataAlertCounts))
	for k := range e.SuricataAlertCounts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts := strings.SplitN(k, "\x00", 3)
		if len(parts) != 3 {
			continue
		}
		fmt.Fprintf(&b, "arca_firewall_suricata_alerts_total{signature=\"%s\",category=\"%s\",severity=\"%s\"} %d\n",
			esc(parts[0]), esc(parts[1]), esc(parts[2]), e.SuricataAlertCounts[k])
	}
	b.WriteString("# TYPE arca_firewall_suricata_blocked_sources gauge\n")
	fmt.Fprintf(&b, "arca_firewall_suricata_blocked_sources %d\n", len(e.SuricataBlocked))
	b.WriteString("# TYPE arca_firewall_suricata_blocks_total counter\n")
	fmt.Fprintf(&b, "arca_firewall_suricata_blocks_total %d\n", e.SuricataBlocksTotal)
	b.WriteString("# TYPE arca_firewall_suricata_blocked_flows gauge\n")
	fmt.Fprintf(&b, "arca_firewall_suricata_blocked_flows %d\n", len(e.SuricataFlowBlocks))
	b.WriteString("# TYPE arca_firewall_suricata_flow_blocks_total counter\n")
	fmt.Fprintf(&b, "arca_firewall_suricata_flow_blocks_total %d\n", e.SuricataFlowBlocksTotal)
	b.WriteString("# TYPE arca_firewall_suricata_inspection_healthy gauge\n")
	inspectHealthy := 0
	if e.SuricataInspectionOK {
		inspectHealthy = 1
	}
	fmt.Fprintf(&b, "arca_firewall_suricata_inspection_healthy %d\n", inspectHealthy)
	b.WriteString("# TYPE arca_firewall_suricata_inspection_failures_total counter\n")
	fmt.Fprintf(&b, "arca_firewall_suricata_inspection_failures_total %d\n", e.SuricataInspectionFailures)
	b.WriteString("# TYPE arca_firewall_suricata_mode gauge\n")
	for _, mode := range []string{config.SuricataModeIDS, config.SuricataModeIPS, config.SuricataModeInline} {
		v := 0
		if cfg.Suricata.Mode == mode {
			v = 1
		}
		fmt.Fprintf(&b, "arca_firewall_suricata_mode{mode=\"%s\"} %d\n", mode, v)
	}
	b.WriteString("# TYPE arca_firewall_suricata_verdict_requests_total counter\n")
	fmt.Fprintf(&b, "arca_firewall_suricata_verdict_requests_total %d\n", e.SuricataVerdictRequests)
	b.WriteString("# TYPE arca_firewall_suricata_verdict_allows_total counter\n")
	fmt.Fprintf(&b, "arca_firewall_suricata_verdict_allows_total %d\n", e.SuricataVerdictAllows)
	b.WriteString("# TYPE arca_firewall_suricata_verdict_drops_total counter\n")
	fmt.Fprintf(&b, "arca_firewall_suricata_verdict_drops_total %d\n", e.SuricataVerdictDrops)
	b.WriteString("# TYPE arca_firewall_suricata_verdict_failures_total counter\n")
	fmt.Fprintf(&b, "arca_firewall_suricata_verdict_failures_total %d\n", e.SuricataVerdictFailures)
	b.WriteString("# TYPE arca_firewall_suricata_verdict_timeouts_total counter\n")
	fmt.Fprintf(&b, "arca_firewall_suricata_verdict_timeouts_total %d\n", e.SuricataVerdictTimeouts)
	b.WriteString("# TYPE arca_firewall_suricata_verdict_latency_last_ms gauge\n")
	fmt.Fprintf(&b, "arca_firewall_suricata_verdict_latency_last_ms %.3f\n", e.SuricataVerdictLatencyLastMs)
	b.WriteString("# TYPE arca_firewall_suricata_verdict_latency_max_ms gauge\n")
	fmt.Fprintf(&b, "arca_firewall_suricata_verdict_latency_max_ms %.3f\n", e.SuricataVerdictLatencyMaxMs)
	b.WriteString("# TYPE arca_firewall_suricata_block_latency_last_ms gauge\n")
	fmt.Fprintf(&b, "arca_firewall_suricata_block_latency_last_ms %.3f\n", e.SuricataBlockLatencyLastMs)
	b.WriteString("# TYPE arca_firewall_suricata_block_latency_max_ms gauge\n")
	fmt.Fprintf(&b, "arca_firewall_suricata_block_latency_max_ms %.3f\n", e.SuricataBlockLatencyMaxMs)
	b.WriteString("# TYPE arca_firewall_suricata_block_latency_count_total counter\n")
	fmt.Fprintf(&b, "arca_firewall_suricata_block_latency_count_total %d\n", e.SuricataBlockLatencyCount)
	serverUp := 0
	if e.SuricataVerdictServer != nil {
		serverUp = 1
	}
	b.WriteString("# TYPE arca_firewall_suricata_verdict_server_up gauge\n")
	fmt.Fprintf(&b, "arca_firewall_suricata_verdict_server_up %d\n", serverUp)
	b.WriteString("# TYPE arca_firewall_threat_feed_entries gauge\n")
	feedNames := make([]string, 0, len(cfg.ThreatFeeds))
	for name := range cfg.ThreatFeeds {
		feedNames = append(feedNames, name)
	}
	sort.Strings(feedNames)
	for _, name := range feedNames {
		feed := cfg.ThreatFeeds[name]
		entries := 0
		if st := e.ThreatFeeds[name]; st != nil && st.URL == feed.URL {
			entries = len(st.Entries)
		}
		fmt.Fprintf(&b, "arca_firewall_threat_feed_entries{feed=\"%s\"} %d\n", esc(name), entries)
	}
	b.WriteString("# TYPE arca_firewall_threat_feed_updates_total counter\n")
	for _, name := range feedNames {
		var updates, failures uint64
		if st := e.ThreatFeeds[name]; st != nil {
			updates, failures = st.Updates, st.Failures
		}
		fmt.Fprintf(&b, "arca_firewall_threat_feed_updates_total{feed=\"%s\",result=\"success\"} %d\n", esc(name), updates)
		fmt.Fprintf(&b, "arca_firewall_threat_feed_updates_total{feed=\"%s\",result=\"error\"} %d\n", esc(name), failures)
	}
	b.WriteString("# TYPE arca_firewall_threat_feed_last_success_timestamp gauge\n")
	for _, name := range feedNames {
		var ts int64
		if st := e.ThreatFeeds[name]; st != nil && !st.UpdatedAt.IsZero() {
			ts = st.UpdatedAt.Unix()
		}
		fmt.Fprintf(&b, "arca_firewall_threat_feed_last_success_timestamp{feed=\"%s\"} %d\n", esc(name), ts)
	}
	if cfg.Routing != nil {
		routingHealthy := 0
		if cfg.Routing.FRR.Enabled && e.RoutingError == "" {
			routingHealthy = 1
		}
		b.WriteString("# TYPE arca_firewall_routing_enabled gauge\n")
		enabled := 0
		if cfg.Routing.FRR.Enabled {
			enabled = 1
		}
		fmt.Fprintf(&b, "arca_firewall_routing_enabled %d\n", enabled)
		b.WriteString("# TYPE arca_firewall_routing_healthy gauge\n")
		fmt.Fprintf(&b, "arca_firewall_routing_healthy %d\n", routingHealthy)
		b.WriteString("# TYPE arca_firewall_routes gauge\n")
		counts := e.RouteTable.Protocols()
		for _, proto := range sortedProtocols(counts) {
			fmt.Fprintf(&b, "arca_firewall_routes{protocol=\"%s\"} %d\n", esc(proto), counts[proto])
		}
		b.WriteString("# TYPE arca_firewall_route_changes_total counter\n")
		fmt.Fprintf(&b, "arca_firewall_route_changes_total %d\n", e.RouteChangesTotal)
	}
	if cfg.Routing != nil && (len(cfg.Routing.WANLinks) > 0 || len(cfg.Routing.PolicyBasedRoutes) > 0) {
		var states []routing.WANState
		if e.WANMonitor != nil {
			states = e.WANMonitor.States()
		}
		b.WriteString("# TYPE arca_firewall_wan_link_healthy gauge\n")
		for _, st := range states {
			v := 0
			if st.Healthy {
				v = 1
			}
			fmt.Fprintf(&b, "arca_firewall_wan_link_healthy{link=\"%s\"} %d\n", esc(st.Name), v)
		}
		b.WriteString("# TYPE arca_firewall_wan_probes_total counter\n")
		for _, st := range states {
			fmt.Fprintf(&b, "arca_firewall_wan_probes_total{link=\"%s\",result=\"success\"} %d\n", esc(st.Name), st.Probes-st.Failures)
			fmt.Fprintf(&b, "arca_firewall_wan_probes_total{link=\"%s\",result=\"failure\"} %d\n", esc(st.Name), st.Failures)
		}
		if e.WANMonitor != nil {
			effective := e.WANMonitor.EffectivePolicyRoutes(cfg)
			b.WriteString("# TYPE arca_firewall_policy_routes gauge\n")
			fmt.Fprintf(&b, "arca_firewall_policy_routes %d\n", len(effective))
		}
	}
	if e.HAStatus != nil {
		_, enabled, active := e.HAStatus()
		if enabled {
			v := 0
			if active {
				v = 1
			}
			b.WriteString("# TYPE arca_firewall_ha_active gauge\n")
			fmt.Fprintf(&b, "arca_firewall_ha_active %d\n", v)
		}
	}
	return b.String(), nil
}

func sortedZoneCounterZones(counters map[string]uint64, reason string) []string {
	suffix := ":" + reason
	var zones []string
	for k := range counters {
		if !strings.HasPrefix(k, "zone:") || !strings.HasSuffix(k, suffix) {
			continue
		}
		zones = append(zones, strings.TrimSuffix(strings.TrimPrefix(k, "zone:"), suffix))
	}
	sort.Strings(zones)
	return zones
}

// LoadFor loads configuration commands from content into the candidate
// configuration. "load set" and "load merge" apply the lines on top of the
// existing candidate; "load override" replaces the candidate.
func (e *Engine) LoadFor(owner, line, content string) (string, error) {
	return e.LoadForAuthor(owner, owner, line, content)
}

// LoadForAuthor loads configuration commands with author for RBAC/audit.
func (e *Engine) LoadForAuthor(owner, author, line, content string) (string, error) {
	return e.LoadForAuthorContext(owner, author, line, content, nil)
}

// maxLoadBytes bounds the configuration text of one load.
const maxLoadBytes = 8 << 20

// loadStatements turns the text of a load into configuration commands with
// the input line each one came from. "load merge" and "load override" read
// the hierarchical curly-brace format or set commands; "load set" reads set
// commands. The commands are relative to ctx, the edit level of the session.
// Nothing is applied here: a syntax error returns no commands.
func loadStatements(action, content string, ctx []string) ([]config.Statement, error) {
	if len(content) > maxLoadBytes {
		return nil, fmt.Errorf("configuration text is larger than %d MiB", maxLoadBytes>>20)
	}
	if len(ctx) > 0 && !schema.ValidPath(ctx) {
		return nil, fmt.Errorf("invalid edit level %q", strings.Join(ctx, " "))
	}
	var stmts []config.Statement
	if config.IsHierarchyText(content) {
		if action == "set" {
			return nil, fmt.Errorf("load set reads set commands; read the curly-brace format with load merge or load override")
		}
		var err error
		if stmts, err = config.ParseHierarchy(content); err != nil {
			return nil, err
		}
	} else {
		stmts = config.ParseSetText(content)
	}
	for i := range stmts {
		st := &stmts[i]
		st.Text = cli.ApplyContext(st.Text, ctx)
		if st.Spaced == "" {
			continue
		}
		// The words of a quoted value are one value only where the statement
		// takes free text. Elsewhere the set language would read them as
		// further statements.
		st.Spaced = cli.ApplyContext(st.Spaced, ctx)
		if !schema.TakesText(strings.Fields(st.Spaced)[1:]) {
			return nil, fmt.Errorf("line %d: %s: a quoted value with spaces is read for a description only", st.Line, st.Spaced)
		}
	}
	return stmts, nil
}

// LoadForAuthorContext loads configuration text into the candidate at the
// edit level ctx. The candidate changes only when every statement is
// accepted.
func (e *Engine) LoadForAuthorContext(owner, author, line, content string, ctx []string) (string, error) {
	tokens := strings.Fields(line)
	if len(tokens) < 2 || tokens[0] != "load" {
		return "", fmt.Errorf("usage: load set|merge|override <file>")
	}
	action, err := resolveToken(tokens[1], "set", "merge", "override")
	if err != nil {
		return "", fmt.Errorf("usage: load set|merge|override <file>")
	}
	if len(tokens) != 2 {
		return "", fmt.Errorf("usage: load set|merge|override <file>")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if p := e.private[owner]; p != nil {
		defer e.enterPrivateLocked(p)()
	}
	if err := e.checkLockLocked(owner); err != nil {
		return "", err
	}
	if err := e.authorizeRoleLocked(author, "load"); err != nil {
		e.appendAuditLocked(author, "load", "error", err.Error())
		return "", err
	}
	lsys := e.userLogicalSystemLocked(author)
	if err := e.loadLogicalSystemLocked(lsys, owner, author, action); err != nil {
		e.appendAuditLocked(author, "load "+action, "error", lsysAuditDetail(lsys, err.Error()))
		return "", err
	}
	var next config.Config
	switch action {
	case "set", "merge":
		next = e.Candidate.Clone()
	case "override":
		next = config.NewDefault()
	default:
		return "", fmt.Errorf("unsupported load action %q (want set, merge or override)", action)
	}
	fail := func(err error) (string, error) {
		// The text of a load can hold secrets, and so can the statement an
		// error names.
		err = errors.New(config.LogicalSystemLocalText(lsys, redactSecrets(err.Error())))
		e.appendAuditLocked(author, "load "+action, "error", lsysAuditDetail(lsys, err.Error()))
		return "", err
	}
	stmts, err := loadStatements(action, content, ctx)
	if err != nil {
		return fail(err)
	}
	// A display masks secret values. A masked statement keeps the value that
	// the candidate, or else the configuration in operation, has for the same
	// statement; the mask itself is never stored as a value.
	restore := e.secretRestorerLocked()
	for _, st := range stmts {
		stmt := st.Text
		if lsys != "" {
			if stmt, err = logicalSystemStatement(lsys, stmt); err != nil {
				return fail(fmt.Errorf("line %d: %s: %v", st.Line, st.Text, err))
			}
		}
		text, err := unmask(restore, stmt)
		if err != nil {
			return fail(fmt.Errorf("line %d: %s: %v", st.Line, st.Text, err))
		}
		if err := next.ApplyConfigLine(text); err != nil {
			return fail(fmt.Errorf("line %d: %s: %v", st.Line, st.Text, err))
		}
	}
	next.EnsureDefaults()
	next.Normalize()
	e.Candidate = next
	e.appendAuditLocked(author, "load "+action, "ok", lsysAuditDetail(lsys, "loaded configuration lines"))
	return "load complete", nil
}

// unmask returns a configuration statement with the secret values that a
// display replaced by the mask, taken from the configurations of restore.
// The mask is never stored as a value: a statement that no configuration has
// is an error.
func unmask(restore *config.SecretRestorer, stmt string) (string, error) {
	if !config.HoldsMaskedSecret(stmt) {
		return stmt, nil
	}
	orig, ok := restore.Restore(stmt)
	if !ok {
		return "", errors.New("the value is masked, and the configuration has no such statement to take the value from; enter the value, or use backup and restore to move a configuration to another device")
	}
	return orig, nil
}

// secretRestorerLocked returns the restorer of masked values for edits of
// the candidate: the candidate comes first, then the configuration in
// operation.
func (e *Engine) secretRestorerLocked() *config.SecretRestorer {
	return config.NewSecretRestorer(e.Candidate, e.activeConfigLocked())
}

// Execute runs one CLI command and returns its output.
func (e *Engine) Execute(line, mode string) (string, error) {
	return e.ExecuteFor("", line, mode)
}

// ExecuteFor runs one CLI command for a connection session owner, enforcing
// the shared configuration lock.
func (e *Engine) ExecuteFor(owner, line, mode string) (string, error) {
	return e.ExecuteForContext(owner, line, mode, nil)
}

// ExecuteForContext runs one CLI command with an optional configuration
// hierarchy context used to scope show output.
func (e *Engine) ExecuteForContext(owner, line, mode string, ctx []string) (string, error) {
	return e.ExecuteForAuthorContext(owner, owner, line, mode, ctx)
}

// ExecuteForAuthorContext runs one CLI command with author and context,
// enforcing RBAC and recording audit entries.
func (e *Engine) ExecuteForAuthorContext(owner, author, line, mode string, ctx []string) (out string, retErr error) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", nil
	}
	author = e.normalizeAuthor(author, owner)
	// Normalize "show | compare" spacing.
	norm := strings.Join(strings.Fields(strings.ReplaceAll(line, "|", " | ")), " ")
	tokens := strings.Fields(norm)
	if len(tokens) == 0 {
		return "", nil
	}
	cmd, err := resolveToken(tokens[0], "help", "configure", "exit", "show", "run",
		"set", "delete", "activate", "deactivate", "insert", "rename", "commit",
		"rollback", "update", "backup", "capture", "support-bundle", "request")
	if err != nil {
		return "", fmt.Errorf("unknown command %q (try 'help'): %v", tokens[0], err)
	}
	tokens[0] = cmd
	e.mu.Lock()
	defer e.mu.Unlock()
	e.execOwner = owner
	defer func() { e.execOwner = "" }()
	action := tokens[0]
	reconcile := action == "request" && len(tokens) >= 3 && strings.HasPrefix("system", tokens[1]) && strings.HasPrefix("reconcile", tokens[2])
	if reconcile {
		defer func() {
			if err := e.persistFilesLocked(false); err != nil {
				retErr = fmt.Errorf("reconcile result %q (%v); audit persistence failed: %w", out, retErr, err)
			}
		}()
	}
	audit := false
	switch action {
	case "configure", "set", "delete", "activate", "deactivate", "insert", "rename", "commit", "rollback", "update", "capture", "support-bundle", "request":
		audit = true
	}
	lsys := e.userLogicalSystemLocked(author)
	if err := e.authorizeRoleLocked(author, action); err != nil {
		e.appendAuditLocked(author, action, "error", lsysAuditDetail(lsys, redactSecrets(line)+": "+err.Error()))
		return "", err
	}
	defer func() {
		if !audit && retErr == nil {
			return
		}
		detail := lsysAuditDetail(lsys, redactSecrets(line))
		if reconcile && out != "" {
			detail += ": " + out
		}
		if retErr != nil {
			if detail != "" {
				detail += ": " + retErr.Error()
			} else {
				detail = retErr.Error()
			}
		}
		outcome := "ok"
		if retErr != nil {
			outcome = "error"
		}
		e.appendAuditLocked(author, action, outcome, detail)
	}()
	if p := e.private[owner]; p != nil && p.Lsys != lsys {
		// The private candidate was read as another system sees the
		// configuration.
		delete(e.private, owner)
		return "", fmt.Errorf("the logical system of user %q changed; the private candidate was discarded", author)
	}
	if lsys != "" {
		return e.logicalSystemDispatchLocked(lsys, owner, author, tokens, mode, ctx)
	}
	if p := e.private[owner]; p != nil {
		return e.privateDispatchLocked(p, owner, author, tokens, mode, ctx, reconcile)
	}
	return e.dispatchLocked(owner, author, tokens, mode, ctx, reconcile)
}

// dispatchLocked runs a command on the shared candidate.
func (e *Engine) dispatchLocked(owner, author string, tokens []string, mode string, ctx []string, reconcile bool) (string, error) {
	switch tokens[0] {
	case "help":
		return helpText, nil
	case "configure":
		return e.configureLocked(owner, author, tokens)
	case "exit":
		if mode == "configure" || e.lockOwner == owner {
			if e.leaveConfigureLocked(owner) {
				return discardWarning + "\nExiting configuration mode", nil
			}
			return "Exiting configuration mode", nil
		}
		return "", nil
	case "update":
		return "", fmt.Errorf("update is a command of configure private")
	case "show":
		return e.showPipelineLocked(tokens, mode, ctx)
	case "run":
		if len(tokens) < 2 {
			return "", fmt.Errorf("usage: run show ...")
		}
		return e.showPipelineLocked(tokens[1:], "operational", nil)
	case "set":
		if err := e.checkLockLocked(owner); err != nil {
			return "", err
		}
		if len(tokens) < 2 {
			return "", fmt.Errorf("incomplete set command")
		}
		args := tokens[1:]
		if stmt := "set " + strings.Join(args, " "); config.HoldsMaskedSecret(stmt) {
			orig, err := unmask(e.secretRestorerLocked(), stmt)
			if err != nil {
				return "", err
			}
			args = strings.Fields(orig)[1:]
		}
		if err := e.Candidate.Set(args); err != nil {
			return "", err
		}
		return "", nil
	case "delete":
		if err := e.checkLockLocked(owner); err != nil {
			return "", err
		}
		if len(tokens) < 2 {
			return "", fmt.Errorf("incomplete delete command")
		}
		if err := e.Candidate.Delete(tokens[1:]); err != nil {
			return "", err
		}
		return "", nil
	case "activate":
		if err := e.checkLockLocked(owner); err != nil {
			return "", err
		}
		if err := e.Candidate.SetPolicyActiveCommand(tokens[1:], true); err != nil {
			return "", err
		}
		return "", nil
	case "deactivate":
		if err := e.checkLockLocked(owner); err != nil {
			return "", err
		}
		if err := e.Candidate.SetPolicyActiveCommand(tokens[1:], false); err != nil {
			return "", err
		}
		return "", nil
	case "insert":
		if err := e.checkLockLocked(owner); err != nil {
			return "", err
		}
		if err := e.Candidate.InsertPolicyCommand(tokens[1:]); err != nil {
			return "", err
		}
		return "", nil
	case "rename":
		if err := e.checkLockLocked(owner); err != nil {
			return "", err
		}
		if err := e.Candidate.RenamePolicyCommand(tokens[1:]); err != nil {
			return "", err
		}
		return "", nil
	case "commit":
		if err := e.checkLockLocked(owner); err != nil {
			return "", err
		}
		andQuit := false
		if len(tokens) >= 2 {
			if sub, err := resolveToken(tokens[1], "check", "confirmed", "and-quit", "comment"); err == nil && sub == "and-quit" {
				andQuit = true
			}
		}
		out, err := e.commitLocked(tokens, author)
		if err != nil {
			return "", err
		}
		if andQuit {
			e.leaveConfigureLocked(owner)
		}
		return out, nil
	case "rollback":
		if err := e.checkLockLocked(owner); err != nil {
			return "", err
		}
		return e.rollbackCommandLocked(tokens)
	case "backup":
		return e.backupLocked()
	case "request":
		if reconcile {
			return e.reconcileLocked(tokens, author)
		}
		return e.requestCommandLocked(tokens)
	case "capture":
		return e.captureLocked(tokens[1:])
	case "support-bundle":
		opts := SupportBundleOptions{}
		for _, tok := range tokens[1:] {
			switch tok {
			case "include-secrets":
				opts.IncludeSecrets = true
			case "include-captures":
				opts.IncludeCaptures = true
			default:
				return "", fmt.Errorf("usage: support-bundle [include-secrets] [include-captures]")
			}
		}
		if opts.IncludeSecrets {
			role, enabled := e.roleForAuthorLocked(author)
			if !enabled || config.RoleRank(role) < config.RoleRank("admin") {
				return "", fmt.Errorf("permission denied: include-secrets requires admin role with RBAC enabled")
			}
		}
		data, err := e.supportBundleLocked(opts)
		if err != nil {
			return "", err
		}
		return base64.StdEncoding.EncodeToString(data) + "\n", nil
	default:
		return "", fmt.Errorf("unknown command %q (try 'help')", tokens[0])
	}
}

func resolveToken(val string, candidates ...string) (string, error) {
	for _, c := range candidates {
		if val == c {
			return c, nil
		}
	}
	var matches []string
	for _, c := range candidates {
		if strings.HasPrefix(c, val) {
			matches = append(matches, c)
		}
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) == 0 {
		return "", fmt.Errorf("unknown keyword %q", val)
	}
	return "", fmt.Errorf("ambiguous abbreviation %q (matches %s)", val, strings.Join(matches, ", "))
}

// showPipelineLocked runs a show command in text or in the format named by
// | display, and applies the match, except and count filters to its lines.
func (e *Engine) showPipelineLocked(tokens []string, mode string, ctx []string) (string, error) {
	clean, format := extractDisplayFormat(tokens)
	base, pipeline := splitPipeline(clean)
	out, err := e.showSystemsLocked(base, mode, ctx, format)
	if err != nil {
		return "", err
	}
	return applyPipeline(out, pipeline)
}

// showOnceLocked runs a show command on the configuration and the data plane
// the engine holds at the moment.
func (e *Engine) showOnceLocked(base []string, mode string, ctx []string, format string) (string, error) {
	if format != "" {
		return e.showStructuredLocked(base, mode, ctx, format)
	}
	return e.showLocked(base, mode, ctx)
}

// splitPipeline splits a show command from a trailing | match/except/count
// filter chain. Pipe keywords used by show itself (compare, display) remain in
// the base command.
func splitPipeline(tokens []string) ([]string, []string) {
	for i := 0; i < len(tokens); i++ {
		if tokens[i] != "|" || i+1 >= len(tokens) {
			continue
		}
		if _, err := resolveToken(tokens[i+1], "match", "except", "count"); err == nil {
			return tokens[:i], tokens[i:]
		}
	}
	return tokens, nil
}

func applyPipeline(out string, pipeline []string) (string, error) {
	if len(pipeline) == 0 {
		return out, nil
	}
	var lines []string
	if strings.TrimSpace(out) != "" {
		lines = strings.Split(strings.TrimRight(out, "\n"), "\n")
	}
	for i := 0; i < len(pipeline); {
		if pipeline[i] != "|" {
			return "", fmt.Errorf("expected '|' in filter pipeline")
		}
		i++
		if i >= len(pipeline) {
			return "", fmt.Errorf("incomplete filter pipeline")
		}
		op, err := resolveToken(pipeline[i], "match", "except", "count")
		if err != nil {
			return "", fmt.Errorf("filter: %v", err)
		}
		i++
		switch op {
		case "match", "except":
			if i >= len(pipeline) {
				return "", fmt.Errorf("usage: | %s <pattern>", op)
			}
			re, err := regexp.Compile(pipeline[i])
			if err != nil {
				return "", fmt.Errorf("invalid %s pattern %q: %v", op, pipeline[i], err)
			}
			i++
			filtered := make([]string, 0, len(lines))
			for _, line := range lines {
				matched := re.MatchString(line)
				if (op == "match" && matched) || (op == "except" && !matched) {
					filtered = append(filtered, line)
				}
			}
			lines = filtered
		case "count":
			lines = []string{fmt.Sprintf("Count: %d", len(lines))}
		}
	}
	if len(lines) == 0 {
		return "", nil
	}
	return strings.Join(lines, "\n") + "\n", nil
}

func (e *Engine) showWireGuardLocked() (string, error) {
	cfg := e.activeConfigLocked()
	if len(cfg.WireGuardInterfaces) == 0 {
		return "WireGuard: disabled\n", nil
	}
	var b strings.Builder
	names := make([]string, 0, len(cfg.WireGuardInterfaces))
	for name := range cfg.WireGuardInterfaces {
		names = append(names, name)
	}
	sort.Strings(names)
	activeIfaces := 0
	activePeers := 0
	for _, name := range names {
		wg := cfg.WireGuardInterfaces[name]
		if wg == nil {
			continue
		}
		state := "up"
		if wg.Disabled {
			state = "disabled"
		} else {
			activeIfaces++
		}
		peers := wg.ActivePeers()
		if !wg.Disabled {
			activePeers += len(peers)
		}
		fmt.Fprintf(&b, "WireGuard interface %s: zone=%s listen-port=%d source=%s address=%s mtu=%d state=%s peers=%d\n",
			name, wg.Zone, wg.ListenPort, wg.SourceAddress, wg.Address, wg.MTU, state, len(peers))
		w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "  PEER\tENDPOINT\tPORT\tALLOWED-IPS\tKEEPALIVE\tSTATE")
		pnames := make([]string, 0, len(wg.Peers))
		for pname := range wg.Peers {
			pnames = append(pnames, pname)
		}
		sort.Strings(pnames)
		for _, pname := range pnames {
			peer := wg.Peers[pname]
			if peer == nil {
				continue
			}
			pstate := "active"
			if peer.Revoked {
				pstate = "revoked"
			} else if peer.Disabled {
				pstate = "disabled"
			}
			fmt.Fprintf(w, "  %s\t%s\t%d\t%s\t%d\t%s\n", pname, peer.Endpoint, peer.EndpointPort, strings.Join(peer.AllowedIPs, ","), peer.Keepalive, pstate)
		}
		w.Flush()
	}
	fmt.Fprintf(&b, "WireGuard active: interfaces=%d peers=%d\n", activeIfaces, activePeers)
	return b.String(), nil
}

func (e *Engine) showNAT64Locked() (string, error) {
	cfg := e.activeConfigLocked()
	if cfg.NAT64 == nil {
		return "NAT64: disabled\n", nil
	}
	n := cfg.NAT64
	var b strings.Builder
	fmt.Fprintf(&b, "NAT64: enabled\nPrefix: %s\nInside interface: %s\nOutside interface: %s\nDNS64: ", n.Prefix, n.InsideInterface, n.OutsideInterface)
	if n.DNS64 {
		fmt.Fprintf(&b, "enabled (prefix %s)\n", n.Prefix)
	} else {
		b.WriteString("disabled\n")
	}
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "POOL-START\tPOOL-END")
	for _, pool := range n.Pools {
		end := pool.End
		if end == "" {
			end = pool.Start
		}
		fmt.Fprintf(w, "%s\t%s\n", pool.Start, end)
	}
	w.Flush()
	if len(n.StaticBIB) > 0 {
		w = tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "STATIC-BIB\tIPV6\tIPV6-PORT\tIPV4\tIPV4-PORT\tPROTOCOL")
		for _, bib := range n.StaticBIB {
			fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%d\t%s\n", bib.Name, bib.IPv6, bib.IPv6Port, bib.IPv4, bib.IPv4Port, bib.Protocol)
		}
		w.Flush()
	}
	return b.String(), nil
}

func (e *Engine) showNPTv6Locked() (string, error) {
	cfg := e.activeConfigLocked()
	if len(cfg.NPTv6Bindings) == 0 {
		return "NPTv6: disabled\n", nil
	}
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "BINDING\tINTERFACE\tINTERNAL\tEXTERNAL")
	names := make([]string, 0, len(cfg.NPTv6Bindings))
	for name := range cfg.NPTv6Bindings {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		x := cfg.NPTv6Bindings[name]
		if x == nil {
			continue
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", name, x.Interface, x.Internal, x.External)
	}
	w.Flush()
	return b.String(), nil
}

func (e *Engine) showCGNATLocked() (string, error) {
	cfg := e.activeConfigLocked()
	if len(cfg.CGNATRules) == 0 {
		return "CGNAT: disabled\n", nil
	}
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "RULE\tINSIDE-PREFIX\tOUTSIDE-POOL\tBLOCK-SIZE\tBLOCKS/IP\tTOTAL-BLOCKS\tZONES")
	names := make([]string, 0, len(cfg.CGNATRules))
	for name := range cfg.CGNATRules {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		r := cfg.CGNATRules[name]
		if r == nil {
			continue
		}
		_, inEnd, outStart, outEnd, err := r.Ranges()
		if err != nil {
			continue
		}
		inStartIP, inNet, _ := net.ParseCIDR(r.InsidePrefix)
		_ = inStartIP
		_ = inEnd
		insideCount := uint64(1)
		if inNet != nil {
			if ones, bits := inNet.Mask.Size(); bits == 32 && ones < 32 {
				insideCount = uint64(1) << uint(32-ones)
			}
		}
		blocksPerIP := r.BlocksPerOutsideIP()
		sIP := net.ParseIP(outStart).To4()
		eIP := net.ParseIP(outEnd).To4()
		outsideCount := uint64(1)
		if sIP != nil && eIP != nil {
			start := uint32(sIP[0])<<24 | uint32(sIP[1])<<16 | uint32(sIP[2])<<8 | uint32(sIP[3])
			end := uint32(eIP[0])<<24 | uint32(eIP[1])<<16 | uint32(eIP[2])<<8 | uint32(eIP[3])
			outsideCount = uint64(end-start) + 1
		}
		totalBlocks := outsideCount * blocksPerIP
		capacity := totalBlocks
		if insideCount < capacity {
			capacity = insideCount
		}
		pool := outStart
		if outEnd != "" && outEnd != outStart {
			pool += "-" + outEnd
		}
		zones := "any->any"
		if r.FromZone != "" || r.ToZone != "" {
			from, to := r.FromZone, r.ToZone
			if from == "" {
				from = "any"
			}
			if to == "" {
				to = "any"
			}
			zones = from + "->" + to
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d\t%d (capacity=%d)\t%s\n", name, r.InsidePrefix, pool, r.BlockSize, blocksPerIP, totalBlocks, capacity, zones)
	}
	w.Flush()
	return b.String(), nil
}

// resolveShowTokens returns a show command with the keywords that select what
// is shown written in full.
func resolveShowTokens(tokens []string) ([]string, error) {
	tokens = append([]string(nil), tokens...)
	if len(tokens) >= 2 && tokens[1] != "|" {
		kw, err := resolveToken(tokens[1], "configuration", "security", "system", "interfaces", "route", "bgp", "compare", "class-of-service", "version", "services")
		if err != nil {
			return nil, fmt.Errorf("unknown show command %q: %v", strings.Join(tokens, " "), err)
		}
		tokens[1] = kw
	}
	if len(tokens) >= 2 && (tokens[1] == "configuration" || tokens[1] == "version") {
		return tokens, nil
	}
	if len(tokens) >= 3 && tokens[1] == "security" && tokens[2] != "|" {
		kw, err := resolveToken(tokens[2], "policies", "policy-match", "match-policies", "policy-diagnostics", "flow", "nat", "nat64", "nptv6", "cgnat", "ike", "ipsec", "wireguard", "suricata", "threat-feed", "threat-feeds", "routing", "wan", "address-book", "applications", "zones", "screen", "packet-trace", "qos", "pki", "dataplane")
		if err != nil {
			return nil, fmt.Errorf("unknown show security command: %v", err)
		}
		tokens[2] = kw
		if kw == "dataplane" {
			return tokens, nil
		}
		if kw == "flow" && len(tokens) >= 4 && tokens[3] != "|" {
			sub, err := resolveToken(tokens[3], "session", "trace", "traceoptions", "drop-statistics")
			if err != nil {
				return nil, fmt.Errorf("unknown show security flow command: %v", err)
			}
			tokens[3] = sub
		}
		if kw == "ipsec" && len(tokens) >= 4 && tokens[3] != "|" {
			sub, err := resolveToken(tokens[3], "sa")
			if err != nil {
				return nil, fmt.Errorf("unknown show security ipsec command: %v", err)
			}
			tokens[3] = sub
		}
		if kw == "ike" && len(tokens) >= 4 && tokens[3] != "|" {
			sub, err := resolveToken(tokens[3], "proposals", "policies", "gateways", "remote-access")
			if err != nil {
				return nil, fmt.Errorf("unknown show security ike command: %v", err)
			}
			tokens[3] = sub
		}
	}
	if len(tokens) >= 3 && tokens[1] == "system" && tokens[2] != "|" {
		if tokens[2] == "c" || tokens[2] == "co" {
			tokens[2] = "commit"
		} // preserve the existing abbreviation
		if tokens[2] == "a" {
			tokens[2] = "audit"
		} // preserve the existing abbreviation
		if tokens[2] == "s" {
			tokens[2] = "status"
		} // preserve the existing abbreviation
		sub, err := resolveToken(tokens[2], "status", "events", "telemetry", "commit", "audit", "dhcp", "router-advertisement", "capabilities", "configuration-drift", "alarms", "security-profile")
		if err != nil {
			return nil, fmt.Errorf("unknown show system command: %v", err)
		}
		tokens[2] = sub
	}
	return tokens, nil
}

func (e *Engine) showLocked(tokens []string, mode string, ctx []string) (string, error) {
	tokens, err := resolveShowTokens(tokens)
	if err != nil {
		return "", err
	}
	if len(tokens) >= 2 && tokens[1] == "configuration" {
		return e.showConfigurationLocked(tokens[2:], mode, ctx)
	}
	if len(tokens) >= 2 && tokens[1] == "version" {
		if len(tokens) != 2 {
			return "", fmt.Errorf("usage: show version")
		}
		return e.showVersionLocked(), nil
	}
	if len(tokens) >= 2 && tokens[1] == "services" {
		return e.showServicesLocked(tokens[2:])
	}
	if len(tokens) >= 3 && tokens[1] == "security" && tokens[2] == "dataplane" {
		if len(tokens) != 4 || tokens[3] == "" || !strings.HasPrefix("consistency", tokens[3]) {
			return "", fmt.Errorf("usage: show security dataplane consistency")
		}
		return e.consistencyLocked(false)
	}
	if len(tokens) >= 3 && tokens[1] == "system" && tokens[2] == "security-profile" {
		return e.showSecurityProfileLocked(tokens[3:], "")
	}
	if len(tokens) >= 3 && tokens[1] == "system" && tokens[2] == "alarms" {
		if len(tokens) != 3 {
			return "", fmt.Errorf("usage: show system alarms")
		}
		return e.consistencyLocked(true)
	}
	if len(tokens) >= 3 && tokens[1] == "system" && tokens[2] == "configuration-drift" {
		if len(tokens) != 3 {
			return "", fmt.Errorf("usage: show system configuration-drift")
		}
		return e.driftPreviewLocked()
	}
	if len(tokens) >= 3 && tokens[1] == "system" && tokens[2] == "capabilities" {
		if len(tokens) != 3 {
			return "", fmt.Errorf("usage: show system capabilities")
		}
		return e.showCapabilitiesLocked(mode, "")
	}
	if len(tokens) == 3 && tokens[1] == "system" && tokens[2] == "dhcp" {
		return e.showDHCPLocked()
	}
	if len(tokens) == 3 && tokens[1] == "system" && tokens[2] == "router-advertisement" {
		return e.showRouterAdvertisementLocked()
	}
	if len(tokens) == 2 && tokens[1] == "class-of-service" {
		return e.showQoSLocked()
	}
	if len(tokens) == 3 && tokens[1] == "security" && tokens[2] == "qos" {
		return e.showQoSLocked()
	}
	if len(tokens) == 3 && tokens[1] == "security" && tokens[2] == "pki" {
		return e.showPKILocked()
	}
	if len(tokens) == 1 {
		if mode == "configure" {
			return e.Candidate.RenderSubtree(ctx), nil
		}
		return e.activeConfigLocked().Render(), nil
	}
	if len(tokens) >= 5 && tokens[1] == "|" && tokens[2] == "compare" && tokens[3] == "rollback" {
		n, err := strconv.Atoi(tokens[4])
		if err != nil || n < 0 {
			return "", fmt.Errorf("usage: show | compare rollback <revision>")
		}
		target, err := e.revisionConfigLocked(n)
		if err != nil {
			return "", err
		}
		diff := config.Diff(target, e.Candidate)
		if diff == "" {
			return "No changes.", nil
		}
		return diff, nil
	}
	if len(tokens) >= 4 && tokens[1] == "compare" && tokens[2] == "rollback" {
		n, err := strconv.Atoi(tokens[3])
		if err != nil || n < 0 {
			return "", fmt.Errorf("usage: show compare rollback <revision>")
		}
		target, err := e.revisionConfigLocked(n)
		if err != nil {
			return "", err
		}
		diff := config.Diff(target, e.Candidate)
		if diff == "" {
			return "No changes.", nil
		}
		return diff, nil
	}
	if len(tokens) >= 2 && tokens[1] == "|" && len(tokens) == 3 && tokens[2] == "compare" {
		return e.compareCandidateLocked(), nil
	}
	if len(tokens) == 2 && tokens[1] == "compare" {
		return e.compareCandidateLocked(), nil
	}
	if len(tokens) >= 4 && tokens[1] == "|" && tokens[2] == "display" && tokens[3] == "set" {
		if mode == "configure" {
			return e.Candidate.RenderSetMasked(ctx), nil
		}
		return e.activeConfigLocked().RenderSetMasked(nil), nil
	}
	if len(tokens) >= 2 && tokens[1] == "interfaces" {
		return e.showInterfacesLocked(mode, tokens[2:])
	}
	if len(tokens) >= 2 && tokens[1] == "route" {
		return e.showRouteLocked(mode, tokens[2:])
	}
	if len(tokens) >= 2 && tokens[1] == "bgp" {
		return e.showBGPLocked(mode, tokens[2:])
	}
	if len(tokens) >= 3 && tokens[1] == "security" && tokens[2] == "screen" {
		return e.showScreensLocked(mode)
	}
	if len(tokens) >= 3 && tokens[1] == "security" && tokens[2] == "zones" {
		return e.showZoneProtectionLocked(mode)
	}
	if len(tokens) >= 4 && tokens[1] == "security" && tokens[2] == "policies" && tokens[3] == "diagnostics" {
		return e.showPolicyDiagnosticsLocked(mode)
	}
	if len(tokens) >= 3 && tokens[1] == "security" && tokens[2] == "policy-diagnostics" {
		return e.showPolicyDiagnosticsLocked(mode)
	}
	if len(tokens) >= 3 && tokens[1] == "security" && tokens[2] == "policies" {
		return e.showPoliciesLocked(mode, tokens[3:])
	}
	if len(tokens) >= 3 && tokens[1] == "security" && tokens[2] == "packet-trace" {
		return e.showPacketTraceLocked(tokens[3:], mode)
	}
	if len(tokens) >= 3 && tokens[1] == "security" && tokens[2] == "policy-match" {
		return e.showPolicyMatchLocked(tokens[3:], mode, parseFlowQuery)
	}
	if len(tokens) >= 3 && tokens[1] == "security" && tokens[2] == "match-policies" {
		return e.showPolicyMatchLocked(tokens[3:], mode, parseMatchPoliciesQuery)
	}
	if len(tokens) >= 3 && tokens[1] == "security" && tokens[2] == "nat" {
		return e.showNATLocked()
	}
	if len(tokens) >= 3 && tokens[1] == "security" && tokens[2] == "ike" {
		filter := ""
		if len(tokens) >= 4 {
			filter = tokens[3]
		}
		return e.showIKELocked(filter)
	}
	if len(tokens) >= 3 && tokens[1] == "security" && tokens[2] == "ipsec" {
		details := len(tokens) >= 4 && tokens[3] == "sa"
		return e.showIPsecLocked(details)
	}
	if len(tokens) >= 3 && tokens[1] == "security" && tokens[2] == "wireguard" {
		return e.showWireGuardLocked()
	}
	if len(tokens) >= 3 && tokens[1] == "security" && tokens[2] == "nat64" {
		return e.showNAT64Locked()
	}
	if len(tokens) >= 3 && tokens[1] == "security" && tokens[2] == "nptv6" {
		return e.showNPTv6Locked()
	}
	if len(tokens) >= 3 && tokens[1] == "security" && tokens[2] == "cgnat" {
		return e.showCGNATLocked()
	}
	if len(tokens) >= 3 && tokens[1] == "security" && tokens[2] == "suricata" {
		return e.showSuricataLocked()
	}
	if len(tokens) >= 3 && tokens[1] == "security" && tokens[2] == "routing" {
		return e.showRoutingLocked()
	}
	if len(tokens) >= 3 && tokens[1] == "security" && tokens[2] == "wan" {
		return e.showWANLocked()
	}
	if len(tokens) >= 3 && tokens[1] == "security" && (tokens[2] == "threat-feed" || tokens[2] == "threat-feeds") {
		return e.showThreatFeedsLocked()
	}
	if len(tokens) >= 4 && tokens[1] == "security" && tokens[2] == "flow" && tokens[3] == "session" {
		return e.showSessionsLocked(tokens[4:])
	}
	if len(tokens) >= 4 && tokens[1] == "security" && tokens[2] == "flow" && tokens[3] == "trace" {
		return e.showPacketTraceLocked(tokens[4:], mode)
	}
	if len(tokens) >= 4 && tokens[1] == "security" && tokens[2] == "flow" && tokens[3] == "traceoptions" {
		return e.showFlowTraceOptionsLocked()
	}
	if len(tokens) >= 4 && tokens[1] == "security" && tokens[2] == "flow" && tokens[3] == "drop-statistics" {
		return e.showDropStatisticsLocked()
	}
	if len(tokens) >= 3 && tokens[1] == "security" && tokens[2] == "address-book" {
		return e.showAddressBooksLocked()
	}
	if len(tokens) >= 3 && tokens[1] == "security" && (tokens[2] == "applications" || tokens[2] == "application-sets") {
		return e.showApplicationsLocked()
	}
	if len(tokens) >= 3 && tokens[1] == "system" && tokens[2] == "telemetry" {
		return e.showTelemetryLocked(mode)
	}
	if len(tokens) >= 3 && tokens[1] == "system" && tokens[2] == "commit" {
		return e.showCommitsLocked()
	}
	if len(tokens) >= 3 && tokens[1] == "system" && tokens[2] == "audit" {
		return e.showAuditLocked(tokens[3:])
	}
	if len(tokens) >= 3 && tokens[1] == "system" && tokens[2] == "events" {
		return e.showEventsLocked()
	}
	if len(tokens) >= 2 && tokens[1] == "system" {
		return e.showStatusLocked()
	}
	return "", fmt.Errorf("unknown show command %q", strings.Join(tokens, " "))
}

func (e *Engine) showInterfacesLocked(mode string, args []string) (string, error) {
	if len(args) > 1 {
		return "", fmt.Errorf("usage: show interfaces [terse|<name>]")
	}
	filter := ""
	if len(args) == 1 && args[0] != "terse" {
		filter = args[0]
	}
	cfg := e.activeConfigLocked()
	type row struct {
		name, zone, addr, extra string
		mtu                     int
	}
	rows := map[string]*row{}
	addRow := func(name string) *row {
		if r, ok := rows[name]; ok {
			return r
		}
		r := &row{name: name, zone: "-", mtu: 1500}
		rows[name] = r
		return r
	}
	baseNames := map[string]bool{}
	for name := range cfg.Interfaces {
		baseNames[name] = true
	}
	for name := range cfg.InterfaceConfigs {
		baseNames[name] = true
	}
	for name := range cfg.Bonds {
		baseNames[name] = true
	}
	for name := range baseNames {
		if _, isVLAN := cfg.VLANs[name]; isVLAN || strings.Contains(name, ".") {
			continue
		}
		r := addRow(name)
		if z := cfg.Interfaces[name]; z != "" {
			r.zone = z
		}
		if ic := cfg.InterfaceConfigs[name]; ic != nil {
			if ic.MTU > 0 {
				r.mtu = ic.MTU
			}
			for _, num := range sortedInterfaceUnitNumbers(ic) {
				if num != 0 {
					continue
				}
				if u := ic.Units[num]; u != nil {
					r.addr = strings.Join(interfaceUnitAddresses(u), ",")
				}
			}
		}
		if bond, ok := cfg.Bonds[name]; ok {
			r.extra = "ae(" + strings.Join(bond.Members, ",") + ")"
		}
		if ic := cfg.InterfaceConfigs[name]; ic != nil && ic.Tunnel != nil {
			r.extra = "tunnel " + ic.Tunnel.Source + "->" + ic.Tunnel.Destination
		}
	}
	for parent, ic := range cfg.InterfaceConfigs {
		if ic == nil {
			continue
		}
		for _, num := range sortedInterfaceUnitNumbers(ic) {
			u := ic.Units[num]
			if u == nil || (num == 0 && u.VLANID == 0) {
				continue
			}
			name := parent
			if num != 0 {
				name = fmt.Sprintf("%s.%d", parent, num)
			}
			r := addRow(name)
			if u.Zone != "" {
				r.zone = u.Zone
			} else if z := cfg.Interfaces[name]; z != "" {
				r.zone = z
			}
			r.mtu = ic.MTU
			if r.mtu == 0 {
				r.mtu = 1500
			}
			r.addr = strings.Join(interfaceUnitAddresses(u), ",")
			if u.VLANID != 0 {
				r.extra = fmt.Sprintf("vlan %d", u.VLANID)
			}
		}
	}
	for name, v := range cfg.VLANs {
		r := addRow(name)
		if z := cfg.Interfaces[name]; z != "" {
			r.zone = z
		}
		r.extra = fmt.Sprintf("vlan %d", v.ID)
		if ic := cfg.InterfaceConfigs[name]; ic != nil {
			if ic.MTU > 0 {
				r.mtu = ic.MTU
			}
			for _, num := range sortedInterfaceUnitNumbers(ic) {
				if u := ic.Units[num]; u != nil {
					r.addr = strings.Join(interfaceUnitAddresses(u), ",")
				}
			}
		}
	}
	names := make([]string, 0, len(rows))
	for name := range rows {
		if filter != "" && name != filter {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	var b strings.Builder
	fmt.Fprintf(&b, "%-20s %-5s %-5s %-6s %-10s %-18s %s\n", "Interface", "Admin", "Link", "MTU", "Zone", "Address", "Description")
	for _, name := range names {
		r := rows[name]
		desc := r.extra
		fmt.Fprintf(&b, "%-20s %-5s %-5s %-6d %-10s %-18s %s\n", r.name, "up", "up", r.mtu, r.zone, r.addr, desc)
	}
	return b.String(), nil
}

func sortedInterfaceUnitNumbers(ic *config.InterfaceConfig) []int {
	nums := make([]int, 0, len(ic.Units))
	for n := range ic.Units {
		nums = append(nums, n)
	}
	sort.Ints(nums)
	return nums
}

func interfaceUnitAddresses(u *config.InterfaceUnit) []string {
	var out []string
	fams := make([]string, 0, len(u.Families))
	for fam := range u.Families {
		fams = append(fams, fam)
	}
	sort.Strings(fams)
	for _, fam := range fams {
		addrs := append([]string(nil), u.Families[fam]...)
		sort.Strings(addrs)
		out = append(out, addrs...)
	}
	return out
}

func (e *Engine) showRouteLocked(mode string, args []string) (string, error) {
	const usage = "usage: show route [terse|<prefix>|table <table>]"
	filter := ""
	tableName := ""
	switch {
	case len(args) == 2 && args[0] == "table":
		tableName = args[1]
	case len(args) == 1 && args[0] != "terse" && args[0] != "table":
		filter = args[0]
	case len(args) > 1 || (len(args) == 1 && args[0] == "table"):
		return "", fmt.Errorf("%s", usage)
	}
	cfg := e.activeConfigLocked()
	if mode == "configure" {
		cfg = e.Candidate
	}
	table, tableV6 := 0, false
	if tableName != "" {
		var err error
		if table, tableV6, err = cfg.RoutingTableID(tableName); err != nil {
			return "", err
		}
	}
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "PREFIX\tPROTOCOL\tNEXT-HOP\tINTERFACE\tZONE\tTABLE\tMETRIC")
	for _, r := range e.routeRowsLocked(cfg) {
		if filter != "" && r.Prefix != filter {
			continue
		}
		if tableName != "" && (r.Table != table || strings.Contains(r.Prefix, ":") != tableV6) {
			continue
		}
		writeRouteRows(w, cfg, r)
	}
	w.Flush()
	return b.String(), nil
}

func (e *Engine) showBGPLocked(mode string, args []string) (string, error) {
	if len(args) == 1 && args[0] != "summary" {
		return "", fmt.Errorf("usage: show bgp summary")
	}
	if len(args) > 1 {
		return "", fmt.Errorf("usage: show bgp summary")
	}
	cfg := e.activeConfigLocked()
	if mode == "configure" {
		cfg = e.Candidate
	}
	var b strings.Builder
	if cfg.Routing == nil || cfg.Routing.BGP == nil {
		return "BGP: disabled\n", nil
	}
	bgp := cfg.Routing.BGP
	fmt.Fprintf(&b, "BGP local AS: %d\n", bgp.LocalAS)
	if bgp.RouterID != "" {
		fmt.Fprintf(&b, "BGP router ID: %s\n", bgp.RouterID)
	}
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "NEIGHBOR\tREMOTE-AS\tGROUP\tSTATE")
	neighbors := append([]config.BGPNeighbor(nil), bgp.Neighbors...)
	sort.Slice(neighbors, func(i, j int) bool { return neighbors[i].Address < neighbors[j].Address })
	for _, n := range neighbors {
		group := n.Group
		if group == "" {
			group = "-"
		}
		fmt.Fprintf(w, "%s\t%d\t%s\tconfigured\n", n.Address, n.RemoteAS, group)
	}
	w.Flush()
	return b.String(), nil
}

func (e *Engine) showScreensLocked(mode string) (string, error) {
	cfg := e.activeConfigLocked()
	if mode == "configure" {
		cfg = e.Candidate
	}
	bound := map[string][]string{}
	for zone, profile := range cfg.ZoneScreens {
		bound[profile] = append(bound[profile], zone)
	}
	for p := range bound {
		sort.Strings(bound[p])
	}
	names := make([]string, 0, len(cfg.ScreenProfiles))
	for name := range cfg.ScreenProfiles {
		names = append(names, name)
	}
	sort.Strings(names)
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "PROFILE\tZONES\tOPTIONS")
	for _, name := range names {
		p := cfg.ScreenProfiles[name]
		if p == nil {
			continue
		}
		var opts []string
		if p.TCPSynFlood {
			o := "tcp syn-flood"
			if p.TCPSynFloodAttack > 0 {
				o += fmt.Sprintf(" attack-threshold %d", p.TCPSynFloodAttack)
			}
			opts = append(opts, o)
		}
		if p.TCPLand {
			opts = append(opts, "tcp land")
		}
		if p.TCPWinNuke {
			opts = append(opts, "tcp winnuke")
		}
		if p.TCPSync {
			opts = append(opts, "tcp tcp-sync")
		}
		if p.ICMPPingOfDeath {
			opts = append(opts, "icmp ping-of-death")
		}
		if p.ICMPIPSweep {
			o := "icmp ip-sweep"
			if p.ICMPIPSweepThreshold > 0 {
				o += fmt.Sprintf(" threshold %d", p.ICMPIPSweepThreshold)
			}
			opts = append(opts, o)
		}
		if p.ICMPFragment {
			opts = append(opts, "icmp fragment")
		}
		if p.ICMPLarge {
			opts = append(opts, "icmp large")
		}
		if p.UDPFlood {
			o := "udp flood"
			if p.UDPFloodThreshold > 0 {
				o += fmt.Sprintf(" threshold %d", p.UDPFloodThreshold)
			}
			opts = append(opts, o)
		}
		if p.IPSourceRouteOption {
			opts = append(opts, "ip source-route-option")
		}
		if p.IPTearDrop {
			opts = append(opts, "ip tear-drop")
		}
		if p.IPUnknownProtocol {
			opts = append(opts, "ip unknown-protocol")
		}
		if p.IPSpoofing {
			opts = append(opts, "ip spoofing")
		}
		zones := "-"
		if len(bound[name]) > 0 {
			zones = strings.Join(bound[name], ",")
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", name, zones, strings.Join(p.MarkUnenforcedOptions(opts), ", "))
	}
	w.Flush()
	return b.String(), nil
}

func (e *Engine) showZoneProtectionLocked(mode string) (string, error) {
	cfg := e.activeConfigLocked()
	if mode == "configure" {
		cfg = e.Candidate
	}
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
	zones := make([]string, 0, len(zoneSet))
	for z := range zoneSet {
		zones = append(zones, z)
	}
	sort.Strings(zones)
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ZONE\tMAX-SESSIONS\tSESSION-RATE\tSESSION-BURST\tPACKET-RATE\tPACKET-BURST\tANTI-SPOOF\tALLOWED\tSESSION-DROPS\tRATE-DROPS\tPACKET-DROPS\tSPOOF-DROPS")
	for _, z := range zones {
		p := cfg.ZoneProtections[z]
		anti := "off"
		if p.AntiSpoof {
			anti = "on"
		}
		allowed := "-"
		if p.AntiSpoof {
			allowed = strings.Join(cfg.ZoneProtectionAllowedCIDRs(z), ",")
		}
		fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%d\t%d\t%s\t%s\t%d\t%d\t%d\t%d\n",
			z, p.MaxSessions, p.SessionRate, p.SessionBurst, p.PacketRate, p.PacketBurst,
			anti, allowed,
			counters[dataplane.ZoneCounterKey(z, "session-limit-drops")],
			counters[dataplane.ZoneCounterKey(z, "rate-drops")],
			counters[dataplane.ZoneCounterKey(z, "packet-drops")],
			counters[dataplane.ZoneCounterKey(z, "spoof-drops")])
	}
	w.Flush()
	return b.String(), nil
}

func (e *Engine) showPolicyDiagnosticsLocked(mode string) (string, error) {
	cfg := e.activeConfigLocked()
	if mode == "configure" {
		cfg = e.Candidate
	}
	counters, err := e.DP.Counters()
	if err != nil {
		return "", err
	}
	hits := map[string]uint64{}
	for _, p := range cfg.Policies {
		prefix := dataplane.RuleCommentPrefix
		if p.Action == "deny" {
			prefix = dataplane.DenyCommentPrefix
		}
		hits[p.Key()] = counters[prefix+p.CommentKey()]
	}
	diags := cfg.PolicyDiagnostics(hits, e.now())
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "POLICY\tFROM\tTO\tSTATUS\tSHADOWED-BY\tHITS\tREASON")
	for _, d := range diags {
		shadowedBy := "-"
		if d.ShadowedBy != "" {
			shadowedBy = d.ShadowedBy
		}
		h := "-"
		if d.HasHits {
			h = strconv.FormatUint(d.Hits, 10)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", d.Key, d.FromZone, d.ToZone, d.Status, shadowedBy, h, d.Reason)
	}
	w.Flush()
	return b.String(), nil
}

func formatEndpoint(ip, port string) string {
	if ip == "" {
		return "-"
	}
	if port != "" {
		return ip + ":" + port
	}
	return ip
}

func sessionReason(cfg config.Config, s dataplane.Session) string {
	if s.Identifying {
		return "application not identified yet"
	}
	p, ok := cfg.FindPolicy(s.Rule)
	if !ok {
		return "rule no longer present"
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
	q := config.FlowQuery{
		FromZone:        p.FromZone,
		ToZone:          p.ToZone,
		Protocol:        s.Protocol,
		Source:          s.Src,
		Destination:     dst,
		DestinationPort: port,
		// Empty for a session whose policy does not depend on it.
		DynamicApplication: s.Application,
	}
	return cfg.MatchFlow(q).Summary()
}

func (e *Engine) showSuricataLocked() (string, error) {
	cfg := e.activeConfigLocked()
	var b strings.Builder
	state := "disabled"
	if cfg.Suricata.Enabled {
		state = "enabled"
	}
	fmt.Fprintf(&b, "Suricata: %s\n", state)
	fmt.Fprintf(&b, "Mode: %s\n", cfg.Suricata.Mode)
	fmt.Fprintf(&b, "Failure policy: %s\n", cfg.Suricata.EffectiveFailurePolicy())
	inspection := "available"
	if !e.SuricataInspectionOK {
		inspection = "unavailable"
		if e.SuricataInspectionReason != "" {
			inspection += " (" + e.SuricataInspectionReason + ")"
		}
	}
	fmt.Fprintf(&b, "Inspection: %s (failures=%d)\n", inspection, e.SuricataInspectionFailures)
	fmt.Fprintf(&b, "EVE log: %s\n", cfg.Suricata.EveLog)
	fmt.Fprintf(&b, "Block alerts: %v (timeout %ds)\n", cfg.Suricata.BlockAlerts, cfg.Suricata.BlockTimeout)
	fmt.Fprintf(&b, "Blocked sources: %d\n", len(e.SuricataBlocked))
	fmt.Fprintf(&b, "Blocked flows: %d\n", len(e.SuricataFlowBlocks))
	if e.sourceSyncPending || e.flowSyncPending {
		fmt.Fprintf(&b, "Block sync pending: sources=%t flows=%t\n", e.sourceSyncPending, e.flowSyncPending)
	}
	if e.SuricataBlockLatencyCount > 0 {
		avg := e.SuricataBlockLatencySumMs / float64(e.SuricataBlockLatencyCount)
		fmt.Fprintf(&b, "Reactive blocking latency: last=%.3fms max=%.3fms avg=%.3fms count=%d\n",
			e.SuricataBlockLatencyLastMs, e.SuricataBlockLatencyMaxMs, avg, e.SuricataBlockLatencyCount)
	}
	if cfg.Suricata.Mode == config.SuricataModeInline {
		state := "stopped"
		if e.SuricataVerdictServer != nil {
			state = "listening"
		}
		fmt.Fprintf(&b, "Inline verdict socket: %s (%s)\n", cfg.Suricata.VerdictSocket, state)
		fmt.Fprintf(&b, "Inspection timeout: %dms\n", cfg.Suricata.InspectionTimeout)
		evaluator := "missing"
		if e.VerdictEvaluator != nil {
			evaluator = "injected"
		} else if cfg.Suricata.VerdictCommand != "" {
			evaluator = "command " + cfg.Suricata.VerdictCommand
		}
		fmt.Fprintf(&b, "Evaluator: %s\n", evaluator)
		if cfg.Suricata.VerdictCommand != "" {
			fmt.Fprintf(&b, "Verdict command: %s\n", cfg.Suricata.VerdictCommand)
		}
		inspected := 0
		for _, p := range cfg.Policies {
			if p.Inspect && p.Action == "permit" && !p.Inactive {
				inspected++
			}
		}
		fmt.Fprintf(&b, "Inspected policies: %d\n", inspected)
		fmt.Fprintf(&b, "Inline verdicts: requests=%d allow=%d drop=%d failures=%d timeouts=%d\n",
			e.SuricataVerdictRequests, e.SuricataVerdictAllows, e.SuricataVerdictDrops,
			e.SuricataVerdictFailures, e.SuricataVerdictTimeouts)
		fmt.Fprintf(&b, "Inline verdict latency: last=%.3fms max=%.3fms\n",
			e.SuricataVerdictLatencyLastMs, e.SuricataVerdictLatencyMaxMs)
	}
	if len(e.SuricataAlerts) > 0 {
		w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "TIME\tSIGNATURE\tSID\tSEVERITY\tCATEGORY\tSOURCE\tDESTINATION\tACTION")
		for _, a := range e.SuricataAlerts {
			src, dst := a.SrcIP, a.DstIP
			if a.SrcPort != 0 {
				src += ":" + strconv.Itoa(a.SrcPort)
			}
			if a.DstPort != 0 {
				dst += ":" + strconv.Itoa(a.DstPort)
			}
			fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%s\t%s\t%s\t%s\n", a.Timestamp, a.Signature, a.SignatureID, a.Severity, a.Category, src, dst, a.Action)
		}
		w.Flush()
	} else {
		b.WriteString("No Suricata alerts.\n")
	}
	if len(e.SuricataBlocked) > 0 {
		ips := make([]string, 0, len(e.SuricataBlocked))
		for ip := range e.SuricataBlocked {
			ips = append(ips, ip)
		}
		sort.Strings(ips)
		w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "BLOCKED SOURCE\tEXPIRES")
		for _, ip := range ips {
			fmt.Fprintf(w, "%s\t%s\n", ip, e.SuricataBlocked[ip].Format(time.RFC3339))
		}
		w.Flush()
	}
	if len(e.SuricataFlowBlocks) > 0 {
		keys := make([]string, 0, len(e.SuricataFlowBlocks))
		for k := range e.SuricataFlowBlocks {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "BLOCKED FLOW\tEXPIRES")
		for _, k := range keys {
			fb := e.SuricataFlowBlocks[k]
			flow := fmt.Sprintf("%s %s:%d -> %s:%d", fb.Block.Proto, fb.Block.Src, fb.Block.SrcPort, fb.Block.Dst, fb.Block.DstPort)
			fmt.Fprintf(w, "%s\t%s\n", flow, fb.Until.Format(time.RFC3339))
		}
		w.Flush()
	}
	return b.String(), nil
}

func (e *Engine) showThreatFeedsLocked() (string, error) {
	cfg := e.activeConfigLocked()
	if len(cfg.ThreatFeeds) == 0 {
		return "No threat feeds configured.\n", nil
	}
	names := make([]string, 0, len(cfg.ThreatFeeds))
	for name := range cfg.ThreatFeeds {
		names = append(names, name)
	}
	sort.Strings(names)
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "FEED\tURL\tINTERVAL\tENTRIES\tLAST SUCCESS\tLAST ATTEMPT\tUPDATES\tFAILURES\tERROR")
	for _, name := range names {
		feed := cfg.ThreatFeeds[name]
		st := e.ThreatFeeds[name]
		entries := 0
		lastSuccess, lastAttempt, errText := "-", "-", ""
		var updates, failures uint64
		if st != nil && st.URL == feed.URL {
			entries = len(st.Entries)
			lastSuccess = formatFeedTime(st.UpdatedAt)
			lastAttempt = formatFeedTime(st.LastAttempt)
			errText = st.LastError
			updates, failures = st.Updates, st.Failures
		}
		fmt.Fprintf(w, "%s\t%s\t%ds\t%d\t%s\t%s\t%d\t%d\t%s\n",
			name, feed.URL, feed.Interval, entries, lastSuccess, lastAttempt, updates, failures, errText)
	}
	w.Flush()
	return b.String(), nil
}

func (e *Engine) showIKELocked(filter string) (string, error) {
	cfg := e.activeConfigLocked()
	var b strings.Builder
	if filter == "" || filter == "proposals" {
		w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "IKE-PROPOSAL\tENCRYPTION\tHASH\tDH-GROUP\tLIFETIME")
		names := make([]string, 0, len(cfg.IKEProposals))
		for name := range cfg.IKEProposals {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			p := cfg.IKEProposals[name]
			if p == nil {
				continue
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\n", name, p.EncryptionAlgorithm, p.HashAlgorithm, p.DHGroup, p.LifetimeSeconds)
		}
		w.Flush()
		if len(names) == 0 {
			b.WriteString("No IKE proposals.\n")
		}
	}
	if filter == "" || filter == "policies" {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "IKE-POLICY\tPROPOSALS\tAUTH\tCERTIFICATE")
		names := make([]string, 0, len(cfg.IKEPolicies))
		for name := range cfg.IKEPolicies {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			p := cfg.IKEPolicies[name]
			if p == nil {
				continue
			}
			auth := p.EffectiveAuthMethod()
			cert := "-"
			if auth == "rsa-sig" {
				cert = p.CertificateFile
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", name, strings.Join(p.Proposals, ","), auth, cert)
		}
		w.Flush()
		if len(names) == 0 {
			b.WriteString("No IKE policies.\n")
		}
	}
	if filter == "" || filter == "gateways" {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "IKE-GATEWAY\tPOLICY\tINTERFACE\tLOCAL\tREMOTE\tNAT-T\tROLE")
		names := make([]string, 0, len(cfg.IKEGateways))
		for name := range cfg.IKEGateways {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			g := cfg.IKEGateways[name]
			if g == nil {
				continue
			}
			natt := "enabled"
			if g.DisableNATTraversal {
				natt = "disabled"
			} else if g.UDPEncapsulation {
				natt = "enabled+udp-encap"
			}
			role := "responder"
			if g.Initiator {
				role = "initiator"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", name, g.Policy, g.LocalInterface, g.LocalAddress, g.RemoteAddress, natt, role)
		}
		w.Flush()
		if len(names) == 0 {
			b.WriteString("No IKE gateways.\n")
		}
	}
	if filter == "" || filter == "remote-access" {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "CLIENT\tGATEWAY\tIPSEC-POLICY\tCLIENT-ID\tCLIENT-ADDRESS\tLOCAL-SUBNET\tZONE\tSTATE\tTUNNEL")
		names := make([]string, 0, len(cfg.IKERemoteAccesses))
		for name := range cfg.IKERemoteAccesses {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			ra := cfg.IKERemoteAccesses[name]
			if ra == nil {
				continue
			}
			state := "active"
			if ra.Revoked {
				state = "revoked"
			} else if ra.Disabled {
				state = "disabled"
			}
			clientID := ra.ClientID
			if clientID == "" {
				clientID = "-"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", name, ra.Gateway, ra.IPsecPolicy, clientID, ra.ClientAddress, ra.LocalSubnet, ra.Zone, state, "ipsec-ra_"+name)
		}
		w.Flush()
		if len(names) == 0 {
			b.WriteString("No IKE remote-access clients.\n")
		}
	}
	return b.String(), nil
}

func (e *Engine) showIPsecLocked(details bool) (string, error) {
	cfg := e.activeConfigLocked()
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "PROFILE\tZONE\tINTERFACE\tLOCAL\tREMOTE\tLOCAL-SUBNET\tREMOTE-SUBNET\tAUTH\tNAT-T\tROLE\tTUNNEL")
	for _, p := range cfg.EffectiveIPsecProfiles() {
		role := "responder"
		if p.Initiator {
			role = "initiator"
		}
		auth := p.EffectiveAuthMethod()
		natt := "enabled"
		if p.DisableNATTraversal {
			natt = "disabled"
		} else if p.UDPEncapsulation {
			natt = "enabled+udp-encap"
		}
		selectors := p.Selectors()
		var locals, remotes []string
		for _, sel := range selectors {
			locals = append(locals, sel.Local)
			remotes = append(remotes, sel.Remote)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", p.Name, p.Zone, p.Interface, p.LocalAddress, p.RemoteAddress, strings.Join(locals, ","), strings.Join(remotes, ","), auth, natt, role, p.TunnelInterface())
	}
	w.Flush()
	status, err := e.DP.IPsecStatus(details)
	if err != nil {
		fmt.Fprintf(&b, "IPsec status unavailable: %v\n", err)
		return b.String(), nil
	}
	b.WriteString("\nIKEv2 SAs:\n")
	b.WriteString(status)
	return b.String(), nil
}

func (e *Engine) showNATLocked() (string, error) {
	cfg := e.activeConfigLocked()
	counters, err := e.DP.Counters()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "NAT RULE\tTYPE\tZONES\tMATCH\tTRANSLATION\tATTEMPTS")
	for _, n := range cfg.NATRules {
		zones := n.FromZone + "->" + n.ToZone
		if n.Kind == "static" {
			zones = n.ExternalZone + "<->" + n.InternalZone
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\n",
			n.Name, n.Kind, zones, cfg.NATMatchText(n), cfg.NATTranslationText(n),
			counters[dataplane.NATCommentPrefix+n.Name])
	}
	w.Flush()
	if st, err := e.DP.ConntrackStats(); err == nil {
		fmt.Fprintf(&b, "NAT translation failures: %d (conntrack insert_failed)\n", st.TranslationFailures())
	}
	b.WriteString(e.sourceNATInterfaceTextLocked(cfg))
	return b.String(), nil
}

// sourceNATInterfaceTextLocked lists, for the rules with source-nat
// interface, the address a new session gets on each interface of their output
// zones. The addresses come from the data plane, which is what translates.
func (e *Engine) sourceNATInterfaceTextLocked(cfg config.Config) string {
	used := false
	for _, n := range cfg.NATRules {
		used = used || n.TranslateSourceInterface
	}
	if !used {
		return ""
	}
	var b strings.Builder
	b.WriteString("\nSource NAT interface addresses:\n")
	dp, ok := e.DP.(interface {
		SourceNATInterfaces() (dataplane.SourceNATInterfaceStatus, error)
	})
	if !ok {
		b.WriteString("  not reported by this data plane\n")
		return b.String()
	}
	st, err := dp.SourceNATInterfaces()
	if err != nil {
		fmt.Fprintf(&b, "  unavailable: %v\n", err)
		return b.String()
	}
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "INTERFACE\tZONE\tADDRESS")
	for _, row := range st.Interfaces {
		addr := row.Address
		if addr == "" {
			addr = "none (packets are dropped)"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", row.Interface, row.Zone, addr)
	}
	w.Flush()
	if e.scope == nil || e.scope.lsys == "" {
		// The counter is not kept per logical system.
		fmt.Fprintf(&b, "Packets dropped without an interface address: %d\n", st.NoAddressDrops)
	}
	return b.String()
}

// showPolicyMatchLocked answers show security policy-match and show security
// match-policies. The two differ only in how parse reads their arguments; the
// lookup and the output are the same.
func (e *Engine) showPolicyMatchLocked(args []string, mode string, parse func([]string) (config.FlowQuery, error)) (string, error) {
	cfg := e.activeConfigLocked()
	if mode == "configure" {
		cfg = e.Candidate
	}
	q, err := parse(args)
	if err != nil {
		return "", err
	}
	zones := map[string]bool{}
	for _, z := range cfg.Zones {
		zones[z] = true
	}
	if !zones[q.FromZone] {
		return "", fmt.Errorf("undefined from-zone %q", q.FromZone)
	}
	if q.ToZone != config.LocalZone && !zones[q.ToZone] {
		return "", fmt.Errorf("undefined to-zone %q", q.ToZone)
	}
	res := cfg.MatchFlow(q)
	return config.RenderMatchResult(q, res), nil
}

// checkQueryApplication checks the application a policy lookup is asked for.
// A lookup without one is the lookup for the first packet of a flow.
func checkQueryApplication(name string) error {
	if _, ok := config.LookupDynamicApplication(name); !ok {
		return fmt.Errorf("unsupported dynamic-application %q (want one of %s)", name, strings.Join(config.DynamicApplicationNames(), ", "))
	}
	return nil
}

func parseFlowQuery(args []string) (config.FlowQuery, error) {
	q := config.FlowQuery{}
	for i := 0; i < len(args); i += 2 {
		if i+1 >= len(args) {
			return q, fmt.Errorf("missing value for %q", args[i])
		}
		key, val := args[i], args[i+1]
		switch key {
		case "from-zone", "from":
			q.FromZone = val
		case "to-zone", "to":
			q.ToZone = val
		case "protocol", "proto":
			q.Protocol = val
		case "source", "source-address":
			q.Source = val
		case "destination", "destination-address":
			q.Destination = val
		case "destination-port", "port":
			n, err := strconv.Atoi(val)
			if err != nil {
				return q, fmt.Errorf("destination-port must be an integer")
			}
			q.DestinationPort = n
		case "dynamic-application":
			if err := checkQueryApplication(val); err != nil {
				return q, err
			}
			q.DynamicApplication = val
		default:
			return q, fmt.Errorf("unknown policy-match keyword %q", key)
		}
	}
	if q.FromZone == "" || q.ToZone == "" || q.Protocol == "" || q.Source == "" || q.Destination == "" {
		return q, fmt.Errorf("usage: show security policy-match from-zone <zone> to-zone <zone> protocol <tcp|udp|icmp|icmpv6> source <ip> destination <ip> [destination-port <port>] [dynamic-application <application>]")
	}
	if net.ParseIP(q.Source) == nil {
		return q, fmt.Errorf("invalid source address %q", q.Source)
	}
	if net.ParseIP(q.Destination) == nil {
		return q, fmt.Errorf("invalid destination address %q", q.Destination)
	}
	switch q.Protocol {
	case "tcp", "udp":
		if q.DestinationPort < 1 || q.DestinationPort > 65535 {
			return q, fmt.Errorf("destination-port 1..65535 is required for %s", q.Protocol)
		}
	case "icmp", "icmpv6":
		if q.DestinationPort != 0 {
			return q, fmt.Errorf("destination-port is not valid for %s", q.Protocol)
		}
	default:
		return q, fmt.Errorf("unsupported protocol %q (want tcp, udp, icmp or icmpv6)", q.Protocol)
	}
	return q, nil
}

const matchPoliciesUsage = "usage: show security match-policies from-zone <zone> to-zone <zone> source-ip <ip> destination-ip <ip> [source-port <port>] [destination-port <port>] protocol <tcp|udp|icmp|icmp6|6|17|1|58> [dynamic-application <application>]"

// parseMatchPoliciesQuery reads the arguments of show security match-policies,
// which are named as on Junos, into the flow query that show security
// policy-match evaluates. A policy does not match on the source port, so the
// port is checked and otherwise unused.
func parseMatchPoliciesQuery(args []string) (config.FlowQuery, error) {
	q := config.FlowQuery{}
	seen := map[string]bool{}
	var protocol string
	for i := 0; i < len(args); i += 2 {
		key, err := resolveToken(args[i], "from-zone", "to-zone", "source-ip", "destination-ip", "source-port", "destination-port", "protocol", "dynamic-application")
		if err != nil {
			switch args[i] {
			case "global", "result-count", "source-identity", "source-end-user-profile", "url-category", "tenant", "logical-system", "root-logical-system":
				return q, fmt.Errorf("show security match-policies does not support %s", args[i])
			}
			return q, fmt.Errorf("show security match-policies: %v\n%s", err, matchPoliciesUsage)
		}
		if seen[key] {
			return q, fmt.Errorf("%s is given twice", key)
		}
		seen[key] = true
		if i+1 >= len(args) {
			return q, fmt.Errorf("missing value for %s", key)
		}
		val := args[i+1]
		switch key {
		case "from-zone":
			q.FromZone = val
		case "to-zone":
			q.ToZone = val
		case "source-ip":
			if net.ParseIP(val) == nil {
				return q, fmt.Errorf("invalid source-ip %q", val)
			}
			q.Source = val
		case "destination-ip":
			if net.ParseIP(val) == nil {
				return q, fmt.Errorf("invalid destination-ip %q", val)
			}
			q.Destination = val
		case "source-port", "destination-port":
			n, err := strconv.Atoi(val)
			if err != nil || n < 1 || n > 65535 {
				return q, fmt.Errorf("%s must be 1..65535, got %q", key, val)
			}
			if key == "destination-port" {
				q.DestinationPort = n
			}
		case "dynamic-application":
			if err := checkQueryApplication(val); err != nil {
				return q, err
			}
			q.DynamicApplication = val
		case "protocol":
			protocol = val
			switch strings.ToLower(val) {
			case "tcp", "6":
				q.Protocol = "tcp"
			case "udp", "17":
				q.Protocol = "udp"
			case "icmp", "1":
				q.Protocol = "icmp"
			case "icmp6", "icmpv6", "58":
				q.Protocol = "icmpv6"
			default:
				return q, fmt.Errorf("unsupported protocol %q (want tcp, udp, icmp, icmp6 or the number 6, 17, 1 or 58)", val)
			}
		}
	}
	for _, key := range []string{"from-zone", "to-zone", "source-ip", "destination-ip", "protocol"} {
		if !seen[key] {
			return q, fmt.Errorf("%s is required\n%s", key, matchPoliciesUsage)
		}
	}
	srcV4 := net.ParseIP(q.Source).To4() != nil
	if dstV4 := net.ParseIP(q.Destination).To4() != nil; srcV4 != dstV4 {
		return q, fmt.Errorf("source-ip %s and destination-ip %s are not of the same address family", q.Source, q.Destination)
	}
	switch q.Protocol {
	case "tcp", "udp":
		if !seen["destination-port"] {
			return q, fmt.Errorf("destination-port is required for protocol %s\n%s", protocol, matchPoliciesUsage)
		}
	case "icmp":
		if !srcV4 {
			return q, fmt.Errorf("protocol %s is IPv4 only; use icmp6 for %s", protocol, q.Source)
		}
		q.DestinationPort = 0
	case "icmpv6":
		if srcV4 {
			return q, fmt.Errorf("protocol %s is IPv6 only; use icmp for %s", protocol, q.Source)
		}
		q.DestinationPort = 0
	}
	return q, nil
}

func (e *Engine) showAddressBooksLocked() (string, error) {
	cfg := e.activeConfigLocked()
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ADDRESS\tTYPE\tENTRY")
	namedNames := make([]string, 0, len(cfg.NamedAddresses))
	for name := range cfg.NamedAddresses {
		namedNames = append(namedNames, name)
	}
	sort.Strings(namedNames)
	for _, name := range namedNames {
		addr := cfg.NamedAddresses[name]
		entries := append([]string(nil), addr.Addresses...)
		sort.Strings(entries)
		for _, entry := range entries {
			fmt.Fprintf(w, "%s\taddress\t%s\n", name, entry)
		}
		dnsNames := append([]string(nil), addr.DNSNames...)
		sort.Strings(dnsNames)
		for _, dns := range dnsNames {
			resolved := strings.Join(cfg.DNSResolved[dns], ",")
			if resolved == "" {
				resolved = "(unresolved)"
			}
			fmt.Fprintf(w, "%s\tdns-name\t%s -> %s\n", name, dns, resolved)
		}
	}
	setNames := make([]string, 0, len(cfg.AddressSets))
	for name := range cfg.AddressSets {
		setNames = append(setNames, name)
	}
	sort.Strings(setNames)
	for _, name := range setNames {
		members := append([]string(nil), cfg.AddressSets[name].Members...)
		sort.Strings(members)
		fmt.Fprintf(w, "%s\taddress-set\t%s\n", name, strings.Join(members, ","))
	}
	names := make([]string, 0, len(cfg.AddressBooks))
	for name := range cfg.AddressBooks {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		entries := append([]string(nil), cfg.AddressBooks[name]...)
		sort.Strings(entries)
		if len(entries) == 0 {
			fmt.Fprintf(w, "%s\taddress-book\t(none)\n", name)
			continue
		}
		for _, entry := range entries {
			fmt.Fprintf(w, "%s\taddress-book\t%s\n", name, entry)
		}
	}
	w.Flush()
	return b.String(), nil
}

func (e *Engine) showApplicationsLocked() (string, error) {
	cfg := e.activeConfigLocked()
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "APPLICATION\tPROTOCOL\tPORT")
	names := make([]string, 0, len(cfg.Applications))
	for name := range cfg.Applications {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		app := cfg.Applications[name]
		port := "-"
		if app.DestinationPort != 0 {
			port = strconv.Itoa(app.DestinationPort)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", name, app.Protocol, port)
	}
	w.Flush()
	fmt.Fprintln(&b, "APPLICATION-SET\tAPPLICATION")
	setNames := make([]string, 0, len(cfg.ApplicationSets))
	for name := range cfg.ApplicationSets {
		setNames = append(setNames, name)
	}
	sort.Strings(setNames)
	w = tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	for _, name := range setNames {
		members := append([]string(nil), cfg.ApplicationSets[name].Members...)
		sort.Strings(members)
		if len(members) == 0 {
			fmt.Fprintf(w, "%s\t(none)\n", name)
			continue
		}
		for _, member := range members {
			fmt.Fprintf(w, "%s\t%s\n", name, member)
		}
	}
	w.Flush()
	fmt.Fprintln(&b, "BUILTIN APPLICATION\tPROTOCOL\tPORT")
	w = tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	for _, name := range config.BuiltinApplications() {
		app, _ := cfg.LookupApplication(name)
		port := "-"
		if app.DestinationPort != 0 {
			port = strconv.Itoa(app.DestinationPort)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", name, app.Protocol, port)
	}
	w.Flush()
	return b.String(), nil
}

func (e *Engine) showEventsLocked() (string, error) {
	if len(e.RecentEvents) == 0 {
		return "No session events.", nil
	}
	// The application column appears once an event carries one.
	applications := false
	for _, ev := range e.RecentEvents {
		applications = applications || ev.Application != ""
	}
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	if applications {
		fmt.Fprintln(w, "SEQ\tEVENT\tPROTOCOL\tSOURCE\tDESTINATION\tRULE\tAPPLICATION\tREASON\tTIMESTAMP")
	} else {
		fmt.Fprintln(w, "SEQ\tEVENT\tPROTOCOL\tSOURCE\tDESTINATION\tRULE\tREASON\tTIMESTAMP")
	}
	for _, ev := range e.RecentEvents {
		src := ev.Src
		if ev.SrcPort != "" {
			src += ":" + ev.SrcPort
		}
		dst := ev.Dst
		if ev.DstPort != "" {
			dst += ":" + ev.DstPort
		}
		if applications {
			application := ev.Application
			if application == "" {
				application = "-"
			}
			fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\n", ev.Seq, ev.Kind, ev.Protocol, src, dst, ev.Rule, application, ev.Reason, ev.Timestamp)
			continue
		}
		fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%d\n", ev.Seq, ev.Kind, ev.Protocol, src, dst, ev.Rule, ev.Reason, ev.Timestamp)
	}
	w.Flush()
	return b.String(), nil
}

// showConfigurationLocked shows the configuration or the part of it at a
// path: show configuration [<path>] [| display set]. Operational mode shows
// the committed configuration; configuration mode shows the candidate, with
// the path taken below the current edit level.
func (e *Engine) showConfigurationLocked(args []string, mode string, ctx []string) (string, error) {
	const usage = "usage: show configuration [<path>] [| display set|json|xml]"
	path, display := args, []string(nil)
	for i, tok := range args {
		if tok == "|" {
			path, display = args[:i], args[i+1:]
			break
		}
	}
	asSet := false
	if display != nil {
		if len(display) != 2 {
			return "", fmt.Errorf("%s", usage)
		}
		if kw, err := resolveToken(display[0], "display"); err != nil || kw != "display" {
			return "", fmt.Errorf("%s", usage)
		}
		if kw, err := resolveToken(display[1], "set"); err != nil || kw != "set" {
			return "", fmt.Errorf("%s", usage)
		}
		asSet = true
	}
	cfg := e.activeConfigLocked()
	if mode == "configure" {
		cfg = e.Candidate
	} else {
		ctx = nil
	}
	if len(path) == 0 {
		if asSet {
			return cfg.RenderSetMasked(ctx), nil
		}
		return cfg.RenderSubtree(ctx), nil
	}
	hier, set, err := cfg.RenderPath(ctx, path)
	if err != nil {
		return "", err
	}
	if asSet {
		return set, nil
	}
	return hier, nil
}

// ClientInfo is what a management client reports about its own program.
type ClientInfo struct {
	Version string
	Commit  string
}

// SetClient records what the client of a CLI connection reported, for
// show version. An empty report leaves the earlier one in place.
func (e *Engine) SetClient(owner string, info ClientInfo) {
	if owner == "" || info.Version == "" {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.clients == nil {
		e.clients = map[string]ClientInfo{}
	}
	e.clients[owner] = info
}

// BeginSession records a CLI connection. A private candidate belongs to a
// connection and ends with it.
func (e *Engine) BeginSession(owner string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.sessions == nil {
		e.sessions = map[string]bool{}
	}
	e.sessions[owner] = true
}

// EndSession releases what a CLI connection holds when it closes: the
// configuration lock, with the uncommitted changes of configure exclusive,
// and the private candidate.
func (e *Engine) EndSession(owner string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.leaveConfigureLocked(owner)
	delete(e.private, owner)
	delete(e.sessions, owner)
	delete(e.clients, owner)
}

// showVersionLocked reports the versions of the parts of the firewall. The
// daemon and the client are separate programs and can be of different
// versions; the client line is present when the client reported itself. The
// VPP lines come from the running VPP and say so when it does not answer.
func (e *Engine) showVersionLocked() string {
	var b strings.Builder
	hostname := e.activeConfigLocked().Hostname
	if hostname == "" {
		hostname = "(unset)"
	}
	orUnknown := func(s string) string {
		if s == "" {
			return "unknown"
		}
		return s
	}
	fmt.Fprintf(&b, "Hostname: %s\n", hostname)
	b.WriteString("Product: arca-firewall\n")
	fmt.Fprintf(&b, "arca-firewalld version: %s\n", orUnknown(e.Version))
	if client, ok := e.clients[e.execOwner]; ok {
		line := client.Version
		if client.Commit != "" && client.Commit != e.BuildCommit {
			line += " (commit " + client.Commit + ")"
		}
		fmt.Fprintf(&b, "arcafwctl version: %s\n", line)
	}
	fmt.Fprintf(&b, "Git commit: %s\n", orUnknown(e.BuildCommit))
	fmt.Fprintf(&b, "Build: %s\n", buildinfo.Toolchain())
	vpp, plugin := "unavailable (the data plane backend does not report versions)", ""
	if dp, ok := e.DP.(interface {
		Versions() (dataplane.Versions, error)
	}); ok {
		v, err := dp.Versions()
		switch {
		case err != nil:
			vpp = "unavailable (VPP does not answer)"
			plugin = vpp
		default:
			vpp = orUnknown(v.VPP)
			plugin = v.Plugin
			if plugin == "" {
				plugin = "not loaded"
			}
		}
	}
	fmt.Fprintf(&b, "VPP version: %s\n", vpp)
	if plugin == "" {
		plugin = vpp
	}
	fmt.Fprintf(&b, "VPP plugin version: %s\n", plugin)
	return b.String()
}

func (e *Engine) showStatusLocked() (string, error) {
	var b strings.Builder
	hostname := e.activeConfigLocked().Hostname
	if hostname == "" {
		hostname = "(unset)"
	}
	fmt.Fprintf(&b, "Hostname: %s\n", hostname)
	if e.Version != "" {
		fmt.Fprintf(&b, "Version: %s\n", e.Version)
	}
	fmt.Fprintf(&b, "Configuration schema: %d\n", e.activeConfigLocked().SchemaVersion)
	switch {
	case e.lockOwner != "" && e.lockOwner == e.exclusiveOwner:
		fmt.Fprintf(&b, "Configuration lock: %s (exclusive)\n", e.lockOwner)
	case e.lockOwner != "":
		fmt.Fprintf(&b, "Configuration lock: %s\n", e.lockOwner)
	}
	if len(e.private) > 0 {
		fmt.Fprintf(&b, "Private configuration sessions: %d\n", len(e.private))
	}
	if e.Pending != nil {
		remaining := time.Until(e.Pending.Deadline)
		if remaining < 0 {
			remaining = 0
		}
		fmt.Fprintf(&b, "Configuration: confirmed commit pending (rollback in %s)\n", remaining.Round(time.Second))
		fmt.Fprintf(&b, "Rollback deadline: %s\n", e.Pending.Deadline.Format(time.RFC3339))
	} else {
		b.WriteString("Configuration: committed\n")
	}
	fmt.Fprintf(&b, "Configuration revision: %d\n", e.currentRevisionLocked())
	if e.candidateChangedLocked() {
		b.WriteString("Candidate: uncommitted changes\n")
	} else {
		b.WriteString("Candidate: no uncommitted changes\n")
	}
	fmt.Fprintf(&b, "Forwarding stopped (fail-closed): %v\n", e.FailClosed)
	if e.LastError != "" {
		fmt.Fprintf(&b, "Last error: %s\n", e.LastError)
	}
	if st, err := e.DP.ConntrackStats(); err == nil {
		fmt.Fprintf(&b, "Conntrack sessions: %d/%d (insert_failed=%d drop=%d early_drop=%d)\n", st.Count, st.Max, st.InsertFailed, st.Drop, st.EarlyDrop)
		fmt.Fprintf(&b, "NAT translation failures: %d\n", st.TranslationFailures())
	}
	if cfg := e.activeConfigLocked(); cfg.Suricata.Enabled {
		inspection := "available"
		if !e.SuricataInspectionOK {
			inspection = "unavailable"
		}
		fmt.Fprintf(&b, "Suricata: enabled (mode=%s inspection=%s alerts=%d blocked=%d flows=%d)\n",
			cfg.Suricata.Mode, inspection, len(e.SuricataAlerts), len(e.SuricataBlocked), len(e.SuricataFlowBlocks))
	}
	if cfg := e.activeConfigLocked(); len(cfg.ThreatFeeds) > 0 {
		entries := 0
		for name, feed := range cfg.ThreatFeeds {
			if st := e.ThreatFeeds[name]; st != nil && st.URL == feed.URL {
				entries += len(st.Entries)
			}
		}
		fmt.Fprintf(&b, "Threat feeds: %d feeds (%d entries)\n", len(cfg.ThreatFeeds), entries)
	}
	if cfg := e.activeConfigLocked(); cfg.Routing != nil {
		state := "disabled"
		if cfg.Routing.FRR.Enabled {
			state = "enabled"
		}
		fmt.Fprintf(&b, "Routing: %s (routes=%d changes=%d)\n", state, len(e.RouteTable.Entries()), e.RouteChangesTotal)
		if e.RoutingError != "" {
			fmt.Fprintf(&b, "Routing error: %s\n", e.RoutingError)
		}
		if len(cfg.Routing.WANLinks) > 0 || len(cfg.Routing.PolicyBasedRoutes) > 0 {
			var states []routing.WANState
			if e.WANMonitor != nil {
				states = e.WANMonitor.States()
			}
			up := 0
			for _, st := range states {
				if st.Healthy {
					up++
				}
			}
			fmt.Fprintf(&b, "WAN: links=%d up=%d pbr=%d\n", len(states), up, len(cfg.Routing.PolicyBasedRoutes))
			if e.WANError != "" {
				fmt.Fprintf(&b, "WAN error: %s\n", e.WANError)
			}
		}
	}
	if e.HAStatus != nil {
		if text, enabled, _ := e.HAStatus(); enabled {
			b.WriteString(text)
			if !strings.HasSuffix(text, "\n") {
				b.WriteString("\n")
			}
		}
	}
	return b.String(), nil
}

func (e *Engine) validateInlineEvaluatorLocked(cfg config.Config) error {
	if !cfg.Suricata.Enabled || cfg.Suricata.Mode != config.SuricataModeInline {
		return nil
	}
	if e.VerdictEvaluator != nil {
		return nil
	}
	cmd := strings.TrimSpace(cfg.Suricata.VerdictCommand)
	if cmd == "" {
		return fmt.Errorf("suricata inline IPS evaluator is missing: set verdict-command")
	}
	if err := config.CheckCommandFile(cmd); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("suricata inline IPS evaluator %q is missing: %v", cmd, err)
		}
		return fmt.Errorf("suricata inline IPS evaluator %q is not executable as root: %v", cmd, err)
	}
	return nil
}

// checkPendingDirectLocked refuses an operation that replaces the confirmed
// configuration without going through the candidate while a confirmed commit
// is pending: the deadline would return to a configuration that the operation
// has replaced.
func (e *Engine) checkPendingDirectLocked() error {
	if e.Pending != nil {
		return fmt.Errorf("configuration conflict: confirmed commit pending; confirm or roll back first")
	}
	return nil
}

func (e *Engine) commitLocked(tokens []string, author string) (string, error) {
	comment := ""
	if len(tokens) >= 2 {
		sub, err := resolveToken(tokens[1], "check", "confirmed", "and-quit", "comment")
		if err != nil {
			return "", fmt.Errorf("usage: commit | commit check | commit confirmed [minutes] | commit and-quit | commit comment <text>")
		}
		tokens = append([]string(nil), tokens...)
		tokens[1] = sub
		switch sub {
		case "and-quit":
			if len(tokens) != 2 {
				return "", fmt.Errorf("usage: commit and-quit")
			}
			tokens = tokens[:1]
		case "comment":
			if len(tokens) < 3 {
				return "", fmt.Errorf("usage: commit comment <text>")
			}
			comment = strings.Join(tokens[2:], " ")
			tokens = tokens[:1]
		}
	}
	// set and delete edit the candidate in place. Fill in the defaults here,
	// as load and the API paths do when they store a candidate.
	e.Candidate.EnsureDefaults()
	e.Candidate.Normalize()
	if len(tokens) >= 2 && tokens[1] == "check" {
		if len(tokens) > 2 && tokens[2] != "detail" {
			return "", fmt.Errorf("usage: commit check [detail]")
		}
		if len(tokens) > 3 {
			return "", fmt.Errorf("usage: commit check [detail]")
		}
		if err := e.validateCommitLocked(e.Candidate); err != nil {
			return "", fmt.Errorf("configuration check failed: %w", err)
		}
		if len(tokens) == 3 && tokens[2] == "detail" {
			committed := e.Committed.Clone()
			committed.EnsureDefaults()
			committed.Normalize()
			candidate := e.Candidate.Clone()
			candidate.EnsureDefaults()
			candidate.Normalize()
			e.resolveConfigDNS(&candidate, committed.DNSResolved)
			sessions, err := e.DP.Sessions(committed)
			if err != nil {
				return "", fmt.Errorf("configuration check detail: list sessions: %w", err)
			}
			report := config.AnalyzePolicyImpact(committed, candidate, impactSessions(committed, sessions), e.now())
			out := "configuration check succeeds\n" + report.Render()
			tests := candidate.RunPolicyTests(e.now())
			if len(tests.Results) > 0 {
				out += tests.Render()
				if tests.Failed > 0 {
					return out, fmt.Errorf("policy regression tests failed: %s", tests.FailedSummary())
				}
			}
			return out, nil
		}
		return "configuration check succeeds", nil
	}
	if len(tokens) >= 2 && tokens[1] == "confirmed" {
		if len(tokens) > 3 {
			return "", fmt.Errorf("usage: commit confirmed [minutes]")
		}
		minutes := 10
		if len(tokens) == 3 {
			var err error
			minutes, err = strconv.Atoi(tokens[2])
			if err != nil || minutes <= 0 {
				return "", fmt.Errorf("commit confirmed minutes must be a positive integer")
			}
		}
		if err := e.validateCommitLocked(e.Candidate); err != nil {
			return "", fmt.Errorf("configuration check failed: %w", err)
		}
		previousActive := e.activeConfigLocked()
		next := e.Candidate.Clone()
		e.resolveConfigDNS(&next, previousActive.DNSResolved)
		// The deadline returns to the last confirmed configuration. A
		// confirmed commit that follows another one keeps that target and
		// starts the time again. When the apply fails, the earlier
		// confirmation stays pending with its deadline.
		rollbackTarget := e.Committed.Clone()
		if e.Pending != nil {
			rollbackTarget = e.Pending.Previous.Clone()
		}
		if err := e.applyWithRestore(next, previousActive); err != nil {
			return "", err
		}
		e.applySeq++
		now := time.Now()
		e.Pending = &PendingCommit{
			Deadline:  now.Add(time.Duration(minutes) * e.confirmMinute()),
			Minutes:   minutes,
			Previous:  rollbackTarget,
			Applied:   next.Clone(),
			Author:    e.normalizeAuthor(author, ""),
			AppliedAt: e.now(),
		}
		e.Candidate = next.Clone()
		e.lastDynamicSig = dynamicSignature(e.activeConfigLocked(), e.now())
		e.configureTelemetryLocked()
		e.syncRuntimeLocked()
		e.schedulePendingLocked()
		if err := e.persistLocked(); err != nil {
			return "", fmt.Errorf("persist state: %w", err)
		}
		e.Logger.Printf("commit confirmed applied; rollback in %d minute(s)", minutes)
		return fmt.Sprintf("commit confirmed applied; will roll back in %d minute(s) unless confirmed", minutes), nil
	}
	if len(tokens) != 1 {
		return "", fmt.Errorf("usage: commit | commit check | commit confirmed [minutes]")
	}
	if err := e.validateCommitLocked(e.Candidate); err != nil {
		return "", fmt.Errorf("configuration check failed: %w", err)
	}
	previousActive := e.activeConfigLocked()
	next := e.Candidate.Clone()
	e.resolveConfigDNS(&next, previousActive.DNSResolved)
	if err := e.applyWithRestore(next, previousActive); err != nil {
		return "", err
	}
	e.applySeq++
	e.Committed = next.Clone()
	e.externalIdentities = map[string]externalIdentity{}
	e.Candidate = e.Committed.Clone()
	e.lastDynamicSig = dynamicSignature(e.activeConfigLocked(), e.now())
	e.configureTelemetryLocked()
	e.syncRuntimeLocked()
	if comment == "" {
		comment = "commit"
	}
	e.appendRevisionLocked(author, comment)
	if e.Pending != nil {
		if e.timer != nil {
			e.timer.Stop()
			e.timer = nil
		}
		e.Pending = nil
	}
	if err := e.persistLocked(); err != nil {
		return "", fmt.Errorf("persist state: %w", err)
	}
	e.Logger.Printf("commit complete")
	return "commit complete", nil
}

func (e *Engine) rollbackCommandLocked(tokens []string) (string, error) {
	if len(tokens) == 2 && strings.EqualFold(tokens[1], "rescue") {
		return e.rescueRollbackLocked()
	}
	if len(tokens) >= 2 && strings.EqualFold(tokens[1], "load") {
		if len(tokens) != 3 {
			return "", fmt.Errorf("usage: rollback load <revision>")
		}
		n, err := strconv.Atoi(tokens[2])
		if err != nil || n < 0 {
			return "", fmt.Errorf("usage: rollback load <revision>")
		}
		if n == 0 {
			return e.resetCandidateLocked(), nil
		}
		target, err := e.revisionConfigLocked(n)
		if err != nil {
			return "", err
		}
		e.Candidate = target.Clone()
		return fmt.Sprintf("candidate loaded from rollback %d", n), nil
	}
	if len(tokens) >= 2 {
		n, err := strconv.Atoi(tokens[1])
		if err != nil || n < 0 {
			return "", fmt.Errorf("usage: rollback [revision] | rollback load <revision>")
		}
		if n == 0 {
			return e.resetCandidateLocked(), nil
		}
		target, err := e.revisionConfigLocked(n)
		if err != nil {
			return "", err
		}
		e.Candidate = target.Clone()
		return fmt.Sprintf("candidate loaded from rollback %d", n), nil
	}
	if e.Pending != nil {
		if err := e.rollbackActiveLocked(); err != nil {
			return "", fmt.Errorf("rollback failed: %w", err)
		}
		return "rollback complete", nil
	}
	return e.resetCandidateLocked(), nil
}

// resetCandidateLocked discards the uncommitted changes: the candidate is
// the configuration in operation again.
func (e *Engine) resetCandidateLocked() string {
	e.Candidate = e.activeConfigLocked().Clone()
	if e.Pending != nil {
		return "candidate reset to the running configuration; the confirmed commit is still pending"
	}
	return "candidate reset to committed configuration"
}

const helpText = `Commands:
  configure                         enter configuration mode and take the configuration lock
  configure exclusive               the same; uncommitted changes are discarded on exit
  configure private                 edit a private candidate; commit merges it into the running configuration
  update                            bring the private candidate up to date with later commits
  edit <path> / up / top            navigate any configuration hierarchy (interactive)
  show                              show candidate (config mode) or active configuration
  show | compare                    diff candidate against the running configuration
  show configuration | display set  render scoped candidate/active configuration as set commands
  show configuration <path> [| display set]  show one part: committed in operational mode, candidate below the edit level in configuration mode
  show ... | match|except <regex> | count  filter show output
  run show <command>                run an operational show command from configuration mode
  set security zones security-zone <name> [interfaces <iface>]
  set security zones security-zone <name> protection max-sessions <n> | session-rate <n> | session-burst <n> | packet-rate <n> | packet-burst <n> | anti-spoof | allowed-source <cidr|name>
  delete security zones security-zone <name> protection [field]
  delete security zones security-zone <name> [interfaces <iface>]
  set security policies from-zone <src> to-zone <dst> policy <name> [match ...] [then <permit|deny> | then log <session-init|session-close>]
  set security policies ... policy <name> description <text> | scheduler-name <schedule>
  delete security policies from-zone <src> to-zone <dst> policy <name> [match [field...] | then [log ...] | description | scheduler-name]
  activate|deactivate security policies from-zone <src> to-zone <dst> policy <name>
  insert security policies from-zone <src> to-zone <dst> policy <name> before|after [policy] <other>
  rename security policies from-zone <src> to-zone <dst> policy <old> to [policy] <new>
  set security address-book <name> address <ip-or-cidr>
  delete security address-book <name> [address <ip-or-cidr>]
  set security address-book global address <name> <ip-or-cidr|dns-name <fqdn>>
  set security address-book global address-set <name> address <member>
  delete security address-book global address|address-set <name> [...]
  set security schedules <name> daily start-time <HH:MM> end-time <HH:MM> [days <day>...]
  delete security schedules <name>
  set applications application <name> [term <term>] protocol <tcp|udp|icmp|icmpv6|any> [destination-port <port>]
  delete applications application <name>
  set applications application-set <name> application <application-name>
  delete applications application-set <name> [application <application-name>]
  set security nat <snat|dnat|static> <name> ...
  delete security nat <snat|dnat|static> <name>
  set suricata enabled <true|false> | eve-log <path> | block-alerts <true|false>
      | block-timeout <seconds> | mode <ids|ips|inline> | failure-policy <pass|drop>
      | inspection-timeout <ms> | verdict-socket <path> | verdict-command <path>
  set security threat-feed <name> url <url> [interval <seconds>] / delete security threat-feed <name>
  set routing frr enabled <true|false> | config-file <path> | reload-command <path> | sync-routes <true|false>
  set routing bgp local-as <asn> | router-id <ip> | neighbor <ip> remote-as <asn> [description <text>] [password <pw>] [update-source <iface>] [bfd] [route-map-in <name>] [route-map-out <name>] | network <cidr> [route-map <name>]
  set routing ospf router-id <ip> | interface <iface> area <area> [passive] [bfd] [cost <n>]
  set routing bfd enabled <true|false> | timers <min-rx> <min-tx> <multiplier> | min-rx <ms> | min-tx <ms> | multiplier <n>
  delete routing [frr [enabled]|bgp [neighbor <ip>|network <cidr>]|ospf [interface <iface>]|bfd]
  set routing-options wan-link <name> interface <iface> gateway <ip> [probe <ip>] [interval <s>] [timeout <s>] [failure-threshold <n>] [success-threshold <n>] [priority <n>] [table <id>] [disabled]
  set routing-options policy-based-route <name> [from-zone <zone>] [source-address <cidr|book>] [destination-address <cidr|book>] [protocol <proto>] [destination-port <port>] then wan-link <name> [disabled]
  delete routing-options wan-link|policy-based-route <name>
  set routing-options static route <prefix> next-hop <ip> | next-table <table> [distance <n>] [bfd] / delete routing-options static route <prefix> [next-hop <ip> | next-table]
  set routing-instances <name> instance-type vrf | interface <iface> | table <id> / delete routing-instances <name> [interface <iface>]
  set routing-instances <name> routing-options static route <prefix> next-hop <ip> | next-table <table> [distance <n>] / delete routing-instances <name> routing-options [static [route <prefix> [next-hop <ip> | next-table]]]
  set security ipsec profile <name> zone <zone> interface <vpp-if> local-address <ip> remote-address <ip>
      local-subnet <cidr> remote-subnet <cidr> [local-subnet <cidr> remote-subnet <cidr> ...]
      (pre-shared-key <key> | auth-method rsa-sig certificate <peer-cert>)
      [initiator] [local-id <id>] [remote-id <id>] [protocol <any|tcp|udp|icmp>]
      [port-range <a-b>] [udp-encap] [nat-traversal true|false]
  set security ike proposal <name> encryption-algorithm <alg> hash-algorithm <alg> dh-group <group> [lifetime-seconds <n>]
  set security ike policy <name> proposals <proposal>... pre-shared-key <key> | auth-method rsa-sig certificate <file>
  set security ike gateway <name> ike-policy <policy> local-interface <iface> remote-address <ip> [local-address <ip>] [local-id <id>] [remote-id <id>] [nat-traversal false] [udp-encapsulation] [initiator]
  set security ipsec proposal <name> protocol esp encryption-algorithm <alg> authentication-algorithm <alg> [lifetime-seconds <n>]
  set security ipsec policy <name> proposals <proposal>... [perfect-forward-secrecy keys <group>]
  set security ipsec vpn <name> bind-interface st0.0 ike gateway <gateway> ike ipsec-policy <policy> traffic-selector local <cidr> remote <cidr> [initiate]
  set security ike remote-access <name> gateway <gw> ipsec-policy <policy> client-address <cidr> local-subnet <cidr> zone <zone> [remote-address <ip>] [client-id <id>] [pre-shared-key <key>] [revoked] [disabled]
  set security wireguard interface <name> listen-port <port> private-key <key> source-address <ip> address <cidr> zone <zone> [mtu <n>] [disabled]
  set security wireguard peer <iface> <peer> public-key <key> endpoint <ip> port <port> allowed-ip <cidr>... [preshared-key <key>] [keepalive <n>] [revoked] [disabled]
  delete security wireguard interface|peer <name> [...]
  set security nat64 prefix <ipv6-prefix> | pool <ip4-range> | inside-interface <iface> | outside-interface <iface> | static-bib <name> ipv6 <addr> ipv6-port <p> ipv4 <addr> ipv4-port <p> protocol <tcp|udp|icmp> | dns64
  set security nptv6 binding <name> interface <iface> internal <ipv6-prefix> external <ipv6-prefix>
  set security cgnat rule <name> inside-prefix <ipv4-cidr> outside-pool <ip4-range> block-size <n> [from-zone <zone>] [to-zone <zone>]
  delete security nat64|nptv6|cgnat ...
  set security ipsec local-key <private-key-file> / delete security ipsec local-key
  delete security ike proposal|policy|gateway|remote-access <name> [field]
  delete security ipsec proposal|policy|vpn <name> [field]
  delete security ipsec profile <name>
  set security flow session-limit <n>
  set security flow timeout <tcp-established|tcp-unreplied|udp|icmp> <seconds>
  set vrf <name> table <id> / delete vrf <name>
  set interfaces <iface> zone <zone> | vrf <name>
  set interfaces <parent> vlan <id> [unit <name>] [zone <zone>] / delete interfaces <parent> vlan <id>
  set interfaces <bond> lacp mode <active|passive|on> members <iface>... [zone <zone>]
  delete interfaces <iface> [members <iface>... | vrf | zone]
  load set|merge|override <file|terminal> [relative]  load the curly-brace format or set commands (CLI command; load set reads set commands only)
  commit check                      validate candidate without applying
  commit check detail               validate and analyze policy/session/management impact
  commit                            apply candidate and make it the committed configuration
  commit confirmed [minutes]        apply candidate, roll back unless confirmed in time (default 10)
  commit and-quit                   apply candidate and leave configuration mode on success
  commit comment <text>             commit with a history comment
  rollback [0|N|rescue] | rollback load N  discard candidate changes or load revision N/rescue as candidate
  request system configuration rescue save  save committed configuration as rescue
  request system reconcile [confirm <digest>]  preview or repair reviewed drift
  show system configuration-drift  compare active intent with managed backends
  show security dataplane consistency  check VPP generation, indexes, NAT, IPS and HA
  show system alarms               active dataplane resource alarms
  show | compare rollback <N>       diff candidate against revision N (0=running, 1=previous)
  show system commit                list configuration revisions
  show system capabilities          check local feature dependencies
  show system audit [limit N]       list audit log entries
  set system rbac enabled <on|off> | default-role <role> | user <name> role <read-only|operator|admin>
  set logical-systems <name> interfaces <iface> unit <n> | security ... | applications ... | routing-options static ...
                                    a logical system: its interfaces, zones, policies, NAT and static routes
  set system login class <class> logical-system <name> | user <user> class <class>
                                    bind a user to a logical system
  set system security-profile <name> <zone|policy|flow-session|nat-source-rule|nat-destination-rule|nat-static-rule> maximum <n> [reserved <n>]
  set system security-profile <name> logical-system <name> | root-logical-system
  show system security-profile [<resource>|all-resource] [logical-system <name>|all]
                                    resources used by each system and their limits
  show security policies|zones|screen|nat|address-book|applications|flow session ... logical-system <name>|all
                                    the same command for one logical system or for every system
  set system services dhcp server <name> interface <iface> pool <start>-<end> gateway <ip> [dns <ip>] [netmask <ip>] [lease-time <s>] [server-id <ip>]
  set system services dhcp relay <name> interface <iface> server <ip> [address <ip>] [option82 <on|off>]
  set system services dhcp client <name> interface <iface> [hostname <name>] [renew-time <s>]
  set system services dhcpv6-pd client <name> interface <iface> [prefix-length <n>] [renew-time <s>]
  set system services router-advertisement <iface> [pd-client <name>] [prefix-length <n>] [lifetime <s>] [valid-lifetime <s>] [preferred-lifetime <s>] [managed] [other-config]
  set class-of-service line-rate <kbps> | default-forwarding-class <name>
  set class-of-service forwarding-class <name> [queue <0-7>] [priority <0-7>] [dscp <0-63>] [rate <kbps>] [burst <bytes>] [police-rate <kbps>] [police-burst <bytes>] [queue-limit <bytes>]
  set class-of-service classifier <name> [protocol <proto>] [destination-port <port>] [source-address <cidr>] [destination-address <cidr>] [dscp <0-63>] forwarding-class <name>
  set security pki ca <name> certificate <file> [crl <file>] [warn-days <n>]
  set security pki local <name> certificate <file> private-key <file> [ca <name>] [crl <file>] [warn-days <n>] [service <web|rest|vpn|management|auth>]
  save <file>                       save configuration as set commands (CLI command)
  backup                            export committed configuration as JSON backup
  capture interface|zone ... file <name>  export a scoped, size-limited PCAP to the capture directory
  support-bundle [include-secrets] [include-captures]  export a sanitized support bundle (base64 tar.gz)
  restore <file>                    validate and apply a backup file (CLI command)
  show security policies            policy rules, status and hit counters
  show security policies diagnostics  shadowed/unused/inactive policy diagnostics
  show security policy-diagnostics  alias for policy diagnostics
  show security screen              screen profiles and zone bindings
  show security zones protection    per-zone DoS thresholds and drop counters
  show security policy-match from-zone <zone> to-zone <zone> protocol <tcp|udp|icmp|icmpv6>
      source <ip> destination <ip> [destination-port <port>] [dynamic-application <application>]
  show security match-policies from-zone <zone> to-zone <zone> source-ip <ip> destination-ip <ip>
      [source-port <port>] destination-port <port> protocol <tcp|udp|icmp|icmp6|number>
      [dynamic-application <application>]
                                    the same lookup with the arguments of Junos
  set security policies from-zone <zone> to-zone <zone> policy <name> match dynamic-application <any|none|application|[application ...]>
                                    match on the application the flow is identified as
                                    (junos:HTTP, junos:SSL, junos:SSH, junos:DNS, junos:QUIC, junos:NTP, junos:UNKNOWN)
  show services application-identification statistics applications
                                    sessions identified as each application
  show services application-identification counter
                                    sessions being identified and packets dropped for identification
  show security flow session [summary|top-talkers [N]] [source-prefix <cidr>] [destination-prefix <cidr>] [source-port <p>] [destination-port <p>] [protocol <proto>] [dynamic-application <application>]
  show security flow trace ...      predict policy/NAT and compare with observed session
  show security flow drop-statistics  drop reasons, NAT failures, worker counts
  show security flow traceoptions   flow trace options and captured records
  set security flow traceoptions file <path> [match <regex>] [records <n>] [duration <s>] [max-size <bytes>]
  show security packet-trace ...    alias for flow trace
  show security policies [detail] [from-zone <zone>] [to-zone <zone>]
  show security flow session ... | display json|xml / | no-more
  show interfaces [terse|<name>]    configured interfaces, MTU, addresses and zones
  show route [terse|<prefix>|table <table>]  configured/learned routes with next-hop, interface, zone and table
  show bgp summary                  configured BGP neighbors
  show system telemetry             IPFIX/Syslog exporter configuration
  show system dhcp                  DHCPv4 server/relay/client and DHCPv6-PD status
  show system router-advertisement  IPv6 router advertisements and delegated prefixes
  show class-of-service            QoS classes, classifiers, DSCP marking, rate limits and VPP counters
  show security qos                 alias for show class-of-service
  show security pki                 PKI certificate/CRL validity, expiration alerts and renewal state
  show security nat                 NAT rules, translation attempts and failures
  show security ike                 IKE proposals, policies and gateways
  show security ipsec               IPsec profiles and IKEv2 SA status
  show security ipsec sa            detailed IKEv2 SA status
  show security wireguard           WireGuard interfaces, peers and revocation state
  show security nat64               NAT64 prefix, pools, interfaces and static BIB entries
  show security nptv6               NPTv6 interface prefix bindings
  show security cgnat               CGNAT rules, port-block size and capacity
  show security suricata            Suricata IDS/IPS/inline status, verdicts, alerts and blocks
  show security threat-feed         threat intelligence feed status and entries
  show security routing             FRR/BGP/OSPF/BFD status and learned routes
  show security wan                 multi-WAN link health, effective PBR rules and defaults
  show security address-book        configured address books
  show security applications        configured applications and application sets
  show system events                recent session start/close events
  show system status                daemon, HA and conntrack status
  show version                      host name, versions of the daemon, this client, VPP and the plugin
  Legacy shorthand aliases (set policy, set zone, set interface, set address-book,
  set application, set application-set, set nat, set ipsec, set suricata,
  set threat-feed, set management, set flow) remain supported.
  exit / quit                       leave configuration mode or quit
`
