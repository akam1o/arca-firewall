package dataplane

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// VPPBinaryStats is the read-only statistics snapshot retrieved through a VPP
// binary API reader (for example a GoVPP adapter).
type VPPBinaryStats struct {
	Workers           int
	Shards            int
	Packets           uint64
	Drops             uint64
	Sessions          uint64
	SessionLimit      int
	SessionLimitDrops uint64
	NATFailures       uint64
}

// VPPBinaryReader is a read-only VPP binary API adapter. A GoVPP-backed
// implementation can be injected in production; tests use an in-memory fake.
type VPPBinaryReader interface {
	Stats(ctx context.Context) (VPPBinaryStats, error)
	Sessions(ctx context.Context) ([]Session, error)
	Close() error
}

// VPPBinaryFactory creates a new binary API reader (also used for reconnects).
type VPPBinaryFactory func() (VPPBinaryReader, error)

// VPPBinaryMonitor manages a read-only binary API reader with reconnection and
// error accounting. Bulk reads are serialized per monitor but never mutate the
// forwarding data plane.
type VPPBinaryMonitor struct {
	mu         sync.Mutex
	factory    VPPBinaryFactory
	reader     VPPBinaryReader
	reconnects uint64
	readErrors uint64
	lastError  string
}

// NewVPPBinaryMonitor creates a read-only binary API monitor.
func NewVPPBinaryMonitor(factory VPPBinaryFactory) *VPPBinaryMonitor {
	return &VPPBinaryMonitor{factory: factory}
}

func (m *VPPBinaryMonitor) connectLocked() (VPPBinaryReader, error) {
	if m.reader != nil {
		return m.reader, nil
	}
	if m.factory == nil {
		return nil, fmt.Errorf("no VPP binary API factory configured")
	}
	r, err := m.factory()
	if err != nil {
		m.lastError = err.Error()
		return nil, err
	}
	m.reader = r
	return r, nil
}

func (m *VPPBinaryMonitor) reconnectLocked() error {
	if m.reader != nil {
		_ = m.reader.Close()
		m.reader = nil
	}
	if _, err := m.connectLocked(); err != nil {
		return err
	}
	m.reconnects++
	return nil
}

func (m *VPPBinaryMonitor) readWithReconnect(ctx context.Context, fn func(VPPBinaryReader) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, err := m.connectLocked()
	if err != nil {
		return err
	}
	if err := fn(r); err == nil {
		return nil
	} else {
		m.readErrors++
		m.lastError = err.Error()
	}
	// Reconnect once and retry, modeling VPP restart/socket replacement.
	if err := m.reconnectLocked(); err != nil {
		return err
	}
	if err := fn(m.reader); err != nil {
		m.readErrors++
		m.lastError = err.Error()
		return err
	}
	return nil
}

// Stats reads statistics via the binary API reader, reconnecting once on error.
func (m *VPPBinaryMonitor) Stats(ctx context.Context) (VPPBinaryStats, error) {
	var out VPPBinaryStats
	err := m.readWithReconnect(ctx, func(r VPPBinaryReader) error {
		st, err := r.Stats(ctx)
		if err != nil {
			return err
		}
		out = st
		return nil
	})
	return out, err
}

// QoS reads QoS class snapshots when the underlying reader supports them,
// reconnecting once on error (for example after a VPP restart).
func (m *VPPBinaryMonitor) QoS(ctx context.Context) ([]VPPBinaryQoS, error) {
	var out []VPPBinaryQoS
	err := m.readWithReconnect(ctx, func(r VPPBinaryReader) error {
		qr, ok := r.(VPPBinaryQoSReader)
		if !ok {
			return fmt.Errorf("VPP binary reader does not support QoS snapshots")
		}
		qos, err := qr.QoS(ctx)
		if err != nil {
			return err
		}
		out = append([]VPPBinaryQoS(nil), qos...)
		return nil
	})
	return out, err
}

// CompareVPPBinaryQoSWithCLI compares binary API QoS snapshots with CLI output.
func CompareVPPBinaryQoSWithCLI(binaryQoS, cliQoS []VPPBinaryQoS) (bool, string) {
	key := func(in []VPPBinaryQoS) string {
		rows := make([]string, 0, len(in))
		for _, q := range in {
			rows = append(rows, fmt.Sprintf("%s|%d|%d|%d", q.Name, q.Packets, q.Bytes, q.Drops))
		}
		sort.Strings(rows)
		return strings.Join(rows, "\n")
	}
	if key(binaryQoS) == key(cliQoS) {
		return true, ""
	}
	return false, fmt.Sprintf("binary=%+v cli=%+v", binaryQoS, cliQoS)
}

// Sessions reads sessions via the binary API reader, reconnecting once on error.
func (m *VPPBinaryMonitor) Sessions(ctx context.Context) ([]Session, error) {
	var out []Session
	err := m.readWithReconnect(ctx, func(r VPPBinaryReader) error {
		sessions, err := r.Sessions(ctx)
		if err != nil {
			return err
		}
		out = append([]Session(nil), sessions...)
		return nil
	})
	return out, err
}

// Reconnect forces a new binary API reader connection.
func (m *VPPBinaryMonitor) Reconnect() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reconnectLocked()
}

// Close closes the current reader.
func (m *VPPBinaryMonitor) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.reader != nil {
		err := m.reader.Close()
		m.reader = nil
		return err
	}
	return nil
}

// MonitorCounters returns reconnect/read error counters.
func (m *VPPBinaryMonitor) MonitorCounters() (reconnects, readErrors uint64, lastError string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reconnects, m.readErrors, m.lastError
}

// VPPBinaryComparison reports equivalence between binary API reads and VPP CLI
// snapshots.
type VPPBinaryComparison struct {
	StatsMatch    bool
	SessionsMatch bool
	StatsDiff     string
	SessionsDiff  string
}

// CompareVPPBinaryWithCLI compares binary API stats/sessions with CLI results.
func CompareVPPBinaryWithCLI(binaryStats VPPBinaryStats, binarySessions []Session, cliStats VPPBinaryStats, cliSessions []Session) VPPBinaryComparison {
	out := VPPBinaryComparison{StatsMatch: binaryStats == cliStats, SessionsMatch: sessionListKey(binarySessions) == sessionListKey(cliSessions)}
	if !out.StatsMatch {
		out.StatsDiff = fmt.Sprintf("binary=%+v cli=%+v", binaryStats, cliStats)
	}
	if !out.SessionsMatch {
		out.SessionsDiff = fmt.Sprintf("binary=%d cli=%d", len(binarySessions), len(cliSessions))
	}
	return out
}

func sessionListKey(sessions []Session) string {
	keys := make([]string, 0, len(sessions))
	for _, s := range sessions {
		keys = append(keys, strings.Join([]string{s.Protocol, s.Src, s.SrcPort, s.Dst, s.DstPort, s.TransSrc, s.TransSrcPort, s.TransDst, s.TransDstPort, s.Rule, fmt.Sprint(s.Packets), fmt.Sprint(s.Bytes), s.Application, fmt.Sprint(s.Identifying)}, "|"))
	}
	sort.Strings(keys)
	return strings.Join(keys, "\n")
}

// CLIStatsFromVPPOutput derives comparable stats/sessions from the existing
// VPP CLI outputs (show datapath / show rules / show sessions).
func CLIStatsFromVPPOutput(datapathOutput, rulesOutput, sessionsOutput string) (VPPBinaryStats, []Session, bool) {
	ds, ok := ParseVPPShowDatapath(datapathOutput)
	if !ok {
		return VPPBinaryStats{}, nil, false
	}
	counters, st, okRules := parseVPPShowRules(rulesOutput)
	if !okRules {
		return VPPBinaryStats{}, nil, false
	}
	stats := VPPBinaryStats{
		Workers: ds.Workers, Shards: ds.Shards, Packets: ds.Packets,
		Drops:        counters[DefaultDropComment] + st.SessionLimitDrops + st.NATFailures,
		Sessions:     uint64(st.ActiveSessions),
		SessionLimit: st.SessionLimit, SessionLimitDrops: st.SessionLimitDrops, NATFailures: st.NATFailures,
	}
	return stats, parseVPPSessions(sessionsOutput), true
}
