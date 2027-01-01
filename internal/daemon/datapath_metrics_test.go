package daemon

import (
	"io"
	"log"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/dataplane"
)

type monitorDP struct {
	*fakeDP
	stats dataplane.DatapathStats
}

func (m *monitorDP) DatapathStats() (dataplane.DatapathStats, error) {
	return m.stats, nil
}

func TestDataPlaneMonitoringMetrics(t *testing.T) {
	base := &fakeDP{}
	dp := &monitorDP{fakeDP: base, stats: dataplane.DatapathStats{
		Workers: 4, Shards: 64, Packets: 1234, LockAcquisitions: 1300, LockWaits: 12, LockWaitMicros: 500000,
		InlineChecks: 20, InlineAllows: 15, InlineDrops: 3, InlineFailures: 2, InlineTimeouts: 1, InlineQueueDrops: 1,
	}}
	e, _ := newTestEngine(t, base)
	e.DP = dp
	e.Logger = log.New(io.Discard, "", 0)
	metrics, err := e.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"arca_firewall_vpp_workers 4",
		"arca_firewall_vpp_session_shards 64",
		"arca_firewall_vpp_packets_total 1234",
		"arca_firewall_vpp_lock_acquisitions_total 1300",
		"arca_firewall_vpp_lock_waits_total 12",
		"arca_firewall_vpp_lock_wait_seconds_total 0.500000",
		"arca_firewall_vpp_inline_checks_total 20",
		"arca_firewall_vpp_inline_allows_total 15",
		"arca_firewall_vpp_inline_drops_total 3",
		"arca_firewall_vpp_inline_queue_drops_total 1",
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics missing %q", want)
		}
	}
}
