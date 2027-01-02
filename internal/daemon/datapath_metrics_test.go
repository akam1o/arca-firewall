package daemon

import (
	"errors"
	"io"
	"log"
	"reflect"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/dataplane"
)

type monitorDP struct {
	*fakeDP
	stats dataplane.DatapathStats
	err   error
}

func (m *monitorDP) DatapathStats() (dataplane.DatapathStats, error) {
	return m.stats, m.err
}

func TestDataPlaneMonitoringMetrics(t *testing.T) {
	base := &fakeDP{}
	dp := &monitorDP{fakeDP: base, stats: dataplane.DatapathStats{
		Workers: 4, Shards: 64, Packets: 1234, LockAcquisitions: 1300, LockWaits: 12, LockWaitMicros: 500000,
		InlineChecks: 20, InlineAllows: 15, InlineDrops: 3, InlineFailures: 2, InlineTimeouts: 1, InlineQueueDrops: 1,
		WorkerPackets: map[int]uint64{10: 4, 2: 1000, 0: 230},
	}}
	e, _ := newTestEngine(t, base)
	e.DP = dp
	e.Logger = log.New(io.Discard, "", 0)
	vppLines := func() []string {
		t.Helper()
		metrics, err := e.Metrics()
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		for _, line := range strings.Split(metrics, "\n") {
			if strings.HasPrefix(line, "arca_firewall_vpp_") {
				lines = append(lines, line)
			}
		}
		return lines
	}
	want := []string{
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
		`arca_firewall_vpp_worker_packets_total{worker="0"} 230`,
		`arca_firewall_vpp_worker_packets_total{worker="2"} 1000`,
		`arca_firewall_vpp_worker_packets_total{worker="10"} 4`,
	}
	if got := vppLines(); !reflect.DeepEqual(got, want) {
		t.Fatalf("VPP metrics:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// A failed read must not export the zero snapshot as if it were measured.
	dp.err = errors.New("vppctl: connection refused")
	if got := vppLines(); len(got) != 0 {
		t.Fatalf("VPP metrics exported after a failed read:\n%s", strings.Join(got, "\n"))
	}
}
