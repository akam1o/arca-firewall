package dataplane

import (
	"os"
	"strings"
	"testing"
)

func TestParseVPPShowDatapathAndPluginMonitoringHooks(t *testing.T) {
	out := "DATAPATH workers=4 shards=64 packets=100 lock_waits=7 lock_wait_us=250 inline_checks=9 inline_allows=5 inline_drops=2 inline_failures=1 inline_timeouts=1 inline_queue_drops=1\n"
	st, ok := ParseVPPShowDatapath(out)
	if !ok {
		t.Fatal("parse failed")
	}
	if st.Workers != 4 || st.Shards != 64 || st.Packets != 100 || st.LockWaits != 7 || st.LockWaitMicros != 250 ||
		st.InlineChecks != 9 || st.InlineAllows != 5 || st.InlineDrops != 2 || st.InlineFailures != 1 || st.InlineTimeouts != 1 || st.InlineQueueDrops != 1 {
		t.Fatalf("unexpected datapath stats: %+v", st)
	}
	// VPPDataPlane.DatapathStats uses show datapath via injectable runner.
	d := &VPPDataPlane{VppctlPath: "vppctl"}
	var calls []string
	d.Runner = func(name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return []byte(out), nil
	}
	got, err := d.DatapathStats()
	if err != nil || got != st {
		t.Fatalf("DatapathStats: %+v %v", got, err)
	}
	if len(calls) != 1 || calls[0] != "vppctl arca-fw show datapath" {
		t.Fatalf("unexpected command: %v", calls)
	}
	srcData, err := os.ReadFile("../../vpp-plugin/arca_fw.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(srcData)
	for _, want := range []string{
		"show datapath", "DATAPATH workers=%u shards=%d",
		"fw_shard_lock_timed", "lock_waits", "lock_wait_us", "dp_packets",
		"vlib_num_workers ()",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("vpp plugin missing monitoring hook %q", want)
		}
	}
}
