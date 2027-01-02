package dataplane

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseVPPShowDatapathAndDatapathStats(t *testing.T) {
	out := "DATAPATH workers=4 shards=64 packets=100 lock_acquisitions=100 lock_waits=7 lock_wait_us=250 inline_checks=9 inline_allows=5 inline_drops=2 inline_failures=1 inline_timeouts=1 inline_queue_drops=1\n"
	st, ok := ParseVPPShowDatapath(out)
	if !ok {
		t.Fatal("parse failed")
	}
	if st.Workers != 4 || st.Shards != 64 || st.Packets != 100 || st.LockAcquisitions != 100 || st.LockWaits != 7 || st.LockWaitMicros != 250 ||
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
	if err != nil || !reflect.DeepEqual(got, st) {
		t.Fatalf("DatapathStats: %+v %v", got, err)
	}
	if len(calls) != 1 || calls[0] != "vppctl arca-fw show datapath" {
		t.Fatalf("unexpected command: %v", calls)
	}
}

func TestParseVPPShowDatapathWorkerRowsAndMissingLine(t *testing.T) {
	out := "DATAPATH workers=2 shards=64 packets=60 lock_acquisitions=72 lock_waits=4 lock_wait_us=100\n" +
		"WORKER 0 packets=45\nWORKER 1 packets=15\nWORKER x packets=9\nWORKER 2 bytes=9\n"
	st, ok := ParseVPPShowDatapath(out)
	if !ok {
		t.Fatal("parse failed")
	}
	if st.Packets != 60 || st.LockAcquisitions != 72 || st.LockWaits != 4 || st.LockWaitMicros != 100 {
		t.Fatalf("unexpected datapath stats: %+v", st)
	}
	if want := map[int]uint64{0: 45, 1: 15}; !reflect.DeepEqual(st.WorkerPackets, want) {
		t.Fatalf("worker packets = %v, want %v", st.WorkerPackets, want)
	}
	// Worker rows alone are not a datapath snapshot.
	if _, ok := ParseVPPShowDatapath("WORKER 0 packets=45\n"); ok {
		t.Fatal("output without a DATAPATH line parsed as valid")
	}
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: func(string, ...string) ([]byte, error) {
		return []byte("unknown input `show datapath'\n"), nil
	}}
	if _, err := d.DatapathStats(); err == nil {
		t.Fatal("DatapathStats accepted output without a DATAPATH line")
	}
}
