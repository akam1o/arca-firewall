package daemon

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/dataplane"
)

func TestFlowTraceOptionsAndDropStatistics(t *testing.T) {
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	traceFile := filepath.Join(dir, "flow-trace.log")
	defer func(dirs []string) { config.TraceFileDirs = dirs }(config.TraceFileDirs)
	config.TraceFileDirs = []string{dir}
	dp := &fakeDP{counters: map[string]uint64{
		dataplane.DefaultDropComment: 5,
		"zone:trust:rate-drops":      2,
		"zone:untrust:screen-drops":  1,
	}}
	mon := &monitorDP{fakeDP: dp, stats: dataplane.DatapathStats{
		Workers: 2, Shards: 64, Packets: 100, LockAcquisitions: 110, LockWaits: 3,
		InlineDrops: 4, InlineQueueDrops: 1, WorkerPackets: map[int]uint64{0: 60, 1: 40},
	}}
	e, _ := newTestEngine(t, dp)
	e.DP = mon
	e.Logger = log.New(io.Discard, "", 0)
	e.Now = func() time.Time { return now }
	for _, cmd := range []string{
		"set security flow traceoptions file " + traceFile + " match 198.51.100.10 records 2 duration 10 max-size 1024",
	} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	e.RecordFlowTrace("session start source=192.0.2.10 destination=198.51.100.10 rule=trust/untrust/allow-web")
	e.RecordFlowTrace("session start source=192.0.2.11 destination=203.0.113.10 rule=other")
	e.RecordFlowTrace("session start source=192.0.2.12 destination=198.51.100.10 rule=trust/untrust/allow-web")
	e.RecordFlowTrace("session start source=192.0.2.13 destination=198.51.100.10 rule=trust/untrust/allow-web")
	out, err := e.Execute("show security flow traceoptions", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Flow traceoptions:",
		"match: 198.51.100.10",
		"captured: records=2 bytes=", "truncated=true",
		"destination=198.51.100.10",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("show traceoptions missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "203.0.113.10") {
		t.Errorf("trace scope filter leaked non-matching record:\n%s", out)
	}
	data, err := os.ReadFile(traceFile)
	if err != nil || strings.Count(string(data), "\n") != 2 || strings.Contains(string(data), "203.0.113.10") {
		t.Fatalf("trace file limits/filter: %v %q", err, string(data))
	}
	// Duration expiry stops capture.
	now = now.Add(11 * time.Second)
	e.RecordFlowTrace("session start source=192.0.2.14 destination=198.51.100.10")
	data, _ = os.ReadFile(traceFile)
	if strings.Count(string(data), "\n") != 2 {
		t.Fatalf("trace captured past duration: %q", string(data))
	}
	out, err = e.Execute("show security flow drop-statistics", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Flow drop statistics:",
		"default-drops: 5",
		"zone-drops: 2",
		"zone:trust:rate-drops: 2",
		"zone:untrust:screen-drops: 1",
		"suricata-inline-drops: 0",
		"workers: 2 shards: 64 packets: 100",
		"worker 0 packets: 60",
		"worker 1 packets: 40",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("show drop-statistics missing %q:\n%s", want, out)
		}
	}
}

func TestFlowTraceReportsAFileItCannotWrite(t *testing.T) {
	dir := t.TempDir()
	traceFile := filepath.Join(dir, "flow-trace.log")
	defer func(dirs []string) { config.TraceFileDirs = dirs }(config.TraceFileDirs)
	config.TraceFileDirs = []string{dir}
	e, _ := newTestEngine(t, &fakeDP{})
	e.Logger = log.New(io.Discard, "", 0)
	if _, err := e.Execute("set security flow traceoptions file "+traceFile+" records 4 duration 10 max-size 1024", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(traceFile, 0700); err != nil {
		t.Fatal(err)
	}
	e.RecordFlowTrace("session start source=192.0.2.10 destination=198.51.100.10")
	out, err := e.Execute("show security flow traceoptions", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "records=1") || !strings.Contains(out, "file-error: ") {
		t.Fatalf("a trace file that cannot be written must be reported:\n%s", out)
	}
	if err := os.Remove(traceFile); err != nil {
		t.Fatal(err)
	}
	e.RecordFlowTrace("session start source=192.0.2.11 destination=198.51.100.10")
	out, err = e.Execute("show security flow traceoptions", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "records=2") || strings.Contains(out, "file-error") {
		t.Fatalf("the error must clear after a successful write:\n%s", out)
	}
}
