package dataplane

import (
	"context"
	"errors"
	"sync"
	"testing"
)

type fakeBinaryReader struct {
	mu       sync.Mutex
	stats    VPPBinaryStats
	sessions []Session
	qos      []VPPBinaryQoS
	failNext bool
	closed   bool
	statsN   int
}

func (f *fakeBinaryReader) Stats(ctx context.Context) (VPPBinaryStats, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statsN++
	if f.failNext {
		f.failNext = false
		return VPPBinaryStats{}, errors.New("vpp restart")
	}
	return f.stats, nil
}

func (f *fakeBinaryReader) Sessions(ctx context.Context) ([]Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failNext {
		f.failNext = false
		return nil, errors.New("vpp restart")
	}
	return append([]Session(nil), f.sessions...), nil
}

func (f *fakeBinaryReader) QoS(ctx context.Context) ([]VPPBinaryQoS, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failNext {
		f.failNext = false
		return nil, errors.New("vpp restart")
	}
	return append([]VPPBinaryQoS(nil), f.qos...), nil
}

func (f *fakeBinaryReader) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

func TestVPPBinaryAPIComparisonBulkReadsAndReconnect(t *testing.T) {
	datapathOut := "DATAPATH workers=4 shards=64 packets=100 lock_waits=0 lock_wait_us=0 inline_checks=0 inline_allows=0 inline_drops=0 inline_failures=0 inline_timeouts=0 inline_queue_drops=0\n"
	rulesOut := "STATS 3 1 2 5 100000\nSHARDS 64\n"
	sessionsOut := "SESSION tcp 192.0.2.10 40000 198.51.100.10 443 192.0.2.10 40000 198.51.100.10 443 trust|untrust|allow-web 60\nEND\n"
	cliStats, cliSessions, ok := CLIStatsFromVPPOutput(datapathOut, rulesOut, sessionsOut)
	if !ok {
		t.Fatal("CLI parse failed")
	}
	binaryStats := VPPBinaryStats{Workers: 4, Shards: 64, Packets: 100, Drops: 6, Sessions: 5, SessionLimit: 100000, SessionLimitDrops: 1, NATFailures: 2}
	binarySessions := []Session{{Protocol: "tcp", Src: "192.0.2.10", SrcPort: "40000", Dst: "198.51.100.10", DstPort: "443", TransSrc: "192.0.2.10", TransSrcPort: "40000", TransDst: "198.51.100.10", TransDstPort: "443", Rule: "trust/untrust/allow-web", Expires: 60}}
	if cmp := CompareVPPBinaryWithCLI(binaryStats, binarySessions, cliStats, cliSessions); !cmp.StatsMatch || !cmp.SessionsMatch {
		t.Fatalf("binary/CLI mismatch: %+v", cmp)
	}
	// Mismatch detection even when counts match (different rule/content).
	badSessions := append([]Session(nil), binarySessions...)
	badSessions[0].Rule = "trust/untrust/other"
	if cmp := CompareVPPBinaryWithCLI(binaryStats, badSessions, cliStats, cliSessions); cmp.SessionsMatch {
		t.Fatal("different session content should not match")
	}

	r1 := &fakeBinaryReader{stats: binaryStats, sessions: binarySessions}
	r2 := &fakeBinaryReader{stats: binaryStats, sessions: binarySessions}
	var mu sync.Mutex
	created := 0
	mon := NewVPPBinaryMonitor(func() (VPPBinaryReader, error) {
		mu.Lock()
		defer mu.Unlock()
		created++
		if created == 1 {
			return r1, nil
		}
		return r2, nil
	})
	defer mon.Close()
	// Bulk concurrent reads complete and do not block a simulated forwarding loop.
	forwarding := make(chan struct{})
	go func() {
		for i := 0; i < 1000; i++ {
			_ = i
		}
		close(forwarding)
	}()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				if _, err := mon.Stats(context.Background()); err != nil {
					t.Errorf("stats: %v", err)
					return
				}
				if _, err := mon.Sessions(context.Background()); err != nil {
					t.Errorf("sessions: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	<-forwarding
	// Simulate VPP restart: current reader errors, monitor reconnects to r2.
	r1.failNext = true
	if _, err := mon.Stats(context.Background()); err != nil {
		t.Fatalf("reconnect read: %v", err)
	}
	reconnects, readErrors, _ := mon.MonitorCounters()
	if reconnects != 1 || readErrors != 1 || !r1.closed || created != 2 {
		t.Fatalf("reconnect counters: reconnects=%d readErrors=%d closed=%v created=%d", reconnects, readErrors, r1.closed, created)
	}
	if got, err := mon.Sessions(context.Background()); err != nil || len(got) != 1 {
		t.Fatalf("sessions after reconnect: %+v %v", got, err)
	}
}
