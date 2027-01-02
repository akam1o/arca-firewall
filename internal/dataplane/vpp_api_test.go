package dataplane

import (
	"context"
	"testing"
)

type fakeRPC struct {
	stats    VPPBinaryStatsReply
	sessions []VPPBinarySession
	calls    []string
	err      error
}

func (f *fakeRPC) Call(ctx context.Context, method string, req, resp any) error {
	f.calls = append(f.calls, method)
	if f.err != nil {
		return f.err
	}
	switch method {
	case "arca_fw_stats":
		*(resp.(*VPPBinaryStatsReply)) = f.stats
	case "arca_fw_sessions_dump":
		*(resp.(*[]VPPBinarySession)) = f.sessions
	}
	return nil
}

func TestVPPRPCReaderStatsAndSessions(t *testing.T) {
	rpc := &fakeRPC{
		stats: VPPBinaryStatsReply{Workers: 4, Shards: 64, Packets: 100, Drops: 3, Sessions: 5},
		sessions: []VPPBinarySession{{
			Protocol: 6, SrcPort: 40000, DstPort: 443, TransSrcPort: 40000, TransDstPort: 443,
			Src:      [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 10},
			Dst:      [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 198, 51, 100, 10},
			TransSrc: [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 10},
			TransDst: [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 198, 51, 100, 10},
			RuleKey:  "trust|untrust|allow-web", Expires: 60,
		}},
	}
	reader := NewVPPRPCReader(rpc)
	mon := NewVPPBinaryMonitor(func() (VPPBinaryReader, error) { return reader, nil })
	defer mon.Close()
	stats, err := mon.Stats(context.Background())
	if err != nil || stats.Workers != 4 || stats.Sessions != 5 || stats.Packets != 100 {
		t.Fatalf("stats: %+v %v", stats, err)
	}
	sessions, err := mon.Sessions(context.Background())
	if err != nil || len(sessions) != 1 || sessions[0].Protocol != "tcp" || sessions[0].Src != "192.0.2.10" || sessions[0].Dst != "198.51.100.10" || sessions[0].Rule != "trust|untrust|allow-web" {
		t.Fatalf("sessions: %+v %v", sessions, err)
	}
	for _, want := range []string{"arca_fw_stats", "arca_fw_sessions_dump"} {
		found := false
		for _, c := range rpc.calls {
			if c == want {
				found = true
			}
		}
		if !found {
			t.Errorf("RPC call missing %q: %v", want, rpc.calls)
		}
	}
}

func TestVPPRPCReaderQoSMatchesCLI(t *testing.T) {
	rpc := &qosRPC{}
	reader := NewVPPRPCReader(rpc)
	qos, err := reader.QoS(context.Background())
	if err != nil || len(qos) != 1 || qos[0].Name != "voice" || qos[0].Drops != 2 {
		t.Fatalf("QoS read: %+v %v", qos, err)
	}
	if len(rpc.calls) != 1 || rpc.calls[0] != "arca_fw_qos_dump" {
		t.Fatalf("QoS RPC calls: %v", rpc.calls)
	}
	// CLI show qos equivalence.
	cliQoS, ok := ParseVPPShowQoS("QOS voice 10 2000 2\nEND\n")
	if !ok || len(cliQoS) != 1 || cliQoS[0] != qos[0] {
		t.Fatalf("QoS CLI comparison: %+v %v", cliQoS, ok)
	}
}

type qosRPC struct{ calls []string }

func (q *qosRPC) Call(ctx context.Context, method string, req, resp any) error {
	q.calls = append(q.calls, method)
	if method == "arca_fw_qos_dump" {
		*(resp.(*[]VPPBinaryQoS)) = []VPPBinaryQoS{{Name: "voice", Packets: 10, Bytes: 2000, Drops: 2}}
	}
	return nil
}

func TestVPPBinaryMonitorQoSMatchesCLI(t *testing.T) {
	base := []VPPBinaryQoS{{Name: "voice", Packets: 10, Bytes: 2000, Drops: 2}, {Name: "bulk", Packets: 5, Bytes: 9000, Drops: 0}}
	r := &fakeBinaryReader{stats: VPPBinaryStats{Workers: 2}, qos: base}
	mon := NewVPPBinaryMonitor(func() (VPPBinaryReader, error) { return r, nil })
	defer mon.Close()
	got, err := mon.QoS(context.Background())
	if err != nil || len(got) != 2 {
		t.Fatalf("qos: %+v %v", got, err)
	}
	cli, ok := ParseVPPShowQoS("QOS voice 10 2000 2\nQOS bulk 5 9000 0\nEND\n")
	if !ok {
		t.Fatal("CLI QoS parse failed")
	}
	if match, diff := CompareVPPBinaryQoSWithCLI(got, cli); !match {
		t.Fatalf("QoS binary/CLI mismatch: %s", diff)
	}
	// Content difference with equal class counts must not match.
	bad := append([]VPPBinaryQoS(nil), got...)
	bad[0].Packets++
	if match, _ := CompareVPPBinaryQoSWithCLI(bad, cli); match {
		t.Fatal("different QoS content should not match")
	}
}
