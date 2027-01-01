package suricata

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func TestFirstPacketBufferAllowDenyExactlyOnceAndReclamation(t *testing.T) {
	base := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	now := base
	b := NewFirstPacketBuffer(2, 64, 100*time.Millisecond)
	b.SetClock(func() time.Time { return now })
	udp := VerdictRequest{Family: 4, Proto: "udp", Src: "192.0.2.10", SrcPort: 5000, Dst: "198.51.100.10", DstPort: 53, FromZone: "trust", ToZone: "untrust", Rule: "r"}
	syn := VerdictRequest{Family: 4, Proto: "tcp", Src: "192.0.2.11", SrcPort: 40000, Dst: "198.51.100.10", DstPort: 443, FromZone: "trust", ToZone: "untrust", Rule: "r"}
	deny := VerdictRequest{Family: 4, Proto: "tcp", Src: "192.0.2.12", SrcPort: 40001, Dst: "198.51.100.10", DstPort: 443, FromZone: "trust", ToZone: "untrust", Rule: "r"}
	if !b.Offer(udp, []byte("datagram")) || !b.Offer(syn, []byte("syn")) {
		t.Fatal("offer failed within capacity")
	}
	// Allow releases each packet exactly once.
	got := b.OnVerdict(udp, VerdictAllow)
	if len(got) != 1 || !bytes.Equal(got[0], []byte("datagram")) {
		t.Fatalf("udp delivery: %q", got)
	}
	if again := b.OnVerdict(udp, VerdictAllow); len(again) != 0 {
		t.Fatalf("udp delivered twice: %q", again)
	}
	// Denied packet is never delivered.
	if !b.Offer(deny, []byte("deny-me")) {
		t.Fatal("offer deny flow failed")
	}
	if got := b.OnVerdict(deny, VerdictDrop); len(got) != 0 {
		t.Fatalf("denied packet delivered: %q", got)
	}
	// TCP SYN allow delivered once.
	if got := b.OnVerdict(syn, VerdictAllow); len(got) != 1 || !bytes.Equal(got[0], []byte("syn")) {
		t.Fatalf("syn delivery: %q", got)
	}
	// Saturation: max 2 packets; fill and drop third.
	if !b.Offer(udp, []byte("a")) || !b.Offer(syn, []byte("b")) {
		t.Fatal("refill failed")
	}
	if b.Offer(deny, []byte("c")) {
		t.Fatal("saturated buffer accepted packet")
	}
	if st := b.Stats(); st.Dropped != 1 || st.Packets != 2 {
		t.Fatalf("saturation stats: %+v", st)
	}
	// Timeout reclamation.
	now = now.Add(150 * time.Millisecond)
	if n := b.Expire(now); n != 2 {
		t.Fatalf("expired %d, want 2", n)
	}
	if st := b.Stats(); st.Packets != 0 || st.Expired != 2 {
		t.Fatalf("expiry stats: %+v", st)
	}
	// Config change clears buffered packets.
	if !b.Offer(udp, []byte("x")) {
		t.Fatal("offer for clear failed")
	}
	if n := b.Clear(); n != 1 {
		t.Fatalf("clear reclaimed %d", n)
	}
	if st := b.Stats(); st.Packets != 0 || st.Cleared != 1 {
		t.Fatalf("clear stats: %+v", st)
	}
}

func TestFirstPacketPipelineResumptionExactlyOnceAndStaleVerdicts(t *testing.T) {
	base := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	now := base
	udp := VerdictRequest{Family: 4, Proto: "udp", Src: "192.0.2.10", SrcPort: 5000, Dst: "198.51.100.10", DstPort: 53, FromZone: "trust", ToZone: "untrust", Rule: "r"}
	syn := VerdictRequest{Family: 4, Proto: "tcp", Src: "192.0.2.11", SrcPort: 40000, Dst: "198.51.100.10", DstPort: 443, FromZone: "trust", ToZone: "untrust", Rule: "r"}
	deny := VerdictRequest{Family: 4, Proto: "tcp", Src: "192.0.2.12", SrcPort: 40001, Dst: "198.51.100.10", DstPort: 443, FromZone: "trust", ToZone: "untrust", Rule: "r"}
	block := make(chan struct{})
	eval := funcEvaluator(func(ctx context.Context, req VerdictRequest) (Verdict, error) {
		<-block
		if req == deny {
			return VerdictDrop, nil
		}
		return VerdictAllow, nil
	})
	q := NewAsyncVerdictQueueWithWorkers(8, 2, time.Second, true, eval)
	buf := NewFirstPacketBuffer(4, 1024, 200*time.Millisecond)
	buf.SetClock(func() time.Time { return now })
	pipe := NewFirstPacketPipeline(q, buf)
	defer q.Close()
	if v, st, fwd := pipe.Process(udp, []byte("datagram")); v != VerdictPending || st != VerdictStatePending || fwd {
		t.Fatalf("udp offer: %s %s %v", v, st, fwd)
	}
	if v, st, fwd := pipe.Process(syn, []byte("syn")); v != VerdictPending || st != VerdictStatePending || fwd {
		t.Fatalf("syn offer: %s %s %v", v, st, fwd)
	}
	if v, st, fwd := pipe.Process(deny, []byte("deny")); v != VerdictPending || st != VerdictStatePending || fwd {
		t.Fatalf("deny offer: %s %s %v", v, st, fwd)
	}
	if _, _, ok := pipe.Resume(udp); ok {
		t.Fatal("pending flow resumed before verdict")
	}
	close(block)
	waitFor(t, func() bool {
		_, ok := q.Lookup(udp)
		return ok
	})
	if v, payloads, ok := pipe.Resume(udp); !ok || v != VerdictAllow || len(payloads) != 1 || !bytes.Equal(payloads[0], []byte("datagram")) {
		t.Fatalf("udp resume: %s %q %v", v, payloads, ok)
	}
	if _, payloads, _ := pipe.Resume(udp); len(payloads) != 0 {
		t.Fatalf("udp delivered twice: %q", payloads)
	}
	if v, payloads, ok := pipe.Resume(syn); !ok || v != VerdictAllow || len(payloads) != 1 || !bytes.Equal(payloads[0], []byte("syn")) {
		t.Fatalf("syn resume: %s %q %v", v, payloads, ok)
	}
	if v, payloads, ok := pipe.Resume(deny); !ok || v != VerdictDrop || len(payloads) != 0 {
		t.Fatalf("deny resume: %s %q %v", v, payloads, ok)
	}
	// Cached allow forwards subsequent packets without buffering.
	if v, st, fwd := pipe.Process(udp, []byte("next")); !fwd || v != VerdictAllow || st != VerdictStateReady {
		t.Fatalf("cached forwarding: %s %s %v", v, st, fwd)
	}
	// Reload invalidates cache and clears buffer; stale verdict is discarded.
	slow := VerdictRequest{Family: 4, Proto: "udp", Src: "192.0.2.20", SrcPort: 6000, Dst: "198.51.100.20", DstPort: 53, FromZone: "trust", ToZone: "untrust", Rule: "r"}
	block2 := make(chan struct{})
	block = block2
	q2 := NewAsyncVerdictQueueWithWorkers(4, 1, time.Second, true, funcEvaluator(func(ctx context.Context, req VerdictRequest) (Verdict, error) {
		<-block2
		return VerdictAllow, nil
	}))
	buf2 := NewFirstPacketBuffer(4, 1024, 200*time.Millisecond)
	pipe2 := NewFirstPacketPipeline(q2, buf2)
	defer q2.Close()
	pipe2.Process(slow, []byte("stale"))
	pipe2.Reload()
	close(block2)
	waitFor(t, func() bool { return q2.Stats().QueueDepth == 0 })
	time.Sleep(10 * time.Millisecond)
	if _, ok := q2.Lookup(slow); ok {
		t.Fatal("stale in-flight verdict survived reload")
	}
	if n := buf2.Clear(); n != 0 {
		t.Fatalf("reload did not reclaim buffer: %d", n)
	}
}

func TestFirstPacketPipelineRoutedBridgedIPv4IPv6UDPTCPSYN(t *testing.T) {
	cases := []struct {
		name    string
		flow    VerdictRequest
		verdict Verdict
	}{
		{"routed-ipv4-udp", VerdictRequest{Family: 4, Proto: "udp", Src: "192.0.2.10", SrcPort: 5000, Dst: "198.51.100.10", DstPort: 53, FromZone: "trust", ToZone: "untrust", Rule: "r"}, VerdictAllow},
		{"routed-ipv6-tcp-syn", VerdictRequest{Family: 6, Proto: "tcp", Src: "2001:db8:1::10", SrcPort: 40000, Dst: "2001:db8:2::10", DstPort: 443, FromZone: "trust", ToZone: "untrust", Rule: "r"}, VerdictAllow},
		{"bridged-ipv4-udp-deny", VerdictRequest{Family: 4, Proto: "udp", Src: "192.0.2.20", SrcPort: 5001, Dst: "198.51.100.20", DstPort: 53, FromZone: "trust", ToZone: "trust", Rule: "r"}, VerdictDrop},
		{"bridged-ipv6-tcp-syn-deny", VerdictRequest{Family: 6, Proto: "tcp", Src: "2001:db8:1::20", SrcPort: 40001, Dst: "2001:db8:2::20", DstPort: 443, FromZone: "trust", ToZone: "trust", Rule: "r"}, VerdictDrop},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			block := make(chan struct{})
			q := NewAsyncVerdictQueueWithWorkers(4, 1, time.Second, true, funcEvaluator(func(ctx context.Context, req VerdictRequest) (Verdict, error) {
				<-block
				return tc.verdict, nil
			}))
			buf := NewFirstPacketBuffer(4, 1024, time.Second)
			pipe := NewFirstPacketPipeline(q, buf)
			defer q.Close()
			if v, st, fwd := pipe.Process(tc.flow, []byte("packet")); v != VerdictPending || st != VerdictStatePending || fwd {
				t.Fatalf("initial process: %s %s %v", v, st, fwd)
			}
			close(block)
			waitFor(t, func() bool { _, ok := q.Lookup(tc.flow); return ok })
			v, payloads, ok := pipe.Resume(tc.flow)
			if !ok || v != tc.verdict {
				t.Fatalf("resume verdict: %s %v", v, ok)
			}
			if tc.verdict == VerdictAllow {
				if len(payloads) != 1 || string(payloads[0]) != "packet" {
					t.Fatalf("allow delivery: %q", payloads)
				}
				if _, again, _ := pipe.Resume(tc.flow); len(again) != 0 {
					t.Fatalf("allow delivered twice: %q", again)
				}
			} else if len(payloads) != 0 {
				t.Fatalf("deny delivered packet: %q", payloads)
			}
		})
	}
}
