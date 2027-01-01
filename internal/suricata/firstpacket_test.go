package suricata

import (
	"bytes"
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
