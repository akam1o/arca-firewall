package suricata

import (
	"time"
)

// BufferedPacket is a first packet held while its flow verdict is pending.
type BufferedPacket struct {
	Flow     VerdictRequest
	Payload  []byte
	Enqueued time.Time
}

// FirstPacketBufferStats reports bounded buffer usage and reclamation.
type FirstPacketBufferStats struct {
	Packets    int
	Bytes      int
	MaxPackets int
	MaxBytes   int
	Dropped    uint64
	Delivered  uint64
	Denied     uint64
	Expired    uint64
	Cleared    uint64
}

// FirstPacketBuffer holds first packets for flows awaiting an async verdict.
// Buffer usage and wait time are bounded; allowed verdicts release each packet
// exactly once, denied verdicts discard them, and expiry/saturation/config
// changes reclaim buffered data.
type FirstPacketBuffer struct {
	maxPackets int
	maxBytes   int
	maxWait    time.Duration
	packets    map[VerdictRequest][]BufferedPacket
	bytes      int
	stats      FirstPacketBufferStats
	now        func() time.Time
}

// NewFirstPacketBuffer creates a bounded first-packet buffer.
func NewFirstPacketBuffer(maxPackets, maxBytes int, maxWait time.Duration) *FirstPacketBuffer {
	if maxPackets <= 0 {
		maxPackets = 64
	}
	if maxBytes <= 0 {
		maxBytes = 256 * 1024
	}
	if maxWait <= 0 {
		maxWait = time.Second
	}
	return &FirstPacketBuffer{
		maxPackets: maxPackets, maxBytes: maxBytes, maxWait: maxWait,
		packets: map[VerdictRequest][]BufferedPacket{},
		now:     time.Now,
	}
}

// SetClock overrides the clock (tests).
func (b *FirstPacketBuffer) SetClock(now func() time.Time) {
	if now != nil {
		b.now = now
	}
}

// Offer buffers a packet for flow. It returns false if the buffer is
// saturated, in which case the packet is dropped and counted.
func (b *FirstPacketBuffer) Offer(flow VerdictRequest, payload []byte) bool {
	b.stats.MaxPackets = b.maxPackets
	b.stats.MaxBytes = b.maxBytes
	now := b.now()
	b.Expire(now)
	if b.stats.Packets+1 > b.maxPackets || b.bytes+len(payload) > b.maxBytes {
		b.stats.Dropped++
		return false
	}
	cp := append([]byte(nil), payload...)
	b.packets[flow] = append(b.packets[flow], BufferedPacket{Flow: flow, Payload: cp, Enqueued: now})
	b.stats.Packets++
	b.bytes += len(cp)
	return true
}

// OnVerdict releases buffered packets exactly once. Allow returns copies of
// the held packets (and deletes them); drop discards them. Pending does
// nothing.
func (b *FirstPacketBuffer) OnVerdict(flow VerdictRequest, verdict Verdict) [][]byte {
	if verdict != VerdictAllow && verdict != VerdictDrop {
		return nil
	}
	items := b.packets[flow]
	delete(b.packets, flow)
	for _, p := range items {
		b.stats.Packets--
		b.bytes -= len(p.Payload)
		if verdict == VerdictAllow {
			b.stats.Delivered++
		} else {
			b.stats.Denied++
		}
	}
	if verdict != VerdictAllow || len(items) == 0 {
		return nil
	}
	out := make([][]byte, len(items))
	for i, p := range items {
		out[i] = append([]byte(nil), p.Payload...)
	}
	return out
}

// Expire reclaims packets older than maxWait and returns the count reclaimed.
func (b *FirstPacketBuffer) Expire(now time.Time) int {
	reclaimed := 0
	for flow, items := range b.packets {
		keep := items[:0]
		for _, p := range items {
			if now.Sub(p.Enqueued) >= b.maxWait {
				b.stats.Packets--
				b.bytes -= len(p.Payload)
				b.stats.Expired++
				reclaimed++
				continue
			}
			keep = append(keep, p)
		}
		if len(keep) == 0 {
			delete(b.packets, flow)
		} else {
			b.packets[flow] = keep
		}
	}
	return reclaimed
}

// Clear reclaims all buffered packets (configuration change/reload).
func (b *FirstPacketBuffer) Clear() int {
	reclaimed := b.stats.Packets
	b.stats.Cleared += uint64(reclaimed)
	b.stats.Packets = 0
	b.bytes = 0
	b.packets = map[VerdictRequest][]BufferedPacket{}
	return reclaimed
}

// Stats returns a snapshot of buffer counters.
func (b *FirstPacketBuffer) Stats() FirstPacketBufferStats {
	st := b.stats
	st.Packets = lenMapPackets(b.packets)
	st.MaxPackets = b.maxPackets
	st.MaxBytes = b.maxBytes
	return st
}

func lenMapPackets(m map[VerdictRequest][]BufferedPacket) int {
	n := 0
	for _, v := range m {
		n += len(v)
	}
	return n
}

// FirstPacketPipeline combines an AsyncVerdictQueue with a bounded
// FirstPacketBuffer. Offered packets are held while their flow verdict is
// pending, released exactly once when allowed, dropped when denied, and
// reclaimed on saturation/timeout/reload. Reload invalidates cached and
// in-flight verdicts so stale verdicts cannot resume forwarding.
type FirstPacketPipeline struct {
	queue  *AsyncVerdictQueue
	buffer *FirstPacketBuffer
}

// NewFirstPacketPipeline creates a pipeline over a queue and buffer.
func NewFirstPacketPipeline(queue *AsyncVerdictQueue, buffer *FirstPacketBuffer) *FirstPacketPipeline {
	return &FirstPacketPipeline{queue: queue, buffer: buffer}
}

// Process offers a first packet for flow. If a fresh verdict is already cached,
// it returns that verdict and whether the packet is forwarded (allow) without
// buffering. Otherwise it queues the flow request and buffers the packet; the
// returned state is pending, or saturated with the failure-policy verdict.
func (p *FirstPacketPipeline) Process(flow VerdictRequest, payload []byte) (Verdict, AsyncQueueState, bool) {
	if verdict, ok := p.queue.Lookup(flow); ok {
		return verdict, VerdictStateReady, verdict == VerdictAllow
	}
	verdict, state := p.queue.Submit(flow)
	if state == VerdictStateReady {
		return verdict, state, verdict == VerdictAllow
	}
	if state == VerdictStateSaturated {
		// Buffer was not needed; failure policy decides the packet immediately.
		p.buffer.OnVerdict(flow, verdict)
		return verdict, state, verdict == VerdictAllow
	}
	if !p.buffer.Offer(flow, payload) {
		return VerdictDrop, VerdictStateSaturated, false
	}
	return VerdictPending, VerdictStatePending, false
}

// Resume releases buffered packets for flow when a verdict is cached. It
// returns the verdict and the held packets (exactly once for allow, none for
// deny); pending verdicts return ok=false.
func (p *FirstPacketPipeline) Resume(flow VerdictRequest) (Verdict, [][]byte, bool) {
	verdict, ok := p.queue.Lookup(flow)
	if !ok {
		return "", nil, false
	}
	return verdict, p.buffer.OnVerdict(flow, verdict), true
}

// Reload clears buffered packets and invalidates cached/in-flight verdicts.
func (p *FirstPacketPipeline) Reload() {
	p.queue.Reset()
	p.buffer.Clear()
}
