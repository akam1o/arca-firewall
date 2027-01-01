package qos

import (
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

func qosConfig(t *testing.T, cmds ...string) config.Config {
	t.Helper()
	c := config.NewDefault()
	for _, cmd := range cmds {
		if err := c.Set(strings.Fields(cmd)[1:]); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestQoSShapingPriorityDropsAndDSCPUnderCongestion(t *testing.T) {
	c := qosConfig(t,
		"set class-of-service line-rate 1000",
		"set class-of-service default-forwarding-class best-effort",
		"set class-of-service forwarding-class best-effort queue 0 priority 0 dscp 10 rate 200 burst 8000 queue-limit 6000",
		"set class-of-service forwarding-class voice queue 1 priority 7 dscp 46 queue-limit 64000",
		"set class-of-service classifier bulk-tcp protocol tcp destination-port 443 forwarding-class best-effort",
		"set class-of-service classifier voice-udp protocol udp destination-port 5060 forwarding-class voice",
	)
	e, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	var packets []Packet
	// 10 bulk packets at t=0: 1500 bytes each, queue-limit 6000 allows 4.
	for i := 0; i < 10; i++ {
		packets = append(packets, Packet{
			Length: 1500, DSCP: 0, Protocol: "tcp", SrcIP: "192.0.2.10", DstIP: "198.51.100.10",
			SrcPort: 40000 + i, DstPort: 443, Arrival: base,
		})
	}
	// One voice packet arrives during the first bulk serialization.
	packets = append(packets, Packet{
		Length: 200, DSCP: 0, Protocol: "udp", SrcIP: "192.0.2.20", DstIP: "198.51.100.20",
		SrcPort: 5000, DstPort: 5060, Arrival: base.Add(50 * time.Millisecond),
	})
	rep := e.Process(packets)
	bulk := rep.Classes["best-effort"]
	voice := rep.Classes["voice"]
	if bulk == nil || voice == nil {
		t.Fatalf("missing class reports: %+v", rep.Classes)
	}
	if bulk.PacketsIn != 10 || bulk.PacketsOut != 4 || bulk.QueueDrops != 6 || bulk.PolicerDrops != 0 {
		t.Fatalf("bulk counts: %+v", bulk)
	}
	if voice.PacketsIn != 1 || voice.PacketsOut != 1 || voice.QueueDrops != 0 || voice.PolicerDrops != 0 {
		t.Fatalf("voice counts: %+v", voice)
	}
	if bulk.DSCPCounts[10] != 4 || voice.DSCPCounts[46] != 1 {
		t.Fatalf("egress DSCP counts: bulk=%v voice=%v", bulk.DSCPCounts, voice.DSCPCounts)
	}
	if rep.TotalIn != 11 || rep.TotalOut != 5 || rep.TotalDropped != 6 {
		t.Fatalf("totals: %+v", rep)
	}
	// Bulk is shaped near 200 kbps; voice priority keeps latency low.
	if bulk.ThroughputKbps < 120 || bulk.ThroughputKbps > 260 {
		t.Fatalf("bulk shaped throughput: %.1f kbps", bulk.ThroughputKbps)
	}
	if voice.MaxLatency > 30*time.Millisecond {
		t.Fatalf("voice latency under congestion too high: %v", voice.MaxLatency)
	}
	if bulk.MaxLatency < 50*time.Millisecond {
		t.Fatalf("bulk should queue behind shaper: %v", bulk.MaxLatency)
	}
	// Per-packet results expose output DSCP and drop reasons.
	queueDrops := 0
	for _, r := range rep.Results {
		if r.Dropped && r.DropReason == "queue" {
			queueDrops++
		}
		if !r.Dropped && r.Class == "voice" && r.OutputDSCP != 46 {
			t.Fatalf("voice output DSCP: %+v", r)
		}
		if !r.Dropped && r.Class == "best-effort" && r.OutputDSCP != 10 {
			t.Fatalf("bulk output DSCP: %+v", r)
		}
	}
	if queueDrops != 6 {
		t.Fatalf("queue drops: %d", queueDrops)
	}
}

func TestQoSPolicingTokenBucketAndClassifierMarking(t *testing.T) {
	c := qosConfig(t,
		"set class-of-service line-rate 1000",
		"set class-of-service forwarding-class limited queue 2 priority 3 dscp 24 police-rate 100 police-burst 3000",
		"set class-of-service forwarding-class marked queue 3 priority 1 dscp 32",
		"set class-of-service classifier policed protocol tcp destination-port 8080 forwarding-class limited",
		"set class-of-service classifier match-dscp dscp 0 protocol udp destination-port 53 forwarding-class marked",
	)
	e, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	var packets []Packet
	for i := 0; i < 10; i++ {
		packets = append(packets, Packet{
			Length: 1500, DSCP: 8, Protocol: "tcp", SrcIP: "192.0.2.10", DstIP: "198.51.100.10",
			DstPort: 8080, Arrival: base,
		})
	}
	// DNS packet matches incoming DSCP 0 and gets remarked to 32.
	packets = append(packets, Packet{
		Length: 100, DSCP: 0, Protocol: "udp", SrcIP: "192.0.2.10", DstIP: "198.51.100.53",
		DstPort: 53, Arrival: base,
	})
	rep := e.Process(packets)
	limited := rep.Classes["limited"]
	marked := rep.Classes["marked"]
	if limited.PolicerDrops != 8 || limited.PacketsOut != 2 {
		t.Fatalf("policer drops: %+v", limited)
	}
	if marked.PacketsOut != 1 || marked.DSCPCounts[32] != 1 {
		t.Fatalf("marked class: %+v", marked)
	}
	// After 1 second the token bucket refills (capacity 3000 => 2 packets).
	packets = []Packet{
		{Length: 1500, DSCP: 8, Protocol: "tcp", DstPort: 8080, Arrival: base.Add(time.Second)},
		{Length: 1500, DSCP: 8, Protocol: "tcp", DstPort: 8080, Arrival: base.Add(time.Second)},
		{Length: 1500, DSCP: 8, Protocol: "tcp", DstPort: 8080, Arrival: base.Add(time.Second)},
	}
	rep2 := e.Process(packets)
	if rep2.Classes["limited"].PacketsOut != 2 || rep2.Classes["limited"].PolicerDrops != 1 {
		t.Fatalf("refilled bucket: %+v", rep2.Classes["limited"])
	}
	// Classification and marking can be checked directly.
	class, dscp := e.Classify(Packet{Protocol: "udp", DstPort: 53, DSCP: 0})
	if class != "marked" || dscp != 32 {
		t.Fatalf("classify/mark: %s %d", class, dscp)
	}
	class, dscp = e.Classify(Packet{Protocol: "tcp", DstPort: 443, DSCP: 5})
	if class != "best-effort" || dscp != 5 {
		t.Fatalf("default preserve DSCP: %s %d", class, dscp)
	}
}

func TestQoSUnmarkedIPv4IPv6MarkingAndPreservation(t *testing.T) {
	c := qosConfig(t,
		"set class-of-service line-rate 1000",
		"set class-of-service default-forwarding-class best-effort",
		"set class-of-service forwarding-class best-effort queue 0 priority 0",
		"set class-of-service forwarding-class video queue 2 priority 4 dscp 34",
		"set class-of-service forwarding-class voice queue 1 priority 7 dscp 46",
		"set class-of-service classifier video-v6 protocol tcp destination-port 443 destination-address 2001:db8:2::/64 forwarding-class video",
		"set class-of-service classifier voice-v4 protocol udp destination-port 5060 source-address 192.0.2.0/24 forwarding-class voice",
	)
	e, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	packets := []Packet{
		// Unmarked IPv4 matched voice -> DSCP 46.
		{Length: 200, DSCP: 0, Protocol: "udp", SrcIP: "192.0.2.10", DstIP: "198.51.100.10", DstPort: 5060, Arrival: base},
		// Unmarked IPv6 matched video -> DSCP 34.
		{Length: 1200, DSCP: 0, Protocol: "tcp", SrcIP: "2001:db8:1::10", DstIP: "2001:db8:2::20", DstPort: 443, Arrival: base},
		// Unmarked IPv4 unmatched -> preserved 0.
		{Length: 100, DSCP: 0, Protocol: "tcp", SrcIP: "192.0.2.10", DstIP: "198.51.100.10", DstPort: 22, Arrival: base},
		// Already marked IPv6 unmatched -> preserved 24.
		{Length: 100, DSCP: 24, Protocol: "udp", SrcIP: "2001:db8:1::10", DstIP: "2001:db8:2::20", DstPort: 53, Arrival: base},
	}
	rep := e.Process(packets)
	if rep.TotalOut != 4 || rep.TotalDropped != 0 {
		t.Fatalf("totals: %+v", rep)
	}
	if rep.Classes["voice"].DSCPCounts[46] != 1 || rep.Classes["video"].DSCPCounts[34] != 1 {
		t.Fatalf("matched class DSCP: voice=%v video=%v", rep.Classes["voice"].DSCPCounts, rep.Classes["video"].DSCPCounts)
	}
	if rep.Classes["best-effort"].DSCPCounts[0] != 1 || rep.Classes["best-effort"].DSCPCounts[24] != 1 {
		t.Fatalf("unmatched DSCP preservation: %v", rep.Classes["best-effort"].DSCPCounts)
	}
	for i, r := range rep.Results {
		if r.OutputDSCP != packets[i].DSCP && !(i == 0 && r.OutputDSCP == 46) && !(i == 1 && r.OutputDSCP == 34) {
			t.Fatalf("packet %d output DSCP %d: %+v", i, r.OutputDSCP, r)
		}
	}
}

func TestQoSClassificationConcurrentAndUnrelatedClassIsolation(t *testing.T) {
	c := qosConfig(t,
		"set class-of-service line-rate 1000",
		"set class-of-service forwarding-class voice queue 1 priority 7 dscp 46 rate 100 burst 2000",
		"set class-of-service forwarding-class bulk queue 0 priority 0 dscp 10",
		"set class-of-service classifier voice-udp protocol udp destination-port 5060 forwarding-class voice",
		"set class-of-service classifier bulk-tcp protocol tcp destination-port 443 forwarding-class bulk",
	)
	e, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func(i int) {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 50; j++ {
				class, dscp := e.Classify(Packet{Protocol: "udp", DstPort: 5060, DSCP: 0})
				if class != "voice" || dscp != 46 {
					t.Errorf("concurrent classify: %s %d", class, dscp)
					return
				}
				rep := e.Process([]Packet{{Length: 200, DSCP: 0, Protocol: "udp", DstPort: 5060, Arrival: base}})
				if rep.Classes["voice"].PacketsOut != 1 {
					t.Errorf("voice process: %+v", rep.Classes["voice"])
					return
				}
			}
		}(i)
	}
	for i := 0; i < 8; i++ {
		<-done
	}
	// Bulk class is unaffected by voice shaping/rate limits.
	rep := e.Process([]Packet{
		{Length: 1500, DSCP: 0, Protocol: "tcp", DstPort: 443, Arrival: base},
		{Length: 1500, DSCP: 0, Protocol: "tcp", DstPort: 443, Arrival: base},
	})
	if rep.Classes["bulk"].PacketsOut != 2 || rep.Classes["bulk"].PolicerDrops+rep.Classes["bulk"].QueueDrops != 0 {
		t.Fatalf("bulk affected by voice class: %+v", rep.Classes["bulk"])
	}
}
