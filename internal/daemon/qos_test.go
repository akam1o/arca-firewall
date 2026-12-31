package daemon

import (
	"io"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/qos"
)

func TestDaemonClassOfServiceStatusAndSimulation(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	for _, cmd := range []string{
		"set class-of-service line-rate 1000",
		"set class-of-service default-forwarding-class best-effort",
		"set class-of-service forwarding-class best-effort queue 0 priority 0 dscp 10 rate 200 burst 8000 queue-limit 6000",
		"set class-of-service forwarding-class voice queue 1 priority 7 dscp 46",
		"set class-of-service classifier bulk-tcp protocol tcp destination-port 443 forwarding-class best-effort",
		"set class-of-service classifier voice-udp protocol udp destination-port 5060 forwarding-class voice",
	} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	out, err := e.Execute("show class-of-service", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Class of service:",
		"line-rate: 1000 kbps",
		"default-forwarding-class: best-effort",
		"forwarding classes: 2",
		"best-effort queue=0 priority=0 dscp=10 rate=200kbps burst=8000 queue-limit=6000",
		"voice queue=1 priority=7 dscp=46 queue-limit=65536",
		"classifiers: 2",
		"bulk-tcp protocol=tcp destination-port=443 forwarding-class=best-effort",
		"voice-udp protocol=udp destination-port=5060 forwarding-class=voice",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("show class-of-service missing %q:\n%s", want, out)
		}
	}
	alias, err := e.Execute("show security qos", "operational")
	if err != nil || alias != out {
		t.Fatalf("show security qos alias: %v\n%s", err, alias)
	}
	base := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	var packets []qos.Packet
	for i := 0; i < 10; i++ {
		packets = append(packets, qos.Packet{
			Length: 1500, DSCP: 0, Protocol: "tcp", DstPort: 443, Arrival: base,
		})
	}
	packets = append(packets, qos.Packet{
		Length: 200, DSCP: 0, Protocol: "udp", DstPort: 5060, Arrival: base.Add(50 * time.Millisecond),
	})
	rep, err := e.RunQoSSimulation(packets)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Classes["best-effort"].PacketsOut != 4 || rep.Classes["best-effort"].QueueDrops != 6 {
		t.Fatalf("bulk result: %+v", rep.Classes["best-effort"])
	}
	if rep.Classes["voice"].PacketsOut != 1 || rep.Classes["voice"].DSCPCounts[46] != 1 {
		t.Fatalf("voice result: %+v", rep.Classes["voice"])
	}
	if rep.Classes["best-effort"].DSCPCounts[10] != 4 {
		t.Fatalf("bulk DSCP result: %+v", rep.Classes["best-effort"])
	}
	// Removing QoS config disables the service and clears status.
	if _, err := e.Execute("delete class-of-service classifier bulk-tcp", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("delete class-of-service classifier voice-udp", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("delete class-of-service forwarding-class best-effort", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("delete class-of-service forwarding-class voice", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("delete class-of-service default-forwarding-class", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("delete class-of-service line-rate", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	out, err = e.Execute("show class-of-service", "operational")
	if err != nil || out != "Class of service: disabled\n" {
		t.Fatalf("disabled QoS status: %q %v", out, err)
	}
}
