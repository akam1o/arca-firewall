package capture

import (
	"context"
	"encoding/binary"
	"os"
	"strings"
	"testing"
	"time"
)

func syntheticPCAP(packets int, payload int) []byte {
	out := make([]byte, 24)
	order := binary.LittleEndian
	order.PutUint32(out[0:4], 0xa1b2c3d4)
	order.PutUint16(out[4:6], 2)
	order.PutUint16(out[6:8], 4)
	order.PutUint32(out[16:20], 65535)
	order.PutUint32(out[20:24], 1)
	for i := 0; i < packets; i++ {
		hdr := make([]byte, 16)
		order.PutUint32(hdr[0:4], uint32(i+1))
		order.PutUint32(hdr[4:8], 0)
		order.PutUint32(hdr[8:12], uint32(payload))
		order.PutUint32(hdr[12:16], uint32(payload))
		out = append(out, hdr...)
		out = append(out, make([]byte, payload)...)
	}
	return out
}

func TestCaptureLimitsAndFilter(t *testing.T) {
	var argsSeen []string
	runner := func(ctx context.Context, name string, args ...string) error {
		argsSeen = append(argsSeen, name+" "+strings.Join(args, " "))
		path := ""
		for i := range args {
			if args[i] == "-w" && i+1 < len(args) {
				path = args[i+1]
			}
		}
		return os.WriteFile(path, syntheticPCAP(5, 20), 0600)
	}
	scope := Scope{Interface: "host-eth1", Protocol: "tcp", Source: "192.0.2.0/24", Destination: "198.51.100.0/24", Port: 443, MaxPackets: 3, MaxBytes: 1 << 20, Duration: 5 * time.Second}
	data, stats, err := Capture(scope, runner)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Packets != 3 || !stats.Truncated {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if len(data) != 24+3*(16+20) {
		t.Fatalf("unexpected pcap size %d", len(data))
	}
	joined := strings.Join(argsSeen, "\n")
	for _, want := range []string{"tcpdump -i host-eth1", "-c 3", "tcp and src net 192.0.2.0/24 and dst net 198.51.100.0/24 and port 443"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in %s", want, joined)
		}
	}
	// Byte limit truncates at packet boundary, not inside a packet.
	data, stats, err = LimitPCAP(syntheticPCAP(5, 20), 5, 24+16+20+10)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Packets != 1 || len(data) != 24+16+20 || !stats.Truncated {
		t.Fatalf("byte limit stats: %+v len=%d", stats, len(data))
	}
	// Validation.
	if _, _, err := Capture(Scope{Interface: "bad iface"}, nil); err == nil {
		t.Fatal("invalid interface accepted")
	}
	if _, _, err := LimitPCAP([]byte("short"), 1, 100); err == nil {
		t.Fatal("short pcap accepted")
	}
}
