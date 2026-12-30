package telemetry

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/dataplane"
)

func TestSyslogFormatAndSend(t *testing.T) {
	msg := FormatSyslog(16, 6, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), "fw1", "arca-firewall", "hello world")
	if !strings.HasPrefix(msg, "<134>1 2026-01-02T03:04:05Z fw1 arca-firewall - - - hello world") {
		t.Fatalf("unexpected syslog message: %q", msg)
	}
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	s := &SyslogSender{Network: "udp", Address: conn.LocalAddr().String(), FacilityCode: 16, Hostname: "fw1"}
	if err := s.Send("session started", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1024)
	n, _, err := conn.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	got := string(buf[:n])
	if !strings.Contains(got, "session started") || !strings.HasPrefix(got, "<134>1 ") {
		t.Fatalf("unexpected received syslog: %q", got)
	}
}

func TestIPFIXMessageEncodingAndExport(t *testing.T) {
	sessions := []dataplane.Session{
		{Protocol: "tcp", Src: "192.0.2.10", SrcPort: "40000", Dst: "198.51.100.10", DstPort: "443", TransSrc: "198.51.100.1", TransSrcPort: "40001", TransDst: "198.51.100.10", TransDstPort: "443", Rule: "trust/untrust/allow-https", Packets: 5, Bytes: 1234},
		{Protocol: "icmpv6", Src: "2001:db8:1::10", Dst: "2001:db8:2::10", Rule: "trust/untrust/allow-v6", Packets: 2, Bytes: 256},
	}
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	msg := BuildIPFIXMessage(sessions, now, 7, 42)
	if len(msg) < 16 {
		t.Fatalf("short message: %d", len(msg))
	}
	if binary.BigEndian.Uint16(msg[0:2]) != 10 {
		t.Fatalf("version = %d", binary.BigEndian.Uint16(msg[0:2]))
	}
	if int(binary.BigEndian.Uint16(msg[2:4])) != len(msg) {
		t.Fatalf("length field mismatch: %d vs %d", binary.BigEndian.Uint16(msg[2:4]), len(msg))
	}
	if binary.BigEndian.Uint32(msg[8:12]) != 42 || binary.BigEndian.Uint32(msg[12:16]) != 7 {
		t.Fatalf("sequence/domain mismatch")
	}
	// Parse sets and verify both templates and data sets exist.
	off := 16
	setIDs := map[uint16]bool{}
	for off+4 <= len(msg) {
		id := binary.BigEndian.Uint16(msg[off : off+2])
		length := int(binary.BigEndian.Uint16(msg[off+2 : off+4]))
		if length < 4 || off+length > len(msg) {
			t.Fatalf("invalid set at %d: id=%d len=%d total=%d", off, id, length, len(msg))
		}
		setIDs[id] = true
		off += length
	}
	for _, id := range []uint16{2, 256, 257} {
		if !setIDs[id] {
			t.Fatalf("missing set %d: %v", id, setIDs)
		}
	}
	// Export to a local UDP collector with interval throttling.
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	udpAddr := conn.LocalAddr().(*net.UDPAddr)
	exp := &IPFIXExporter{Collector: "127.0.0.1", Port: udpAddr.Port, Protocol: "udp", SourceID: 1, ExportInterval: 30}
	if err := exp.Export(sessions, now); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 4096)
	n, _, err := conn.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint16(buf[0:2]) != 10 || n != len(msg) {
		t.Fatalf("unexpected exported packet: n=%d version=%d", n, binary.BigEndian.Uint16(buf[0:2]))
	}
	// Within interval: no export.
	if err := exp.Export(sessions, now.Add(5*time.Second)); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, _, err := conn.ReadFrom(buf); err == nil {
		t.Fatal("export should be throttled by interval")
	}
	if exp.Sequence != 1 {
		t.Fatalf("sequence = %d, want 1", exp.Sequence)
	}
}
