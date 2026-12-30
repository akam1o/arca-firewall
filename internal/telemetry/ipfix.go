package telemetry

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"github.com/akam1o/arca-firewall/internal/dataplane"
)

const (
	ipfixVersion    = 10
	templateIDIPv4  = 256
	templateIDIPv6  = 257
	ipfixFieldCount = 13
)

type ipfixField struct {
	ie     uint16
	length uint16
}

var ipfixTemplateV4 = []ipfixField{
	{8, 4},      // sourceIPv4Address
	{12, 4},     // destinationIPv4Address
	{7, 2},      // sourceTransportPort
	{11, 2},     // destinationTransportPort
	{4, 1},      // protocolIdentifier
	{1, 8},      // octetDeltaCount
	{2, 8},      // packetDeltaCount
	{225, 4},    // postNATSourceIPv4Address
	{226, 4},    // postNATDestinationIPv4Address
	{227, 2},    // postNATSourceTransportPort
	{228, 2},    // postNATDestinationTransportPort
	{153, 8},    // flowEndMilliseconds
	{96, 65535}, // applicationName (rule key)
}

var ipfixTemplateV6 = []ipfixField{
	{27, 16}, // sourceIPv6Address
	{28, 16}, // destinationIPv6Address
	{7, 2},
	{11, 2},
	{4, 1},
	{1, 8},
	{2, 8},
	{153, 8},
	{96, 65535},
}

// IPFIXExporter sends IPFIX template and data sets to a collector.
type IPFIXExporter struct {
	Collector      string
	Port           int
	Protocol       string
	SourceID       uint32
	Sequence       uint32
	ExportInterval int
	lastExport     time.Time
}

// BuildIPFIXMessage encodes template and data sets for the given sessions.
func BuildIPFIXMessage(sessions []dataplane.Session, now time.Time, sourceID, sequence uint32) []byte {
	var sets []byte
	sets = append(sets, buildTemplateSet(templateIDIPv4, ipfixTemplateV4)...)
	sets = append(sets, buildTemplateSet(templateIDIPv6, ipfixTemplateV6)...)
	var v4Data, v6Data []byte
	for _, s := range sessions {
		srcIP := net.ParseIP(s.Src)
		dstIP := net.ParseIP(s.Dst)
		if srcIP == nil || dstIP == nil {
			continue
		}
		if v4 := srcIP.To4(); v4 != nil {
			dst4 := dstIP.To4()
			if dst4 == nil {
				continue
			}
			tsrc := net.ParseIP(s.TransSrc)
			if tsrc == nil {
				tsrc = srcIP
			}
			tsrc4 := tsrc.To4()
			if tsrc4 == nil {
				tsrc4 = v4
			}
			tdst := net.ParseIP(s.TransDst)
			if tdst == nil {
				tdst = dstIP
			}
			tdst4 := tdst.To4()
			if tdst4 == nil {
				tdst4 = dst4
			}
			v4Data = append(v4Data, v4...)
			v4Data = append(v4Data, dst4...)
			v4Data = appendPort(v4Data, s.SrcPort)
			v4Data = appendPort(v4Data, s.DstPort)
			v4Data = append(v4Data, protoNumber(s.Protocol))
			v4Data = appendU64(v4Data, s.Bytes)
			v4Data = appendU64(v4Data, s.Packets)
			v4Data = append(v4Data, tsrc4...)
			v4Data = append(v4Data, tdst4...)
			v4Data = appendPort(v4Data, s.TransSrcPort)
			v4Data = appendPort(v4Data, s.TransDstPort)
			v4Data = appendU64(v4Data, uint64(now.UnixMilli()))
			v4Data = appendVarString(v4Data, s.Rule)
		} else {
			src6 := srcIP.To16()
			dst6 := dstIP.To16()
			if src6 == nil || dst6 == nil {
				continue
			}
			v6Data = append(v6Data, src6...)
			v6Data = append(v6Data, dst6...)
			v6Data = appendPort(v6Data, s.SrcPort)
			v6Data = appendPort(v6Data, s.DstPort)
			v6Data = append(v6Data, protoNumber(s.Protocol))
			v6Data = appendU64(v6Data, s.Bytes)
			v6Data = appendU64(v6Data, s.Packets)
			v6Data = appendU64(v6Data, uint64(now.UnixMilli()))
			v6Data = appendVarString(v6Data, s.Rule)
		}
	}
	if len(v4Data) > 0 {
		sets = append(sets, buildDataSet(templateIDIPv4, v4Data)...)
	}
	if len(v6Data) > 0 {
		sets = append(sets, buildDataSet(templateIDIPv6, v6Data)...)
	}
	totalLen := uint16(16 + len(sets))
	msg := make([]byte, 16, totalLen)
	binary.BigEndian.PutUint16(msg[0:2], ipfixVersion)
	binary.BigEndian.PutUint16(msg[2:4], totalLen)
	binary.BigEndian.PutUint32(msg[4:8], uint32(now.Unix()))
	binary.BigEndian.PutUint32(msg[8:12], sequence)
	binary.BigEndian.PutUint32(msg[12:16], sourceID)
	msg = append(msg, sets...)
	return msg
}

func buildTemplateSet(templateID uint16, fields []ipfixField) []byte {
	body := make([]byte, 4, 4+len(fields)*4)
	binary.BigEndian.PutUint16(body[0:2], templateID)
	binary.BigEndian.PutUint16(body[2:4], uint16(len(fields)))
	for _, f := range fields {
		body = appendU16(body, f.ie)
		body = appendU16(body, f.length)
	}
	return buildSet(2, body)
}

func buildDataSet(templateID uint16, records []byte) []byte {
	return buildSet(templateID, records)
}

func buildSet(setID uint16, body []byte) []byte {
	for len(body)%4 != 0 {
		body = append(body, 0)
	}
	out := make([]byte, 4, 4+len(body))
	binary.BigEndian.PutUint16(out[0:2], setID)
	binary.BigEndian.PutUint16(out[2:4], uint16(4+len(body)))
	return append(out, body...)
}

func appendU16(b []byte, v uint16) []byte {
	return append(b, byte(v>>8), byte(v))
}

func appendU64(b []byte, v uint64) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	return append(b, buf[:]...)
}

func appendPort(b []byte, p string) []byte {
	var n uint16
	if p != "" {
		fmt.Sscanf(p, "%d", &n)
	}
	return appendU16(b, n)
}

func appendVarString(b []byte, s string) []byte {
	if len(s) > 254 {
		s = s[:254]
	}
	b = append(b, byte(len(s)))
	return append(b, []byte(s)...)
}

func protoNumber(proto string) uint8 {
	switch proto {
	case "icmp":
		return 1
	case "tcp":
		return 6
	case "udp":
		return 17
	case "esp":
		return 50
	case "icmpv6":
		return 58
	}
	return 0
}

// Export builds and sends one IPFIX message when the interval has elapsed.
func (e *IPFIXExporter) Export(sessions []dataplane.Session, now time.Time) error {
	if e.lastExport.IsZero() || now.Sub(e.lastExport) >= e.interval() {
		e.lastExport = now
	} else {
		return nil
	}
	msg := BuildIPFIXMessage(sessions, now, e.SourceID, e.Sequence)
	e.Sequence++
	network := e.Protocol
	if network == "" {
		network = "udp"
	}
	addr := net.JoinHostPort(e.Collector, fmt.Sprintf("%d", e.Port))
	conn, err := net.DialTimeout(network, addr, 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err = conn.Write(msg)
	return err
}

func (e *IPFIXExporter) interval() time.Duration {
	// The interval is carried by the config; Engine sets ExportInterval.
	if e.ExportInterval > 0 {
		return time.Duration(e.ExportInterval) * time.Second
	}
	return 30 * time.Second
}
