package dataplane

import (
	"context"
	"fmt"
	"net"
)

// VPPBinaryRPC is the minimal request/response transport used by a GoVPP
// channel. A GoVPP-backed implementation calls the read-only arca_fw.api
// messages (arca_fw_stats, arca_fw_sessions_dump, arca_fw_qos_dump).
type VPPBinaryRPC interface {
	Call(ctx context.Context, method string, request any, response any) error
}

// VPPBinarySession is the transport-neutral session record matching
// arca_fw_session in arca_fw.api.
type VPPBinarySession struct {
	Protocol     uint8
	Src          [16]byte
	Dst          [16]byte
	SrcPort      uint16
	DstPort      uint16
	TransSrc     [16]byte
	TransDst     [16]byte
	TransSrcPort uint16
	TransDstPort uint16
	RuleKey      string
	Expires      uint32
	Application  uint8
}

// VPPBinaryStatsReply matches arca_fw_stats_reply.
type VPPBinaryStatsReply struct {
	Workers  uint32
	Shards   uint32
	Packets  uint64
	Drops    uint64
	Sessions uint64
}

// VPPBinaryQoS is one QoS class counter snapshot matching arca_fw_qos_details.
type VPPBinaryQoS struct {
	Name    string
	Packets uint64
	Bytes   uint64
	Drops   uint64
}

// VPPBinaryQoSReader is implemented by readers supporting QoS snapshots.
type VPPBinaryQoSReader interface {
	QoS(ctx context.Context) ([]VPPBinaryQoS, error)
}

// VPPRPCReader is a read-only VPPBinaryReader implemented over VPPBinaryRPC
// (for example a GoVPP channel adapter). It only invokes read messages.
type VPPRPCReader struct {
	rpc VPPBinaryRPC
}

// NewVPPRPCReader wraps a GoVPP-compatible RPC transport.
func NewVPPRPCReader(rpc VPPBinaryRPC) *VPPRPCReader {
	return &VPPRPCReader{rpc: rpc}
}

// Stats retrieves arca_fw_stats via the binary API transport.
func (r *VPPRPCReader) Stats(ctx context.Context) (VPPBinaryStats, error) {
	if r.rpc == nil {
		return VPPBinaryStats{}, fmt.Errorf("nil VPP binary RPC")
	}
	var reply VPPBinaryStatsReply
	if err := r.rpc.Call(ctx, "arca_fw_stats", nil, &reply); err != nil {
		return VPPBinaryStats{}, err
	}
	return VPPBinaryStats{
		Workers: int(reply.Workers), Shards: int(reply.Shards),
		Packets: reply.Packets, Drops: reply.Drops, Sessions: reply.Sessions,
	}, nil
}

// Sessions retrieves arca_fw_sessions_dump via the binary API transport.
func (r *VPPRPCReader) Sessions(ctx context.Context) ([]Session, error) {
	if r.rpc == nil {
		return nil, fmt.Errorf("nil VPP binary RPC")
	}
	var dump []VPPBinarySession
	if err := r.rpc.Call(ctx, "arca_fw_sessions_dump", nil, &dump); err != nil {
		return nil, err
	}
	out := make([]Session, 0, len(dump))
	for _, s := range dump {
		proto := protoNameFromNumber(s.Protocol)
		row := Session{
			Protocol: proto,
			Src:      ipFrom16(s.Src), SrcPort: portString(s.SrcPort),
			Dst: ipFrom16(s.Dst), DstPort: portString(s.DstPort),
			TransSrc: ipFrom16(s.TransSrc), TransSrcPort: portString(s.TransSrcPort),
			TransDst: ipFrom16(s.TransDst), TransDstPort: portString(s.TransDstPort),
			Rule: s.RuleKey, Expires: int(s.Expires),
		}
		sessionApplication(&row, s.Application)
		out = append(out, row)
	}
	return out, nil
}

// QoS retrieves arca_fw_qos_dump via the binary API transport.
func (r *VPPRPCReader) QoS(ctx context.Context) ([]VPPBinaryQoS, error) {
	if r.rpc == nil {
		return nil, fmt.Errorf("nil VPP binary RPC")
	}
	var dump []VPPBinaryQoS
	if err := r.rpc.Call(ctx, "arca_fw_qos_dump", nil, &dump); err != nil {
		return nil, err
	}
	return append([]VPPBinaryQoS(nil), dump...), nil
}

// Close is a no-op for the RPC transport; the GoVPP channel owns its lifecycle.
func (r *VPPRPCReader) Close() error { return nil }

func protoNameFromNumber(p uint8) string {
	switch p {
	case 1:
		return "icmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 58:
		return "icmpv6"
	case 50:
		return "esp"
	default:
		return fmt.Sprintf("%d", p)
	}
}

func ipFrom16(a [16]byte) string {
	// IPv4 addresses are stored in the last four bytes in the API record.
	for _, b := range a[:12] {
		if b != 0 {
			return net.IP(a[:]).String()
		}
	}
	if a[12] != 0 || a[13] != 0 || a[14] != 0 || a[15] != 0 {
		return fmt.Sprintf("%d.%d.%d.%d", a[12], a[13], a[14], a[15])
	}
	return net.IP(a[:]).String()
}

func portString(p uint16) string {
	if p == 0 {
		return ""
	}
	return fmt.Sprintf("%d", p)
}
