package dataplane

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	fw "github.com/akam1o/arca-firewall/internal/binapi/arca_fw"
	"go.fd.io/govpp"
	"go.fd.io/govpp/api"
	"go.fd.io/govpp/core"
)

type socketReader struct{ conn *core.Connection }

// NewVPPSocketMonitor lazily opens the VPP API socket and owns its connection.
func NewVPPSocketMonitor(path string) *VPPBinaryMonitor {
	// The factory runs under the monitor lock. Retry an incompatible plugin
	// only after VPP replaces the socket.
	var incompatible os.FileInfo
	return NewVPPBinaryMonitor(func() (VPPBinaryReader, error) {
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		if incompatible != nil && os.SameFile(info, incompatible) && info.ModTime() == incompatible.ModTime() {
			return nil, fmt.Errorf("incompatible arca_fw API on %s", path)
		}
		c, err := govpp.Connect(path)
		if err != nil {
			return nil, err
		}
		for _, msg := range []api.Message{&fw.ArcaFwStats{}, &fw.ArcaFwStatsReply{},
			&fw.ArcaFwSessionsDump{}, &fw.ArcaFwSessionsDetails{}, &fw.ArcaFwQosDump{}, &fw.ArcaFwQosDetails{}} {
			if _, err := c.GetMessageID(msg); err != nil {
				c.Disconnect()
				incompatible = info
				return nil, err
			}
		}
		return &socketReader{c}, nil
	})
}

func (r *socketReader) Close() error {
	r.conn.Disconnect()
	return nil
}

func (r *socketReader) Stats(ctx context.Context) (VPPBinaryStats, error) {
	var v fw.ArcaFwStatsReply
	if err := r.conn.Invoke(ctx, &fw.ArcaFwStats{}, &v); err != nil {
		return VPPBinaryStats{}, err
	}
	if err := api.RetvalToVPPApiError(v.Retval); err != nil {
		return VPPBinaryStats{}, err
	}
	return VPPBinaryStats{Workers: int(v.Workers), Shards: int(v.Shards), Packets: v.Packets, Drops: v.Drops, Sessions: v.Sessions,
		SessionLimit: int(v.SessionLimit), SessionLimitDrops: v.SessionLimitDrops, NATFailures: v.NatFailures}, nil
}

// Use a typed multipart channel: sending a core control ping on a Stream
// switches GoVPP's decoder from the local plugin package to the core package.
func dumpRows[T any, P interface {
	*T
	api.Message
}](ctx context.Context, c *core.Connection, req api.Message, visit func(P)) error {
	s, err := c.NewAPIChannel()
	if err != nil {
		return err
	}
	defer s.Close()
	if err := ctx.Err(); err != nil {
		return err
	}
	dump := s.SendMultiRequest(req)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if deadline, ok := ctx.Deadline(); ok {
			s.SetReplyTimeout(max(time.Nanosecond, time.Until(deadline)))
		}
		row := P(new(T))
		done, err := dump.ReceiveReply(row)
		if err != nil || done {
			return err
		}
		visit(row)
	}
}

func (r *socketReader) QoS(ctx context.Context) ([]VPPBinaryQoS, error) {
	var rows []VPPBinaryQoS
	err := dumpRows(ctx, r.conn, &fw.ArcaFwQosDump{}, func(v *fw.ArcaFwQosDetails) {
		rows = append(rows, VPPBinaryQoS{Name: v.Name, Packets: v.Packets, Bytes: v.Bytes, Drops: v.Drops})
	})
	if err != nil {
		return nil, err
	}
	return rows, nil
}

func (r *socketReader) Sessions(ctx context.Context) ([]Session, error) {
	var rows []Session
	err := dumpRows(ctx, r.conn, &fw.ArcaFwSessionsDump{}, func(v *fw.ArcaFwSessionsDetails) {
		s := v.Session
		address := func(b []byte) string {
			if s.Family == 4 {
				return netip.AddrFrom4([4]byte(b[12:])).String()
			}
			return netip.AddrFrom16([16]byte(b)).String()
		}
		row := Session{Protocol: protoNameFromNumber(s.Protocol), Src: address(s.Src), Dst: address(s.Dst),
			TransSrc: address(s.TransSrc), TransDst: address(s.TransDst), Packets: s.Packets, Bytes: s.Bytes,
			Rule: strings.ReplaceAll(s.RuleKey, "|", "/"), Expires: int(s.Expires)}
		switch s.Protocol {
		case 1, 6, 17, 50, 58:
		default:
			row.Protocol = "any"
		}
		if s.Protocol == 6 || s.Protocol == 17 {
			row.SrcPort, row.DstPort = fmt.Sprint(s.SrcPort), fmt.Sprint(s.DstPort)
			row.TransSrcPort, row.TransDstPort = fmt.Sprint(s.TransSrcPort), fmt.Sprint(s.TransDstPort)
		}
		sessionApplication(&row, s.Application)
		rows = append(rows, row)
	})
	if err != nil {
		return nil, err
	}
	return rows, nil
}
