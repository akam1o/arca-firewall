package dataplane

import (
	"context"
	"fmt"
	"os"
	"sync"
	"time"

	fw "github.com/akam1o/arca-firewall/internal/binapi/arca_fw"
	"go.fd.io/govpp"
	"go.fd.io/govpp/api"
	"go.fd.io/govpp/core"
)

// Lease writes must never go through the read monitor's retry loop: replaying
// a relative deadline after a lost reply could extend a former primary's lease.
// Each RPC pair owns one socket, so incompatibility is cached per operation.
type writeSocket struct {
	mu   sync.Mutex
	path string
	file os.FileInfo
	conn *core.Connection
}

func (l *writeSocket) reset() {
	if l.conn != nil {
		l.conn.Disconnect()
	}
	l.conn = nil
	l.file = nil
}

func (l *writeSocket) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reset()
}

// The boolean means a write was attempted. Only pre-send failures allow CLI.
func (l *writeSocket) invoke(req, reply api.Message) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.invokeLocked(req, reply, false)
}

func (l *writeSocket) invokeLocked(req, reply api.Message, continuation bool) (bool, error) {
	info, err := os.Stat(l.path)
	if err != nil {
		l.reset()
		return false, nil
	}
	if l.file == nil || !os.SameFile(info, l.file) || !info.ModTime().Equal(l.file.ModTime()) {
		l.reset()
		// A replacement VPP has not received the preceding batches.
		if continuation {
			return false, nil
		}
		c, err := govpp.Connect(l.path)
		if err != nil {
			return false, nil
		}
		l.file = info
		for _, msg := range []api.Message{req, reply} {
			if _, err := c.GetMessageID(msg); err != nil {
				c.Disconnect()
				return false, nil
			}
		}
		l.conn = c
	}
	if l.conn == nil {
		return false, nil
	} // incompatible socket
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := l.conn.Invoke(ctx, req, reply); err != nil {
		l.reset()
		return true, fmt.Errorf("VPP %s outcome unknown: %w", req.GetMessageName(), err)
	}
	return true, nil
}

func (l *writeSocket) setLease(seconds int32) (bool, error) {
	var reply fw.ArcaFwSetLeaseReply
	if sent, err := l.invoke(&fw.ArcaFwSetLease{Seconds: seconds}, &reply); !sent || err != nil {
		return sent, err
	}
	return true, checkLeaseReply(seconds, reply)
}

func checkLeaseReply(seconds int32, reply fw.ArcaFwSetLeaseReply) error {
	if err := api.RetvalToVPPApiError(reply.Retval); err != nil {
		return err
	}
	var active uint8
	if seconds >= 0 {
		active = 1
	}
	if reply.Active != active || reply.Remaining != uint32(max(seconds, 0)) {
		return fmt.Errorf("VPP lease mismatch: requested %d, active=%d remaining=%d", seconds, reply.Active, reply.Remaining)
	}
	return nil
}
