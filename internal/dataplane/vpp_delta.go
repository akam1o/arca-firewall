package dataplane

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	fw "github.com/akam1o/arca-firewall/internal/binapi/arca_fw"
	"github.com/akam1o/arca-firewall/internal/config"
	"go.fd.io/govpp/api"
)

const deltaBatch = 128 // ARCA_FW_DELTA_BATCH in arca_fw_snapshot.h

var deltaProtocols = map[string]uint8{
	"any": 0, "icmp": 1, "tcp": 6, "udp": 17, "esp": 50, "icmpv6": 58,
	"0": 0, "1": 1, "6": 6, "17": 17, "50": 50, "58": 58,
}

// Validate the entire HA payload before sending the first batch. Older peers
// omit the VRF pair and/or PBR table, and only a session that was identified
// ends with its application. IPv4 starts at byte zero on this wire.
func parseSessionDeltas(text string) ([]fw.ArcaFwDelta, error) {
	var rows []fw.ArcaFwDelta
	for i, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || (len(fields) == 1 && fields[0] == "END") {
			continue
		}
		var row fw.ArcaFwDelta
		if err := parseDelta(fields, &row); err != nil {
			return nil, fmt.Errorf("session delta line %d: %w", i+1, err)
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func parseDelta(f []string, d *fw.ArcaFwDelta) error {
	switch {
	case f[0] == "DEL" && len(f) == 7:
		d.Remove = 1
	case f[0] == "SYNC" && (len(f) == 13 || len(f) == 15 || len(f) == 16):
	case f[0] == "SYNC" && len(f) == 17:
		app, ok := config.LookupDynamicApplication(f[16])
		if !ok {
			return fmt.Errorf("invalid application %q", f[16])
		}
		d.Application = uint8(app.ID)
		f = f[:16]
	default:
		return fmt.Errorf("invalid operation or field count")
	}
	var ok bool
	d.Protocol, ok = deltaProtocols[f[1]]
	if !ok {
		return fmt.Errorf("invalid protocol %q", f[1])
	}
	addresses := []*[]byte{&d.Src, &d.Dst, &d.TransSrc, &d.TransDst}
	ports := []*uint16{&d.SrcPort, &d.DstPort, &d.TransSrcPort, &d.TransDstPort}
	if d.Remove != 0 {
		addresses = addresses[:2]
	}
	for i, dst := range addresses {
		addr, err := netip.ParseAddr(f[2+2*i])
		if err != nil || addr.Zone() != "" {
			return fmt.Errorf("invalid address %q", f[2+2*i])
		}
		family := uint8(6)
		if addr.Is4() {
			family = 4
		}
		if i > 0 && family != d.Family {
			return fmt.Errorf("mixed address families")
		}
		d.Family = family
		*dst = make([]byte, 16)
		copy(*dst, addr.AsSlice())
		if port := f[3+2*i]; port != "-" {
			v, err := strconv.ParseUint(port, 10, 16)
			if err != nil {
				return err
			}
			*ports[i] = uint16(v)
		}
	}
	tables := f[6:]
	if d.Remove == 0 {
		if len(f[10]) >= 128 || strings.IndexFunc(f[10], func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
			return fmt.Errorf("invalid rule key")
		}
		d.RuleKey = f[10]
		ttl, err := strconv.ParseUint(f[11], 10, 32)
		if err != nil {
			return err
		}
		d.Expires = max(1, uint32(ttl))
		seen, err := strconv.ParseUint(f[12], 10, 1)
		if err != nil {
			return err
		}
		d.SeenReply = uint8(seen)
		tables = f[13:]
	}
	targets := []*uint16{&d.FromVrf, &d.ToVrf, &d.PbrTable}
	for i, s := range tables {
		v, err := strconv.ParseUint(s, 10, 16)
		if err != nil {
			return err
		}
		*targets[i] = uint16(v)
	}
	return nil
}

// Only allow CLI fallback before the first write. On failure HA requests a
// full resync; replaying a partial delta could extend expired sessions.
func (l *writeSocket) syncLocked(rows []fw.ArcaFwDelta) (bool, error) {
	for start := 0; start < len(rows); start += deltaBatch {
		batch := rows[start:min(start+deltaBatch, len(rows))]
		req := &fw.ArcaFwSyncSessions{Count: uint32(len(batch)), Deltas: batch}
		var reply fw.ArcaFwSyncSessionsReply
		sent, err := l.invokeLocked(req, &reply, start != 0)
		if !sent {
			if start == 0 {
				return false, nil
			}
			return true, fmt.Errorf("VPP session sync unavailable after %d/%d operations", start, len(rows))
		}
		if err != nil {
			return true, fmt.Errorf("%d/%d operations confirmed: %w", start, len(rows), err)
		}
		if err := api.RetvalToVPPApiError(reply.Retval); err != nil {
			return true, fmt.Errorf("VPP session sync applied %d/%d: %w", start+int(reply.Applied), len(rows), err)
		}
		if reply.Applied != req.Count {
			return true, fmt.Errorf("VPP session sync applied %d/%d", start+int(reply.Applied), len(rows))
		}
	}
	return true, nil
}
