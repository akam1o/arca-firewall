package dataplane

import (
	"bufio"
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// QoSCounters reads the installed classes, including implicit defaults.
func (d *VPPDataPlane) QoSCounters() ([]VPPBinaryQoS, error) {
	if d.binary != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if rows, err := d.binary.QoS(ctx); err == nil {
			return rows, nil
		}
	}
	raw, err := d.run(d.VppctlPath, "arca-fw", "show", "qos")
	if err != nil {
		return nil, err
	}
	rows, ok := parseQoSRows(string(raw), true)
	if !ok {
		return nil, fmt.Errorf("invalid or incomplete arca-fw show qos response")
	}
	return rows, nil
}

// ParseVPPShowQoS parses "vppctl arca-fw show qos" QOS lines for comparison
// with binary API QoS snapshots.
func ParseVPPShowQoS(output string) ([]VPPBinaryQoS, bool) {
	return parseQoSRows(output, false)
}

func parseQoSRows(output string, full bool) ([]VPPBinaryQoS, bool) {
	var out []VPPBinaryQoS
	var header, end bool
	sc := bufio.NewScanner(strings.NewReader(output))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 {
			continue
		}
		if end {
			return nil, false
		}
		switch fields[0] {
		case "QOS_LINE":
			if len(fields) != 2 || header {
				return nil, false
			}
			if _, err := strconv.ParseUint(fields[1], 10, 32); err != nil {
				return nil, false
			}
			header = true
			continue
		case "QOS_DEFAULT":
			if len(fields) != 2 {
				return nil, false
			}
			continue
		case "END":
			if len(fields) != 1 {
				return nil, false
			}
			end = true
			continue
		case "QOS":
			if len(fields) != 5 {
				return nil, false
			}
		default:
			if full {
				return nil, false
			}
			continue
		}
		row := VPPBinaryQoS{Name: fields[1]}
		for i, dst := range []*uint64{&row.Packets, &row.Bytes, &row.Drops} {
			v, err := strconv.ParseUint(fields[i+2], 10, 64)
			if err != nil {
				return nil, false
			}
			*dst = v
		}
		out = append(out, row)
	}
	if sc.Err() != nil || (full && (!header || !end)) {
		return nil, false
	}
	return out, full || len(out) > 0
}
