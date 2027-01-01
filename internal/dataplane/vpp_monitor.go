package dataplane

import (
	"bufio"
	"fmt"
	"strconv"
	"strings"
)

// DatapathStats is the read-only data-plane monitoring snapshot reported by the
// VPP plugin (distinguishing VPP workers from session shards).
type DatapathStats struct {
	Workers          int
	Shards           int
	Packets          uint64
	LockAcquisitions uint64
	LockWaits        uint64
	LockWaitMicros   uint64
	InlineChecks     uint64
	InlineAllows     uint64
	InlineDrops      uint64
	InlineFailures   uint64
	InlineTimeouts   uint64
	InlineQueueDrops uint64
}

// DatapathStats queries vppctl arca-fw show datapath.
func (d *VPPDataPlane) DatapathStats() (DatapathStats, error) {
	out, err := d.run(d.VppctlPath, "arca-fw", "show", "datapath")
	if err != nil {
		return DatapathStats{}, err
	}
	st, ok := ParseVPPShowDatapath(string(out))
	if !ok {
		return DatapathStats{}, fmt.Errorf("missing DATAPATH line from vpp arca-fw show datapath")
	}
	return st, nil
}

// ParseVPPShowDatapath parses the DATAPATH line from the plugin CLI.
func ParseVPPShowDatapath(output string) (DatapathStats, bool) {
	var st DatapathStats
	found := false
	sc := bufio.NewScanner(strings.NewReader(output))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 || fields[0] != "DATAPATH" {
			continue
		}
		found = true
		for _, f := range fields[1:] {
			parts := strings.SplitN(f, "=", 2)
			if len(parts) != 2 {
				continue
			}
			val, err := strconv.ParseUint(parts[1], 10, 64)
			if err != nil {
				continue
			}
			switch parts[0] {
			case "workers":
				st.Workers = int(val)
			case "shards":
				st.Shards = int(val)
			case "packets":
				st.Packets = val
			case "lock_acquisitions":
				st.LockAcquisitions = val
			case "lock_waits":
				st.LockWaits = val
			case "lock_wait_us":
				st.LockWaitMicros = val
			case "inline_checks":
				st.InlineChecks = val
			case "inline_allows":
				st.InlineAllows = val
			case "inline_drops":
				st.InlineDrops = val
			case "inline_failures":
				st.InlineFailures = val
			case "inline_timeouts":
				st.InlineTimeouts = val
			case "inline_queue_drops":
				st.InlineQueueDrops = val
			}
		}
		break
	}
	return st, found
}
