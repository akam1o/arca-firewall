package dataplane

import (
	"bufio"
	"strconv"
	"strings"
)

// ParseVPPShowQoS parses "vppctl arca-fw show qos" QOS lines for comparison
// with binary API QoS snapshots.
func ParseVPPShowQoS(output string) ([]VPPBinaryQoS, bool) {
	var out []VPPBinaryQoS
	sc := bufio.NewScanner(strings.NewReader(output))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 5 || fields[0] != "QOS" {
			continue
		}
		packets, _ := strconv.ParseUint(fields[2], 10, 64)
		bytes, _ := strconv.ParseUint(fields[3], 10, 64)
		drops, _ := strconv.ParseUint(fields[4], 10, 64)
		out = append(out, VPPBinaryQoS{Name: fields[1], Packets: packets, Bytes: bytes, Drops: drops})
	}
	return out, len(out) > 0
}
