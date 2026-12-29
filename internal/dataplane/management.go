package dataplane

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"math/bits"
	"net"
	"sort"
	"strings"

	"github.com/akam1o/arca-firewall/internal/config"
)

// RenderLocalRuleset renders the Linux nftables ruleset for management access
// to the firewall itself (to-zone local policies). Transit forwarding and NAT
// are handled by the VPP arca-fw plugin.
func RenderLocalRuleset(cfg config.Config) string {
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s\n", LocalManagementTable)
	fmt.Fprintf(&b, "delete table inet %s\n", LocalManagementTable)
	fmt.Fprintf(&b, "table inet %s {\n", LocalManagementTable)

	marks := []uint32{}
	for _, p := range cfg.Policies {
		if p.ToZone == config.LocalZone && p.Action == "permit" {
			marks = append(marks, p.Mark())
		}
	}
	sort.Slice(marks, func(i, j int) bool { return marks[i] < marks[j] })
	if len(marks) > 0 {
		parts := make([]string, len(marks))
		for i, m := range marks {
			parts[i] = fmt.Sprintf("0x%x", m)
		}
		fmt.Fprintf(&b, "  set allowed_marks { type mark; elements = { %s } }\n", strings.Join(parts, ", "))
	} else {
		b.WriteString("  set allowed_marks { type mark; }\n")
	}

	bookNames := make([]string, 0, len(cfg.AddressBooks))
	for name := range cfg.AddressBooks {
		bookNames = append(bookNames, name)
	}
	sort.Strings(bookNames)
	for _, name := range bookNames {
		entries := canonicalCIDRs(cfg.AddressBooks[name])
		if len(entries) == 0 {
			fmt.Fprintf(&b, "  set %s { type ipv4_addr; flags interval; }\n", addressBookSetName(name))
			continue
		}
		fmt.Fprintf(&b, "  set %s { type ipv4_addr; flags interval; elements = { %s } }\n", addressBookSetName(name), strings.Join(entries, ", "))
	}

	zoneIfaces := cfg.ZoneInterfaces()
	localZones := map[string]bool{}
	for _, p := range cfg.Policies {
		if p.ToZone == config.LocalZone {
			localZones[p.FromZone] = true
		}
	}
	zoneNames := make([]string, 0, len(localZones))
	for z := range localZones {
		zoneNames = append(zoneNames, z)
	}
	sort.Strings(zoneNames)
	for _, z := range zoneNames {
		ifaces := zoneIfaces[z]
		if len(ifaces) == 0 {
			fmt.Fprintf(&b, "  set zone_%s { type ifname; }\n", z)
			continue
		}
		quoted := make([]string, len(ifaces))
		for i, iface := range ifaces {
			quoted[i] = fmt.Sprintf("%q", iface)
		}
		fmt.Fprintf(&b, "  set zone_%s { type ifname; elements = { %s } }\n", z, strings.Join(quoted, ", "))
	}

	b.WriteString("  chain output {\n")
	b.WriteString("    type filter hook output priority filter; policy accept;\n")
	fmt.Fprintf(&b, "    meta nfproto ipv4 ct state new ct mark set 0x%x accept\n", LocalOutMark)
	b.WriteString("  }\n")

	b.WriteString("  chain input {\n")
	b.WriteString("    type filter hook input priority filter; policy drop;\n")
	b.WriteString("    iifname \"lo\" accept\n")
	fmt.Fprintf(&b, "    meta nfproto ipv4 ct state established,related ct mark 0x%x accept\n", LocalOutMark)
	b.WriteString("    meta nfproto ipv4 ct state established,related ct mark @allowed_marks accept\n")
	for _, p := range cfg.Policies {
		if p.ToZone != config.LocalZone {
			continue
		}
		base := fmt.Sprintf("meta nfproto ipv4 iifname @zone_%s", p.FromZone)
		for _, app := range cfg.UniquePolicyAppMatches(p) {
			cond := base + matchConditionFields(p.SourceAddress, p.SourceAddressBook, p.DestinationAddress, p.DestinationAddressBook, app)
			if p.Action == "permit" {
				fmt.Fprintf(&b, "    %s ct state new counter ct mark set 0x%x accept comment %q\n", cond, p.Mark(), RuleCommentPrefix+p.CommentKey())
			} else {
				fmt.Fprintf(&b, "    %s ct state new counter drop comment %q\n", cond, DenyCommentPrefix+p.CommentKey())
			}
		}
	}
	fmt.Fprintf(&b, "    counter drop comment %q\n", InputDropComment)
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String()
}

func matchCondition(p config.Policy, app config.AppMatch) string {
	return matchConditionFields(p.SourceAddress, p.SourceAddressBook, p.DestinationAddress, p.DestinationAddressBook, app)
}

func matchConditionFields(sourceAddress, sourceBook, destinationAddress, destinationBook string, app config.AppMatch) string {
	var b strings.Builder
	switch app.Protocol {
	case "tcp", "udp":
		if app.DestinationPort != 0 {
			fmt.Fprintf(&b, " meta l4proto %s th dport %d", app.Protocol, app.DestinationPort)
		} else {
			fmt.Fprintf(&b, " meta l4proto %s", app.Protocol)
		}
	case "icmp":
		b.WriteString(" meta l4proto icmp")
	case "any":
	}
	if sourceAddress != "" {
		fmt.Fprintf(&b, " ip saddr %s", sourceAddress)
	} else if sourceBook != "" {
		fmt.Fprintf(&b, " ip saddr @%s", addressBookSetName(sourceBook))
	}
	if destinationAddress != "" {
		fmt.Fprintf(&b, " ip daddr %s", destinationAddress)
	} else if destinationBook != "" {
		fmt.Fprintf(&b, " ip daddr @%s", addressBookSetName(destinationBook))
	}
	return b.String()
}

func addressBookSetName(name string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(name))
	return fmt.Sprintf("addrbook_%x", h.Sum32())
}

// canonicalCIDRs merges overlapping or adjacent IPv4 address-book entries into
// non-overlapping CIDR intervals accepted by an nftables interval set.
func canonicalCIDRs(entries []string) []string {
	type interval struct{ start, end uint64 }
	intervals := make([]interval, 0, len(entries))
	for _, entry := range entries {
		ip, network, err := net.ParseCIDR(entry)
		if err != nil {
			if single := net.ParseIP(entry); single != nil && single.To4() != nil {
				v := binary.BigEndian.Uint32(single.To4())
				intervals = append(intervals, interval{uint64(v), uint64(v)})
			}
			continue
		}
		v4 := ip.To4()
		if v4 == nil {
			continue
		}
		ones, total := network.Mask.Size()
		if total != 32 {
			continue
		}
		base := binary.BigEndian.Uint32(network.IP.To4())
		size := uint64(1) << uint(32-ones)
		intervals = append(intervals, interval{uint64(base), uint64(base) + size - 1})
	}
	if len(intervals) == 0 {
		return nil
	}
	sort.Slice(intervals, func(i, j int) bool {
		if intervals[i].start == intervals[j].start {
			return intervals[i].end < intervals[j].end
		}
		return intervals[i].start < intervals[j].start
	})
	merged := []interval{intervals[0]}
	for _, iv := range intervals[1:] {
		last := &merged[len(merged)-1]
		if iv.start <= last.end+1 {
			if iv.end > last.end {
				last.end = iv.end
			}
		} else {
			merged = append(merged, iv)
		}
	}
	var out []string
	for _, iv := range merged {
		start, end := iv.start, iv.end
		for start <= end {
			remaining := end - start + 1
			block := uint64(1) << (bits.Len64(remaining) - 1)
			if start != 0 {
				align := uint64(1) << bits.TrailingZeros64(start)
				if align < block {
					block = align
				}
			}
			prefix := 32 - (bits.Len64(block) - 1)
			v := uint32(start)
			out = append(out, fmt.Sprintf("%s/%d", net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v)).String(), prefix))
			start += block
		}
	}
	return out
}

// ParseCounters parses `nft -j list table` output.
func ParseCounters(data []byte) (map[string]uint64, error) {
	var dump struct {
		Nftables []json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(data, &dump); err != nil {
		return nil, err
	}
	result := map[string]uint64{}
	for _, raw := range dump.Nftables {
		var item struct {
			Rule *struct {
				Comment string `json:"comment"`
				Expr    []struct {
					Counter *struct {
						Packets uint64 `json:"packets"`
					} `json:"counter"`
				} `json:"expr"`
			} `json:"rule"`
		}
		if err := json.Unmarshal(raw, &item); err != nil {
			continue
		}
		if item.Rule == nil || item.Rule.Comment == "" {
			continue
		}
		var packets uint64
		for _, e := range item.Rule.Expr {
			if e.Counter != nil {
				packets += e.Counter.Packets
			}
		}
		result[item.Rule.Comment] += packets
	}
	return result, nil
}
