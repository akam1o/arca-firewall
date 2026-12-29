package dataplane

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/akam1o/arca-firewall/internal/config"
)

// RenderLocalRuleset renders the Linux nftables ruleset for management access
// to the firewall itself (to-zone local policies). Transit forwarding is
// handled by the VPP arca-fw plugin.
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
		cond := fmt.Sprintf("meta nfproto ipv4 iifname @zone_%s", p.FromZone) + matchCondition(p)
		if p.Action == "permit" {
			fmt.Fprintf(&b, "    %s ct state new counter ct mark set 0x%x accept comment %q\n", cond, p.Mark(), RuleCommentPrefix+p.CommentKey())
		} else {
			fmt.Fprintf(&b, "    %s ct state new counter drop comment %q\n", cond, DenyCommentPrefix+p.CommentKey())
		}
	}
	fmt.Fprintf(&b, "    counter drop comment %q\n", InputDropComment)
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String()
}

func matchCondition(p config.Policy) string {
	var b strings.Builder
	switch p.Protocol {
	case "tcp", "udp":
		if p.DestinationPort != 0 {
			fmt.Fprintf(&b, " meta l4proto %s th dport %d", p.Protocol, p.DestinationPort)
		} else {
			fmt.Fprintf(&b, " meta l4proto %s", p.Protocol)
		}
	case "icmp":
		b.WriteString(" meta l4proto icmp")
	}
	if p.SourceAddress != "" {
		fmt.Fprintf(&b, " ip saddr %s", p.SourceAddress)
	}
	if p.DestinationAddress != "" {
		fmt.Fprintf(&b, " ip daddr %s", p.DestinationAddress)
	}
	return b.String()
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
