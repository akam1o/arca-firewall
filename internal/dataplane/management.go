package dataplane

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"math/big"
	"math/bits"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

// RenderLocalRuleset renders the Linux nftables ruleset for management access
// to the firewall itself (to-zone local policies) using the current time for
// schedules. Transit forwarding and NAT are handled by the VPP arca-fw plugin.
func RenderLocalRuleset(cfg config.Config) string {
	return RenderLocalRulesetAt(cfg, time.Now())
}

// RenderLocalRulesetAt renders the local management ruleset at a specific time.
func RenderLocalRulesetAt(cfg config.Config, now time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s\n", LocalManagementTable)
	fmt.Fprintf(&b, "delete table inet %s\n", LocalManagementTable)
	fmt.Fprintf(&b, "table inet %s {\n", LocalManagementTable)

	marks := []uint32{}
	for _, p := range cfg.Policies {
		if p.Inactive {
			continue
		}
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
		v4, v6 := splitCIDRFamilies(cfg.AddressBooks[name])
		if len(v4) > 0 {
			fmt.Fprintf(&b, "  set %s { type ipv4_addr; flags interval; elements = { %s } }\n",
				addressBookSetName(name, 4), strings.Join(canonicalCIDRsV4(v4), ", "))
		}
		if len(v6) > 0 {
			fmt.Fprintf(&b, "  set %s { type ipv6_addr; flags interval; elements = { %s } }\n",
				addressBookSetName(name, 6), strings.Join(canonicalCIDRsV6(v6), ", "))
		}
	}

	refSets := map[string][]string{}
	ensureRefSet := func(entries []string, family int) string {
		v4, v6 := splitCIDRFamilies(entries)
		var list []string
		if family == 4 {
			list = canonicalCIDRsV4(v4)
		} else {
			list = canonicalCIDRsV6(v6)
		}
		if len(list) == 0 {
			return ""
		}
		key := strings.Join(list, ",")
		h := fnv.New32a()
		_, _ = h.Write([]byte(key))
		name := fmt.Sprintf("addrref_%x_v%d", h.Sum32(), family)
		refSets[name] = list
		return name
	}
	for _, p := range cfg.Policies {
		if !cfg.PolicyActiveAt(p, now) || p.ToZone != config.LocalZone {
			continue
		}
		if len(p.SourceAddressRefs) > 0 {
			entries, _ := cfg.PolicySourceCIDRs(p)
			ensureRefSet(entries, 4)
			ensureRefSet(entries, 6)
		}
		if len(p.DestinationAddressRefs) > 0 {
			entries, _ := cfg.PolicyDestinationCIDRs(p)
			ensureRefSet(entries, 4)
			ensureRefSet(entries, 6)
		}
	}
	refSetNames := make([]string, 0, len(refSets))
	for name := range refSets {
		refSetNames = append(refSetNames, name)
	}
	sort.Strings(refSetNames)
	for _, name := range refSetNames {
		family := 4
		if strings.HasSuffix(name, "_v6") {
			family = 6
		}
		typeName := "ipv4_addr"
		if family == 6 {
			typeName = "ipv6_addr"
		}
		fmt.Fprintf(&b, "  set %s { type %s; flags interval; elements = { %s } }\n",
			name, typeName, strings.Join(refSets[name], ", "))
	}

	if cfg.Management != nil && len(cfg.Management.AllowedSources) > 0 {
		v4, v6 := splitCIDRFamilies(cfg.Management.AllowedSources)
		if len(v4) > 0 {
			fmt.Fprintf(&b, "  set mgmt_allowed_v4 { type ipv4_addr; flags interval; elements = { %s } }\n", strings.Join(canonicalCIDRsV4(v4), ", "))
		} else {
			b.WriteString("  set mgmt_allowed_v4 { type ipv4_addr; flags interval; }\n")
		}
		if len(v6) > 0 {
			fmt.Fprintf(&b, "  set mgmt_allowed_v6 { type ipv6_addr; flags interval; elements = { %s } }\n", strings.Join(canonicalCIDRsV6(v6), ", "))
		} else {
			b.WriteString("  set mgmt_allowed_v6 { type ipv6_addr; flags interval; }\n")
		}
	}

	zoneIfaces := cfg.ZoneInterfaces()
	localZones := map[string]bool{}
	for _, p := range cfg.Policies {
		if !p.Inactive && p.ToZone == config.LocalZone {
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
	fmt.Fprintf(&b, "    meta nfproto ipv6 ct state new ct mark set 0x%x accept\n", LocalOutMark)
	b.WriteString("  }\n")

	b.WriteString("  chain input {\n")
	b.WriteString("    type filter hook input priority filter; policy drop;\n")
	b.WriteString("    iifname \"lo\" accept\n")
	fmt.Fprintf(&b, "    meta nfproto ipv4 ct state established,related ct mark 0x%x accept\n", LocalOutMark)
	fmt.Fprintf(&b, "    meta nfproto ipv6 ct state established,related ct mark 0x%x accept\n", LocalOutMark)
	b.WriteString("    meta nfproto ipv4 ct state established,related ct mark @allowed_marks accept\n")
	b.WriteString("    meta nfproto ipv6 ct state established,related ct mark @allowed_marks accept\n")
	if cfg.Management != nil && len(cfg.Management.AllowedSources) > 0 {
		fmt.Fprintf(&b, "    meta nfproto ipv4 ct state new ip saddr != @mgmt_allowed_v4 counter drop comment %q\n", ManagementDropComment)
		fmt.Fprintf(&b, "    meta nfproto ipv6 ct state new ip6 saddr != @mgmt_allowed_v6 counter drop comment %q\n", ManagementDropComment)
	}
	for _, p := range cfg.Policies {
		if !cfg.PolicyActiveAt(p, now) || p.ToZone != config.LocalZone {
			continue
		}
		for _, app := range cfg.UniquePolicyAppMatches(p) {
			apps := []config.AppMatch{app}
			if p.Action == "permit" {
				effective, ok := hostInboundIntersect(cfg, p.FromZone, app)
				if !ok {
					continue
				}
				apps = effective
			}
			for _, effApp := range apps {
				for _, family := range policyFamilies(cfg, p, effApp) {
					cond := fmt.Sprintf("meta nfproto ipv%d iifname @zone_%s", family, p.FromZone)
					cond += matchConditionFamily(cfg, p, effApp, family, ensureRefSet)
					if p.Action == "permit" {
						fmt.Fprintf(&b, "    %s ct state new counter ct mark set 0x%x accept comment %q\n", cond, p.Mark(), RuleCommentPrefix+p.CommentKey())
					} else {
						fmt.Fprintf(&b, "    %s ct state new counter drop comment %q\n", cond, DenyCommentPrefix+p.CommentKey())
					}
				}
			}
		}
	}
	fmt.Fprintf(&b, "    counter drop comment %q\n", InputDropComment)
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String()
}

func policyFamilies(cfg config.Config, p config.Policy, app config.AppMatch) []int {
	families := map[int]bool{4: true, 6: true}
	restrict := func(allowed ...int) {
		next := map[int]bool{}
		for _, f := range allowed {
			if families[f] {
				next[f] = true
			}
		}
		families = next
	}
	switch app.Protocol {
	case "icmp":
		restrict(4)
	case "icmpv6":
		restrict(6)
	}
	restrictByEntries := func(entries []string, constrained bool) {
		if !constrained {
			return
		}
		v4, v6 := splitCIDRFamilies(entries)
		var allowed []int
		if len(v4) > 0 {
			allowed = append(allowed, 4)
		}
		if len(v6) > 0 {
			allowed = append(allowed, 6)
		}
		restrict(allowed...)
	}
	srcEntries, srcConstrained := cfg.PolicySourceCIDRs(p)
	restrictByEntries(srcEntries, srcConstrained)
	dstEntries, dstConstrained := cfg.PolicyDestinationCIDRs(p)
	restrictByEntries(dstEntries, dstConstrained)
	out := []int{}
	if families[4] {
		out = append(out, 4)
	}
	if families[6] {
		out = append(out, 6)
	}
	return out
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
	case "icmpv6":
		b.WriteString(" meta l4proto icmpv6")
	case "esp":
		b.WriteString(" meta l4proto esp")
	}
	if sourceAddress != "" {
		fmt.Fprintf(&b, " ip saddr %s", sourceAddress)
	} else if sourceBook != "" {
		fmt.Fprintf(&b, " ip saddr @%s", addressBookSetName(sourceBook, 4))
	}
	if destinationAddress != "" {
		fmt.Fprintf(&b, " ip daddr %s", destinationAddress)
	} else if destinationBook != "" {
		fmt.Fprintf(&b, " ip daddr @%s", addressBookSetName(destinationBook, 4))
	}
	return b.String()
}

func matchConditionFamily(cfg config.Config, p config.Policy, app config.AppMatch, family int, ensureRefSet func([]string, int) string) string {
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
	case "icmpv6":
		b.WriteString(" meta l4proto icmpv6")
	case "esp":
		b.WriteString(" meta l4proto esp")
	default:
		if app.Protocol != "" && app.Protocol != "any" {
			fmt.Fprintf(&b, " meta l4proto %s", app.Protocol)
		}
	}
	prefix := "ip"
	if family == 6 {
		prefix = "ip6"
	}
	switch {
	case p.SourceAddress != "":
		fmt.Fprintf(&b, " %s saddr %s", prefix, p.SourceAddress)
	case p.SourceAddressBook != "":
		fmt.Fprintf(&b, " %s saddr @%s", prefix, addressBookSetName(p.SourceAddressBook, family))
	case len(p.SourceAddressRefs) > 0:
		entries, _ := cfg.PolicySourceCIDRs(p)
		if name := ensureRefSet(entries, family); name != "" {
			fmt.Fprintf(&b, " %s saddr @%s", prefix, name)
		}
	}
	switch {
	case p.DestinationAddress != "":
		fmt.Fprintf(&b, " %s daddr %s", prefix, p.DestinationAddress)
	case p.DestinationAddressBook != "":
		fmt.Fprintf(&b, " %s daddr @%s", prefix, addressBookSetName(p.DestinationAddressBook, family))
	case len(p.DestinationAddressRefs) > 0:
		entries, _ := cfg.PolicyDestinationCIDRs(p)
		if name := ensureRefSet(entries, family); name != "" {
			fmt.Fprintf(&b, " %s daddr @%s", prefix, name)
		}
	}
	return b.String()
}

func addressBookSetName(name string, family int) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(name))
	return fmt.Sprintf("addrbook_%x_v%d", h.Sum32(), family)
}

func cidrFamily(entry string) int {
	if strings.Contains(entry, ":") {
		return 6
	}
	return 4
}

func splitCIDRFamilies(entries []string) (v4, v6 []string) {
	for _, e := range entries {
		if cidrFamily(e) == 6 {
			v6 = append(v6, e)
		} else {
			v4 = append(v4, e)
		}
	}
	return v4, v6
}

// canonicalCIDRs merges overlapping or adjacent IPv4 address-book entries into
// non-overlapping CIDR intervals accepted by an nftables interval set.
func canonicalCIDRs(entries []string) []string {
	return canonicalCIDRsV4(entries)
}

func canonicalCIDRsV4(entries []string) []string {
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

func canonicalCIDRsV6(entries []string) []string {
	type interval struct{ start, end *big.Int }
	intervals := make([]interval, 0, len(entries))
	for _, entry := range entries {
		prefix, err := netip.ParsePrefix(entry)
		if err != nil {
			addr, err2 := netip.ParseAddr(entry)
			if err2 != nil || !addr.Is6() {
				continue
			}
			prefix = netip.PrefixFrom(addr, 128)
		}
		addr := prefix.Addr()
		if !addr.Is6() || addr.Is4In6() {
			continue
		}
		prefix = prefix.Masked()
		a16 := prefix.Addr().As16()
		start := new(big.Int).SetBytes(a16[:])
		size := new(big.Int).Lsh(big.NewInt(1), uint(128-prefix.Bits()))
		end := new(big.Int).Add(start, size)
		end.Sub(end, big.NewInt(1))
		intervals = append(intervals, interval{start, end})
	}
	if len(intervals) == 0 {
		return nil
	}
	sort.Slice(intervals, func(i, j int) bool {
		c := intervals[i].start.Cmp(intervals[j].start)
		if c == 0 {
			return intervals[i].end.Cmp(intervals[j].end) < 0
		}
		return c < 0
	})
	merged := []interval{intervals[0]}
	for _, iv := range intervals[1:] {
		last := &merged[len(merged)-1]
		nextStart := new(big.Int).Add(last.end, big.NewInt(1))
		if iv.start.Cmp(nextStart) <= 0 {
			if iv.end.Cmp(last.end) > 0 {
				last.end = iv.end
			}
		} else {
			merged = append(merged, iv)
		}
	}
	var out []string
	for _, iv := range merged {
		start := new(big.Int).Set(iv.start)
		for start.Cmp(iv.end) <= 0 {
			remaining := new(big.Int).Sub(iv.end, start)
			remaining.Add(remaining, big.NewInt(1))
			exp := uint(remaining.BitLen() - 1)
			align := uint(128)
			if start.Sign() != 0 {
				align = start.TrailingZeroBits()
			}
			if align < exp {
				exp = align
			}
			block := new(big.Int).Lsh(big.NewInt(1), exp)
			var raw [16]byte
			start.FillBytes(raw[:])
			addr := netip.AddrFrom16(raw)
			out = append(out, addr.String()+"/"+strconv.Itoa(128-int(exp)))
			start.Add(start, block)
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
