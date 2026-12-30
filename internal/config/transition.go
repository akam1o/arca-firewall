package config

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

// NAT64Pool is an inclusive IPv4 address range used for NAT64 translation.
type NAT64Pool struct {
	Start string `json:"start"`
	End   string `json:"end,omitempty"`
}

// NAT64StaticBIB is a static NAT64 binding (IPv4-initiated connections).
type NAT64StaticBIB struct {
	Name     string `json:"name"`
	IPv6     string `json:"ipv6"`
	IPv6Port int    `json:"ipv6_port,omitempty"`
	IPv4     string `json:"ipv4"`
	IPv4Port int    `json:"ipv4_port,omitempty"`
	Protocol string `json:"protocol"`
}

// NAT64Config configures stateful NAT64 and the DNS64 prefix convention.
type NAT64Config struct {
	Prefix           string           `json:"prefix,omitempty"`
	Pools            []NAT64Pool      `json:"pools,omitempty"`
	InsideInterface  string           `json:"inside_interface,omitempty"`
	OutsideInterface string           `json:"outside_interface,omitempty"`
	StaticBIB        []NAT64StaticBIB `json:"static_bib,omitempty"`
	DNS64            bool             `json:"dns64,omitempty"`
}

// NPTv6Binding maps an internal IPv6 prefix to an external IPv6 prefix on one
// interface using the VPP NPT66 plugin.
type NPTv6Binding struct {
	Name      string `json:"name"`
	Interface string `json:"interface"`
	Internal  string `json:"internal"`
	External  string `json:"external"`
}

// CGNATRule deterministically maps inside IPv4 hosts to outside address/port
// blocks using the arca_fw VPP plugin.
type CGNATRule struct {
	Name         string `json:"name"`
	InsidePrefix string `json:"inside_prefix"`
	OutsideStart string `json:"outside_start"`
	OutsideEnd   string `json:"outside_end,omitempty"`
	BlockSize    int    `json:"block_size"`
	FromZone     string `json:"from_zone,omitempty"`
	ToZone       string `json:"to_zone,omitempty"`
}

// CGNATMapping describes the deterministic outside address/port block for one
// inside address.
type CGNATMapping struct {
	OutsideIP   string
	PortStart   int
	PortEnd     int
	BlockIndex  uint64
	TotalBlocks uint64
	BlocksPerIP uint64
}

const (
	CGNATUsablePortStart = 1024
	CGNATUsablePortEnd   = 65535
)

func ipv4ToUint32(s string) (uint32, error) {
	ip := net.ParseIP(s)
	if ip == nil || ip.To4() == nil {
		return 0, fmt.Errorf("invalid IPv4 address %q", s)
	}
	b := ip.To4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]), nil
}

func uint32ToIPv4(v uint32) string {
	return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v)).String()
}

func cidrIPv4Range(cidr string) (uint32, uint32, error) {
	ip, network, err := net.ParseCIDR(cidr)
	if err != nil || ip.To4() == nil || len(network.Mask) != 4 {
		return 0, 0, fmt.Errorf("invalid IPv4 CIDR %q", cidr)
	}
	start, err := ipv4ToUint32(network.IP.String())
	if err != nil {
		return 0, 0, err
	}
	ones, bits := network.Mask.Size()
	if bits != 32 {
		return 0, 0, fmt.Errorf("invalid IPv4 CIDR %q", cidr)
	}
	hostBits := uint(32 - ones)
	var hostMask uint32
	if hostBits == 32 {
		hostMask = 0xffffffff
	} else if hostBits > 0 {
		hostMask = (uint32(1) << hostBits) - 1
	}
	return start, start | hostMask, nil
}

// BlocksPerOutsideIP returns the number of deterministic port blocks available
// on one outside IPv4 address.
func (r CGNATRule) BlocksPerOutsideIP() uint64 {
	if r.BlockSize <= 0 {
		return 0
	}
	return uint64(CGNATUsablePortEnd-CGNATUsablePortStart+1) / uint64(r.BlockSize)
}

// Mapping computes the deterministic mapping for an inside IPv4 address.
// It returns false when the rule does not match or when the address exceeds
// the available outside port-block capacity (exhaustion).
func (r CGNATRule) Mapping(insideIP string) (CGNATMapping, bool) {
	start, end, err := cidrIPv4Range(r.InsidePrefix)
	if err != nil {
		return CGNATMapping{}, false
	}
	ip, err := ipv4ToUint32(insideIP)
	if err != nil || ip < start || ip > end {
		return CGNATMapping{}, false
	}
	outStart, err1 := ipv4ToUint32(r.OutsideStart)
	outEnd := outStart
	if r.OutsideEnd != "" {
		outEnd, err = ipv4ToUint32(r.OutsideEnd)
	}
	if err1 != nil || err != nil || outStart > outEnd || r.BlockSize <= 0 {
		return CGNATMapping{}, false
	}
	blocksPerIP := r.BlocksPerOutsideIP()
	if blocksPerIP == 0 {
		return CGNATMapping{}, false
	}
	outsideCount := uint64(outEnd-outStart) + 1
	totalBlocks := outsideCount * blocksPerIP
	index := uint64(ip - start)
	mapping := CGNATMapping{TotalBlocks: totalBlocks, BlocksPerIP: blocksPerIP}
	if index >= totalBlocks {
		return mapping, false
	}
	addrIndex := index % outsideCount
	blockIndex := index / outsideCount
	mapping.OutsideIP = uint32ToIPv4(outStart + uint32(addrIndex))
	mapping.PortStart = CGNATUsablePortStart + int(blockIndex)*r.BlockSize
	mapping.PortEnd = mapping.PortStart + r.BlockSize - 1
	mapping.BlockIndex = index
	return mapping, true
}

func (c *Config) ensureTransitionMaps() {
	if c.NPTv6Bindings == nil {
		c.NPTv6Bindings = map[string]*NPTv6Binding{}
	}
	if c.CGNATRules == nil {
		c.CGNATRules = map[string]*CGNATRule{}
	}
}

func splitNAT64Pool(s string) (NAT64Pool, error) {
	parts := strings.Split(s, "-")
	if len(parts) == 1 {
		if ip := net.ParseIP(parts[0]); ip == nil || ip.To4() == nil {
			return NAT64Pool{}, fmt.Errorf("invalid NAT64 pool address %q", s)
		}
		return NAT64Pool{Start: parts[0], End: parts[0]}, nil
	}
	if len(parts) != 2 {
		return NAT64Pool{}, fmt.Errorf("NAT64 pool must be <start>-<end> or <address>")
	}
	sIP := net.ParseIP(parts[0])
	eIP := net.ParseIP(parts[1])
	if sIP == nil || sIP.To4() == nil || eIP == nil || eIP.To4() == nil {
		return NAT64Pool{}, fmt.Errorf("invalid NAT64 pool range %q", s)
	}
	sv, _ := ipv4ToUint32(parts[0])
	ev, _ := ipv4ToUint32(parts[1])
	if sv > ev {
		return NAT64Pool{}, fmt.Errorf("NAT64 pool start must not exceed end")
	}
	return NAT64Pool{Start: sIP.String(), End: eIP.String()}, nil
}

func (c *Config) setSecurityNAT64(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: set security nat64 prefix|pool|inside-interface|outside-interface|static-bib|dns64 ...")
	}
	target, err := resolveKeyword(args[0], "prefix", "pool", "inside-interface", "outside-interface", "static-bib", "dns64")
	if err != nil {
		return fmt.Errorf("security nat64 set: %v", err)
	}
	if c.NAT64 == nil {
		c.NAT64 = &NAT64Config{Prefix: "64:ff9b::/96"}
	}
	n := c.NAT64
	switch target {
	case "prefix":
		if len(args) != 2 {
			return fmt.Errorf("usage: set security nat64 prefix <ipv6-prefix>/<plen>")
		}
		n.Prefix = args[1]
		return nil
	case "pool":
		if len(args) != 2 {
			return fmt.Errorf("usage: set security nat64 pool <ip4-start>[-<ip4-end>]")
		}
		pool, err := splitNAT64Pool(args[1])
		if err != nil {
			return err
		}
		for _, existing := range n.Pools {
			if existing.Start == pool.Start && existing.End == pool.End {
				return nil
			}
		}
		n.Pools = append(n.Pools, pool)
		return nil
	case "inside-interface", "outside-interface":
		if len(args) != 2 {
			return fmt.Errorf("usage: set security nat64 %s <iface>", target)
		}
		if target == "inside-interface" {
			n.InsideInterface = args[1]
		} else {
			n.OutsideInterface = args[1]
		}
		return nil
	case "static-bib":
		if len(args) < 3 {
			return fmt.Errorf("usage: set security nat64 static-bib <name> ipv6 <addr> port <p> ipv4 <addr> port <p> protocol <tcp|udp|icmp>")
		}
		name := args[1]
		if !identRe.MatchString(name) {
			return fmt.Errorf("invalid NAT64 static-bib name %q", name)
		}
		bib := NAT64StaticBIB{Name: name}
		for i := 2; i < len(args); {
			kw, err := resolveKeyword(args[i], "ipv6", "ipv6-port", "port", "ipv4", "ipv4-port", "protocol")
			if err != nil {
				return err
			}
			i++
			if i >= len(args) {
				return fmt.Errorf("missing value for %s", kw)
			}
			val := args[i]
			i++
			switch kw {
			case "ipv6":
				bib.IPv6 = val
			case "ipv4":
				bib.IPv4 = val
			case "protocol":
				proto, err := resolveKeyword(strings.ToLower(val), "tcp", "udp", "icmp")
				if err != nil {
					return fmt.Errorf("NAT64 static-bib protocol must be tcp, udp or icmp")
				}
				bib.Protocol = proto
			case "port", "ipv6-port", "ipv4-port":
				p, err := parseIntRange(val, 0, 65535, "port")
				if err != nil {
					return err
				}
				if kw == "ipv4-port" || (kw == "port" && bib.IPv6 != "" && bib.IPv6Port != 0) {
					bib.IPv4Port = p
				} else {
					bib.IPv6Port = p
				}
			}
		}
		if bib.Protocol == "" {
			return fmt.Errorf("NAT64 static-bib %q: protocol is required", name)
		}
		idx := -1
		for i := range n.StaticBIB {
			if n.StaticBIB[i].Name == name {
				idx = i
				break
			}
		}
		if idx >= 0 {
			n.StaticBIB[idx] = bib
		} else {
			n.StaticBIB = append(n.StaticBIB, bib)
		}
		return nil
	case "dns64":
		if len(args) == 2 {
			b, err := parseOnOff(args[1])
			if err != nil {
				return err
			}
			n.DNS64 = b
		} else {
			n.DNS64 = true
		}
		return nil
	}
	return nil
}

func (c *Config) deleteSecurityNAT64(args []string) error {
	if c.NAT64 == nil {
		return nil
	}
	if len(args) == 0 {
		c.NAT64 = nil
		return nil
	}
	target, err := resolveKeyword(args[0], "prefix", "pool", "inside-interface", "outside-interface", "static-bib", "dns64")
	if err != nil {
		return err
	}
	n := c.NAT64
	switch target {
	case "prefix":
		n.Prefix = ""
	case "pool":
		if len(args) != 2 {
			return fmt.Errorf("usage: delete security nat64 pool <ip4-start>[-<ip4-end>]")
		}
		pool, err := splitNAT64Pool(args[1])
		if err != nil {
			return err
		}
		var keep []NAT64Pool
		for _, existing := range n.Pools {
			if existing.Start != pool.Start || existing.End != pool.End {
				keep = append(keep, existing)
			}
		}
		n.Pools = keep
	case "inside-interface":
		n.InsideInterface = ""
	case "outside-interface":
		n.OutsideInterface = ""
	case "static-bib":
		if len(args) != 2 {
			return fmt.Errorf("usage: delete security nat64 static-bib <name>")
		}
		var keep []NAT64StaticBIB
		for _, bib := range n.StaticBIB {
			if bib.Name != args[1] {
				keep = append(keep, bib)
			}
		}
		n.StaticBIB = keep
	case "dns64":
		n.DNS64 = false
	}
	if n.Prefix == "" && len(n.Pools) == 0 && n.InsideInterface == "" && n.OutsideInterface == "" && len(n.StaticBIB) == 0 && !n.DNS64 {
		c.NAT64 = nil
	}
	return nil
}

func (c *Config) setSecurityNPTv6(args []string) error {
	if len(args) < 2 || args[0] != "binding" {
		return fmt.Errorf("usage: set security nptv6 binding <name> interface <iface> internal <ipv6-prefix> external <ipv6-prefix>")
	}
	c.ensureTransitionMaps()
	name := args[1]
	if !identRe.MatchString(name) {
		return fmt.Errorf("invalid NPTv6 binding name %q", name)
	}
	b := c.NPTv6Bindings[name]
	if b == nil {
		b = &NPTv6Binding{Name: name}
	}
	for i := 2; i < len(args); {
		kw, err := resolveKeyword(args[i], "interface", "internal", "external")
		if err != nil {
			return err
		}
		i++
		if i >= len(args) {
			return fmt.Errorf("missing value for %s", kw)
		}
		val := args[i]
		i++
		switch kw {
		case "interface":
			b.Interface = val
		case "internal":
			b.Internal = val
		case "external":
			b.External = val
		}
	}
	c.NPTv6Bindings[name] = b
	return nil
}

func (c *Config) deleteSecurityNPTv6(args []string) error {
	if len(args) != 2 || args[0] != "binding" {
		return fmt.Errorf("usage: delete security nptv6 binding <name>")
	}
	if _, ok := c.NPTv6Bindings[args[1]]; !ok {
		return fmt.Errorf("NPTv6 binding %q not found", args[1])
	}
	delete(c.NPTv6Bindings, args[1])
	return nil
}

func (c *Config) setSecurityCGNAT(args []string) error {
	if len(args) < 2 || args[0] != "rule" {
		return fmt.Errorf("usage: set security cgnat rule <name> inside-prefix <cidr> outside-pool <start>-<end> block-size <n> [from-zone <zone>] [to-zone <zone>]")
	}
	c.ensureTransitionMaps()
	name := args[1]
	if !identRe.MatchString(name) {
		return fmt.Errorf("invalid CGNAT rule name %q", name)
	}
	rule := c.CGNATRules[name]
	if rule == nil {
		rule = &CGNATRule{Name: name}
	}
	for i := 2; i < len(args); {
		kw, err := resolveKeyword(args[i], "inside-prefix", "outside-pool", "block-size", "from-zone", "to-zone")
		if err != nil {
			return err
		}
		i++
		if i >= len(args) {
			return fmt.Errorf("missing value for %s", kw)
		}
		val := args[i]
		i++
		switch kw {
		case "inside-prefix":
			rule.InsidePrefix = val
		case "outside-pool":
			pool, err := splitNAT64Pool(val)
			if err != nil {
				return fmt.Errorf("invalid CGNAT outside-pool: %v", err)
			}
			rule.OutsideStart = pool.Start
			rule.OutsideEnd = pool.End
		case "block-size":
			n, err := parseIntRange(val, 1, 64512, "block-size")
			if err != nil {
				return err
			}
			rule.BlockSize = n
		case "from-zone":
			rule.FromZone = val
		case "to-zone":
			rule.ToZone = val
		}
	}
	c.CGNATRules[name] = rule
	return nil
}

func (c *Config) deleteSecurityCGNAT(args []string) error {
	if len(args) != 2 || args[0] != "rule" {
		return fmt.Errorf("usage: delete security cgnat rule <name>")
	}
	if _, ok := c.CGNATRules[args[1]]; !ok {
		return fmt.Errorf("CGNAT rule %q not found", args[1])
	}
	delete(c.CGNATRules, args[1])
	return nil
}

func (c *Config) normalizeTransition() {
	if c.NAT64 != nil {
		if c.NAT64.Prefix == "" {
			c.NAT64.Prefix = "64:ff9b::/96"
		}
		if _, network, err := net.ParseCIDR(c.NAT64.Prefix); err == nil {
			c.NAT64.Prefix = network.String()
		}
		for i := range c.NAT64.Pools {
			if ip := net.ParseIP(c.NAT64.Pools[i].Start); ip != nil {
				c.NAT64.Pools[i].Start = ip.String()
			}
			if ip := net.ParseIP(c.NAT64.Pools[i].End); ip != nil {
				c.NAT64.Pools[i].End = ip.String()
			}
			if c.NAT64.Pools[i].End == "" {
				c.NAT64.Pools[i].End = c.NAT64.Pools[i].Start
			}
		}
		sort.Slice(c.NAT64.StaticBIB, func(i, j int) bool { return c.NAT64.StaticBIB[i].Name < c.NAT64.StaticBIB[j].Name })
	}
	for _, b := range c.NPTv6Bindings {
		if b == nil {
			continue
		}
		if _, network, err := net.ParseCIDR(b.Internal); err == nil {
			b.Internal = network.String()
		}
		if _, network, err := net.ParseCIDR(b.External); err == nil {
			b.External = network.String()
		}
	}
	for _, r := range c.CGNATRules {
		if r == nil {
			continue
		}
		if _, network, err := net.ParseCIDR(r.InsidePrefix); err == nil {
			r.InsidePrefix = network.String()
		}
		if ip := net.ParseIP(r.OutsideStart); ip != nil {
			r.OutsideStart = ip.String()
		}
		if ip := net.ParseIP(r.OutsideEnd); ip != nil {
			r.OutsideEnd = ip.String()
		}
		if r.OutsideEnd == "" {
			r.OutsideEnd = r.OutsideStart
		}
	}
}

func (c Config) validateNAT64() error {
	n := c.NAT64
	if n == nil {
		return nil
	}
	if n.Prefix == "" {
		return fmt.Errorf("nat64: prefix is required")
	}
	ip, network, err := net.ParseCIDR(n.Prefix)
	if err != nil || ip.To4() != nil {
		return fmt.Errorf("nat64: invalid IPv6 prefix %q", n.Prefix)
	}
	ones, _ := network.Mask.Size()
	switch ones {
	case 32, 40, 48, 56, 64, 96:
	default:
		return fmt.Errorf("nat64: prefix length must be 32, 40, 48, 56, 64 or 96")
	}
	for _, pool := range n.Pools {
		sv, err := ipv4ToUint32(pool.Start)
		if err != nil {
			return fmt.Errorf("nat64 pool: %v", err)
		}
		ev := sv
		if pool.End != "" {
			ev, err = ipv4ToUint32(pool.End)
			if err != nil {
				return fmt.Errorf("nat64 pool: %v", err)
			}
		}
		if sv > ev {
			return fmt.Errorf("nat64 pool: start must not exceed end")
		}
	}
	if n.InsideInterface == "" || n.OutsideInterface == "" {
		return fmt.Errorf("nat64: inside-interface and outside-interface are required")
	}
	for _, iface := range []string{n.InsideInterface, n.OutsideInterface} {
		if !ifaceRe.MatchString(iface) {
			return fmt.Errorf("nat64: invalid interface %q", iface)
		}
		if _, ok := c.Interfaces[iface]; !ok {
			return fmt.Errorf("nat64: interface %q is not assigned to a zone", iface)
		}
	}
	if n.InsideInterface == n.OutsideInterface {
		return fmt.Errorf("nat64: inside-interface and outside-interface must differ")
	}
	seen := map[string]bool{}
	for _, bib := range n.StaticBIB {
		where := fmt.Sprintf("nat64 static-bib %q", bib.Name)
		if !identRe.MatchString(bib.Name) {
			return fmt.Errorf("%s: invalid name", where)
		}
		if seen[bib.Name] {
			return fmt.Errorf("%s: duplicate name", where)
		}
		seen[bib.Name] = true
		ip6 := net.ParseIP(bib.IPv6)
		if ip6 == nil || ip6.To4() != nil {
			return fmt.Errorf("%s: invalid IPv6 address %q", where, bib.IPv6)
		}
		if _, err := ipv4ToUint32(bib.IPv4); err != nil {
			return fmt.Errorf("%s: invalid IPv4 address %q", where, bib.IPv4)
		}
		if bib.IPv6Port < 0 || bib.IPv6Port > 65535 || bib.IPv4Port < 0 || bib.IPv4Port > 65535 {
			return fmt.Errorf("%s: ports must be 0..65535", where)
		}
		switch bib.Protocol {
		case "tcp", "udp", "icmp":
		default:
			return fmt.Errorf("%s: protocol must be tcp, udp or icmp", where)
		}
	}
	return nil
}

func (c Config) validateNPTv6() error {
	seenIface := map[string]string{}
	for name, b := range c.NPTv6Bindings {
		where := fmt.Sprintf("nptv6 binding %q", name)
		if b == nil {
			return fmt.Errorf("%s: empty definition", where)
		}
		if !identRe.MatchString(name) {
			return fmt.Errorf("%s: invalid name", where)
		}
		if !ifaceRe.MatchString(b.Interface) {
			return fmt.Errorf("%s: invalid interface %q", where, b.Interface)
		}
		if _, ok := c.Interfaces[b.Interface]; !ok {
			return fmt.Errorf("%s: interface %q is not assigned to a zone", where, b.Interface)
		}
		if other, ok := seenIface[b.Interface]; ok {
			return fmt.Errorf("%s: interface %q already used by binding %q", where, b.Interface, other)
		}
		seenIface[b.Interface] = name
		for label, val := range map[string]string{"internal": b.Internal, "external": b.External} {
			ip, network, err := net.ParseCIDR(val)
			if err != nil || ip.To4() != nil {
				return fmt.Errorf("%s: invalid %s IPv6 prefix %q", where, label, val)
			}
			ones, bits := network.Mask.Size()
			if bits != 128 || ones < 1 || ones > 64 {
				return fmt.Errorf("%s: %s prefix length must be 1..64", where, label)
			}
		}
		if normalizeCIDR(b.Internal) == normalizeCIDR(b.External) {
			return fmt.Errorf("%s: internal and external prefixes must differ", where)
		}
	}
	return nil
}

func (c Config) validateCGNAT() error {
	for name, r := range c.CGNATRules {
		where := fmt.Sprintf("cgnat rule %q", name)
		if r == nil {
			return fmt.Errorf("%s: empty definition", where)
		}
		if !identRe.MatchString(name) {
			return fmt.Errorf("%s: invalid name", where)
		}
		ip, network, err := net.ParseCIDR(r.InsidePrefix)
		if err != nil || ip.To4() == nil {
			return fmt.Errorf("%s: inside-prefix must be an IPv4 CIDR", where)
		}
		_ = network
		if r.OutsideStart == "" {
			return fmt.Errorf("%s: outside-pool is required", where)
		}
		sv, err := ipv4ToUint32(r.OutsideStart)
		if err != nil {
			return fmt.Errorf("%s: outside-pool: %v", where, err)
		}
		ev := sv
		if r.OutsideEnd != "" {
			ev, err = ipv4ToUint32(r.OutsideEnd)
			if err != nil {
				return fmt.Errorf("%s: outside-pool: %v", where, err)
			}
		}
		if sv > ev {
			return fmt.Errorf("%s: outside-pool start must not exceed end", where)
		}
		if r.BlockSize < 1 || r.BlockSize > 64512 {
			return fmt.Errorf("%s: block-size must be 1..64512", where)
		}
		for _, z := range []string{r.FromZone, r.ToZone} {
			if z != "" && (!zonesHas(c, z) || z == LocalZone) {
				return fmt.Errorf("%s: zone %q is undefined", where, z)
			}
		}
	}
	return nil
}

// NAT64SynthesizeIPv6 embeds an IPv4 address into an IPv6 address using an
// RFC 6052 prefix (used by DNS64 AAAA synthesis). Supported prefix lengths are
// 32, 40, 48, 56, 64 and 96.
func NAT64SynthesizeIPv6(prefix, ipv4 string) (string, error) {
	ip6, network, err := net.ParseCIDR(prefix)
	if err != nil || ip6.To4() != nil {
		return "", fmt.Errorf("invalid NAT64 IPv6 prefix %q", prefix)
	}
	ones, bits := network.Mask.Size()
	if bits != 128 {
		return "", fmt.Errorf("invalid NAT64 prefix %q", prefix)
	}
	switch ones {
	case 32, 40, 48, 56, 64, 96:
	default:
		return "", fmt.Errorf("NAT64 prefix length must be 32, 40, 48, 56, 64 or 96")
	}
	v4, err := ipv4ToUint32(ipv4)
	if err != nil {
		return "", err
	}
	out := make(net.IP, 16)
	copy(out, network.IP.To16())
	for i := 0; i < 32; i++ {
		dstBit := ones + i
		if ones <= 64 && dstBit >= 64 {
			dstBit += 8
		}
		bit := (v4 >> uint(31-i)) & 1
		byteIdx := dstBit / 8
		bitIdx := uint(7 - dstBit%8)
		if bit == 1 {
			out[byteIdx] |= 1 << bitIdx
		} else {
			out[byteIdx] &^= 1 << bitIdx
		}
	}
	if ones <= 64 {
		// RFC 6052 u octet is zero for prefix lengths up to /64.
		out[8] = 0
	}
	return out.String(), nil
}

// NAT64ExtractIPv4 recovers the embedded IPv4 address from a NAT64 IPv6
// address using an RFC 6052 prefix.
func NAT64ExtractIPv4(prefix, ipv6 string) (string, error) {
	ip6, network, err := net.ParseCIDR(prefix)
	if err != nil || ip6.To4() != nil {
		return "", fmt.Errorf("invalid NAT64 IPv6 prefix %q", prefix)
	}
	ones, bits := network.Mask.Size()
	if bits != 128 {
		return "", fmt.Errorf("invalid NAT64 prefix %q", prefix)
	}
	switch ones {
	case 32, 40, 48, 56, 64, 96:
	default:
		return "", fmt.Errorf("NAT64 prefix length must be 32, 40, 48, 56, 64 or 96")
	}
	addr := net.ParseIP(ipv6)
	if addr == nil || addr.To4() != nil {
		return "", fmt.Errorf("invalid IPv6 address %q", ipv6)
	}
	addr = addr.To16()
	if !network.Contains(addr) {
		return "", fmt.Errorf("IPv6 address %s is not within NAT64 prefix %s", ipv6, prefix)
	}
	var v4 uint32
	for i := 0; i < 32; i++ {
		srcBit := ones + i
		if ones <= 64 && srcBit >= 64 {
			srcBit += 8
		}
		byteIdx := srcBit / 8
		bitIdx := uint(7 - srcBit%8)
		bit := (addr[byteIdx] >> bitIdx) & 1
		v4 = (v4 << 1) | uint32(bit)
	}
	return uint32ToIPv4(v4), nil
}

func (c Config) RenderTransitionSet() string {
	var b strings.Builder
	if c.NAT64 != nil {
		n := c.NAT64
		if n.Prefix != "" {
			fmt.Fprintf(&b, "set security nat64 prefix %s\n", n.Prefix)
		}
		for _, pool := range n.Pools {
			if pool.End != "" && pool.End != pool.Start {
				fmt.Fprintf(&b, "set security nat64 pool %s-%s\n", pool.Start, pool.End)
			} else {
				fmt.Fprintf(&b, "set security nat64 pool %s\n", pool.Start)
			}
		}
		if n.InsideInterface != "" {
			fmt.Fprintf(&b, "set security nat64 inside-interface %s\n", n.InsideInterface)
		}
		if n.OutsideInterface != "" {
			fmt.Fprintf(&b, "set security nat64 outside-interface %s\n", n.OutsideInterface)
		}
		for _, bib := range n.StaticBIB {
			fmt.Fprintf(&b, "set security nat64 static-bib %s ipv6 %s ipv6-port %d ipv4 %s ipv4-port %d protocol %s\n",
				bib.Name, bib.IPv6, bib.IPv6Port, bib.IPv4, bib.IPv4Port, bib.Protocol)
		}
		if n.DNS64 {
			b.WriteString("set security nat64 dns64\n")
		}
	}
	names := make([]string, 0, len(c.NPTv6Bindings))
	for name := range c.NPTv6Bindings {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		x := c.NPTv6Bindings[name]
		if x == nil {
			continue
		}
		fmt.Fprintf(&b, "set security nptv6 binding %s interface %s internal %s external %s\n",
			name, x.Interface, x.Internal, x.External)
	}
	names = names[:0]
	for name := range c.CGNATRules {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		r := c.CGNATRules[name]
		if r == nil {
			continue
		}
		fmt.Fprintf(&b, "set security cgnat rule %s inside-prefix %s outside-pool %s", name, r.InsidePrefix, r.OutsideStart)
		if r.OutsideEnd != "" && r.OutsideEnd != r.OutsideStart {
			fmt.Fprintf(&b, "-%s", r.OutsideEnd)
		}
		fmt.Fprintf(&b, " block-size %d", r.BlockSize)
		if r.FromZone != "" {
			fmt.Fprintf(&b, " from-zone %s", r.FromZone)
		}
		if r.ToZone != "" {
			fmt.Fprintf(&b, " to-zone %s", r.ToZone)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func (c Config) renderTransitionHuman(b *strings.Builder) {
	if c.NAT64 != nil {
		n := c.NAT64
		b.WriteString("nat64 {\n")
		if n.Prefix != "" {
			fmt.Fprintf(b, "    prefix %s;\n", n.Prefix)
		}
		for _, pool := range n.Pools {
			if pool.End != "" && pool.End != pool.Start {
				fmt.Fprintf(b, "    pool %s-%s;\n", pool.Start, pool.End)
			} else {
				fmt.Fprintf(b, "    pool %s;\n", pool.Start)
			}
		}
		if n.InsideInterface != "" {
			fmt.Fprintf(b, "    inside-interface %s;\n", n.InsideInterface)
		}
		if n.OutsideInterface != "" {
			fmt.Fprintf(b, "    outside-interface %s;\n", n.OutsideInterface)
		}
		for _, bib := range n.StaticBIB {
			fmt.Fprintf(b, "    static-bib %s {\n        ipv6 %s;\n        port %d;\n        ipv4 %s;\n        port %d;\n        protocol %s;\n    }\n",
				bib.Name, bib.IPv6, bib.IPv6Port, bib.IPv4, bib.IPv4Port, bib.Protocol)
		}
		if n.DNS64 {
			b.WriteString("    dns64;\n")
		}
		b.WriteString("}\n")
	}
	if len(c.NPTv6Bindings) > 0 {
		b.WriteString("nptv6 {\n")
		names := make([]string, 0, len(c.NPTv6Bindings))
		for name := range c.NPTv6Bindings {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			x := c.NPTv6Bindings[name]
			if x == nil {
				continue
			}
			fmt.Fprintf(b, "    binding %s {\n        interface %s;\n        internal %s;\n        external %s;\n    }\n",
				name, x.Interface, x.Internal, x.External)
		}
		b.WriteString("}\n")
	}
	if len(c.CGNATRules) > 0 {
		b.WriteString("cgnat {\n")
		names := make([]string, 0, len(c.CGNATRules))
		for name := range c.CGNATRules {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			r := c.CGNATRules[name]
			if r == nil {
				continue
			}
			pool := r.OutsideStart
			if r.OutsideEnd != "" && r.OutsideEnd != r.OutsideStart {
				pool += "-" + r.OutsideEnd
			}
			fmt.Fprintf(b, "    rule %s {\n        inside-prefix %s;\n        outside-pool %s;\n        block-size %d;\n", name, r.InsidePrefix, pool, r.BlockSize)
			if r.FromZone != "" {
				fmt.Fprintf(b, "        from-zone %s;\n", r.FromZone)
			}
			if r.ToZone != "" {
				fmt.Fprintf(b, "        to-zone %s;\n", r.ToZone)
			}
			b.WriteString("    }\n")
		}
		b.WriteString("}\n")
	}
}

// Ranges returns normalized inside and outside IPv4 ranges for rendering the
// CGNAT rule to the VPP plugin.
func (r CGNATRule) Ranges() (insideStart, insideEnd, outsideStart, outsideEnd string, err error) {
	s, e, err := cidrIPv4Range(r.InsidePrefix)
	if err != nil {
		return "", "", "", "", err
	}
	os, err := ipv4ToUint32(r.OutsideStart)
	if err != nil {
		return "", "", "", "", err
	}
	oe := os
	if r.OutsideEnd != "" {
		oe, err = ipv4ToUint32(r.OutsideEnd)
		if err != nil {
			return "", "", "", "", err
		}
	}
	if r.BlockSize < 1 || r.BlockSize > 64512 {
		return "", "", "", "", fmt.Errorf("invalid block size %d", r.BlockSize)
	}
	return uint32ToIPv4(s), uint32ToIPv4(e), uint32ToIPv4(os), uint32ToIPv4(oe), nil
}
