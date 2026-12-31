package dhcp

import (
	"encoding/binary"
	"fmt"
	"net"
)

// PrefixInfo is an ICMPv6 Router Advertisement prefix information option.
type PrefixInfo struct {
	Prefix            net.IP
	PrefixLen         int
	ValidLifetime     uint32
	PreferredLifetime uint32
	OnLink            bool
	Autonomous        bool
}

// RouterAdvertisement is the ICMPv6 Router Advertisement body (type 134).
type RouterAdvertisement struct {
	Interface      string
	CurHopLimit    uint8
	Managed        bool
	OtherConfig    bool
	RouterLifetime uint16
	ReachableTime  uint32
	RetransTimer   uint32
	SourceLLAddr   net.HardwareAddr
	MTU            uint32
	Prefixes       []PrefixInfo
}

// DeriveRAPrefix masks a delegated prefix to the LAN prefix length.
func DeriveRAPrefix(delegated Prefix, lanLen int) (net.IP, error) {
	if lanLen == 0 {
		lanLen = 64
	}
	if lanLen < 1 || lanLen > 128 {
		return nil, fmt.Errorf("invalid RA prefix length %d", lanLen)
	}
	if delegated.PrefixLen <= 0 || delegated.PrefixLen > 128 {
		return nil, fmt.Errorf("invalid delegated prefix length %d", delegated.PrefixLen)
	}
	if lanLen < delegated.PrefixLen {
		return nil, fmt.Errorf("RA prefix length /%d is shorter than delegated /%d", lanLen, delegated.PrefixLen)
	}
	ip := delegated.Prefix.To16()
	if ip == nil {
		return nil, fmt.Errorf("invalid delegated prefix %q", delegated.Prefix)
	}
	out := append(net.IP(nil), ip...)
	// Clear bits beyond lanLen.
	for bit := lanLen; bit < 128; bit++ {
		out[bit/8] &^= 1 << uint(7-bit%8)
	}
	return out, nil
}

// BuildRouterAdvertisement builds an RA from delegated prefixes. Each
// delegated prefix is masked to raPrefixLen. If valid/preferred overrides are
// zero, the delegated lifetimes are used.
func BuildRouterAdvertisement(iface string, delegated []Prefix, raPrefixLen int, routerLifetime uint16, managed, other bool, validOverride, preferredOverride uint32) (RouterAdvertisement, error) {
	ra := RouterAdvertisement{
		Interface: iface, CurHopLimit: 64, Managed: managed, OtherConfig: other,
		RouterLifetime: routerLifetime,
	}
	for _, d := range delegated {
		prefix, err := DeriveRAPrefix(d, raPrefixLen)
		if err != nil {
			return RouterAdvertisement{}, err
		}
		valid := d.Valid
		preferred := d.Preferred
		if validOverride > 0 {
			valid = validOverride
		}
		if preferredOverride > 0 {
			preferred = preferredOverride
		}
		if valid == 0 {
			valid = 1800
		}
		if preferred == 0 {
			preferred = valid / 2
		}
		if preferred > valid {
			preferred = valid
		}
		ra.Prefixes = append(ra.Prefixes, PrefixInfo{
			Prefix: prefix, PrefixLen: raPrefixLen,
			ValidLifetime: valid, PreferredLifetime: preferred,
			OnLink: true, Autonomous: true,
		})
	}
	return ra, nil
}

// Marshal serializes the RA body including ICMPv6 header. The checksum field
// is left zero; an ICMPv6 socket/emitter fills it with the pseudo-header.
func (ra RouterAdvertisement) Marshal() ([]byte, error) {
	if len(ra.SourceLLAddr) > 0 && len(ra.SourceLLAddr) != 6 {
		return nil, fmt.Errorf("unsupported source link-layer address length %d", len(ra.SourceLLAddr))
	}
	buf := make([]byte, 16)
	buf[0] = 134
	buf[1] = 0
	buf[4] = ra.CurHopLimit
	if ra.Managed {
		buf[5] |= 0x80
	}
	if ra.OtherConfig {
		buf[5] |= 0x40
	}
	binary.BigEndian.PutUint16(buf[6:8], ra.RouterLifetime)
	binary.BigEndian.PutUint32(buf[8:12], ra.ReachableTime)
	binary.BigEndian.PutUint32(buf[12:16], ra.RetransTimer)
	if len(ra.SourceLLAddr) == 6 {
		buf = append(buf, 1, 1)
		buf = append(buf, ra.SourceLLAddr...)
	}
	if ra.MTU > 0 {
		opt := make([]byte, 8)
		opt[0] = 5
		opt[1] = 1
		binary.BigEndian.PutUint32(opt[4:8], ra.MTU)
		buf = append(buf, opt...)
	}
	for _, p := range ra.Prefixes {
		if p.PrefixLen < 0 || p.PrefixLen > 128 {
			return nil, fmt.Errorf("invalid RA prefix length %d", p.PrefixLen)
		}
		ip := p.Prefix.To16()
		if ip == nil {
			return nil, fmt.Errorf("invalid RA prefix %q", p.Prefix)
		}
		opt := make([]byte, 32)
		opt[0] = 3
		opt[1] = 4
		opt[2] = byte(p.PrefixLen)
		if p.OnLink {
			opt[3] |= 0x80
		}
		if p.Autonomous {
			opt[3] |= 0x40
		}
		binary.BigEndian.PutUint32(opt[4:8], p.ValidLifetime)
		binary.BigEndian.PutUint32(opt[8:12], p.PreferredLifetime)
		copy(opt[16:32], ip)
		buf = append(buf, opt...)
	}
	return buf, nil
}

// ParseRouterAdvertisement parses an RA body (checksum ignored).
func ParseRouterAdvertisement(data []byte) (RouterAdvertisement, error) {
	if len(data) < 16 || data[0] != 134 {
		return RouterAdvertisement{}, fmt.Errorf("invalid router advertisement")
	}
	ra := RouterAdvertisement{
		CurHopLimit:    data[4],
		Managed:        data[5]&0x80 != 0,
		OtherConfig:    data[5]&0x40 != 0,
		RouterLifetime: binary.BigEndian.Uint16(data[6:8]),
		ReachableTime:  binary.BigEndian.Uint32(data[8:12]),
		RetransTimer:   binary.BigEndian.Uint32(data[12:16]),
	}
	for pos := 16; pos < len(data); {
		if pos+2 > len(data) {
			return RouterAdvertisement{}, fmt.Errorf("truncated RA option")
		}
		typ := data[pos]
		units := int(data[pos+1])
		if units == 0 {
			return RouterAdvertisement{}, fmt.Errorf("zero-length RA option %d", typ)
		}
		n := units * 8
		if pos+n > len(data) {
			return RouterAdvertisement{}, fmt.Errorf("truncated RA option %d", typ)
		}
		opt := data[pos : pos+n]
		switch typ {
		case 1:
			if n >= 8 {
				ra.SourceLLAddr = append(net.HardwareAddr(nil), opt[2:8]...)
			}
		case 5:
			if n >= 8 {
				ra.MTU = binary.BigEndian.Uint32(opt[4:8])
			}
		case 3:
			if n >= 32 {
				ra.Prefixes = append(ra.Prefixes, PrefixInfo{
					PrefixLen:         int(opt[2]),
					OnLink:            opt[3]&0x80 != 0,
					Autonomous:        opt[3]&0x40 != 0,
					ValidLifetime:     binary.BigEndian.Uint32(opt[4:8]),
					PreferredLifetime: binary.BigEndian.Uint32(opt[8:12]),
					Prefix:            net.IP(append([]byte(nil), opt[16:32]...)),
				})
			}
		}
		pos += n
	}
	return ra, nil
}
