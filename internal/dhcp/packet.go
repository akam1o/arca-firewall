package dhcp

import (
	"encoding/binary"
	"fmt"
	"net"
)

// DHCPv4 message types.
const (
	MessageDiscover byte = 1
	MessageOffer    byte = 2
	MessageRequest  byte = 3
	MessageDecline  byte = 4
	MessageACK      byte = 5
	MessageNAK      byte = 6
	MessageRelease  byte = 7
	MessageInform   byte = 8
)

// DHCPv4 option codes.
const (
	OptionSubnetMask  byte   = 1
	OptionRouter      byte   = 3
	OptionDNS         byte   = 6
	OptionHostName    byte   = 12
	OptionRequestedIP byte   = 50
	OptionLeaseTime   byte   = 51
	OptionMessageType byte   = 53
	OptionServerID    byte   = 54
	OptionParamList   byte   = 55
	OptionMaxMsgSize  byte   = 57
	OptionRenewalTime byte   = 58
	OptionRebinding   byte   = 59
	OptionClientID    byte   = 61
	OptionRelayAgent  byte   = 82
	OptionEnd         byte   = 255
	dhcpCookie        uint32 = 0x63825363
)

// Message is a DHCPv4 BOOTP/DHCP packet.
type Message struct {
	Op      byte
	HType   byte
	HLen    byte
	Hops    byte
	XID     uint32
	Secs    uint16
	Flags   uint16
	CIAddr  net.IP
	YIAddr  net.IP
	SIAddr  net.IP
	GIAddr  net.IP
	CHAddr  net.HardwareAddr
	Options map[byte][]byte
}

// NewMessage returns a client-originated DHCP message with Ethernet defaults.
func NewMessage(msgType byte, mac net.HardwareAddr) Message {
	m := Message{
		Op:      1,
		HType:   1,
		HLen:    byte(len(mac)),
		CHAddr:  append(net.HardwareAddr(nil), mac...),
		Options: map[byte][]byte{},
	}
	m.SetOption(OptionMessageType, []byte{msgType})
	return m
}

// Option returns a copy of an option payload.
func (m Message) Option(code byte) []byte {
	if m.Options == nil {
		return nil
	}
	v, ok := m.Options[code]
	if !ok {
		return nil
	}
	return append([]byte(nil), v...)
}

// SetOption sets an option payload.
func (m *Message) SetOption(code byte, value []byte) {
	if m.Options == nil {
		m.Options = map[byte][]byte{}
	}
	m.Options[code] = append([]byte(nil), value...)
}

// MessageType returns the DHCP message type option value, or 0.
func (m Message) MessageType() byte {
	if v := m.Option(OptionMessageType); len(v) == 1 {
		return v[0]
	}
	return 0
}

// SetMessageType sets the DHCP message type option.
func (m *Message) SetMessageType(t byte) { m.SetOption(OptionMessageType, []byte{t}) }

func ip4Bytes(ip net.IP) [4]byte {
	var out [4]byte
	if v4 := ip.To4(); v4 != nil {
		copy(out[:], v4)
	}
	return out
}

func optionIP(ip net.IP) []byte {
	if ip == nil || ip.IsUnspecified() {
		return nil
	}
	v4 := ip.To4()
	if v4 == nil {
		return nil
	}
	return append([]byte(nil), v4...)
}

func parseOptionIP(v []byte) net.IP {
	if len(v) != 4 {
		return nil
	}
	return net.IPv4(v[0], v[1], v[2], v[3])
}

// Marshal serializes the message into DHCP wire format.
func (m Message) Marshal() ([]byte, error) {
	if len(m.CHAddr) > 16 {
		return nil, fmt.Errorf("dhcp chaddr too long")
	}
	buf := make([]byte, 240)
	buf[0] = m.Op
	htype := m.HType
	if htype == 0 {
		htype = 1
	}
	hlen := m.HLen
	if hlen == 0 {
		hlen = byte(len(m.CHAddr))
	}
	buf[1] = htype
	buf[2] = hlen
	buf[3] = m.Hops
	binary.BigEndian.PutUint32(buf[4:8], m.XID)
	binary.BigEndian.PutUint16(buf[8:10], m.Secs)
	binary.BigEndian.PutUint16(buf[10:12], m.Flags)
	ci := ip4Bytes(m.CIAddr)
	yi := ip4Bytes(m.YIAddr)
	si := ip4Bytes(m.SIAddr)
	gi := ip4Bytes(m.GIAddr)
	copy(buf[12:16], ci[:])
	copy(buf[16:20], yi[:])
	copy(buf[20:24], si[:])
	copy(buf[24:28], gi[:])
	copy(buf[28:44], m.CHAddr)
	binary.BigEndian.PutUint32(buf[236:240], dhcpCookie)
	// Options: message type first for readability, then remaining sorted.
	order := make([]byte, 0, len(m.Options))
	hasType := false
	for code := range m.Options {
		if code == OptionMessageType {
			hasType = true
			continue
		}
		if code == 0 || code == OptionEnd {
			continue
		}
		order = append(order, code)
	}
	sortBytes(order)
	if hasType {
		buf = appendOption(buf, OptionMessageType, m.Options[OptionMessageType])
	}
	for _, code := range order {
		val := m.Options[code]
		if len(val) > 255 {
			return nil, fmt.Errorf("dhcp option %d too long", code)
		}
		buf = appendOption(buf, code, val)
	}
	buf = append(buf, OptionEnd)
	if len(buf) < 300 {
		buf = append(buf, make([]byte, 300-len(buf))...)
	}
	return buf, nil
}

func sortBytes(b []byte) {
	for i := 1; i < len(b); i++ {
		for j := i; j > 0 && b[j] < b[j-1]; j-- {
			b[j], b[j-1] = b[j-1], b[j]
		}
	}
}

func appendOption(buf []byte, code byte, val []byte) []byte {
	buf = append(buf, code, byte(len(val)))
	return append(buf, val...)
}

// ParseMessage parses a DHCPv4 wire packet.
func ParseMessage(data []byte) (Message, error) {
	if len(data) < 240 {
		return Message{}, fmt.Errorf("dhcp message too short: %d", len(data))
	}
	if binary.BigEndian.Uint32(data[236:240]) != dhcpCookie {
		return Message{}, fmt.Errorf("invalid dhcp magic cookie")
	}
	m := Message{
		Op:      data[0],
		HType:   data[1],
		HLen:    data[2],
		Hops:    data[3],
		XID:     binary.BigEndian.Uint32(data[4:8]),
		Secs:    binary.BigEndian.Uint16(data[8:10]),
		Flags:   binary.BigEndian.Uint16(data[10:12]),
		CIAddr:  net.IPv4(data[12], data[13], data[14], data[15]),
		YIAddr:  net.IPv4(data[16], data[17], data[18], data[19]),
		SIAddr:  net.IPv4(data[20], data[21], data[22], data[23]),
		GIAddr:  net.IPv4(data[24], data[25], data[26], data[27]),
		Options: map[byte][]byte{},
	}
	hlen := int(m.HLen)
	if hlen > 16 {
		hlen = 16
	}
	if hlen > 0 {
		m.CHAddr = append(net.HardwareAddr(nil), data[28:28+hlen]...)
	}
	pos := 240
	for pos < len(data) {
		code := data[pos]
		pos++
		if code == 0 {
			continue
		}
		if code == OptionEnd {
			break
		}
		if pos >= len(data) {
			return Message{}, fmt.Errorf("truncated dhcp option %d", code)
		}
		n := int(data[pos])
		pos++
		if pos+n > len(data) {
			return Message{}, fmt.Errorf("truncated dhcp option %d value", code)
		}
		m.Options[code] = append([]byte(nil), data[pos:pos+n]...)
		pos += n
	}
	return m, nil
}

// RelayInfo is the decoded DHCP relay agent information option (82).
type RelayInfo struct {
	CircuitID []byte
	RemoteID  []byte
}

// ParseRelayInfo decodes option 82 sub-options.
func ParseRelayInfo(data []byte) (RelayInfo, error) {
	var info RelayInfo
	for pos := 0; pos < len(data); {
		if pos+2 > len(data) {
			return info, fmt.Errorf("truncated relay sub-option")
		}
		code := data[pos]
		n := int(data[pos+1])
		pos += 2
		if pos+n > len(data) {
			return info, fmt.Errorf("truncated relay sub-option %d", code)
		}
		val := append([]byte(nil), data[pos:pos+n]...)
		switch code {
		case 1:
			info.CircuitID = val
		case 2:
			info.RemoteID = val
		}
		pos += n
	}
	return info, nil
}

// MarshalRelayInfo encodes option 82 sub-options.
func MarshalRelayInfo(info RelayInfo) []byte {
	var out []byte
	if len(info.CircuitID) > 0 {
		out = append(out, 1, byte(len(info.CircuitID)))
		out = append(out, info.CircuitID...)
	}
	if len(info.RemoteID) > 0 {
		out = append(out, 2, byte(len(info.RemoteID)))
		out = append(out, info.RemoteID...)
	}
	return out
}
