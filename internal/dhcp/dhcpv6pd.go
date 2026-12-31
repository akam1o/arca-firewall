package dhcp

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

// DHCPv6 message types used for prefix delegation.
const (
	DHCPv6Solicit   byte = 1
	DHCPv6Advertise byte = 2
	DHCPv6Request   byte = 3
	DHCPv6Renew     byte = 5
	DHCPv6Reply     byte = 7
)

// DHCPv6 option codes used for prefix delegation.
const (
	DHCPv6OptionClientID uint16 = 1
	DHCPv6OptionServerID uint16 = 2
	DHCPv6OptionORO      uint16 = 6
	DHCPv6OptionIAPD     uint16 = 25
	DHCPv6OptionIAPrefix uint16 = 26
)

// DHCPv6Option is one DHCPv6 option.
type DHCPv6Option struct {
	Code uint16
	Data []byte
}

// DHCPv6Message is a DHCPv6 packet.
type DHCPv6Message struct {
	Type    byte
	XID     [3]byte
	Options []DHCPv6Option
}

// Prefix is a delegated IPv6 prefix with lifetimes in seconds.
type Prefix struct {
	Prefix    net.IP `json:"prefix"`
	PrefixLen int    `json:"prefix_len"`
	Preferred uint32 `json:"preferred,omitempty"`
	Valid     uint32 `json:"valid,omitempty"`
}

// Marshal serializes a DHCPv6 message.
func (m DHCPv6Message) Marshal() ([]byte, error) {
	out := []byte{m.Type, m.XID[0], m.XID[1], m.XID[2]}
	for _, opt := range m.Options {
		if len(opt.Data) > 65535 {
			return nil, fmt.Errorf("dhcpv6 option %d too long", opt.Code)
		}
		out = append(out, byte(opt.Code>>8), byte(opt.Code))
		out = append(out, byte(len(opt.Data)>>8), byte(len(opt.Data)))
		out = append(out, opt.Data...)
	}
	return out, nil
}

// ParseDHCPv6Message parses a DHCPv6 wire packet.
func ParseDHCPv6Message(data []byte) (DHCPv6Message, error) {
	if len(data) < 4 {
		return DHCPv6Message{}, fmt.Errorf("dhcpv6 message too short: %d", len(data))
	}
	m := DHCPv6Message{Type: data[0], XID: [3]byte{data[1], data[2], data[3]}}
	pos := 4
	for pos < len(data) {
		if pos+4 > len(data) {
			return DHCPv6Message{}, fmt.Errorf("truncated dhcpv6 option header")
		}
		code := binary.BigEndian.Uint16(data[pos : pos+2])
		n := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4
		if pos+n > len(data) {
			return DHCPv6Message{}, fmt.Errorf("truncated dhcpv6 option %d", code)
		}
		m.Options = append(m.Options, DHCPv6Option{Code: code, Data: append([]byte(nil), data[pos:pos+n]...)})
		pos += n
	}
	return m, nil
}

// Option returns the first option with code.
func (m DHCPv6Message) Option(code uint16) []byte {
	for _, opt := range m.Options {
		if opt.Code == code {
			return append([]byte(nil), opt.Data...)
		}
	}
	return nil
}

// AddOption appends an option.
func (m *DHCPv6Message) AddOption(code uint16, data []byte) {
	m.Options = append(m.Options, DHCPv6Option{Code: code, Data: append([]byte(nil), data...)})
}

func randomXID3() [3]byte {
	var b [3]byte
	_, _ = rand.Read(b[:])
	if b == [3]byte{} {
		b = [3]byte{1, 2, 3}
	}
	return b
}

func buildIAPD(iaid uint32, t1, t2 uint32, prefixes []Prefix) []byte {
	data := make([]byte, 12)
	binary.BigEndian.PutUint32(data[0:4], iaid)
	binary.BigEndian.PutUint32(data[4:8], t1)
	binary.BigEndian.PutUint32(data[8:12], t2)
	for _, p := range prefixes {
		sub := make([]byte, 25)
		binary.BigEndian.PutUint32(sub[0:4], p.Preferred)
		binary.BigEndian.PutUint32(sub[4:8], p.Valid)
		sub[8] = byte(p.PrefixLen)
		ip := p.Prefix.To16()
		if ip == nil {
			ip = net.IPv6zero
		}
		copy(sub[9:25], ip)
		data = append(data, byte(DHCPv6OptionIAPrefix>>8), byte(DHCPv6OptionIAPrefix), 0, byte(len(sub)))
		data = append(data, sub...)
	}
	return data
}

func parseIAPD(data []byte) (iaid, t1, t2 uint32, prefixes []Prefix, err error) {
	if len(data) < 12 {
		return 0, 0, 0, nil, fmt.Errorf("truncated IA_PD option")
	}
	iaid = binary.BigEndian.Uint32(data[0:4])
	t1 = binary.BigEndian.Uint32(data[4:8])
	t2 = binary.BigEndian.Uint32(data[8:12])
	pos := 12
	for pos < len(data) {
		if pos+4 > len(data) {
			return 0, 0, 0, nil, fmt.Errorf("truncated IA_PD sub-option")
		}
		code := binary.BigEndian.Uint16(data[pos : pos+2])
		n := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4
		if pos+n > len(data) {
			return 0, 0, 0, nil, fmt.Errorf("truncated IA_PD sub-option %d", code)
		}
		if code == DHCPv6OptionIAPrefix {
			if n < 25 {
				return 0, 0, 0, nil, fmt.Errorf("short IA_PREFIX option")
			}
			p := Prefix{
				Preferred: binary.BigEndian.Uint32(data[pos : pos+4]),
				Valid:     binary.BigEndian.Uint32(data[pos+4 : pos+8]),
				PrefixLen: int(data[pos+8]),
				Prefix:    net.IP(append([]byte(nil), data[pos+9:pos+25]...)),
			}
			prefixes = append(prefixes, p)
		}
		pos += n
	}
	return iaid, t1, t2, prefixes, nil
}

func encodeOption(code uint16, data []byte) []byte {
	out := make([]byte, 4+len(data))
	binary.BigEndian.PutUint16(out[0:2], code)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(data)))
	copy(out[4:], data)
	return out
}

// PDClientConfig configures a DHCPv6-PD client.
type PDClientConfig struct {
	Name               string
	Interface          string
	DUID               []byte
	IAID               uint32
	RequestedPrefixLen int
	RenewTime          time.Duration
}

// PDClient is a DHCPv6 prefix delegation client.
type PDClient struct {
	cfg        PDClientConfig
	now        func() time.Time
	xid        [3]byte
	serverID   []byte
	prefixes   []Prefix
	t1, t2     time.Duration
	renewAt    time.Time
	renewals   uint64
	lastUpdate time.Time
}

// NewPDClient creates a DHCPv6-PD client.
func NewPDClient(cfg PDClientConfig, now func() time.Time) *PDClient {
	if now == nil {
		now = time.Now
	}
	if cfg.RequestedPrefixLen == 0 {
		cfg.RequestedPrefixLen = 64
	}
	if len(cfg.DUID) == 0 {
		cfg.DUID = []byte("arca-firewall-" + cfg.Name)
	}
	if cfg.IAID == 0 {
		cfg.IAID = 1
	}
	return &PDClient{cfg: cfg, now: now, xid: randomXID3()}
}

func (c *PDClient) nextXID() [3]byte {
	c.xid[2]++
	if c.xid[2] == 0 {
		c.xid[1]++
	}
	if c.xid == [3]byte{} {
		c.xid = [3]byte{1}
	}
	return c.xid
}

func (c *PDClient) clientOptions() []DHCPv6Option {
	return []DHCPv6Option{
		{Code: DHCPv6OptionClientID, Data: append([]byte(nil), c.cfg.DUID...)},
		{Code: DHCPv6OptionORO, Data: []byte{0, byte(DHCPv6OptionIAPrefix)}},
	}
}

// Solicit builds a DHCPv6 Solicit message requesting a delegated prefix.
func (c *PDClient) Solicit() DHCPv6Message {
	c.xid = c.nextXID()
	m := DHCPv6Message{Type: DHCPv6Solicit, XID: c.xid}
	m.Options = append(m.Options, c.clientOptions()...)
	hint := []Prefix{{PrefixLen: c.cfg.RequestedPrefixLen}}
	m.AddOption(DHCPv6OptionIAPD, buildIAPD(c.cfg.IAID, 0, 0, hint))
	return m
}

// Renew builds a DHCPv6 Renew message for the current delegation.
func (c *PDClient) Renew() (DHCPv6Message, error) {
	if len(c.prefixes) == 0 {
		return DHCPv6Message{}, fmt.Errorf("dhcpv6-pd client %s: no delegated prefix to renew", c.cfg.Name)
	}
	c.xid = c.nextXID()
	m := DHCPv6Message{Type: DHCPv6Renew, XID: c.xid}
	m.Options = append(m.Options, c.clientOptions()...)
	if len(c.serverID) > 0 {
		m.AddOption(DHCPv6OptionServerID, c.serverID)
	}
	m.AddOption(DHCPv6OptionIAPD, buildIAPD(c.cfg.IAID, 0, 0, c.prefixes))
	return m, nil
}

// Handle processes an Advertise or Reply and returns the next message, if any.
func (c *PDClient) Handle(msg DHCPv6Message) (*DHCPv6Message, error) {
	if msg.XID != c.xid {
		return nil, nil
	}
	ia := msg.Option(DHCPv6OptionIAPD)
	if ia == nil {
		return nil, fmt.Errorf("dhcpv6-pd client %s: missing IA_PD", c.cfg.Name)
	}
	iaid, t1, t2, prefixes, err := parseIAPD(ia)
	if err != nil {
		return nil, err
	}
	if iaid != c.cfg.IAID {
		return nil, fmt.Errorf("dhcpv6-pd client %s: unexpected IAID %d", c.cfg.Name, iaid)
	}
	if len(prefixes) == 0 {
		return nil, fmt.Errorf("dhcpv6-pd client %s: no prefix in IA_PD", c.cfg.Name)
	}
	switch msg.Type {
	case DHCPv6Advertise:
		c.serverID = msg.Option(DHCPv6OptionServerID)
		if len(c.serverID) == 0 {
			return nil, fmt.Errorf("dhcpv6-pd client %s: advertise without server id", c.cfg.Name)
		}
		req := DHCPv6Message{Type: DHCPv6Request, XID: c.nextXID()}
		req.Options = append(req.Options, c.clientOptions()...)
		req.AddOption(DHCPv6OptionServerID, c.serverID)
		req.AddOption(DHCPv6OptionIAPD, buildIAPD(c.cfg.IAID, 0, 0, prefixes))
		return &req, nil
	case DHCPv6Reply:
		wasDelegated := len(c.prefixes) > 0
		c.prefixes = clonePrefixes(prefixes)
		c.t1 = time.Duration(t1) * time.Second
		c.t2 = time.Duration(t2) * time.Second
		if c.t1 <= 0 {
			valid := uint32(0)
			for _, p := range c.prefixes {
				if p.Valid > valid {
					valid = p.Valid
				}
			}
			if valid == 0 {
				valid = 3600
			}
			c.t1 = time.Duration(valid) * time.Second / 2
		}
		if c.cfg.RenewTime > 0 {
			c.t1 = c.cfg.RenewTime
		}
		c.lastUpdate = c.now()
		c.renewAt = c.lastUpdate.Add(c.t1)
		if wasDelegated {
			c.renewals++
		}
		return nil, nil
	default:
		return nil, nil
	}
}

func clonePrefixes(in []Prefix) []Prefix {
	out := make([]Prefix, len(in))
	for i, p := range in {
		p.Prefix = append(net.IP(nil), p.Prefix...)
		out[i] = p
	}
	return out
}

// DelegatedPrefixes returns the currently delegated prefixes.
func (c *PDClient) DelegatedPrefixes() []Prefix { return clonePrefixes(c.prefixes) }

// RestorePrefixes restores persisted delegated prefixes after a restart and
// schedules the next renewal from the configured renew-time or prefix lifetime.
func (c *PDClient) RestorePrefixes(prefixes []Prefix) {
	if len(prefixes) == 0 {
		return
	}
	c.prefixes = clonePrefixes(prefixes)
	valid := uint32(0)
	for _, p := range c.prefixes {
		if p.Valid > valid {
			valid = p.Valid
		}
	}
	if valid == 0 {
		valid = 3600
	}
	c.t1 = time.Duration(valid) * time.Second / 2
	if c.cfg.RenewTime > 0 {
		c.t1 = c.cfg.RenewTime
	}
	c.lastUpdate = c.now()
	c.renewAt = c.lastUpdate.Add(c.t1)
}

// DueForRenewal reports whether the delegation renewal time was reached.
func (c *PDClient) DueForRenewal() bool {
	return len(c.prefixes) > 0 && !c.renewAt.IsZero() && !c.now().Before(c.renewAt)
}

// PDClientStatus describes a client's delegation state.
type PDClientStatus struct {
	Name        string
	Interface   string
	Prefixes    []Prefix
	RenewAt     time.Time
	Renewals    uint64
	LastUpdated time.Time
}

// Status returns the current delegation status.
func (c *PDClient) Status() PDClientStatus {
	return PDClientStatus{
		Name: c.cfg.Name, Interface: c.cfg.Interface,
		Prefixes: clonePrefixes(c.prefixes), RenewAt: c.renewAt,
		Renewals: c.renewals, LastUpdated: c.lastUpdate,
	}
}

// PDServer is a small DHCPv6-PD delegating server used by the control-plane
// runtime and tests. It delegates sequential prefixes from a pool and keeps
// them stable across renewals.
type PDServer struct {
	DUID      []byte
	Pool      net.IPNet
	PrefixLen int
	Preferred uint32
	Valid     uint32
	T1        uint32
	T2        uint32
	leases    map[string]Prefix
	next      uint64
}

// NewPDServer creates a prefix delegating server.
func NewPDServer(pool net.IPNet, prefixLen int, valid uint32) *PDServer {
	if prefixLen == 0 {
		prefixLen = 64
	}
	if valid == 0 {
		valid = 3600
	}
	return &PDServer{
		DUID: []byte("arca-pd-server"), Pool: pool, PrefixLen: prefixLen,
		Preferred: valid * 2 / 3, Valid: valid, T1: valid / 2, T2: valid * 7 / 8,
		leases: map[string]Prefix{},
	}
}

func (s *PDServer) clientKey(duid []byte, iaid uint32) string {
	return fmt.Sprintf("%x/%d", duid, iaid)
}

func (s *PDServer) prefixAt(index uint64) (net.IP, error) {
	base := s.Pool.IP.To16()
	ones, bits := s.Pool.Mask.Size()
	if base == nil || bits != 128 || ones > s.PrefixLen || s.PrefixLen > 128 {
		return nil, fmt.Errorf("invalid PD pool %s /%d", s.Pool.String(), s.PrefixLen)
	}
	hostBits := 128 - s.PrefixLen
	if hostBits < 64 && index >= (uint64(1)<<uint(hostBits)) {
		return nil, fmt.Errorf("PD pool exhausted")
	}
	out := append(net.IP(nil), base...)
	// Add index in the low bits of the delegated prefix.
	shift := uint(128 - s.PrefixLen)
	for bit := 0; bit < 64 && bit < hostBits; bit++ {
		if index&(uint64(1)<<uint(bit)) != 0 {
			pos := 127 - int(shift) - bit
			if pos >= 0 {
				out[pos/8] |= 1 << uint(7-pos%8)
			}
		}
	}
	return out, nil
}

// Delegate forces a specific prefix for a client key (used for deterministic
// tests and for simulating upstream re-delegation).
func (s *PDServer) Delegate(duid []byte, iaid uint32, p Prefix) {
	s.leases[s.clientKey(duid, iaid)] = p
}

func (s *PDServer) leaseFor(duid []byte, iaid uint32) (Prefix, error) {
	key := s.clientKey(duid, iaid)
	if p, ok := s.leases[key]; ok {
		return p, nil
	}
	ip, err := s.prefixAt(s.next)
	if err != nil {
		return Prefix{}, err
	}
	s.next++
	p := Prefix{Prefix: ip, PrefixLen: s.PrefixLen, Preferred: s.Preferred, Valid: s.Valid}
	s.leases[key] = p
	return p, nil
}

// Handle processes a Solicit, Request or Renew and returns the reply.
func (s *PDServer) Handle(msg DHCPv6Message) (*DHCPv6Message, error) {
	duid := msg.Option(DHCPv6OptionClientID)
	if len(duid) == 0 {
		return nil, fmt.Errorf("dhcpv6-pd server: missing client id")
	}
	ia := msg.Option(DHCPv6OptionIAPD)
	if ia == nil {
		return nil, fmt.Errorf("dhcpv6-pd server: missing IA_PD")
	}
	iaid, _, _, _, err := parseIAPD(ia)
	if err != nil {
		return nil, err
	}
	prefix, err := s.leaseFor(duid, iaid)
	if err != nil {
		return nil, err
	}
	replyType := DHCPv6Advertise
	if msg.Type == DHCPv6Request || msg.Type == DHCPv6Renew {
		replyType = DHCPv6Reply
	}
	reply := DHCPv6Message{Type: replyType, XID: msg.XID}
	reply.AddOption(DHCPv6OptionServerID, s.DUID)
	reply.AddOption(DHCPv6OptionClientID, duid)
	reply.AddOption(DHCPv6OptionIAPD, buildIAPD(iaid, s.T1, s.T2, []Prefix{prefix}))
	return &reply, nil
}
