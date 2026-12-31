package dhcp

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

// ClientConfig configures one DHCPv4 client.
type ClientConfig struct {
	Name      string
	Interface string
	MAC       net.HardwareAddr
	Hostname  string
	RenewTime time.Duration
}

// Client is a DHCPv4 client state machine supporting initial allocation and
// T1 renewal.
type Client struct {
	cfg       ClientConfig
	now       func() time.Time
	xid       uint32
	offeredIP net.IP
	serverID  net.IP
	leasedIP  net.IP
	leaseTime time.Duration
	renewTime time.Duration
	allocated time.Time
	expires   time.Time
	renewals  uint64
}

// NewClient creates a DHCPv4 client. now may be nil for time.Now.
func NewClient(cfg ClientConfig, now func() time.Time) *Client {
	if now == nil {
		now = time.Now
	}
	if len(cfg.MAC) == 0 {
		cfg.MAC = net.HardwareAddr{0x02, 0, 0, 0, 0, 1}
	}
	return &Client{cfg: cfg, now: now, xid: randomXID()}
}

func randomXID() uint32 {
	var b [4]byte
	if _, err := rand.Read(b[:]); err == nil {
		return binary.BigEndian.Uint32(b[:])
	}
	return 0x41524341
}

func (c *Client) nextXID() uint32 {
	c.xid++
	if c.xid == 0 {
		c.xid = 1
	}
	return c.xid
}

func (c *Client) base(msgType byte) Message {
	m := NewMessage(msgType, c.cfg.MAC)
	m.XID = c.xid
	m.SetOption(OptionClientID, append([]byte{1}, c.cfg.MAC...))
	if c.cfg.Hostname != "" {
		m.SetOption(OptionHostName, []byte(c.cfg.Hostname))
	}
	m.SetOption(OptionParamList, []byte{OptionSubnetMask, OptionRouter, OptionDNS})
	m.SetOption(OptionMaxMsgSize, []byte{0x05, 0xdc})
	return m
}

// Discover builds a DHCPDISCOVER message.
func (c *Client) Discover() Message {
	c.xid = c.nextXID()
	return c.base(MessageDiscover)
}

// Handle processes an OFFER or ACK and returns the next message to send, if
// any. An OFFER produces a DHCPREQUEST; an ACK records or renews the lease.
func (c *Client) Handle(msg Message) (*Message, error) {
	if msg.XID != c.xid {
		return nil, nil
	}
	switch msg.MessageType() {
	case MessageOffer:
		if msg.YIAddr == nil || msg.YIAddr.IsUnspecified() {
			return nil, fmt.Errorf("dhcp client %s: offer without yiaddr", c.cfg.Name)
		}
		c.offeredIP = append(net.IP(nil), msg.YIAddr.To4()...)
		c.serverID = parseOptionIP(msg.Option(OptionServerID))
		if c.serverID == nil {
			c.serverID = append(net.IP(nil), msg.SIAddr.To4()...)
		}
		req := c.base(MessageRequest)
		req.SetOption(OptionRequestedIP, optionIP(c.offeredIP))
		if c.serverID != nil {
			req.SetOption(OptionServerID, optionIP(c.serverID))
		}
		return &req, nil
	case MessageACK:
		ip := msg.YIAddr
		if ip == nil || ip.IsUnspecified() {
			ip = c.offeredIP
		}
		if ip == nil || ip.IsUnspecified() {
			return nil, fmt.Errorf("dhcp client %s: ack without address", c.cfg.Name)
		}
		wasLeased := c.leasedIP != nil && c.leasedIP.Equal(ip)
		c.leasedIP = append(net.IP(nil), ip.To4()...)
		c.leaseTime = 0
		if v := msg.Option(OptionLeaseTime); len(v) == 4 {
			c.leaseTime = time.Duration(binary.BigEndian.Uint32(v)) * time.Second
		}
		c.renewTime = c.leaseTime / 2
		if v := msg.Option(OptionRenewalTime); len(v) == 4 {
			c.renewTime = time.Duration(binary.BigEndian.Uint32(v)) * time.Second
		}
		if c.cfg.RenewTime > 0 {
			c.renewTime = c.cfg.RenewTime
		}
		if c.renewTime <= 0 || c.renewTime > c.leaseTime {
			c.renewTime = c.leaseTime / 2
		}
		c.allocated = c.now()
		c.expires = c.allocated.Add(c.leaseTime)
		if wasLeased {
			c.renewals++
		}
		c.offeredIP = nil
		return nil, nil
	case MessageNAK:
		c.leasedIP = nil
		c.offeredIP = nil
		return nil, fmt.Errorf("dhcp client %s: server returned DHCPNAK", c.cfg.Name)
	default:
		return nil, nil
	}
}

// Renew builds a unicast DHCPREQUEST renewal using ciaddr.
func (c *Client) Renew() (*Message, error) {
	if c.leasedIP == nil || c.leasedIP.IsUnspecified() {
		return nil, fmt.Errorf("dhcp client %s: no active lease to renew", c.cfg.Name)
	}
	c.xid = c.nextXID()
	req := c.base(MessageRequest)
	req.CIAddr = append(net.IP(nil), c.leasedIP...)
	// RFC 2131 renewals use ciaddr without a requested-IP option.
	delete(req.Options, OptionRequestedIP)
	if c.serverID != nil {
		req.SetOption(OptionServerID, optionIP(c.serverID))
	}
	return &req, nil
}

// Release builds a DHCPRELEASE message for the active lease.
func (c *Client) Release() (*Message, error) {
	if c.leasedIP == nil {
		return nil, fmt.Errorf("dhcp client %s: no active lease to release", c.cfg.Name)
	}
	c.xid = c.nextXID()
	m := c.base(MessageRelease)
	m.CIAddr = append(net.IP(nil), c.leasedIP...)
	if c.serverID != nil {
		m.SetOption(OptionServerID, optionIP(c.serverID))
	}
	return &m, nil
}

// LeaseState reports the client's current lease.
type LeaseState struct {
	IP        net.IP
	ServerID  net.IP
	Allocated time.Time
	Expires   time.Time
	RenewAt   time.Time
	Renewals  uint64
}

// Lease returns the current lease state.
func (c *Client) Lease() LeaseState {
	return LeaseState{
		IP:        append(net.IP(nil), c.leasedIP...),
		ServerID:  append(net.IP(nil), c.serverID...),
		Allocated: c.allocated,
		Expires:   c.expires,
		RenewAt:   c.allocated.Add(c.renewTime),
		Renewals:  c.renewals,
	}
}

// DueForRenewal reports whether the client reached its renewal time.
func (c *Client) DueForRenewal() bool {
	return c.leasedIP != nil && !c.allocated.IsZero() && !c.now().Before(c.allocated.Add(c.renewTime))
}
