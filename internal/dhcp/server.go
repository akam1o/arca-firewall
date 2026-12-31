package dhcp

import (
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
)

// ServerConfig configures one DHCPv4 server pool.
type ServerConfig struct {
	Name      string
	Interface string
	PoolStart net.IP
	PoolEnd   net.IP
	Gateway   net.IP
	DNS       net.IP
	Netmask   net.IPMask
	ServerIP  net.IP
	LeaseTime time.Duration
}

// Lease is one active DHCPv4 lease.
type Lease struct {
	ClientID    string    `json:"client_id"`
	IP          net.IP    `json:"ip"`
	Hostname    string    `json:"hostname,omitempty"`
	AllocatedAt time.Time `json:"allocated_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	Renewals    int       `json:"renewals,omitempty"`
}

// Server implements a deterministic DHCPv4 address pool with allocation and
// renewal handling.
type Server struct {
	cfg         ServerConfig
	now         func() time.Time
	leases      map[string]*Lease
	byIP        map[string]string
	allocations uint64
	renewals    uint64
	acks        uint64
	naks        uint64
	discovers   uint64
	releases    uint64
}

// NewServer creates a DHCPv4 server. now may be nil for time.Now.
func NewServer(cfg ServerConfig, now func() time.Time) *Server {
	if now == nil {
		now = time.Now
	}
	if cfg.LeaseTime <= 0 {
		cfg.LeaseTime = 24 * time.Hour
	}
	if cfg.Netmask == nil {
		cfg.Netmask = net.IPv4Mask(255, 255, 255, 0)
	}
	if cfg.ServerIP == nil || cfg.ServerIP.IsUnspecified() {
		cfg.ServerIP = cfg.Gateway
	}
	return &Server{cfg: cfg, now: now, leases: map[string]*Lease{}, byIP: map[string]string{}}
}

func (s *Server) purge(now time.Time) {
	for key, lease := range s.leases {
		if !now.Before(lease.ExpiresAt) {
			delete(s.byIP, lease.IP.String())
			delete(s.leases, key)
		}
	}
}

func clientKey(msg Message) string {
	if v := msg.Option(OptionClientID); len(v) > 0 {
		return "id:" + string(v)
	}
	if len(msg.CHAddr) > 0 {
		return "mac:" + strings.ToLower(msg.CHAddr.String())
	}
	return fmt.Sprintf("xid:%08x", msg.XID)
}

func (s *Server) inPool(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil || s.cfg.PoolStart == nil || s.cfg.PoolEnd == nil {
		return false
	}
	start := binary.BigEndian.Uint32(s.cfg.PoolStart.To4())
	end := binary.BigEndian.Uint32(s.cfg.PoolEnd.To4())
	v := binary.BigEndian.Uint32(v4)
	return v >= start && v <= end
}

func (s *Server) nextFree() net.IP {
	start := binary.BigEndian.Uint32(s.cfg.PoolStart.To4())
	end := binary.BigEndian.Uint32(s.cfg.PoolEnd.To4())
	for v := start; v <= end; v++ {
		ip := net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
		if _, used := s.byIP[ip.String()]; !used {
			return ip
		}
		if v == end {
			break
		}
	}
	return nil
}

func (s *Server) baseReply(req Message, msgType byte) Message {
	reply := Message{
		Op:      2,
		HType:   1,
		HLen:    req.HLen,
		XID:     req.XID,
		Flags:   req.Flags,
		CHAddr:  append(net.HardwareAddr(nil), req.CHAddr...),
		GIAddr:  append(net.IP(nil), req.GIAddr...),
		SIAddr:  append(net.IP(nil), s.cfg.ServerIP...),
		Options: map[byte][]byte{},
	}
	reply.SetMessageType(msgType)
	if v := optionIP(s.cfg.ServerIP); v != nil {
		reply.SetOption(OptionServerID, v)
	}
	return reply
}

func (s *Server) addLeaseOptions(reply *Message) {
	reply.SetOption(OptionLeaseTime, uint32Bytes(uint32(s.cfg.LeaseTime/time.Second)))
	renew := uint32(s.cfg.LeaseTime/time.Second) / 2
	rebind := uint32(s.cfg.LeaseTime/time.Second) * 7 / 8
	if renew == 0 {
		renew = 1
	}
	reply.SetOption(OptionRenewalTime, uint32Bytes(renew))
	reply.SetOption(OptionRebinding, uint32Bytes(rebind))
	if s.cfg.Netmask != nil {
		reply.SetOption(OptionSubnetMask, append([]byte(nil), s.cfg.Netmask...))
	}
	if v := optionIP(s.cfg.Gateway); v != nil {
		reply.SetOption(OptionRouter, v)
	}
	if v := optionIP(s.cfg.DNS); v != nil {
		reply.SetOption(OptionDNS, v)
	}
}

func uint32Bytes(v uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}

func (s *Server) nak(req Message) *Message {
	reply := s.baseReply(req, MessageNAK)
	s.naks++
	return &reply
}

func (s *Server) offer(req Message) (*Message, error) {
	key := clientKey(req)
	ip := net.IP(nil)
	if lease := s.leases[key]; lease != nil {
		ip = append(net.IP(nil), lease.IP...)
	} else if requested := parseOptionIP(req.Option(OptionRequestedIP)); requested != nil && s.inPool(requested) {
		if _, used := s.byIP[requested.String()]; !used {
			ip = requested
		}
	}
	if ip == nil {
		ip = s.nextFree()
	}
	if ip == nil {
		return nil, fmt.Errorf("dhcp server %s: address pool exhausted", s.cfg.Name)
	}
	reply := s.baseReply(req, MessageOffer)
	reply.YIAddr = append(net.IP(nil), ip...)
	s.addLeaseOptions(&reply)
	if hn := req.Option(OptionHostName); len(hn) > 0 {
		reply.SetOption(OptionHostName, hn)
	}
	return &reply, nil
}

// Handle processes one client request and returns the server reply, if any.
func (s *Server) Handle(req Message) (*Message, error) {
	if req.Op != 1 {
		return nil, nil
	}
	// A request selecting another server is ignored.
	if sid := parseOptionIP(req.Option(OptionServerID)); sid != nil && s.cfg.ServerIP != nil && !sid.Equal(s.cfg.ServerIP) {
		return nil, nil
	}
	now := s.now()
	s.purge(now)
	key := clientKey(req)
	switch req.MessageType() {
	case MessageDiscover:
		s.discovers++
		return s.offer(req)
	case MessageRequest:
		return s.request(req, key, now)
	case MessageRelease:
		if lease := s.leases[key]; lease != nil {
			delete(s.byIP, lease.IP.String())
			delete(s.leases, key)
		}
		s.releases++
		return nil, nil
	case MessageDecline:
		if lease := s.leases[key]; lease != nil {
			delete(s.byIP, lease.IP.String())
			delete(s.leases, key)
		}
		return nil, nil
	default:
		return nil, nil
	}
}

func (s *Server) request(req Message, key string, now time.Time) (*Message, error) {
	existing := s.leases[key]
	var requested net.IP
	if v := parseOptionIP(req.Option(OptionRequestedIP)); v != nil {
		requested = v
	} else if req.CIAddr != nil && !req.CIAddr.IsUnspecified() {
		requested = req.CIAddr.To4()
	} else if existing != nil {
		requested = existing.IP
	}
	if existing != nil && requested != nil && !existing.IP.Equal(requested) {
		if !s.inPool(requested) {
			return s.nak(req), nil
		}
		if owner, used := s.byIP[requested.String()]; used && owner != key {
			return s.nak(req), nil
		}
		delete(s.byIP, existing.IP.String())
		existing.IP = append(net.IP(nil), requested...)
		existing.AllocatedAt = now
		existing.ExpiresAt = now.Add(s.cfg.LeaseTime)
		existing.Renewals = 0
		s.byIP[requested.String()] = key
		s.allocations++
		s.acks++
		reply := s.baseReply(req, MessageACK)
		reply.YIAddr = append(net.IP(nil), requested...)
		s.addLeaseOptions(&reply)
		return &reply, nil
	}
	if existing != nil {
		existing.ExpiresAt = now.Add(s.cfg.LeaseTime)
		existing.Renewals++
		if hn := req.Option(OptionHostName); len(hn) > 0 {
			existing.Hostname = string(hn)
		}
		s.renewals++
		s.acks++
		reply := s.baseReply(req, MessageACK)
		reply.YIAddr = append(net.IP(nil), existing.IP...)
		s.addLeaseOptions(&reply)
		return &reply, nil
	}
	if requested == nil {
		requested = s.nextFree()
		if requested == nil {
			return nil, fmt.Errorf("dhcp server %s: address pool exhausted", s.cfg.Name)
		}
	}
	if !s.inPool(requested) {
		return s.nak(req), nil
	}
	if owner, used := s.byIP[requested.String()]; used && owner != key {
		return s.nak(req), nil
	}
	lease := &Lease{
		ClientID: key, IP: append(net.IP(nil), requested...),
		AllocatedAt: now, ExpiresAt: now.Add(s.cfg.LeaseTime),
	}
	if hn := req.Option(OptionHostName); len(hn) > 0 {
		lease.Hostname = string(hn)
	}
	s.leases[key] = lease
	s.byIP[requested.String()] = key
	s.allocations++
	s.acks++
	reply := s.baseReply(req, MessageACK)
	reply.YIAddr = append(net.IP(nil), requested...)
	s.addLeaseOptions(&reply)
	return &reply, nil
}

// Leases returns active leases sorted by IP address.
func (s *Server) Leases() []Lease {
	s.purge(s.now())
	out := make([]Lease, 0, len(s.leases))
	for _, l := range s.leases {
		cp := *l
		cp.IP = append(net.IP(nil), l.IP...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP.String() < out[j].IP.String() })
	return out
}

// Stats returns server counters.
func (s *Server) Stats() (allocations, renewals, acks, naks, discovers, releases uint64) {
	return s.allocations, s.renewals, s.acks, s.naks, s.discovers, s.releases
}

// Config returns the server configuration.
func (s *Server) Config() ServerConfig { return s.cfg }

// RestoreLeases loads persisted leases into a fresh server, skipping expired or
// out-of-pool entries and duplicate addresses.
func (s *Server) RestoreLeases(leases []Lease) {
	now := s.now()
	s.purge(now)
	for _, lease := range leases {
		if lease.ClientID == "" || lease.IP == nil || lease.IP.To4() == nil {
			continue
		}
		if !now.Before(lease.ExpiresAt) || !s.inPool(lease.IP) {
			continue
		}
		ip := append(net.IP(nil), lease.IP.To4()...)
		if _, used := s.byIP[ip.String()]; used {
			continue
		}
		cp := lease
		cp.IP = ip
		s.leases[cp.ClientID] = &cp
		s.byIP[ip.String()] = cp.ClientID
		s.allocations++
	}
}
