package dhcp

import (
	"fmt"
	"net"
)

// RelayConfig configures one DHCPv4 relay agent.
type RelayConfig struct {
	Name      string
	Interface string
	Address   net.IP
	Server    net.IP
	Option82  bool
}

// Relay implements DHCPv4 relay forwarding and reply delivery.
type Relay struct {
	cfg RelayConfig
}

// NewRelay creates a relay agent.
func NewRelay(cfg RelayConfig) *Relay { return &Relay{cfg: cfg} }

// Config returns the relay configuration.
func (r *Relay) Config() RelayConfig { return r.cfg }

// Forward prepares a client broadcast for the configured DHCP server by
// setting giaddr/hops and adding relay agent option 82.
func (r *Relay) Forward(msg Message) (Message, error) {
	if msg.Op != 1 {
		return Message{}, fmt.Errorf("relay %s: expected client request", r.cfg.Name)
	}
	out := msg
	out.Options = cloneOptions(msg.Options)
	out.GIAddr = append(net.IP(nil), r.cfg.Address...)
	out.Hops++
	if r.cfg.Option82 {
		info := RelayInfo{CircuitID: []byte(r.cfg.Interface)}
		if len(msg.CHAddr) > 0 {
			info.RemoteID = append([]byte(nil), msg.CHAddr...)
		}
		out.SetOption(OptionRelayAgent, MarshalRelayInfo(info))
	}
	return out, nil
}

// Deliver validates a server reply addressed to this relay and prepares it for
// the client by removing option 82 while preserving yiaddr and options.
func (r *Relay) Deliver(reply Message) (Message, error) {
	if reply.Op != 2 {
		return Message{}, fmt.Errorf("relay %s: expected server reply", r.cfg.Name)
	}
	if reply.GIAddr == nil || !reply.GIAddr.Equal(r.cfg.Address) {
		return Message{}, fmt.Errorf("relay %s: reply giaddr %v does not match relay address %v", r.cfg.Name, reply.GIAddr, r.cfg.Address)
	}
	out := reply
	out.Options = cloneOptions(reply.Options)
	delete(out.Options, OptionRelayAgent)
	return out, nil
}

func cloneOptions(in map[byte][]byte) map[byte][]byte {
	out := make(map[byte][]byte, len(in))
	for k, v := range in {
		out[k] = append([]byte(nil), v...)
	}
	return out
}
