package dhcp

import (
	"fmt"
	"net"
	"reflect"
	"sync"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

// Runtime owns the configured DHCPv4 servers/relays/clients and DHCPv6-PD
// clients, plus generated router advertisements. It is safe for concurrent use.
type Runtime struct {
	mu        sync.Mutex
	now       func() time.Time
	servers   map[string]*Server
	relays    map[string]*Relay
	pdClients map[string]*PDClient
	raConfigs map[string]config.RouterAdvertisementConfig
	services  *config.ServicesConfig
}

// NewRuntime creates an empty runtime. now may be nil for time.Now.
func NewRuntime() *Runtime {
	return &Runtime{
		now:       time.Now,
		servers:   map[string]*Server{},
		relays:    map[string]*Relay{},
		pdClients: map[string]*PDClient{},
		raConfigs: map[string]config.RouterAdvertisementConfig{},
	}
}

// SetClock overrides the clock used for leases and renewals (tests).
func (r *Runtime) SetClock(now func() time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now == nil {
		now = time.Now
	}
	r.now = now
}

func ip4(s string) net.IP {
	if s == "" {
		return nil
	}
	if ip := net.ParseIP(s); ip != nil {
		return ip.To4()
	}
	return nil
}

func mask4(s string) net.IPMask {
	if s == "" {
		return net.IPv4Mask(255, 255, 255, 0)
	}
	if ip := net.ParseIP(s); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return net.IPMask(v4)
		}
	}
	return nil
}

func serverConfigFrom(name string, c *config.DHCPServerConfig) ServerConfig {
	serverID := ip4(c.ServerID)
	if serverID == nil {
		serverID = ip4(c.Gateway)
	}
	return ServerConfig{
		Name: name, Interface: c.Interface,
		PoolStart: ip4(c.PoolStart), PoolEnd: ip4(c.PoolEnd),
		Gateway: ip4(c.Gateway), DNS: ip4(c.DNS),
		Netmask: mask4(c.Netmask), ServerIP: serverID,
		LeaseTime: time.Duration(c.LeaseTime) * time.Second,
	}
}

func relayConfigFrom(name string, c *config.DHCPRelayConfig) RelayConfig {
	return RelayConfig{
		Name: name, Interface: c.Interface,
		Address: ip4(c.Address), Server: ip4(c.Server),
		Option82: c.Option82,
	}
}

func pdConfigFrom(name string, c *config.DHCPv6PDClientConfig) PDClientConfig {
	duid := []byte("arca-firewall-" + name)
	return PDClientConfig{
		Name: name, Interface: c.Interface, DUID: duid, IAID: 1,
		RequestedPrefixLen: c.PrefixLength,
		RenewTime:          time.Duration(c.RenewTime) * time.Second,
	}
}

// Apply reconciles runtime state with the active configuration. Unchanged
// servers and DHCPv6-PD clients retain their leases/prefixes.
func (r *Runtime) Apply(cfg config.Config) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if cfg.Services == nil {
		r.servers = map[string]*Server{}
		r.relays = map[string]*Relay{}
		r.pdClients = map[string]*PDClient{}
		r.raConfigs = map[string]config.RouterAdvertisementConfig{}
		r.services = nil
		return
	}
	cp := cloneServices(cfg.Services)
	r.services = cp
	servers := map[string]*Server{}
	for name, sc := range cp.DHCPServers {
		if sc == nil {
			continue
		}
		scfg := serverConfigFrom(name, sc)
		if old := r.servers[name]; old != nil && reflect.DeepEqual(old.Config(), scfg) {
			servers[name] = old
		} else {
			servers[name] = NewServer(scfg, r.now)
		}
	}
	r.servers = servers
	relays := map[string]*Relay{}
	for name, rc := range cp.DHCPRelays {
		if rc == nil {
			continue
		}
		relays[name] = NewRelay(relayConfigFrom(name, rc))
	}
	r.relays = relays
	pd := map[string]*PDClient{}
	for name, pc := range cp.DHCPv6PDClients {
		if pc == nil {
			continue
		}
		pcfg := pdConfigFrom(name, pc)
		if old := r.pdClients[name]; old != nil && old.cfg.Interface == pcfg.Interface && old.cfg.RequestedPrefixLen == pcfg.RequestedPrefixLen && old.cfg.RenewTime == pcfg.RenewTime {
			pd[name] = old
		} else {
			pd[name] = NewPDClient(pcfg, r.now)
		}
	}
	r.pdClients = pd
	ras := map[string]config.RouterAdvertisementConfig{}
	for iface, ra := range cp.RouterAdvertisements {
		if ra != nil {
			ras[iface] = *ra
		}
	}
	r.raConfigs = ras
}

func cloneServices(in *config.ServicesConfig) *config.ServicesConfig {
	out := &config.ServicesConfig{
		DHCPServers:          map[string]*config.DHCPServerConfig{},
		DHCPRelays:           map[string]*config.DHCPRelayConfig{},
		DHCPClients:          map[string]*config.DHCPClientConfig{},
		DHCPv6PDClients:      map[string]*config.DHCPv6PDClientConfig{},
		RouterAdvertisements: map[string]*config.RouterAdvertisementConfig{},
	}
	for k, v := range in.DHCPServers {
		if v != nil {
			cp := *v
			out.DHCPServers[k] = &cp
		}
	}
	for k, v := range in.DHCPRelays {
		if v != nil {
			cp := *v
			out.DHCPRelays[k] = &cp
		}
	}
	for k, v := range in.DHCPClients {
		if v != nil {
			cp := *v
			out.DHCPClients[k] = &cp
		}
	}
	for k, v := range in.DHCPv6PDClients {
		if v != nil {
			cp := *v
			out.DHCPv6PDClients[k] = &cp
		}
	}
	for k, v := range in.RouterAdvertisements {
		if v != nil {
			cp := *v
			out.RouterAdvertisements[k] = &cp
		}
	}
	return out
}

// HandleServer processes one DHCPv4 request against a named server.
func (r *Runtime) HandleServer(name string, msg Message) (*Message, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.servers[name]
	if s == nil {
		return nil, fmt.Errorf("dhcp server %q not configured", name)
	}
	return s.Handle(msg)
}

// ForwardRelay forwards a client message through a named relay.
func (r *Runtime) ForwardRelay(name string, msg Message) (Message, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	relay := r.relays[name]
	if relay == nil {
		return Message{}, fmt.Errorf("dhcp relay %q not configured", name)
	}
	return relay.Forward(msg)
}

// DeliverRelay returns a server reply through a named relay to the client.
func (r *Runtime) DeliverRelay(name string, reply Message) (Message, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	relay := r.relays[name]
	if relay == nil {
		return Message{}, fmt.Errorf("dhcp relay %q not configured", name)
	}
	return relay.Deliver(reply)
}

// HandlePDClient processes one DHCPv6 Advertise/Reply for a named PD client.
func (r *Runtime) HandlePDClient(name string, msg DHCPv6Message) (*DHCPv6Message, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.pdClients[name]
	if c == nil {
		return nil, fmt.Errorf("dhcpv6-pd client %q not configured", name)
	}
	return c.Handle(msg)
}

// SolicitPD builds a Solicit for a named PD client.
func (r *Runtime) SolicitPD(name string) (DHCPv6Message, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.pdClients[name]
	if c == nil {
		return DHCPv6Message{}, fmt.Errorf("dhcpv6-pd client %q not configured", name)
	}
	return c.Solicit(), nil
}

// RenewPD builds a Renew for a named PD client.
func (r *Runtime) RenewPD(name string) (DHCPv6Message, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.pdClients[name]
	if c == nil {
		return DHCPv6Message{}, fmt.Errorf("dhcpv6-pd client %q not configured", name)
	}
	return c.Renew()
}

// ServerLeases returns leases for a named server.
func (r *Runtime) ServerLeases(name string) ([]Lease, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.servers[name]
	if s == nil {
		return nil, fmt.Errorf("dhcp server %q not configured", name)
	}
	return s.Leases(), nil
}

// ServerStats returns counters for a named server.
func (r *Runtime) ServerStats(name string) (allocations, renewals, acks, naks, discovers, releases uint64, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.servers[name]
	if s == nil {
		return 0, 0, 0, 0, 0, 0, fmt.Errorf("dhcp server %q not configured", name)
	}
	a, rn, ak, nk, d, rl := s.Stats()
	return a, rn, ak, nk, d, rl, nil
}

// PDClientStatus returns delegation status for a named PD client.
func (r *Runtime) PDClientStatus(name string) (PDClientStatus, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.pdClients[name]
	if c == nil {
		return PDClientStatus{}, fmt.Errorf("dhcpv6-pd client %q not configured", name)
	}
	return c.Status(), nil
}

// RouterAdvertisement builds the current RA for a configured interface using
// the delegated prefixes from its bound DHCPv6-PD client.
func (r *Runtime) RouterAdvertisement(iface string) (RouterAdvertisement, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rc, ok := r.raConfigs[iface]
	if !ok {
		return RouterAdvertisement{}, fmt.Errorf("router-advertisement %q not configured", iface)
	}
	var delegated []Prefix
	if rc.PDClient != "" {
		c := r.pdClients[rc.PDClient]
		if c != nil {
			delegated = c.DelegatedPrefixes()
		}
	}
	ra, err := BuildRouterAdvertisement(iface, delegated, rc.PrefixLength, uint16(rc.Lifetime), rc.Managed, rc.OtherConfig, uint32(rc.ValidLifetime), uint32(rc.PreferredLifetime))
	if err != nil {
		return RouterAdvertisement{}, err
	}
	return ra, nil
}

// Services returns a copy of the currently applied services configuration.
func (r *Runtime) Services() *config.ServicesConfig {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.services == nil {
		return nil
	}
	return cloneServices(r.services)
}

// Snapshot is the persistent runtime state for DHCPv4 leases and DHCPv6-PD
// delegated prefixes.
type Snapshot struct {
	ServerLeases map[string][]Lease  `json:"server_leases,omitempty"`
	PDPrefixes   map[string][]Prefix `json:"pd_prefixes,omitempty"`
}

// Snapshot captures active leases and delegated prefixes.
func (r *Runtime) Snapshot() Snapshot {
	r.mu.Lock()
	defer r.mu.Unlock()
	snap := Snapshot{}
	for name, srv := range r.servers {
		leases := srv.Leases()
		if len(leases) > 0 {
			if snap.ServerLeases == nil {
				snap.ServerLeases = map[string][]Lease{}
			}
			snap.ServerLeases[name] = leases
		}
	}
	for name, c := range r.pdClients {
		prefixes := c.DelegatedPrefixes()
		if len(prefixes) > 0 {
			if snap.PDPrefixes == nil {
				snap.PDPrefixes = map[string][]Prefix{}
			}
			snap.PDPrefixes[name] = prefixes
		}
	}
	return snap
}

// Restore loads persisted leases and delegated prefixes into the configured
// runtime after Apply. Expired leases are ignored.
func (r *Runtime) Restore(snap Snapshot) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for name, leases := range snap.ServerLeases {
		if srv := r.servers[name]; srv != nil {
			srv.RestoreLeases(leases)
		}
	}
	for name, prefixes := range snap.PDPrefixes {
		if c := r.pdClients[name]; c != nil {
			c.RestorePrefixes(prefixes)
		}
	}
}
