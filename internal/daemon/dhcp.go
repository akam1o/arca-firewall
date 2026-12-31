package daemon

import (
	"fmt"
	"sort"
	"strings"

	"github.com/akam1o/arca-firewall/internal/dhcp"
)

func (e *Engine) syncDHCPRuntimeLocked() {
	if e.DHCPRuntime == nil {
		e.DHCPRuntime = dhcp.NewRuntime()
	}
	e.DHCPRuntime.SetClock(e.now)
	e.DHCPRuntime.Apply(e.activeConfigLocked())
	if e.dhcpRestore != nil {
		e.DHCPRuntime.Restore(*e.dhcpRestore)
		e.dhcpRestore = nil
	}
}

func (e *Engine) persistDHCPLocked() {
	if err := e.persistLocked(); err != nil {
		e.Logger.Printf("persist DHCP state: %v", err)
	}
}

// HandleDHCPv4Server processes one DHCPv4 request against a configured server.
func (e *Engine) HandleDHCPv4Server(name string, msg dhcp.Message) (*dhcp.Message, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	reply, err := e.DHCPRuntime.HandleServer(name, msg)
	if err == nil {
		e.persistDHCPLocked()
	}
	return reply, err
}

// ForwardDHCPv4Relay forwards a client message through a configured relay.
func (e *Engine) ForwardDHCPv4Relay(name string, msg dhcp.Message) (dhcp.Message, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.DHCPRuntime.ForwardRelay(name, msg)
}

// DeliverDHCPv4Relay delivers a server reply through a configured relay.
func (e *Engine) DeliverDHCPv4Relay(name string, reply dhcp.Message) (dhcp.Message, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.DHCPRuntime.DeliverRelay(name, reply)
}

// SolicitDHCPv6PD builds a Solicit for a configured DHCPv6-PD client.
func (e *Engine) SolicitDHCPv6PD(name string) (dhcp.DHCPv6Message, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.DHCPRuntime.SolicitPD(name)
}

// RenewDHCPv6PD builds a Renew for a configured DHCPv6-PD client.
func (e *Engine) RenewDHCPv6PD(name string) (dhcp.DHCPv6Message, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.DHCPRuntime.RenewPD(name)
}

// HandleDHCPv6PD processes an Advertise or Reply for a configured PD client.
func (e *Engine) HandleDHCPv6PD(name string, msg dhcp.DHCPv6Message) (*dhcp.DHCPv6Message, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	next, err := e.DHCPRuntime.HandlePDClient(name, msg)
	if err == nil {
		e.persistDHCPLocked()
	}
	return next, err
}

// RouterAdvertisement returns the current router advertisement for an interface.
func (e *Engine) RouterAdvertisement(iface string) (dhcp.RouterAdvertisement, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.DHCPRuntime.RouterAdvertisement(iface)
}

func (e *Engine) showDHCPLocked() (string, error) {
	cfg := e.activeConfigLocked()
	var b strings.Builder
	if cfg.Services == nil || (len(cfg.Services.DHCPServers) == 0 && len(cfg.Services.DHCPRelays) == 0 && len(cfg.Services.DHCPClients) == 0 && len(cfg.Services.DHCPv6PDClients) == 0) {
		return "DHCP services: disabled\n", nil
	}
	s := cfg.Services
	serverNames := sortedKeysMap(s.DHCPServers)
	fmt.Fprintf(&b, "DHCPv4 servers: %d\n", len(serverNames))
	for _, name := range serverNames {
		srv := s.DHCPServers[name]
		if srv == nil {
			continue
		}
		alloc, renew, acks, naks, _, _, err := e.DHCPRuntime.ServerStats(name)
		if err != nil {
			fmt.Fprintf(&b, "  %s interface=%s pool=%s-%s gateway=%s dns=%s lease-time=%ds state=unavailable\n", name, srv.Interface, srv.PoolStart, srv.PoolEnd, srv.Gateway, srv.DNS, srv.LeaseTime)
			continue
		}
		fmt.Fprintf(&b, "  %s interface=%s pool=%s-%s gateway=%s dns=%s lease-time=%ds allocations=%d renewals=%d acks=%d naks=%d\n",
			name, srv.Interface, srv.PoolStart, srv.PoolEnd, srv.Gateway, srv.DNS, srv.LeaseTime, alloc, renew, acks, naks)
		leases, _ := e.DHCPRuntime.ServerLeases(name)
		for _, l := range leases {
			fmt.Fprintf(&b, "    lease ip=%s client=%s hostname=%s expires=%s renewals=%d\n",
				l.IP, l.ClientID, l.Hostname, l.ExpiresAt.Format("2006-01-02T15:04:05Z07:00"), l.Renewals)
		}
	}
	relayNames := sortedKeysMap(s.DHCPRelays)
	fmt.Fprintf(&b, "DHCPv4 relays: %d\n", len(relayNames))
	for _, name := range relayNames {
		r := s.DHCPRelays[name]
		if r == nil {
			continue
		}
		addr := r.Address
		if addr == "" {
			addr = "(interface address)"
		}
		fmt.Fprintf(&b, "  %s interface=%s server=%s address=%s option82=%v\n", name, r.Interface, r.Server, addr, r.Option82)
	}
	clientNames := sortedKeysMap(s.DHCPClients)
	fmt.Fprintf(&b, "DHCPv4 clients: %d\n", len(clientNames))
	for _, name := range clientNames {
		cl := s.DHCPClients[name]
		if cl == nil {
			continue
		}
		fmt.Fprintf(&b, "  %s interface=%s hostname=%s renew-time=%ds\n", name, cl.Interface, cl.Hostname, cl.RenewTime)
	}
	pdNames := sortedKeysMap(s.DHCPv6PDClients)
	fmt.Fprintf(&b, "DHCPv6-PD clients: %d\n", len(pdNames))
	for _, name := range pdNames {
		cl := s.DHCPv6PDClients[name]
		if cl == nil {
			continue
		}
		st, err := e.DHCPRuntime.PDClientStatus(name)
		if err != nil {
			fmt.Fprintf(&b, "  %s interface=%s prefix-length=%d state=unavailable\n", name, cl.Interface, cl.PrefixLength)
			continue
		}
		renewAt := "-"
		if !st.RenewAt.IsZero() {
			renewAt = st.RenewAt.Format("2006-01-02T15:04:05Z07:00")
		}
		fmt.Fprintf(&b, "  %s interface=%s prefix-length=%d renewals=%d renew-at=%s prefixes=%d\n",
			name, cl.Interface, cl.PrefixLength, st.Renewals, renewAt, len(st.Prefixes))
		for _, p := range st.Prefixes {
			fmt.Fprintf(&b, "    prefix %s/%d preferred=%d valid=%d\n", p.Prefix, p.PrefixLen, p.Preferred, p.Valid)
		}
	}
	return b.String(), nil
}

func (e *Engine) showRouterAdvertisementLocked() (string, error) {
	cfg := e.activeConfigLocked()
	if cfg.Services == nil || len(cfg.Services.RouterAdvertisements) == 0 {
		return "Router advertisements: disabled\n", nil
	}
	var b strings.Builder
	names := sortedKeysMap(cfg.Services.RouterAdvertisements)
	fmt.Fprintf(&b, "Router advertisements: %d\n", len(names))
	for _, iface := range names {
		rc := cfg.Services.RouterAdvertisements[iface]
		if rc == nil {
			continue
		}
		ra, err := e.DHCPRuntime.RouterAdvertisement(iface)
		if err != nil {
			fmt.Fprintf(&b, "  %s pd-client=%s state=unavailable error=%v\n", iface, rc.PDClient, err)
			continue
		}
		fmt.Fprintf(&b, "  %s pd-client=%s prefix-length=%d lifetime=%d valid-lifetime=%d preferred-lifetime=%d managed=%v other-config=%v prefixes=%d\n",
			iface, rc.PDClient, rc.PrefixLength, ra.RouterLifetime, rc.ValidLifetime, rc.PreferredLifetime, ra.Managed, ra.OtherConfig, len(ra.Prefixes))
		for _, p := range ra.Prefixes {
			fmt.Fprintf(&b, "    prefix %s/%d valid=%d preferred=%d on-link=%v autonomous=%v\n",
				p.Prefix, p.PrefixLen, p.ValidLifetime, p.PreferredLifetime, p.OnLink, p.Autonomous)
		}
	}
	return b.String(), nil
}

func sortedKeysMap[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
