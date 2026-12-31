package config

import (
	"fmt"
	"net"
	"strings"
)

// ServicesConfig holds DHCP and IPv6 addressing services under system services.
type ServicesConfig struct {
	DHCPServers          map[string]*DHCPServerConfig          `json:"dhcp_servers,omitempty"`
	DHCPRelays           map[string]*DHCPRelayConfig           `json:"dhcp_relays,omitempty"`
	DHCPClients          map[string]*DHCPClientConfig          `json:"dhcp_clients,omitempty"`
	DHCPv6PDClients      map[string]*DHCPv6PDClientConfig      `json:"dhcpv6_pd_clients,omitempty"`
	RouterAdvertisements map[string]*RouterAdvertisementConfig `json:"router_advertisements,omitempty"`
}

// DHCPServerConfig configures a DHCPv4 server address pool.
type DHCPServerConfig struct {
	Interface string `json:"interface"`
	PoolStart string `json:"pool_start"`
	PoolEnd   string `json:"pool_end"`
	Gateway   string `json:"gateway"`
	DNS       string `json:"dns,omitempty"`
	Netmask   string `json:"netmask,omitempty"`
	ServerID  string `json:"server_id,omitempty"`
	LeaseTime int    `json:"lease_time,omitempty"`
}

// DHCPRelayConfig configures a DHCPv4 relay agent.
type DHCPRelayConfig struct {
	Interface string `json:"interface"`
	Server    string `json:"server"`
	Address   string `json:"address,omitempty"`
	Option82  bool   `json:"option82,omitempty"`
}

// DHCPClientConfig configures a DHCPv4 client interface.
type DHCPClientConfig struct {
	Interface string `json:"interface"`
	Hostname  string `json:"hostname,omitempty"`
	RenewTime int    `json:"renew_time,omitempty"`
}

// DHCPv6PDClientConfig configures a DHCPv6 prefix delegation client.
type DHCPv6PDClientConfig struct {
	Interface    string `json:"interface"`
	PrefixLength int    `json:"prefix_length,omitempty"`
	RenewTime    int    `json:"renew_time,omitempty"`
}

// RouterAdvertisementConfig configures IPv6 router advertisements on an
// interface, optionally deriving the advertised prefix from a DHCPv6-PD client.
type RouterAdvertisementConfig struct {
	PDClient          string `json:"pd_client,omitempty"`
	PrefixLength      int    `json:"prefix_length,omitempty"`
	Lifetime          int    `json:"lifetime,omitempty"`
	ValidLifetime     int    `json:"valid_lifetime,omitempty"`
	PreferredLifetime int    `json:"preferred_lifetime,omitempty"`
	Managed           bool   `json:"managed,omitempty"`
	OtherConfig       bool   `json:"other_config,omitempty"`
}

const (
	DefaultDHCPLeaseTime       = 86400
	DefaultDHCPNetmask         = "255.255.255.0"
	DefaultRAPrefixLength      = 64
	DefaultRARouterLifetime    = 1800
	DefaultRAValidLifetime     = 1800
	DefaultRAPreferredLifetime = 900
)

func (c *Config) ensureServices() *ServicesConfig {
	if c.Services == nil {
		c.Services = &ServicesConfig{}
	}
	s := c.Services
	if s.DHCPServers == nil {
		s.DHCPServers = map[string]*DHCPServerConfig{}
	}
	if s.DHCPRelays == nil {
		s.DHCPRelays = map[string]*DHCPRelayConfig{}
	}
	if s.DHCPClients == nil {
		s.DHCPClients = map[string]*DHCPClientConfig{}
	}
	if s.DHCPv6PDClients == nil {
		s.DHCPv6PDClients = map[string]*DHCPv6PDClientConfig{}
	}
	if s.RouterAdvertisements == nil {
		s.RouterAdvertisements = map[string]*RouterAdvertisementConfig{}
	}
	return s
}

func (s *ServicesConfig) empty() bool {
	if s == nil {
		return true
	}
	return len(s.DHCPServers) == 0 && len(s.DHCPRelays) == 0 && len(s.DHCPClients) == 0 &&
		len(s.DHCPv6PDClients) == 0 && len(s.RouterAdvertisements) == 0
}

func parseDHCPPool(val string) (string, string, error) {
	parts := strings.SplitN(val, "-", 2)
	if len(parts) != 2 {
		return "", "", fmt.Errorf("pool must be <start>-<end>")
	}
	start := net.ParseIP(strings.TrimSpace(parts[0]))
	end := net.ParseIP(strings.TrimSpace(parts[1]))
	if start == nil || start.To4() == nil || end == nil || end.To4() == nil {
		return "", "", fmt.Errorf("pool addresses must be IPv4")
	}
	if bytesCompareIPv4(start.To4(), end.To4()) > 0 {
		return "", "", fmt.Errorf("pool start %s is after end %s", start, end)
	}
	return start.To4().String(), end.To4().String(), nil
}

func bytesCompareIPv4(a, b net.IP) int {
	for i := 0; i < 4; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

func (c *Config) setSystemServices(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: set system services dhcp server|relay|client ... | dhcpv6-pd client ... | router-advertisement <iface> ...")
	}
	kw, err := resolveKeyword(args[0], "dhcp", "dhcpv6-pd", "router-advertisement")
	if err != nil {
		return err
	}
	s := c.ensureServices()
	switch kw {
	case "dhcp":
		if len(args) < 3 {
			return fmt.Errorf("usage: set system services dhcp server|relay|client <name> ...")
		}
		kind, err := resolveKeyword(args[1], "server", "relay", "client")
		if err != nil {
			return err
		}
		name := args[2]
		if !identRe.MatchString(name) {
			return fmt.Errorf("invalid dhcp %s name %q", kind, name)
		}
		rest := args[3:]
		switch kind {
		case "server":
			return c.setDHCPServer(name, rest)
		case "relay":
			return c.setDHCPRelay(name, rest)
		case "client":
			return c.setDHCPClient(name, rest)
		}
	case "dhcpv6-pd":
		if len(args) < 4 || args[1] != "client" {
			return fmt.Errorf("usage: set system services dhcpv6-pd client <name> interface <iface> [prefix-length <n>] [renew-time <s>]")
		}
		name := args[2]
		if !identRe.MatchString(name) {
			return fmt.Errorf("invalid dhcpv6-pd client name %q", name)
		}
		return c.setDHCPv6PDClient(name, args[3:])
	case "router-advertisement":
		if len(args) < 2 || !ifaceRe.MatchString(args[1]) {
			return fmt.Errorf("usage: set system services router-advertisement <iface> [pd-client <name>] [prefix-length <n>] ...")
		}
		return c.setRouterAdvertisement(args[1], args[2:])
	}
	_ = s
	return nil
}

func (c *Config) setDHCPServer(name string, rest []string) error {
	s := c.ensureServices()
	srv := s.DHCPServers[name]
	if srv == nil {
		srv = &DHCPServerConfig{LeaseTime: DefaultDHCPLeaseTime, Netmask: DefaultDHCPNetmask}
	}
	for i := 0; i < len(rest); {
		kw, err := resolveKeyword(rest[i], "interface", "pool", "gateway", "dns", "netmask", "lease-time", "server-id")
		if err != nil {
			return err
		}
		i++
		if i >= len(rest) {
			return fmt.Errorf("missing value for %s", kw)
		}
		val := rest[i]
		i++
		switch kw {
		case "interface":
			if !ifaceRe.MatchString(val) {
				return fmt.Errorf("invalid dhcp server interface %q", val)
			}
			srv.Interface = val
		case "pool":
			start, end, err := parseDHCPPool(val)
			if err != nil {
				return fmt.Errorf("dhcp server %s: %v", name, err)
			}
			srv.PoolStart, srv.PoolEnd = start, end
		case "gateway":
			ip := net.ParseIP(val)
			if ip == nil || ip.To4() == nil {
				return fmt.Errorf("invalid dhcp server gateway %q", val)
			}
			srv.Gateway = ip.To4().String()
		case "dns":
			ip := net.ParseIP(val)
			if ip == nil || ip.To4() == nil {
				return fmt.Errorf("invalid dhcp server dns %q", val)
			}
			srv.DNS = ip.To4().String()
		case "netmask":
			ip := net.ParseIP(val)
			if ip == nil || ip.To4() == nil {
				return fmt.Errorf("invalid dhcp server netmask %q", val)
			}
			mask := net.IPMask(ip.To4())
			if ones, bits := mask.Size(); ones == 0 || bits != 32 {
				return fmt.Errorf("invalid dhcp server netmask %q", val)
			}
			srv.Netmask = ip.To4().String()
		case "lease-time":
			n, err := parseIntRange(val, 1, 31536000, "lease-time")
			if err != nil {
				return err
			}
			srv.LeaseTime = n
		case "server-id":
			ip := net.ParseIP(val)
			if ip == nil || ip.To4() == nil {
				return fmt.Errorf("invalid dhcp server server-id %q", val)
			}
			srv.ServerID = ip.To4().String()
		}
	}
	s.DHCPServers[name] = srv
	return nil
}

func (c *Config) setDHCPRelay(name string, rest []string) error {
	s := c.ensureServices()
	relay := s.DHCPRelays[name]
	if relay == nil {
		relay = &DHCPRelayConfig{Option82: true}
	}
	for i := 0; i < len(rest); {
		kw, err := resolveKeyword(rest[i], "interface", "server", "address", "option82")
		if err != nil {
			return err
		}
		i++
		if i >= len(rest) {
			return fmt.Errorf("missing value for %s", kw)
		}
		val := rest[i]
		i++
		switch kw {
		case "interface":
			if !ifaceRe.MatchString(val) {
				return fmt.Errorf("invalid dhcp relay interface %q", val)
			}
			relay.Interface = val
		case "server":
			ip := net.ParseIP(val)
			if ip == nil || ip.To4() == nil {
				return fmt.Errorf("invalid dhcp relay server %q", val)
			}
			relay.Server = ip.To4().String()
		case "address":
			ip := net.ParseIP(val)
			if ip == nil || ip.To4() == nil {
				return fmt.Errorf("invalid dhcp relay address %q", val)
			}
			relay.Address = ip.To4().String()
		case "option82":
			on, err := parseOnOff(val)
			if err != nil {
				return err
			}
			relay.Option82 = on
		}
	}
	s.DHCPRelays[name] = relay
	return nil
}

func (c *Config) setDHCPClient(name string, rest []string) error {
	s := c.ensureServices()
	client := s.DHCPClients[name]
	if client == nil {
		client = &DHCPClientConfig{}
	}
	for i := 0; i < len(rest); {
		kw, err := resolveKeyword(rest[i], "interface", "hostname", "renew-time")
		if err != nil {
			return err
		}
		i++
		if i >= len(rest) {
			return fmt.Errorf("missing value for %s", kw)
		}
		val := rest[i]
		i++
		switch kw {
		case "interface":
			if !ifaceRe.MatchString(val) {
				return fmt.Errorf("invalid dhcp client interface %q", val)
			}
			client.Interface = val
		case "hostname":
			if !identRe.MatchString(val) {
				return fmt.Errorf("invalid dhcp client hostname %q", val)
			}
			client.Hostname = val
		case "renew-time":
			n, err := parseIntRange(val, 1, 31536000, "renew-time")
			if err != nil {
				return err
			}
			client.RenewTime = n
		}
	}
	s.DHCPClients[name] = client
	return nil
}

func (c *Config) setDHCPv6PDClient(name string, rest []string) error {
	s := c.ensureServices()
	client := s.DHCPv6PDClients[name]
	if client == nil {
		client = &DHCPv6PDClientConfig{PrefixLength: DefaultRAPrefixLength}
	}
	for i := 0; i < len(rest); {
		kw, err := resolveKeyword(rest[i], "interface", "prefix-length", "renew-time")
		if err != nil {
			return err
		}
		i++
		if i >= len(rest) {
			return fmt.Errorf("missing value for %s", kw)
		}
		val := rest[i]
		i++
		switch kw {
		case "interface":
			if !ifaceRe.MatchString(val) {
				return fmt.Errorf("invalid dhcpv6-pd client interface %q", val)
			}
			client.Interface = val
		case "prefix-length":
			n, err := parseIntRange(val, 1, 128, "prefix-length")
			if err != nil {
				return err
			}
			client.PrefixLength = n
		case "renew-time":
			n, err := parseIntRange(val, 1, 31536000, "renew-time")
			if err != nil {
				return err
			}
			client.RenewTime = n
		}
	}
	s.DHCPv6PDClients[name] = client
	return nil
}

func (c *Config) setRouterAdvertisement(iface string, rest []string) error {
	s := c.ensureServices()
	ra := s.RouterAdvertisements[iface]
	if ra == nil {
		ra = &RouterAdvertisementConfig{
			PrefixLength: DefaultRAPrefixLength, Lifetime: DefaultRARouterLifetime,
			ValidLifetime: DefaultRAValidLifetime, PreferredLifetime: DefaultRAPreferredLifetime,
		}
	}
	for i := 0; i < len(rest); {
		kw, err := resolveKeyword(rest[i], "pd-client", "prefix-length", "lifetime", "valid-lifetime", "preferred-lifetime", "managed", "other-config")
		if err != nil {
			return err
		}
		i++
		switch kw {
		case "managed":
			ra.Managed = true
			continue
		case "other-config":
			ra.OtherConfig = true
			continue
		}
		if i >= len(rest) {
			return fmt.Errorf("missing value for %s", kw)
		}
		val := rest[i]
		i++
		switch kw {
		case "pd-client":
			if !identRe.MatchString(val) {
				return fmt.Errorf("invalid router-advertisement pd-client %q", val)
			}
			ra.PDClient = val
		case "prefix-length":
			n, err := parseIntRange(val, 1, 128, "prefix-length")
			if err != nil {
				return err
			}
			ra.PrefixLength = n
		case "lifetime":
			n, err := parseIntRange(val, 0, 9000, "lifetime")
			if err != nil {
				return err
			}
			ra.Lifetime = n
		case "valid-lifetime":
			n, err := parseIntRange(val, 1, 4294967295, "valid-lifetime")
			if err != nil {
				return err
			}
			ra.ValidLifetime = n
		case "preferred-lifetime":
			n, err := parseIntRange(val, 0, 4294967295, "preferred-lifetime")
			if err != nil {
				return err
			}
			ra.PreferredLifetime = n
		}
	}
	s.RouterAdvertisements[iface] = ra
	return nil
}

func (c *Config) deleteSystemServices(args []string) error {
	if c.Services == nil {
		return nil
	}
	if len(args) == 0 {
		return fmt.Errorf("usage: delete system services dhcp server|relay|client <name> | dhcpv6-pd client <name> | router-advertisement <iface>")
	}
	kw, err := resolveKeyword(args[0], "dhcp", "dhcpv6-pd", "router-advertisement")
	if err != nil {
		return err
	}
	s := c.Services
	switch kw {
	case "dhcp":
		if len(args) != 3 {
			return fmt.Errorf("usage: delete system services dhcp server|relay|client <name>")
		}
		kind, err := resolveKeyword(args[1], "server", "relay", "client")
		if err != nil {
			return err
		}
		name := args[2]
		var m map[string]bool
		switch kind {
		case "server":
			if _, ok := s.DHCPServers[name]; !ok {
				return fmt.Errorf("dhcp server %q not found", name)
			}
			delete(s.DHCPServers, name)
			m = map[string]bool{}
		case "relay":
			if _, ok := s.DHCPRelays[name]; !ok {
				return fmt.Errorf("dhcp relay %q not found", name)
			}
			delete(s.DHCPRelays, name)
		case "client":
			if _, ok := s.DHCPClients[name]; !ok {
				return fmt.Errorf("dhcp client %q not found", name)
			}
			delete(s.DHCPClients, name)
		}
		_ = m
	case "dhcpv6-pd":
		if len(args) != 3 || args[1] != "client" {
			return fmt.Errorf("usage: delete system services dhcpv6-pd client <name>")
		}
		if _, ok := s.DHCPv6PDClients[args[2]]; !ok {
			return fmt.Errorf("dhcpv6-pd client %q not found", args[2])
		}
		delete(s.DHCPv6PDClients, args[2])
	case "router-advertisement":
		if len(args) != 2 {
			return fmt.Errorf("usage: delete system services router-advertisement <iface>")
		}
		if _, ok := s.RouterAdvertisements[args[1]]; !ok {
			return fmt.Errorf("router-advertisement %q not found", args[1])
		}
		delete(s.RouterAdvertisements, args[1])
	}
	if s.empty() {
		c.Services = nil
	}
	return nil
}

func (c *Config) normalizeServices() {
	if c.Services == nil {
		return
	}
	s := c.Services
	for _, srv := range s.DHCPServers {
		if srv == nil {
			continue
		}
		srv.Interface = strings.TrimSpace(srv.Interface)
		srv.Gateway = normalizeIP(srv.Gateway)
		srv.DNS = normalizeIP(srv.DNS)
		srv.ServerID = normalizeIP(srv.ServerID)
		srv.Netmask = normalizeIP(srv.Netmask)
		srv.PoolStart = normalizeIP(srv.PoolStart)
		srv.PoolEnd = normalizeIP(srv.PoolEnd)
		if srv.LeaseTime == 0 {
			srv.LeaseTime = DefaultDHCPLeaseTime
		}
		if srv.Netmask == "" {
			srv.Netmask = DefaultDHCPNetmask
		}
	}
	for _, r := range s.DHCPRelays {
		if r == nil {
			continue
		}
		r.Interface = strings.TrimSpace(r.Interface)
		r.Server = normalizeIP(r.Server)
		r.Address = normalizeIP(r.Address)
	}
	for _, cl := range s.DHCPClients {
		if cl == nil {
			continue
		}
		cl.Interface = strings.TrimSpace(cl.Interface)
		cl.Hostname = strings.TrimSpace(cl.Hostname)
	}
	for _, cl := range s.DHCPv6PDClients {
		if cl == nil {
			continue
		}
		cl.Interface = strings.TrimSpace(cl.Interface)
		if cl.PrefixLength == 0 {
			cl.PrefixLength = DefaultRAPrefixLength
		}
	}
	for _, ra := range s.RouterAdvertisements {
		if ra == nil {
			continue
		}
		ra.PDClient = strings.TrimSpace(ra.PDClient)
		if ra.PrefixLength == 0 {
			ra.PrefixLength = DefaultRAPrefixLength
		}
		if ra.Lifetime == 0 {
			ra.Lifetime = DefaultRARouterLifetime
		}
		if ra.ValidLifetime == 0 {
			ra.ValidLifetime = DefaultRAValidLifetime
		}
		if ra.PreferredLifetime == 0 {
			ra.PreferredLifetime = DefaultRAPreferredLifetime
		}
	}
}

func (c Config) validateServices() error {
	if c.Services == nil {
		return nil
	}
	s := c.Services
	for name, srv := range s.DHCPServers {
		where := fmt.Sprintf("dhcp server %q", name)
		if !identRe.MatchString(name) {
			return fmt.Errorf("%s: invalid name", where)
		}
		if srv == nil {
			return fmt.Errorf("%s: empty configuration", where)
		}
		if srv.Interface == "" || !ifaceRe.MatchString(srv.Interface) {
			return fmt.Errorf("%s: invalid interface %q", where, srv.Interface)
		}
		start, end := net.ParseIP(srv.PoolStart), net.ParseIP(srv.PoolEnd)
		if start == nil || start.To4() == nil || end == nil || end.To4() == nil {
			return fmt.Errorf("%s: pool must be IPv4 <start>-<end>", where)
		}
		if bytesCompareIPv4(start.To4(), end.To4()) > 0 {
			return fmt.Errorf("%s: pool start %s is after end %s", where, srv.PoolStart, srv.PoolEnd)
		}
		gw := net.ParseIP(srv.Gateway)
		if gw == nil || gw.To4() == nil {
			return fmt.Errorf("%s: invalid gateway %q", where, srv.Gateway)
		}
		if srv.DNS != "" && (net.ParseIP(srv.DNS) == nil || net.ParseIP(srv.DNS).To4() == nil) {
			return fmt.Errorf("%s: invalid dns %q", where, srv.DNS)
		}
		maskIP := net.ParseIP(srv.Netmask)
		if maskIP == nil || maskIP.To4() == nil {
			return fmt.Errorf("%s: invalid netmask %q", where, srv.Netmask)
		}
		mask := net.IPMask(maskIP.To4())
		if ones, bits := mask.Size(); ones == 0 || bits != 32 {
			return fmt.Errorf("%s: invalid netmask %q", where, srv.Netmask)
		}
		if !start.To4().Mask(mask).Equal(gw.To4().Mask(mask)) || !end.To4().Mask(mask).Equal(gw.To4().Mask(mask)) {
			return fmt.Errorf("%s: pool and gateway must be in the same subnet", where)
		}
		if srv.ServerID != "" && (net.ParseIP(srv.ServerID) == nil || net.ParseIP(srv.ServerID).To4() == nil) {
			return fmt.Errorf("%s: invalid server-id %q", where, srv.ServerID)
		}
		if srv.LeaseTime < 1 || srv.LeaseTime > 31536000 {
			return fmt.Errorf("%s: lease-time must be 1..31536000", where)
		}
	}
	for name, r := range s.DHCPRelays {
		where := fmt.Sprintf("dhcp relay %q", name)
		if !identRe.MatchString(name) {
			return fmt.Errorf("%s: invalid name", where)
		}
		if r == nil {
			return fmt.Errorf("%s: empty configuration", where)
		}
		if r.Interface == "" || !ifaceRe.MatchString(r.Interface) {
			return fmt.Errorf("%s: invalid interface %q", where, r.Interface)
		}
		if ip := net.ParseIP(r.Server); ip == nil || ip.To4() == nil {
			return fmt.Errorf("%s: invalid server %q", where, r.Server)
		}
		if r.Address != "" {
			if ip := net.ParseIP(r.Address); ip == nil || ip.To4() == nil {
				return fmt.Errorf("%s: invalid address %q", where, r.Address)
			}
		}
	}
	for name, cl := range s.DHCPClients {
		where := fmt.Sprintf("dhcp client %q", name)
		if !identRe.MatchString(name) {
			return fmt.Errorf("%s: invalid name", where)
		}
		if cl == nil {
			return fmt.Errorf("%s: empty configuration", where)
		}
		if cl.Interface == "" || !ifaceRe.MatchString(cl.Interface) {
			return fmt.Errorf("%s: invalid interface %q", where, cl.Interface)
		}
		if cl.Hostname != "" && !identRe.MatchString(cl.Hostname) {
			return fmt.Errorf("%s: invalid hostname %q", where, cl.Hostname)
		}
		if cl.RenewTime < 0 || cl.RenewTime > 31536000 {
			return fmt.Errorf("%s: renew-time must be 1..31536000", where)
		}
	}
	for name, cl := range s.DHCPv6PDClients {
		where := fmt.Sprintf("dhcpv6-pd client %q", name)
		if !identRe.MatchString(name) {
			return fmt.Errorf("%s: invalid name", where)
		}
		if cl == nil {
			return fmt.Errorf("%s: empty configuration", where)
		}
		if cl.Interface == "" || !ifaceRe.MatchString(cl.Interface) {
			return fmt.Errorf("%s: invalid interface %q", where, cl.Interface)
		}
		if cl.PrefixLength < 1 || cl.PrefixLength > 128 {
			return fmt.Errorf("%s: prefix-length must be 1..128", where)
		}
		if cl.RenewTime < 0 || cl.RenewTime > 31536000 {
			return fmt.Errorf("%s: renew-time must be 1..31536000", where)
		}
	}
	for iface, ra := range s.RouterAdvertisements {
		where := fmt.Sprintf("router-advertisement %q", iface)
		if !ifaceRe.MatchString(iface) {
			return fmt.Errorf("%s: invalid interface", where)
		}
		if ra == nil {
			return fmt.Errorf("%s: empty configuration", where)
		}
		if ra.PDClient != "" {
			if _, ok := s.DHCPv6PDClients[ra.PDClient]; !ok {
				return fmt.Errorf("%s: references undefined pd-client %q", where, ra.PDClient)
			}
		}
		if ra.PrefixLength < 1 || ra.PrefixLength > 128 {
			return fmt.Errorf("%s: prefix-length must be 1..128", where)
		}
		if ra.Lifetime < 0 || ra.Lifetime > 9000 {
			return fmt.Errorf("%s: lifetime must be 0..9000", where)
		}
		if ra.ValidLifetime < 1 {
			return fmt.Errorf("%s: valid-lifetime must be positive", where)
		}
		if ra.PreferredLifetime > ra.ValidLifetime {
			return fmt.Errorf("%s: preferred-lifetime must not exceed valid-lifetime", where)
		}
	}
	return nil
}

// RenderServicesSet renders set commands for DHCP/RA services.
func (c Config) RenderServicesSet() string {
	if c.Services == nil {
		return ""
	}
	s := c.Services
	var b strings.Builder
	for _, name := range sortedKeys(s.DHCPServers) {
		srv := s.DHCPServers[name]
		if srv == nil {
			continue
		}
		fmt.Fprintf(&b, "set system services dhcp server %s interface %s pool %s-%s gateway %s",
			name, srv.Interface, srv.PoolStart, srv.PoolEnd, srv.Gateway)
		if srv.DNS != "" {
			fmt.Fprintf(&b, " dns %s", srv.DNS)
		}
		if srv.Netmask != "" && srv.Netmask != DefaultDHCPNetmask {
			fmt.Fprintf(&b, " netmask %s", srv.Netmask)
		}
		if srv.LeaseTime != 0 && srv.LeaseTime != DefaultDHCPLeaseTime {
			fmt.Fprintf(&b, " lease-time %d", srv.LeaseTime)
		}
		if srv.ServerID != "" {
			fmt.Fprintf(&b, " server-id %s", srv.ServerID)
		}
		b.WriteByte('\n')
	}
	for _, name := range sortedKeys(s.DHCPRelays) {
		r := s.DHCPRelays[name]
		if r == nil {
			continue
		}
		fmt.Fprintf(&b, "set system services dhcp relay %s interface %s server %s", name, r.Interface, r.Server)
		if r.Address != "" {
			fmt.Fprintf(&b, " address %s", r.Address)
		}
		if !r.Option82 {
			b.WriteString(" option82 off")
		}
		b.WriteByte('\n')
	}
	for _, name := range sortedKeys(s.DHCPClients) {
		cl := s.DHCPClients[name]
		if cl == nil {
			continue
		}
		fmt.Fprintf(&b, "set system services dhcp client %s interface %s", name, cl.Interface)
		if cl.Hostname != "" {
			fmt.Fprintf(&b, " hostname %s", cl.Hostname)
		}
		if cl.RenewTime != 0 {
			fmt.Fprintf(&b, " renew-time %d", cl.RenewTime)
		}
		b.WriteByte('\n')
	}
	for _, name := range sortedKeys(s.DHCPv6PDClients) {
		cl := s.DHCPv6PDClients[name]
		if cl == nil {
			continue
		}
		fmt.Fprintf(&b, "set system services dhcpv6-pd client %s interface %s", name, cl.Interface)
		if cl.PrefixLength != 0 && cl.PrefixLength != DefaultRAPrefixLength {
			fmt.Fprintf(&b, " prefix-length %d", cl.PrefixLength)
		}
		if cl.RenewTime != 0 {
			fmt.Fprintf(&b, " renew-time %d", cl.RenewTime)
		}
		b.WriteByte('\n')
	}
	for _, iface := range sortedKeys(s.RouterAdvertisements) {
		ra := s.RouterAdvertisements[iface]
		if ra == nil {
			continue
		}
		fmt.Fprintf(&b, "set system services router-advertisement %s", iface)
		if ra.PDClient != "" {
			fmt.Fprintf(&b, " pd-client %s", ra.PDClient)
		}
		if ra.PrefixLength != 0 && ra.PrefixLength != DefaultRAPrefixLength {
			fmt.Fprintf(&b, " prefix-length %d", ra.PrefixLength)
		}
		if ra.Lifetime != 0 && ra.Lifetime != DefaultRARouterLifetime {
			fmt.Fprintf(&b, " lifetime %d", ra.Lifetime)
		}
		if ra.ValidLifetime != 0 && ra.ValidLifetime != DefaultRAValidLifetime {
			fmt.Fprintf(&b, " valid-lifetime %d", ra.ValidLifetime)
		}
		if ra.PreferredLifetime != 0 && ra.PreferredLifetime != DefaultRAPreferredLifetime {
			fmt.Fprintf(&b, " preferred-lifetime %d", ra.PreferredLifetime)
		}
		if ra.Managed {
			b.WriteString(" managed")
		}
		if ra.OtherConfig {
			b.WriteString(" other-config")
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func (c Config) renderServicesHuman(b *strings.Builder) {
	if c.Services == nil {
		return
	}
	s := c.Services
	if s.empty() {
		return
	}
	b.WriteString("    services {\n")
	if len(s.DHCPServers) > 0 {
		b.WriteString("        dhcp {\n")
		for _, name := range sortedKeys(s.DHCPServers) {
			srv := s.DHCPServers[name]
			if srv == nil {
				continue
			}
			fmt.Fprintf(b, "            server %s {\n", name)
			fmt.Fprintf(b, "                interface %s;\n", srv.Interface)
			fmt.Fprintf(b, "                pool %s-%s;\n", srv.PoolStart, srv.PoolEnd)
			fmt.Fprintf(b, "                gateway %s;\n", srv.Gateway)
			if srv.DNS != "" {
				fmt.Fprintf(b, "                dns %s;\n", srv.DNS)
			}
			if srv.Netmask != "" {
				fmt.Fprintf(b, "                netmask %s;\n", srv.Netmask)
			}
			if srv.LeaseTime != 0 {
				fmt.Fprintf(b, "                lease-time %d;\n", srv.LeaseTime)
			}
			if srv.ServerID != "" {
				fmt.Fprintf(b, "                server-id %s;\n", srv.ServerID)
			}
			b.WriteString("            }\n")
		}
		for _, name := range sortedKeys(s.DHCPRelays) {
			r := s.DHCPRelays[name]
			if r == nil {
				continue
			}
			fmt.Fprintf(b, "            relay %s {\n                interface %s;\n                server %s;\n", name, r.Interface, r.Server)
			if r.Address != "" {
				fmt.Fprintf(b, "                address %s;\n", r.Address)
			}
			fmt.Fprintf(b, "                option82 %v;\n            }\n", r.Option82)
		}
		for _, name := range sortedKeys(s.DHCPClients) {
			cl := s.DHCPClients[name]
			if cl == nil {
				continue
			}
			fmt.Fprintf(b, "            client %s {\n                interface %s;\n", name, cl.Interface)
			if cl.Hostname != "" {
				fmt.Fprintf(b, "                hostname %s;\n", cl.Hostname)
			}
			if cl.RenewTime != 0 {
				fmt.Fprintf(b, "                renew-time %d;\n", cl.RenewTime)
			}
			b.WriteString("            }\n")
		}
		b.WriteString("        }\n")
	}
	if len(s.DHCPv6PDClients) > 0 {
		b.WriteString("        dhcpv6-pd {\n")
		for _, name := range sortedKeys(s.DHCPv6PDClients) {
			cl := s.DHCPv6PDClients[name]
			if cl == nil {
				continue
			}
			fmt.Fprintf(b, "            client %s {\n                interface %s;\n                prefix-length %d;\n", name, cl.Interface, cl.PrefixLength)
			if cl.RenewTime != 0 {
				fmt.Fprintf(b, "                renew-time %d;\n", cl.RenewTime)
			}
			b.WriteString("            }\n")
		}
		b.WriteString("        }\n")
	}
	if len(s.RouterAdvertisements) > 0 {
		b.WriteString("        router-advertisements {\n")
		for _, iface := range sortedKeys(s.RouterAdvertisements) {
			ra := s.RouterAdvertisements[iface]
			if ra == nil {
				continue
			}
			fmt.Fprintf(b, "            %s {\n", iface)
			if ra.PDClient != "" {
				fmt.Fprintf(b, "                pd-client %s;\n", ra.PDClient)
			}
			fmt.Fprintf(b, "                prefix-length %d;\n                lifetime %d;\n                valid-lifetime %d;\n                preferred-lifetime %d;\n                managed %v;\n                other-config %v;\n",
				ra.PrefixLength, ra.Lifetime, ra.ValidLifetime, ra.PreferredLifetime, ra.Managed, ra.OtherConfig)
			b.WriteString("            }\n")
		}
		b.WriteString("        }\n")
	}
	b.WriteString("    }\n")
}
