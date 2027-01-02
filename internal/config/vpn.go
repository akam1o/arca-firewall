package config

import (
	"encoding/base64"
	"fmt"
	"net"
	"sort"
	"strings"
)

// WireGuardInterface configures a VPP WireGuard interface and its peers.
type WireGuardInterface struct {
	Name          string                    `json:"name"`
	ListenPort    int                       `json:"listen_port"`
	PrivateKey    string                    `json:"private_key"`
	SourceAddress string                    `json:"source_address"`
	Address       string                    `json:"address"`
	Zone          string                    `json:"zone"`
	MTU           int                       `json:"mtu,omitempty"`
	Disabled      bool                      `json:"disabled,omitempty"`
	Peers         map[string]*WireGuardPeer `json:"peers,omitempty"`
}

// WireGuardPeer configures one client/peer on a WireGuard interface.
type WireGuardPeer struct {
	Name         string   `json:"name"`
	PublicKey    string   `json:"public_key"`
	Endpoint     string   `json:"endpoint"`
	EndpointPort int      `json:"endpoint_port,omitempty"`
	AllowedIPs   []string `json:"allowed_ips,omitempty"`
	PreSharedKey string   `json:"pre_shared_key,omitempty"`
	Keepalive    int      `json:"keepalive,omitempty"`
	Revoked      bool     `json:"revoked,omitempty"`
	Disabled     bool     `json:"disabled,omitempty"`
}

// IKERemoteAccess describes one IKEv2 remote-access client profile.
type IKERemoteAccess struct {
	Name          string `json:"name"`
	Gateway       string `json:"gateway"`
	IPsecPolicy   string `json:"ipsec_policy"`
	RemoteAddress string `json:"remote_address,omitempty"`
	ClientID      string `json:"client_id,omitempty"`
	ClientAddress string `json:"client_address"`
	LocalSubnet   string `json:"local_subnet"`
	Zone          string `json:"zone"`
	PreSharedKey  string `json:"pre_shared_key,omitempty"`
	Revoked       bool   `json:"revoked,omitempty"`
	Disabled      bool   `json:"disabled,omitempty"`
}

func validWireGuardKey(key string) bool {
	if key == "" || strings.ContainsAny(key, " \t\r\n") {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		if raw, err = base64.RawStdEncoding.DecodeString(key); err != nil {
			return false
		}
	}
	return len(raw) == 32
}

func (c *Config) ensureWireGuardMaps() {
	if c.WireGuardInterfaces == nil {
		c.WireGuardInterfaces = map[string]*WireGuardInterface{}
	}
}

func (c *Config) setSecurityWireGuard(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: set security wireguard interface <name> ... | peer <iface> <peer> ...")
	}
	target, err := resolveKeyword(args[0], "interface", "peer")
	if err != nil {
		return fmt.Errorf("security wireguard set: %v", err)
	}
	c.ensureWireGuardMaps()
	switch target {
	case "interface":
		name := args[1]
		if !ifaceRe.MatchString(name) {
			return fmt.Errorf("invalid wireguard interface name %q", name)
		}
		wg := c.WireGuardInterfaces[name]
		if wg == nil {
			wg = &WireGuardInterface{Name: name, Peers: map[string]*WireGuardPeer{}}
			c.WireGuardInterfaces[name] = wg
		}
		if wg.Peers == nil {
			wg.Peers = map[string]*WireGuardPeer{}
		}
		if len(args) >= 3 && args[2] == "peer" {
			return c.setWireGuardPeer(wg, args[3:])
		}
		for i := 2; i < len(args); {
			kw, err := resolveKeyword(args[i], "listen-port", "private-key", "source-address", "address", "zone", "mtu", "disabled", "enabled")
			if err != nil {
				return err
			}
			i++
			if kw == "disabled" {
				wg.Disabled = true
				continue
			}
			if i >= len(args) {
				return fmt.Errorf("missing value for %s", kw)
			}
			val := args[i]
			i++
			switch kw {
			case "listen-port":
				n, err := parseIntRange(val, 1, 65535, "listen-port")
				if err != nil {
					return err
				}
				wg.ListenPort = n
			case "private-key":
				wg.PrivateKey = val
			case "source-address":
				if net.ParseIP(val) == nil {
					return fmt.Errorf("invalid wireguard source-address %q", val)
				}
				wg.SourceAddress = val
			case "address":
				if _, _, err := net.ParseCIDR(val); err != nil {
					return fmt.Errorf("invalid wireguard address %q", val)
				}
				wg.Address = val
			case "zone":
				wg.Zone = val
			case "mtu":
				n, err := parseIntRange(val, 68, 65535, "mtu")
				if err != nil {
					return err
				}
				wg.MTU = n
			case "enabled":
				b, err := parseOnOff(val)
				if err != nil {
					return err
				}
				wg.Disabled = !b
			}
		}
		return nil
	case "peer":
		if len(args) < 3 {
			return fmt.Errorf("usage: set security wireguard peer <interface> <peer> public-key <key> endpoint <ip> allowed-ip <cidr> ...")
		}
		wg := c.WireGuardInterfaces[args[1]]
		if wg == nil {
			return fmt.Errorf("wireguard interface %q not found", args[1])
		}
		if wg.Peers == nil {
			wg.Peers = map[string]*WireGuardPeer{}
		}
		return c.setWireGuardPeer(wg, args[2:])
	}
	return nil
}

func (c *Config) setWireGuardPeer(wg *WireGuardInterface, args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: set security wireguard interface <iface> peer <peer> public-key <key> endpoint <ip> allowed-ip <cidr> ...")
	}
	name := args[0]
	if !identRe.MatchString(name) {
		return fmt.Errorf("invalid wireguard peer name %q", name)
	}
	peer := wg.Peers[name]
	if peer == nil {
		peer = &WireGuardPeer{Name: name}
	}
	for i := 1; i < len(args); {
		kw, err := resolveKeyword(args[i], "public-key", "endpoint", "port", "dst-port", "allowed-ip", "preshared-key", "keepalive", "persistent-keepalive", "revoked", "disabled")
		if err != nil {
			return err
		}
		i++
		if kw == "revoked" {
			peer.Revoked = true
			continue
		}
		if kw == "disabled" {
			peer.Disabled = true
			continue
		}
		if i >= len(args) {
			return fmt.Errorf("missing value for %s", kw)
		}
		val := args[i]
		i++
		switch kw {
		case "public-key":
			peer.PublicKey = val
		case "endpoint":
			if net.ParseIP(val) == nil {
				return fmt.Errorf("invalid wireguard endpoint %q", val)
			}
			peer.Endpoint = val
		case "port", "dst-port":
			n, err := parseIntRange(val, 1, 65535, "port")
			if err != nil {
				return err
			}
			peer.EndpointPort = n
		case "allowed-ip":
			if _, _, err := net.ParseCIDR(val); err != nil {
				return fmt.Errorf("invalid wireguard allowed-ip %q", val)
			}
			peer.AllowedIPs = appendUniqueStrings(peer.AllowedIPs, val)
		case "preshared-key":
			peer.PreSharedKey = val
		case "keepalive", "persistent-keepalive":
			n, err := parseIntRange(val, 0, 65535, "keepalive")
			if err != nil {
				return err
			}
			peer.Keepalive = n
		}
	}
	wg.Peers[name] = peer
	return nil
}

func (c *Config) deleteSecurityWireGuard(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: delete security wireguard interface <name> [peer <peer>]")
	}
	target, err := resolveKeyword(args[0], "interface", "peer")
	if err != nil {
		return err
	}
	if target == "interface" {
		name := args[1]
		wg := c.WireGuardInterfaces[name]
		if wg == nil {
			return fmt.Errorf("wireguard interface %q not found", name)
		}
		if len(args) >= 4 && args[2] == "peer" {
			delete(wg.Peers, args[3])
			return nil
		}
		delete(c.WireGuardInterfaces, name)
		return nil
	}
	if len(args) != 3 {
		return fmt.Errorf("usage: delete security wireguard peer <interface> <peer>")
	}
	wg := c.WireGuardInterfaces[args[1]]
	if wg == nil {
		return fmt.Errorf("wireguard interface %q not found", args[1])
	}
	delete(wg.Peers, args[2])
	return nil
}

func (c *Config) normalizeWireGuard() {
	for name, wg := range c.WireGuardInterfaces {
		if wg == nil {
			delete(c.WireGuardInterfaces, name)
			continue
		}
		if wg.Name == "" {
			wg.Name = name
		}
		if wg.ListenPort == 0 {
			wg.ListenPort = 51820
		}
		if ip := net.ParseIP(wg.SourceAddress); ip != nil {
			wg.SourceAddress = ip.String()
		}
		if wg.Address != "" {
			if ip, network, err := net.ParseCIDR(wg.Address); err == nil {
				// The address is the interface address: keep its host part.
				ones, _ := network.Mask.Size()
				wg.Address = fmt.Sprintf("%s/%d", ip, ones)
			}
		}
		for pname, peer := range wg.Peers {
			if peer == nil {
				delete(wg.Peers, pname)
				continue
			}
			if peer.Name == "" {
				peer.Name = pname
			}
			if peer.EndpointPort == 0 {
				peer.EndpointPort = 51820
			}
			if ip := net.ParseIP(peer.Endpoint); ip != nil {
				peer.Endpoint = ip.String()
			}
			for i, cidr := range peer.AllowedIPs {
				if _, network, err := net.ParseCIDR(cidr); err == nil {
					peer.AllowedIPs[i] = network.String()
				}
			}
			sort.Strings(peer.AllowedIPs)
		}
	}
}

func (c Config) validateWireGuard() error {
	for name, wg := range c.WireGuardInterfaces {
		where := fmt.Sprintf("wireguard interface %q", name)
		if wg == nil {
			return fmt.Errorf("%s: empty definition", where)
		}
		if !ifaceRe.MatchString(name) || !ifaceRe.MatchString(wg.Name) {
			return fmt.Errorf("%s: invalid interface name", where)
		}
		if _, ok := c.Interfaces[name]; ok {
			return fmt.Errorf("%s: conflicts with configured interface in zone", where)
		}
		if wg.ListenPort < 1 || wg.ListenPort > 65535 {
			return fmt.Errorf("%s: listen-port must be 1..65535", where)
		}
		if !validWireGuardKey(wg.PrivateKey) {
			return fmt.Errorf("%s: private-key must be a 32-byte base64 WireGuard key", where)
		}
		src := net.ParseIP(wg.SourceAddress)
		if src == nil || src.To4() == nil {
			return fmt.Errorf("%s: source-address must be an IPv4 address", where)
		}
		ip, _, err := net.ParseCIDR(wg.Address)
		if err != nil || ip.To4() == nil {
			return fmt.Errorf("%s: address must be an IPv4 CIDR", where)
		}
		if !zonesHas(c, wg.Zone) || wg.Zone == LocalZone {
			return fmt.Errorf("%s: zone %q is undefined", where, wg.Zone)
		}
		if wg.MTU != 0 && (wg.MTU < 68 || wg.MTU > 65535) {
			return fmt.Errorf("%s: mtu must be 68..65535", where)
		}
		seenPublic := map[string]string{}
		seenAllowed := map[string]string{}
		for pname, peer := range wg.Peers {
			pwhere := fmt.Sprintf("%s peer %q", where, pname)
			if peer == nil {
				return fmt.Errorf("%s: empty definition", pwhere)
			}
			if !identRe.MatchString(pname) || !identRe.MatchString(peer.Name) {
				return fmt.Errorf("%s: invalid peer name", pwhere)
			}
			if !validWireGuardKey(peer.PublicKey) {
				return fmt.Errorf("%s: public-key must be a 32-byte base64 WireGuard key", pwhere)
			}
			ep := net.ParseIP(peer.Endpoint)
			if ep == nil || ep.To4() == nil {
				return fmt.Errorf("%s: endpoint must be an IPv4 address", pwhere)
			}
			if peer.EndpointPort < 1 || peer.EndpointPort > 65535 {
				return fmt.Errorf("%s: port must be 1..65535", pwhere)
			}
			if len(peer.AllowedIPs) == 0 {
				return fmt.Errorf("%s: at least one allowed-ip is required", pwhere)
			}
			for _, cidr := range peer.AllowedIPs {
				ip, _, err := net.ParseCIDR(cidr)
				if err != nil || ip.To4() == nil {
					return fmt.Errorf("%s: allowed-ip %q must be an IPv4 CIDR", pwhere, cidr)
				}
			}
			if peer.PreSharedKey != "" && !validWireGuardKey(peer.PreSharedKey) {
				return fmt.Errorf("%s: preshared-key must be a 32-byte base64 WireGuard key", pwhere)
			}
			if peer.Keepalive < 0 || peer.Keepalive > 65535 {
				return fmt.Errorf("%s: keepalive must be 0..65535", pwhere)
			}
			if peer.Revoked || peer.Disabled {
				continue
			}
			if other, ok := seenPublic[peer.PublicKey]; ok {
				return fmt.Errorf("%s: public-key already used by peer %q", pwhere, other)
			}
			seenPublic[peer.PublicKey] = pname
			for _, cidr := range peer.AllowedIPs {
				norm := normalizeCIDR(cidr)
				if other, ok := seenAllowed[norm]; ok {
					return fmt.Errorf("%s: allowed-ip %s already used by peer %q", pwhere, norm, other)
				}
				seenAllowed[norm] = pname
			}
		}
	}
	return nil
}

// ActivePeers returns sorted peers that are neither revoked nor disabled.
func (wg WireGuardInterface) ActivePeers() []WireGuardPeer {
	out := make([]WireGuardPeer, 0, len(wg.Peers))
	for _, peer := range wg.Peers {
		if peer == nil || peer.Revoked || peer.Disabled {
			continue
		}
		cp := *peer
		cp.AllowedIPs = append([]string(nil), peer.AllowedIPs...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ActiveWireGuardInterfaces returns sorted enabled WireGuard interfaces with
// only active peers.
func (c Config) ActiveWireGuardInterfaces() []WireGuardInterface {
	out := make([]WireGuardInterface, 0, len(c.WireGuardInterfaces))
	for _, wg := range c.WireGuardInterfaces {
		if wg == nil || wg.Disabled {
			continue
		}
		cp := *wg
		cp.Peers = map[string]*WireGuardPeer{}
		for _, peer := range wg.ActivePeers() {
			p := peer
			cp.Peers[p.Name] = &p
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (c Config) RenderWireGuardSet() string {
	var b strings.Builder
	names := make([]string, 0, len(c.WireGuardInterfaces))
	for name := range c.WireGuardInterfaces {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		wg := c.WireGuardInterfaces[name]
		if wg == nil {
			continue
		}
		fmt.Fprintf(&b, "set security wireguard interface %s listen-port %d private-key %s source-address %s address %s zone %s",
			name, wg.ListenPort, wg.PrivateKey, wg.SourceAddress, wg.Address, wg.Zone)
		if wg.MTU > 0 {
			fmt.Fprintf(&b, " mtu %d", wg.MTU)
		}
		if wg.Disabled {
			b.WriteString(" disabled")
		}
		b.WriteString("\n")
		pnames := make([]string, 0, len(wg.Peers))
		for pname := range wg.Peers {
			pnames = append(pnames, pname)
		}
		sort.Strings(pnames)
		for _, pname := range pnames {
			peer := wg.Peers[pname]
			if peer == nil {
				continue
			}
			fmt.Fprintf(&b, "set security wireguard peer %s %s public-key %s endpoint %s port %d",
				name, pname, peer.PublicKey, peer.Endpoint, peer.EndpointPort)
			if peer.PreSharedKey != "" {
				fmt.Fprintf(&b, " preshared-key %s", peer.PreSharedKey)
			}
			if peer.Keepalive > 0 {
				fmt.Fprintf(&b, " keepalive %d", peer.Keepalive)
			}
			for _, cidr := range peer.AllowedIPs {
				fmt.Fprintf(&b, " allowed-ip %s", cidr)
			}
			if peer.Revoked {
				b.WriteString(" revoked")
			}
			if peer.Disabled {
				b.WriteString(" disabled")
			}
			b.WriteString("\n")
		}
	}
	return b.String()
}

func (c Config) renderWireGuardHuman(b *strings.Builder) {
	if len(c.WireGuardInterfaces) == 0 {
		return
	}
	b.WriteString("wireguard {\n")
	names := make([]string, 0, len(c.WireGuardInterfaces))
	for name := range c.WireGuardInterfaces {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		wg := c.WireGuardInterfaces[name]
		if wg == nil {
			continue
		}
		fmt.Fprintf(b, "    interface %s {\n        listen-port %d;\n        source-address %s;\n        address %s;\n        zone %s;\n", name, wg.ListenPort, wg.SourceAddress, wg.Address, wg.Zone)
		if wg.MTU > 0 {
			fmt.Fprintf(b, "        mtu %d;\n", wg.MTU)
		}
		if wg.Disabled {
			b.WriteString("        disabled;\n")
		}
		pnames := make([]string, 0, len(wg.Peers))
		for pname := range wg.Peers {
			pnames = append(pnames, pname)
		}
		sort.Strings(pnames)
		for _, pname := range pnames {
			peer := wg.Peers[pname]
			if peer == nil {
				continue
			}
			fmt.Fprintf(b, "        peer %s {\n            public-key %s;\n            endpoint %s;\n            port %d;\n", pname, peer.PublicKey, peer.Endpoint, peer.EndpointPort)
			for _, cidr := range peer.AllowedIPs {
				fmt.Fprintf(b, "            allowed-ip %s;\n", cidr)
			}
			if peer.Keepalive > 0 {
				fmt.Fprintf(b, "            keepalive %d;\n", peer.Keepalive)
			}
			if peer.Revoked {
				b.WriteString("            revoked;\n")
			}
			if peer.Disabled {
				b.WriteString("            disabled;\n")
			}
			b.WriteString("        }\n")
		}
		b.WriteString("    }\n")
	}
	b.WriteString("}\n")
}

func (c *Config) setIKERemoteAccess(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: set security ike remote-access <name> gateway <gw> ipsec-policy <policy> client-address <cidr> local-subnet <cidr> zone <zone> ...")
	}
	c.ensureIKEIPsecMaps()
	name := args[0]
	if !ipsecNameRe.MatchString(name) || len(name) > 45 {
		return fmt.Errorf("invalid ike remote-access name %q (use up to 45 characters: letters, digits, underscore)", name)
	}
	ra := c.IKERemoteAccesses[name]
	if ra == nil {
		ra = &IKERemoteAccess{Name: name}
	}
	for i := 1; i < len(args); {
		kw, err := resolveKeyword(args[i], "gateway", "ike-gateway", "ipsec-policy", "policy", "remote-address", "client-id", "client-address", "local-subnet", "zone", "pre-shared-key", "psk", "revoked", "disabled")
		if err != nil {
			return err
		}
		i++
		if kw == "revoked" {
			ra.Revoked = true
			continue
		}
		if kw == "disabled" {
			ra.Disabled = true
			continue
		}
		if i >= len(args) {
			return fmt.Errorf("missing value for %s", kw)
		}
		val := args[i]
		i++
		switch kw {
		case "gateway", "ike-gateway":
			ra.Gateway = val
		case "ipsec-policy", "policy":
			ra.IPsecPolicy = val
		case "remote-address":
			if net.ParseIP(val) == nil {
				return fmt.Errorf("invalid remote-access remote-address %q", val)
			}
			ra.RemoteAddress = val
		case "client-id":
			ra.ClientID = val
		case "client-address":
			if _, _, err := net.ParseCIDR(val); err != nil {
				return fmt.Errorf("invalid remote-access client-address %q", val)
			}
			ra.ClientAddress = val
		case "local-subnet":
			if _, _, err := net.ParseCIDR(val); err != nil {
				return fmt.Errorf("invalid remote-access local-subnet %q", val)
			}
			ra.LocalSubnet = val
		case "zone":
			ra.Zone = val
		case "pre-shared-key", "psk":
			ra.PreSharedKey = val
		}
	}
	c.IKERemoteAccesses[name] = ra
	return nil
}

func (c *Config) deleteIKERemoteAccess(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: delete security ike remote-access <name>")
	}
	if _, ok := c.IKERemoteAccesses[args[0]]; !ok {
		return fmt.Errorf("ike remote-access %q not found", args[0])
	}
	delete(c.IKERemoteAccesses, args[0])
	return nil
}

func (c Config) validateIKERemoteAccess() error {
	for name, ra := range c.IKERemoteAccesses {
		where := fmt.Sprintf("ike remote-access %q", name)
		if ra == nil {
			return fmt.Errorf("%s: empty definition", where)
		}
		if !ipsecNameRe.MatchString(name) || len("ra_"+name) > 48 {
			return fmt.Errorf("%s: invalid name (use up to 45 characters: letters, digits, underscore)", where)
		}
		gw := c.IKEGateways[ra.Gateway]
		if gw == nil {
			return fmt.Errorf("%s: references undefined ike gateway %q", where, ra.Gateway)
		}
		if _, ok := c.IPsecPolicies[ra.IPsecPolicy]; !ok {
			return fmt.Errorf("%s: references undefined ipsec policy %q", where, ra.IPsecPolicy)
		}
		if gw.LocalAddress == "" {
			return fmt.Errorf("%s: gateway %q requires local-address", where, ra.Gateway)
		}
		remote := ra.RemoteAddress
		if remote == "" {
			remote = gw.RemoteAddress
		}
		if remote == "" {
			return fmt.Errorf("%s: remote-address is required on remote-access or gateway", where)
		}
		if err := validateIPAddressAny(remote); err != nil {
			return fmt.Errorf("%s: remote-address: %v", where, err)
		}
		if err := validateIPAddressAny(gw.LocalAddress); err != nil {
			return fmt.Errorf("%s: gateway local-address: %v", where, err)
		}
		if ipFamily(gw.LocalAddress) != ipFamily(remote) {
			return fmt.Errorf("%s: local and remote addresses must use the same address family", where)
		}
		if normalizeIPAny(gw.LocalAddress) == normalizeIPAny(remote) {
			return fmt.Errorf("%s: local and remote addresses must differ", where)
		}
		if ra.ClientAddress == "" || ra.LocalSubnet == "" {
			return fmt.Errorf("%s: client-address and local-subnet are required", where)
		}
		cf, err := validateIPCIDRFamily(ra.ClientAddress)
		if err != nil {
			return fmt.Errorf("%s: client-address: %v", where, err)
		}
		lf, err := validateIPCIDRFamily(ra.LocalSubnet)
		if err != nil {
			return fmt.Errorf("%s: local-subnet: %v", where, err)
		}
		if cf != lf {
			return fmt.Errorf("%s: client-address and local-subnet must use the same address family", where)
		}
		if !zonesHas(c, ra.Zone) || ra.Zone == LocalZone {
			return fmt.Errorf("%s: zone %q is undefined", where, ra.Zone)
		}
		if ra.ClientID != "" && (strings.ContainsAny(ra.ClientID, " \t\r\n") || len(ra.ClientID) > 255) {
			return fmt.Errorf("%s: invalid client-id %q", where, ra.ClientID)
		}
		if ra.PreSharedKey != "" {
			if len(ra.PreSharedKey) < 8 || len(ra.PreSharedKey) > 128 || strings.ContainsAny(ra.PreSharedKey, " \t\r\n") {
				return fmt.Errorf("%s: pre-shared-key must be 8..128 characters without whitespace", where)
			}
			if pol := c.IKEPolicies[gw.Policy]; pol != nil && pol.EffectiveAuthMethod() == "rsa-sig" {
				return fmt.Errorf("%s: pre-shared-key cannot be combined with rsa-sig ike policy", where)
			}
		}
		for _, p := range c.IPsecProfiles {
			if p.Name == "ra_"+name {
				return fmt.Errorf("%s: profile name conflicts with legacy ipsec profile", where)
			}
		}
		for vname := range c.IPsecVPNs {
			if vname == "ra_"+name {
				return fmt.Errorf("%s: profile name conflicts with ipsec vpn", where)
			}
		}
	}
	return nil
}

func (c Config) effectiveIKERemoteAccessProfile(ra *IKERemoteAccess) (IPsecProfile, error) {
	gw := c.IKEGateways[ra.Gateway]
	if gw == nil {
		return IPsecProfile{}, fmt.Errorf("references undefined ike gateway %q", ra.Gateway)
	}
	pol := c.IKEPolicies[gw.Policy]
	if pol == nil {
		return IPsecProfile{}, fmt.Errorf("ike gateway %q references undefined ike policy %q", ra.Gateway, gw.Policy)
	}
	ipsecPol := c.IPsecPolicies[ra.IPsecPolicy]
	if ipsecPol == nil {
		return IPsecProfile{}, fmt.Errorf("references undefined ipsec policy %q", ra.IPsecPolicy)
	}
	remote := ra.RemoteAddress
	if remote == "" {
		remote = gw.RemoteAddress
	}
	localID := gw.LocalID
	if localID == "" {
		localID = gw.LocalAddress
	}
	clientID := ra.ClientID
	if clientID == "" {
		if ip, _, err := net.ParseCIDR(ra.ClientAddress); err == nil {
			clientID = ip.String()
		} else {
			clientID = ra.ClientAddress
		}
	}
	psk := pol.PreSharedKey
	if ra.PreSharedKey != "" {
		psk = ra.PreSharedKey
	}
	prof := IPsecProfile{
		Name:                  "ra_" + ra.Name,
		Zone:                  ra.Zone,
		Interface:             gw.LocalInterface,
		LocalAddress:          gw.LocalAddress,
		RemoteAddress:         remote,
		LocalID:               localID,
		RemoteID:              clientID,
		LocalTrafficSelector:  ra.LocalSubnet,
		RemoteTrafficSelector: ra.ClientAddress,
		TrafficSelectors:      []IPsecTrafficSelector{{Local: ra.LocalSubnet, Remote: ra.ClientAddress}},
		PreSharedKey:          psk,
		AuthMethod:            pol.EffectiveAuthMethod(),
		CertificateFile:       pol.CertificateFile,
		DisableNATTraversal:   gw.DisableNATTraversal,
		UDPEncapsulation:      gw.UDPEncapsulation,
		Protocol:              "any",
		PortRangeStart:        0,
		PortRangeEnd:          65535,
	}
	if len(pol.Proposals) > 0 {
		if prop := c.IKEProposals[pol.Proposals[0]]; prop != nil {
			prof.IKEEncryption = prop.EncryptionAlgorithm
			prof.IKEIntegrity = prop.HashAlgorithm
			prof.IKEDHGroup = prop.DHGroup
		}
	}
	if len(ipsecPol.Proposals) > 0 {
		if prop := c.IPsecProposals[ipsecPol.Proposals[0]]; prop != nil {
			prof.ESPEncryption = prop.EncryptionAlgorithm
			prof.ESPIntegrity = prop.AuthenticationAlgorithm
			prof.ESPLifetimeSeconds = prop.LifetimeSeconds
		}
	}
	return prof, nil
}

func (c Config) RenderIKERemoteAccessSet() string {
	names := make([]string, 0, len(c.IKERemoteAccesses))
	for name := range c.IKERemoteAccesses {
		names = append(names, name)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		ra := c.IKERemoteAccesses[name]
		if ra == nil {
			continue
		}
		fmt.Fprintf(&b, "set security ike remote-access %s gateway %s ipsec-policy %s", name, ra.Gateway, ra.IPsecPolicy)
		if ra.RemoteAddress != "" {
			fmt.Fprintf(&b, " remote-address %s", ra.RemoteAddress)
		}
		if ra.ClientID != "" {
			fmt.Fprintf(&b, " client-id %s", ra.ClientID)
		}
		fmt.Fprintf(&b, " client-address %s local-subnet %s zone %s", ra.ClientAddress, ra.LocalSubnet, ra.Zone)
		if ra.PreSharedKey != "" {
			fmt.Fprintf(&b, " pre-shared-key %s", ra.PreSharedKey)
		}
		if ra.Revoked {
			b.WriteString(" revoked")
		}
		if ra.Disabled {
			b.WriteString(" disabled")
		}
		b.WriteString("\n")
	}
	return b.String()
}

func (c Config) renderIKERemoteAccessHuman(b *strings.Builder) {
	if len(c.IKERemoteAccesses) == 0 {
		return
	}
	b.WriteString("remote-access {\n")
	names := make([]string, 0, len(c.IKERemoteAccesses))
	for name := range c.IKERemoteAccesses {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		ra := c.IKERemoteAccesses[name]
		if ra == nil {
			continue
		}
		fmt.Fprintf(b, "    %s {\n        gateway %s;\n        ipsec-policy %s;\n", name, ra.Gateway, ra.IPsecPolicy)
		if ra.RemoteAddress != "" {
			fmt.Fprintf(b, "        remote-address %s;\n", ra.RemoteAddress)
		}
		if ra.ClientID != "" {
			fmt.Fprintf(b, "        client-id %s;\n", ra.ClientID)
		}
		fmt.Fprintf(b, "        client-address %s;\n        local-subnet %s;\n        zone %s;\n", ra.ClientAddress, ra.LocalSubnet, ra.Zone)
		if ra.Revoked {
			b.WriteString("        revoked;\n")
		}
		if ra.Disabled {
			b.WriteString("        disabled;\n")
		}
		b.WriteString("    }\n")
	}
	b.WriteString("}\n")
}
