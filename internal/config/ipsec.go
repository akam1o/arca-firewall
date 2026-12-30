package config

import (
	"fmt"
	"net"
	"strings"
)

// IPsecTrafficSelector pairs one local and one remote traffic-selector subnet.
type IPsecTrafficSelector struct {
	Local  string `json:"local"`
	Remote string `json:"remote"`
}

// Selectors returns all configured local/remote traffic-selector pairs. The
// legacy single-pair fields remain supported and are used when
// TrafficSelectors is empty.
func (p IPsecProfile) Selectors() []IPsecTrafficSelector {
	if len(p.TrafficSelectors) > 0 {
		out := make([]IPsecTrafficSelector, len(p.TrafficSelectors))
		copy(out, p.TrafficSelectors)
		return out
	}
	if p.LocalTrafficSelector == "" && p.RemoteTrafficSelector == "" {
		return nil
	}
	return []IPsecTrafficSelector{{Local: p.LocalTrafficSelector, Remote: p.RemoteTrafficSelector}}
}

// EffectiveAuthMethod returns the normalized authentication method for the
// profile. An empty auth-method defaults to PSK unless only a certificate is
// configured.
func (p IPsecProfile) EffectiveAuthMethod() string {
	switch strings.ToLower(strings.TrimSpace(p.AuthMethod)) {
	case "", "psk", "pre-shared-key", "shared-key-mic":
		if p.AuthMethod == "" && p.PreSharedKey == "" && p.CertificateFile != "" {
			return "rsa-sig"
		}
		return "psk"
	case "rsa-sig", "certificate", "cert", "digital-signature":
		return "rsa-sig"
	default:
		return strings.ToLower(strings.TrimSpace(p.AuthMethod))
	}
}

func ipFamily(s string) int {
	ip := net.ParseIP(s)
	if ip == nil {
		return 0
	}
	if ip.To4() != nil {
		return 4
	}
	return 6
}

func validateIPAddressAny(s string) error {
	if net.ParseIP(s) == nil {
		return fmt.Errorf("invalid IP address %q", s)
	}
	return nil
}

func validateIPCIDRFamily(s string) (int, error) {
	ip, _, err := net.ParseCIDR(s)
	if err != nil {
		return 0, fmt.Errorf("invalid CIDR %q", s)
	}
	if ip.To4() != nil {
		return 4, nil
	}
	return 6, nil
}

func normalizeIPAny(s string) string {
	if ip := net.ParseIP(s); ip != nil {
		return ip.String()
	}
	return s
}

func (c Config) validateIPsecProfiles() error {
	for i, p := range c.IPsecProfiles {
		where := fmt.Sprintf("ipsec profile %q (index %d)", p.Name, i)
		if !ipsecNameRe.MatchString(p.Name) || len(p.Name) > 48 {
			return fmt.Errorf("%s: invalid name (use up to 48 characters: letters, digits, underscore)", where)
		}
		for j := 0; j < i; j++ {
			if c.IPsecProfiles[j].Name == p.Name {
				return fmt.Errorf("duplicate ipsec profile %q", p.Name)
			}
		}
		if !zonesHas(c, p.Zone) || p.Zone == LocalZone {
			return fmt.Errorf("%s: zone %q is undefined", where, p.Zone)
		}
		if !ifaceRe.MatchString(p.Interface) {
			return fmt.Errorf("%s: invalid interface %q", where, p.Interface)
		}
		if _, ok := c.Interfaces[p.Interface]; !ok {
			return fmt.Errorf("%s: interface %q is not assigned to a zone", where, p.Interface)
		}
		if err := validateIPAddressAny(p.LocalAddress); err != nil {
			return fmt.Errorf("%s: local-address: %v", where, err)
		}
		if err := validateIPAddressAny(p.RemoteAddress); err != nil {
			return fmt.Errorf("%s: remote-address: %v", where, err)
		}
		if ipFamily(p.LocalAddress) != ipFamily(p.RemoteAddress) {
			return fmt.Errorf("%s: local-address and remote-address must use the same address family", where)
		}
		if normalizeIPAny(p.LocalAddress) == normalizeIPAny(p.RemoteAddress) {
			return fmt.Errorf("%s: local-address and remote-address must differ", where)
		}
		for j := 0; j < i; j++ {
			q := c.IPsecProfiles[j]
			if normalizeIPAny(q.LocalAddress) == normalizeIPAny(p.LocalAddress) && normalizeIPAny(q.RemoteAddress) == normalizeIPAny(p.RemoteAddress) {
				return fmt.Errorf("%s: duplicate ipsec endpoint pair %s -> %s (already used by profile %q)", where, p.LocalAddress, p.RemoteAddress, q.Name)
			}
		}
		for label, val := range map[string]string{"local-id": p.LocalID, "remote-id": p.RemoteID} {
			if val != "" && (strings.ContainsAny(val, " \t\r\n") || len(val) > 255) {
				return fmt.Errorf("%s: invalid %s %q", where, label, val)
			}
		}
		selectors := p.Selectors()
		if len(selectors) == 0 {
			return fmt.Errorf("%s: local-subnet and remote-subnet are required", where)
		}
		selectorFamily := 0
		seenSelectors := map[string]bool{}
		for _, sel := range selectors {
			lf, err := validateIPCIDRFamily(sel.Local)
			if err != nil {
				return fmt.Errorf("%s: local-subnet: %v", where, err)
			}
			rf, err := validateIPCIDRFamily(sel.Remote)
			if err != nil {
				return fmt.Errorf("%s: remote-subnet: %v", where, err)
			}
			if lf != rf {
				return fmt.Errorf("%s: local-subnet and remote-subnet must use the same address family", where)
			}
			if selectorFamily == 0 {
				selectorFamily = lf
			} else if selectorFamily != lf {
				return fmt.Errorf("%s: all traffic selectors must use the same address family", where)
			}
			key := normalizeCIDR(sel.Local) + "|" + normalizeCIDR(sel.Remote)
			if seenSelectors[key] {
				return fmt.Errorf("%s: duplicate traffic selector %s <-> %s", where, sel.Local, sel.Remote)
			}
			seenSelectors[key] = true
		}
		auth := p.EffectiveAuthMethod()
		switch auth {
		case "psk":
			if p.PreSharedKey == "" || len(p.PreSharedKey) < 8 || len(p.PreSharedKey) > 128 || strings.ContainsAny(p.PreSharedKey, " \t\r\n") {
				return fmt.Errorf("%s: pre-shared-key must be 8..128 characters without whitespace", where)
			}
		case "rsa-sig":
			if strings.TrimSpace(p.CertificateFile) == "" || strings.ContainsAny(p.CertificateFile, " \t\r\n") {
				return fmt.Errorf("%s: rsa-sig authentication requires certificate <peer-cert-file>", where)
			}
			if strings.TrimSpace(c.IPsecLocalKey) == "" {
				return fmt.Errorf("%s: rsa-sig authentication requires set ipsec local-key <private-key-file>", where)
			}
		default:
			return fmt.Errorf("%s: unsupported auth-method %q (want psk or rsa-sig)", where, p.AuthMethod)
		}
		if strings.ContainsAny(c.IPsecLocalKey, " \t\r\n") {
			return fmt.Errorf("ipsec local-key path must not contain whitespace")
		}
		proto, err := ipsecProtocolNumber(p.Protocol)
		if err != nil {
			return fmt.Errorf("%s: %v", where, err)
		}
		if p.PortRangeStart != 0 || (p.PortRangeEnd != 0 && p.PortRangeEnd != 65535) {
			if proto != 6 && proto != 17 {
				return fmt.Errorf("%s: port-range requires protocol tcp or udp", where)
			}
			if p.PortRangeStart < 1 || p.PortRangeStart > 65535 || p.PortRangeEnd < 1 || p.PortRangeEnd > 65535 || p.PortRangeStart > p.PortRangeEnd {
				return fmt.Errorf("%s: port-range must be 1..65535 with start <= end", where)
			}
		}
	}
	return nil
}

func zonesHas(c Config, zone string) bool {
	for _, z := range c.Zones {
		if z == zone {
			return true
		}
	}
	return false
}

func (c *Config) normalizeIPsecProfiles() {
	c.IPsecLocalKey = strings.TrimSpace(c.IPsecLocalKey)
	for i := range c.IPsecProfiles {
		p := &c.IPsecProfiles[i]
		p.LocalAddress = normalizeIPAny(p.LocalAddress)
		p.RemoteAddress = normalizeIPAny(p.RemoteAddress)
		if p.AuthMethod != "" {
			p.AuthMethod = p.EffectiveAuthMethod()
		}
		if len(p.TrafficSelectors) > 0 {
			seen := map[string]bool{}
			out := make([]IPsecTrafficSelector, 0, len(p.TrafficSelectors))
			for _, sel := range p.TrafficSelectors {
				sel.Local = normalizeCIDR(sel.Local)
				sel.Remote = normalizeCIDR(sel.Remote)
				key := sel.Local + "|" + sel.Remote
				if seen[key] {
					continue
				}
				seen[key] = true
				out = append(out, sel)
			}
			p.TrafficSelectors = out
			if len(out) > 0 {
				p.LocalTrafficSelector = out[0].Local
				p.RemoteTrafficSelector = out[0].Remote
			}
		} else {
			p.LocalTrafficSelector = normalizeCIDR(p.LocalTrafficSelector)
			p.RemoteTrafficSelector = normalizeCIDR(p.RemoteTrafficSelector)
		}
		if p.Protocol == "" {
			p.Protocol = "any"
		}
		if p.PortRangeStart == 0 && p.PortRangeEnd == 0 {
			p.PortRangeStart = 0
			p.PortRangeEnd = 65535
		}
	}
}
