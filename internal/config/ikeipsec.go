package config

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// IKEProposal is a reusable IKEv2 transform proposal (security ike proposal).
type IKEProposal struct {
	EncryptionAlgorithm string `json:"encryption_algorithm,omitempty"`
	HashAlgorithm       string `json:"hash_algorithm,omitempty"`
	DHGroup             string `json:"dh_group,omitempty"`
	LifetimeSeconds     int    `json:"lifetime_seconds,omitempty"`
}

// IKEPolicy binds IKE proposals and authentication data (security ike policy).
type IKEPolicy struct {
	Proposals       []string `json:"proposals,omitempty"`
	PreSharedKey    string   `json:"pre_shared_key,omitempty"`
	AuthMethod      string   `json:"auth_method,omitempty"`
	CertificateFile string   `json:"certificate_file,omitempty"`
}

// EffectiveAuthMethod returns psk or rsa-sig for an IKE policy.
func (p IKEPolicy) EffectiveAuthMethod() string {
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

// IKEGateway describes one remote IKE peer (security ike gateway).
type IKEGateway struct {
	Policy              string `json:"policy,omitempty"`
	LocalAddress        string `json:"local_address,omitempty"`
	RemoteAddress       string `json:"remote_address,omitempty"`
	LocalInterface      string `json:"local_interface,omitempty"`
	LocalID             string `json:"local_id,omitempty"`
	RemoteID            string `json:"remote_id,omitempty"`
	DisableNATTraversal bool   `json:"disable_nat_traversal,omitempty"`
	UDPEncapsulation    bool   `json:"udp_encapsulation,omitempty"`
	Initiator           bool   `json:"initiator,omitempty"`
}

// IPsecProposal is a reusable ESP proposal (security ipsec proposal).
type IPsecProposal struct {
	Protocol                string `json:"protocol,omitempty"`
	EncryptionAlgorithm     string `json:"encryption_algorithm,omitempty"`
	AuthenticationAlgorithm string `json:"authentication_algorithm,omitempty"`
	LifetimeSeconds         int    `json:"lifetime_seconds,omitempty"`
}

// IPsecPolicy binds IPsec proposals and PFS settings (security ipsec policy).
type IPsecPolicy struct {
	Proposals             []string `json:"proposals,omitempty"`
	PerfectForwardSecrecy string   `json:"perfect_forward_secrecy,omitempty"`
}

// IPsecVPN binds an IKE gateway, an IPsec policy and traffic selectors to a
// tunnel interface such as st0.0 (security ipsec vpn).
type IPsecVPN struct {
	Name             string                 `json:"name"`
	BindInterface    string                 `json:"bind_interface,omitempty"`
	Gateway          string                 `json:"gateway,omitempty"`
	IPsecPolicy      string                 `json:"ipsec_policy,omitempty"`
	Zone             string                 `json:"zone,omitempty"`
	TrafficSelectors []IPsecTrafficSelector `json:"traffic_selectors,omitempty"`
	Protocol         string                 `json:"protocol,omitempty"`
	PortRangeStart   int                    `json:"port_range_start,omitempty"`
	PortRangeEnd     int                    `json:"port_range_end,omitempty"`
	Initiator        bool                   `json:"initiator,omitempty"`
}

var vpnBindInterfaceRe = regexp.MustCompile(`^st[0-9]+(\.0)?$`)

func vpnBindLogicalInterface(bind string) string {
	bind = strings.TrimSpace(bind)
	if strings.HasSuffix(bind, ".0") {
		return strings.TrimSuffix(bind, ".0")
	}
	return bind
}

func normalizeIKEEncryption(v string) (string, error) {
	x := strings.ToLower(strings.TrimSpace(v))
	switch x {
	case "", "aes-256-cbc", "aes256-cbc", "aes-cbc-256":
		return "aes-256-cbc", nil
	case "aes-192-cbc", "aes192-cbc", "aes-cbc-192":
		return "aes-192-cbc", nil
	case "aes-128-cbc", "aes128-cbc", "aes-cbc-128":
		return "aes-128-cbc", nil
	case "aes-256-gcm", "aes256-gcm", "aes-gcm-256":
		return "aes-256-gcm", nil
	case "aes-128-gcm", "aes128-gcm", "aes-gcm-128":
		return "aes-128-gcm", nil
	default:
		return "", fmt.Errorf("unsupported encryption-algorithm %q", v)
	}
}

func normalizeIKEIntegrity(v string) (string, error) {
	x := strings.ToLower(strings.TrimSpace(v))
	switch x {
	case "", "sha-256", "sha256", "hmac-sha2-256-128", "hmac-sha-256-128":
		return "hmac-sha2-256-128", nil
	case "sha-384", "sha384", "hmac-sha2-384-192", "hmac-sha-384-192":
		return "hmac-sha2-384-192", nil
	case "sha-512", "sha512", "hmac-sha2-512-256", "hmac-sha-512-256":
		return "hmac-sha2-512-256", nil
	case "sha-1", "sha1", "hmac-sha1-96":
		return "hmac-sha1-96", nil
	case "none":
		return "none", nil
	default:
		return "", fmt.Errorf("unsupported hash-algorithm %q", v)
	}
}

func normalizeDHGroup(v string) (string, error) {
	x := strings.ToLower(strings.TrimSpace(v))
	switch x {
	case "", "group14", "modp-2048":
		return "group14", nil
	case "group15", "modp-3072":
		return "group15", nil
	case "group16", "modp-4096":
		return "group16", nil
	case "group19", "ecp-256":
		return "group19", nil
	case "group20", "ecp-384":
		return "group20", nil
	case "group21", "ecp-521":
		return "group21", nil
	case "group2", "modp-1024":
		return "group2", nil
	case "group5", "modp-1536":
		return "group5", nil
	default:
		return "", fmt.Errorf("unsupported dh-group %q", v)
	}
}

func normalizeESPIntegrity(v string) (string, error) {
	x := strings.ToLower(strings.TrimSpace(v))
	switch x {
	case "", "sha-256", "sha256", "hmac-sha2-256-128", "hmac-sha-256-128":
		return "hmac-sha2-256-128", nil
	case "sha-384", "sha384", "hmac-sha2-384-192", "hmac-sha-384-192":
		return "hmac-sha2-384-192", nil
	case "sha-512", "sha512", "hmac-sha2-512-256", "hmac-sha-512-256":
		return "hmac-sha2-512-256", nil
	case "sha-1", "sha1", "hmac-sha1-96":
		return "hmac-sha1-96", nil
	case "none":
		return "none", nil
	default:
		return "", fmt.Errorf("unsupported authentication-algorithm %q", v)
	}
}

func (c *Config) ensureIKEIPsecMaps() {
	if c.IKEProposals == nil {
		c.IKEProposals = map[string]*IKEProposal{}
	}
	if c.IKEPolicies == nil {
		c.IKEPolicies = map[string]*IKEPolicy{}
	}
	if c.IKEGateways == nil {
		c.IKEGateways = map[string]*IKEGateway{}
	}
	if c.IPsecProposals == nil {
		c.IPsecProposals = map[string]*IPsecProposal{}
	}
	if c.IPsecPolicies == nil {
		c.IPsecPolicies = map[string]*IPsecPolicy{}
	}
	if c.IPsecVPNs == nil {
		c.IPsecVPNs = map[string]*IPsecVPN{}
	}
	if c.IKERemoteAccesses == nil {
		c.IKERemoteAccesses = map[string]*IKERemoteAccess{}
	}
}

func (c *Config) setSecurityIKE(args []string) error {
	if len(args) < 3 {
		return fmt.Errorf("usage: set security ike proposal|policy|gateway <name> ...")
	}
	target, err := resolveKeyword(args[0], "proposal", "policy", "gateway", "remote-access")
	if err != nil {
		return fmt.Errorf("security ike set: %v", err)
	}
	c.ensureIKEIPsecMaps()
	if target == "remote-access" {
		return c.setIKERemoteAccess(args[1:])
	}
	name := args[1]
	if !ipsecNameRe.MatchString(name) || len(name) > 48 {
		return fmt.Errorf("invalid ike %s name %q (use up to 48 characters: letters, digits, underscore)", target, name)
	}
	switch target {
	case "proposal":
		p := c.IKEProposals[name]
		if p == nil {
			p = &IKEProposal{}
		}
		for i := 2; i < len(args); {
			kw, err := resolveKeyword(args[i], "encryption-algorithm", "encryption", "hash-algorithm", "integrity-algorithm", "dh-group", "lifetime-seconds", "lifetime")
			if err != nil {
				return err
			}
			if i+1 >= len(args) {
				return fmt.Errorf("missing value for %s", kw)
			}
			val := args[i+1]
			i += 2
			switch kw {
			case "encryption-algorithm", "encryption":
				v, err := normalizeIKEEncryption(val)
				if err != nil {
					return err
				}
				p.EncryptionAlgorithm = v
			case "hash-algorithm", "integrity-algorithm":
				v, err := normalizeIKEIntegrity(val)
				if err != nil {
					return err
				}
				p.HashAlgorithm = v
			case "dh-group":
				v, err := normalizeDHGroup(val)
				if err != nil {
					return err
				}
				p.DHGroup = v
			case "lifetime-seconds", "lifetime":
				n, err := parseIntRange(val, 60, 86400, "lifetime-seconds")
				if err != nil {
					return err
				}
				p.LifetimeSeconds = n
			}
		}
		p.applyDefaults()
		c.IKEProposals[name] = p
		return nil
	case "policy":
		p := c.IKEPolicies[name]
		if p == nil {
			p = &IKEPolicy{}
		}
		for i := 2; i < len(args); {
			kw, err := resolveKeyword(args[i], "proposals", "proposal", "pre-shared-key", "psk", "auth-method", "authentication", "auth", "certificate", "cert-file", "peer-cert")
			if err != nil {
				return err
			}
			i++
			switch kw {
			case "proposals", "proposal":
				if i >= len(args) {
					return fmt.Errorf("missing proposal name")
				}
				p.Proposals = appendUniqueStrings(p.Proposals, args[i])
				i++
			case "pre-shared-key", "psk":
				if i < len(args) && (args[i] == "ascii-text" || args[i] == "text") {
					i++
				}
				if i >= len(args) {
					return fmt.Errorf("missing pre-shared-key value")
				}
				p.PreSharedKey = args[i]
				i++
			case "auth-method", "authentication", "auth":
				if i >= len(args) {
					return fmt.Errorf("missing auth-method value")
				}
				switch strings.ToLower(args[i]) {
				case "psk", "pre-shared-key", "shared-key-mic":
					p.AuthMethod = "psk"
				case "rsa-sig", "certificate", "cert", "digital-signature":
					p.AuthMethod = "rsa-sig"
				default:
					return fmt.Errorf("unsupported auth-method %q (want psk or rsa-sig)", args[i])
				}
				i++
			case "certificate", "cert-file", "peer-cert":
				if i >= len(args) {
					return fmt.Errorf("missing certificate file")
				}
				p.CertificateFile = args[i]
				i++
			}
		}
		c.IKEPolicies[name] = p
		return nil
	case "gateway":
		g := c.IKEGateways[name]
		if g == nil {
			g = &IKEGateway{}
		}
		for i := 2; i < len(args); {
			kw, err := resolveKeyword(args[i], "ike-policy", "policy", "local-address", "remote-address", "address", "local-interface", "interface", "local-id", "local-identity", "remote-id", "remote-identity", "nat-traversal", "nat-t", "disable-natt", "no-nat-t", "udp-encapsulation", "udp-encap", "initiator")
			if err != nil {
				return err
			}
			i++
			switch kw {
			case "ike-policy", "policy":
				if i >= len(args) {
					return fmt.Errorf("missing ike-policy")
				}
				g.Policy = args[i]
				i++
			case "local-address":
				if i >= len(args) {
					return fmt.Errorf("missing local-address")
				}
				g.LocalAddress = args[i]
				i++
			case "remote-address", "address":
				if i >= len(args) {
					return fmt.Errorf("missing remote-address")
				}
				g.RemoteAddress = args[i]
				i++
			case "local-interface", "interface":
				if i >= len(args) {
					return fmt.Errorf("missing local-interface")
				}
				g.LocalInterface = args[i]
				i++
			case "local-id", "local-identity":
				if i >= len(args) {
					return fmt.Errorf("missing local-id")
				}
				g.LocalID = args[i]
				i++
			case "remote-id", "remote-identity":
				if i >= len(args) {
					return fmt.Errorf("missing remote-id")
				}
				g.RemoteID = args[i]
				i++
			case "nat-traversal", "nat-t":
				if i < len(args) {
					switch strings.ToLower(args[i]) {
					case "true", "yes", "on", "enable", "enabled":
						g.DisableNATTraversal = false
						i++
						continue
					case "false", "no", "off", "disable", "disabled":
						g.DisableNATTraversal = true
						i++
						continue
					}
				}
				g.DisableNATTraversal = false
			case "disable-natt", "no-nat-t":
				g.DisableNATTraversal = true
			case "udp-encapsulation", "udp-encap":
				g.UDPEncapsulation = true
			case "initiator":
				g.Initiator = true
			}
		}
		c.IKEGateways[name] = g
		return nil
	}
	return fmt.Errorf("unknown ike target %q", target)
}

func (c *Config) setSecurityIPsec(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "proposal", "policy", "vpn":
			return c.setSecurityIPsecHierarchy(args)
		}
	}
	return c.setIPsec(args)
}

func (c *Config) setSecurityIPsecHierarchy(args []string) error {
	if len(args) < 3 {
		return fmt.Errorf("usage: set security ipsec proposal|policy|vpn <name> ...")
	}
	target, err := resolveKeyword(args[0], "proposal", "policy", "vpn")
	if err != nil {
		return fmt.Errorf("security ipsec set: %v", err)
	}
	c.ensureIKEIPsecMaps()
	name := args[1]
	if !ipsecNameRe.MatchString(name) || len(name) > 48 {
		return fmt.Errorf("invalid ipsec %s name %q (use up to 48 characters: letters, digits, underscore)", target, name)
	}
	switch target {
	case "proposal":
		p := c.IPsecProposals[name]
		if p == nil {
			p = &IPsecProposal{}
		}
		for i := 2; i < len(args); {
			kw, err := resolveKeyword(args[i], "protocol", "encryption-algorithm", "encryption", "authentication-algorithm", "integrity-algorithm", "lifetime-seconds", "lifetime")
			if err != nil {
				return err
			}
			if i+1 >= len(args) {
				return fmt.Errorf("missing value for %s", kw)
			}
			val := args[i+1]
			i += 2
			switch kw {
			case "protocol":
				if strings.ToLower(val) != "esp" {
					return fmt.Errorf("unsupported ipsec proposal protocol %q (want esp)", val)
				}
				p.Protocol = "esp"
			case "encryption-algorithm", "encryption":
				v, err := normalizeIKEEncryption(val)
				if err != nil {
					return err
				}
				p.EncryptionAlgorithm = v
			case "authentication-algorithm", "integrity-algorithm":
				v, err := normalizeESPIntegrity(val)
				if err != nil {
					return err
				}
				p.AuthenticationAlgorithm = v
			case "lifetime-seconds", "lifetime":
				n, err := parseIntRange(val, 60, 86400, "lifetime-seconds")
				if err != nil {
					return err
				}
				p.LifetimeSeconds = n
			}
		}
		p.applyDefaults()
		c.IPsecProposals[name] = p
		return nil
	case "policy":
		p := c.IPsecPolicies[name]
		if p == nil {
			p = &IPsecPolicy{}
		}
		for i := 2; i < len(args); {
			kw, err := resolveKeyword(args[i], "proposals", "proposal", "perfect-forward-secrecy", "pfs")
			if err != nil {
				return err
			}
			i++
			switch kw {
			case "proposals", "proposal":
				if i >= len(args) {
					return fmt.Errorf("missing proposal name")
				}
				p.Proposals = appendUniqueStrings(p.Proposals, args[i])
				i++
			case "perfect-forward-secrecy", "pfs":
				if i < len(args) && args[i] == "keys" {
					i++
				}
				if i >= len(args) {
					return fmt.Errorf("missing perfect-forward-secrecy group")
				}
				g, err := normalizeDHGroup(args[i])
				if err != nil {
					return err
				}
				p.PerfectForwardSecrecy = g
				i++
			}
		}
		c.IPsecPolicies[name] = p
		return nil
	case "vpn":
		v := c.IPsecVPNs[name]
		if v == nil {
			v = &IPsecVPN{Name: name, Protocol: "any", PortRangeStart: 0, PortRangeEnd: 65535}
		}
		for i := 2; i < len(args); {
			kw, err := resolveKeyword(args[i], "bind-interface", "interface", "ike", "gateway", "ipsec-policy", "policy", "traffic-selector", "local-subnet", "remote-subnet", "zone", "protocol", "port-range", "initiate", "initiator")
			if err != nil {
				return err
			}
			i++
			switch kw {
			case "bind-interface", "interface":
				if i >= len(args) {
					return fmt.Errorf("missing bind-interface")
				}
				v.BindInterface = args[i]
				i++
			case "ike":
				if i+1 >= len(args) {
					return fmt.Errorf("usage: ike gateway <name> | ike ipsec-policy <name>")
				}
				sub, err := resolveKeyword(args[i], "gateway", "ipsec-policy", "policy")
				if err != nil {
					return err
				}
				val := args[i+1]
				i += 2
				if sub == "gateway" {
					v.Gateway = val
				} else {
					v.IPsecPolicy = val
				}
			case "gateway":
				if i >= len(args) {
					return fmt.Errorf("missing gateway")
				}
				v.Gateway = args[i]
				i++
			case "ipsec-policy", "policy":
				if i >= len(args) {
					return fmt.Errorf("missing ipsec-policy")
				}
				v.IPsecPolicy = args[i]
				i++
			case "traffic-selector":
				if i+3 >= len(args) {
					return fmt.Errorf("usage: traffic-selector local <cidr> remote <cidr>")
				}
				if args[i] != "local" || args[i+2] != "remote" {
					return fmt.Errorf("usage: traffic-selector local <cidr> remote <cidr>")
				}
				v.TrafficSelectors = append(v.TrafficSelectors, IPsecTrafficSelector{Local: args[i+1], Remote: args[i+3]})
				i += 4
			case "local-subnet":
				if i+2 >= len(args) || args[i+1] != "remote-subnet" {
					return fmt.Errorf("usage: local-subnet <cidr> remote-subnet <cidr>")
				}
				v.TrafficSelectors = append(v.TrafficSelectors, IPsecTrafficSelector{Local: args[i], Remote: args[i+2]})
				i += 3
			case "remote-subnet":
				return fmt.Errorf("remote-subnet must follow local-subnet <cidr>")
			case "zone":
				if i >= len(args) {
					return fmt.Errorf("missing zone")
				}
				v.Zone = args[i]
				i++
			case "protocol":
				if i >= len(args) {
					return fmt.Errorf("missing protocol")
				}
				v.Protocol = args[i]
				i++
			case "port-range":
				if i >= len(args) {
					return fmt.Errorf("missing port-range")
				}
				parts := strings.Split(args[i], "-")
				if len(parts) != 2 {
					return fmt.Errorf("port-range must be <start>-<end>")
				}
				start, err1 := strconv.Atoi(parts[0])
				end, err2 := strconv.Atoi(parts[1])
				if err1 != nil || err2 != nil {
					return fmt.Errorf("port-range must be <start>-<end>")
				}
				v.PortRangeStart, v.PortRangeEnd = start, end
				i++
			case "initiate", "initiator":
				v.Initiator = true
			}
		}
		c.IPsecVPNs[name] = v
		return nil
	}
	return fmt.Errorf("unknown ipsec target %q", target)
}

func (c *Config) deleteSecurityIKE(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: delete security ike proposal|policy|gateway <name> [field]")
	}
	target, err := resolveKeyword(args[0], "proposal", "policy", "gateway", "remote-access")
	if err != nil {
		return err
	}
	if target == "remote-access" {
		return c.deleteIKERemoteAccess(args[1:])
	}
	name := args[1]
	field := ""
	if len(args) > 2 {
		field = args[2]
	}
	switch target {
	case "proposal":
		p := c.IKEProposals[name]
		if p == nil {
			return fmt.Errorf("ike proposal %q not found", name)
		}
		if field == "" {
			delete(c.IKEProposals, name)
			return nil
		}
		switch field {
		case "encryption-algorithm", "encryption":
			p.EncryptionAlgorithm = ""
		case "hash-algorithm", "integrity-algorithm":
			p.HashAlgorithm = ""
		case "dh-group":
			p.DHGroup = ""
		case "lifetime-seconds", "lifetime":
			p.LifetimeSeconds = 0
		default:
			return fmt.Errorf("unknown ike proposal delete keyword %q", field)
		}
		p.applyDefaults()
	case "policy":
		p := c.IKEPolicies[name]
		if p == nil {
			return fmt.Errorf("ike policy %q not found", name)
		}
		if field == "" {
			delete(c.IKEPolicies, name)
			return nil
		}
		switch field {
		case "proposals", "proposal":
			p.Proposals = nil
		case "pre-shared-key", "psk":
			p.PreSharedKey = ""
		case "auth-method":
			p.AuthMethod = ""
		case "certificate":
			p.CertificateFile = ""
		default:
			return fmt.Errorf("unknown ike policy delete keyword %q", field)
		}
	case "gateway":
		g := c.IKEGateways[name]
		if g == nil {
			return fmt.Errorf("ike gateway %q not found", name)
		}
		if field == "" {
			delete(c.IKEGateways, name)
			return nil
		}
		switch field {
		case "ike-policy", "policy":
			g.Policy = ""
		case "local-address":
			g.LocalAddress = ""
		case "remote-address", "address":
			g.RemoteAddress = ""
		case "local-interface", "interface":
			g.LocalInterface = ""
		case "local-id", "local-identity":
			g.LocalID = ""
		case "remote-id", "remote-identity":
			g.RemoteID = ""
		case "nat-traversal":
			g.DisableNATTraversal = false
		case "udp-encapsulation", "udp-encap":
			g.UDPEncapsulation = false
		case "initiator":
			g.Initiator = false
		default:
			return fmt.Errorf("unknown ike gateway delete keyword %q", field)
		}
	}
	return nil
}

func (c *Config) deleteSecurityIPsec(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "proposal", "policy", "vpn":
			if len(args) < 2 {
				return fmt.Errorf("usage: delete security ipsec proposal|policy|vpn <name> [field]")
			}
			target := args[0]
			name := args[1]
			field := ""
			if len(args) > 2 {
				field = args[2]
			}
			switch target {
			case "proposal":
				p := c.IPsecProposals[name]
				if p == nil {
					return fmt.Errorf("ipsec proposal %q not found", name)
				}
				if field == "" {
					delete(c.IPsecProposals, name)
					return nil
				}
				switch field {
				case "protocol":
					p.Protocol = ""
				case "encryption-algorithm", "encryption":
					p.EncryptionAlgorithm = ""
				case "authentication-algorithm", "integrity-algorithm":
					p.AuthenticationAlgorithm = ""
				case "lifetime-seconds", "lifetime":
					p.LifetimeSeconds = 0
				default:
					return fmt.Errorf("unknown ipsec proposal delete keyword %q", field)
				}
				p.applyDefaults()
			case "policy":
				p := c.IPsecPolicies[name]
				if p == nil {
					return fmt.Errorf("ipsec policy %q not found", name)
				}
				if field == "" {
					delete(c.IPsecPolicies, name)
					return nil
				}
				switch field {
				case "proposals", "proposal":
					p.Proposals = nil
				case "perfect-forward-secrecy", "pfs":
					p.PerfectForwardSecrecy = ""
				default:
					return fmt.Errorf("unknown ipsec policy delete keyword %q", field)
				}
			case "vpn":
				v := c.IPsecVPNs[name]
				if v == nil {
					return fmt.Errorf("ipsec vpn %q not found", name)
				}
				if field == "" {
					delete(c.IPsecVPNs, name)
					return nil
				}
				switch field {
				case "bind-interface", "interface":
					v.BindInterface = ""
				case "ike", "gateway":
					if field == "ike" && len(args) > 3 && args[3] == "gateway" {
						v.Gateway = ""
					} else if field == "ike" && len(args) > 3 && (args[3] == "ipsec-policy" || args[3] == "policy") {
						v.IPsecPolicy = ""
					} else {
						v.Gateway = ""
						v.IPsecPolicy = ""
					}
				case "ipsec-policy", "policy":
					v.IPsecPolicy = ""
				case "traffic-selector", "local-subnet", "remote-subnet":
					v.TrafficSelectors = nil
				case "zone":
					v.Zone = ""
				case "protocol":
					v.Protocol = ""
				case "port-range":
					v.PortRangeStart, v.PortRangeEnd = 0, 0
				case "initiate", "initiator":
					v.Initiator = false
				default:
					return fmt.Errorf("unknown ipsec vpn delete keyword %q", field)
				}
			}
			return nil
		}
	}
	return c.Delete(append([]string{"ipsec"}, args...))
}

func (p *IKEProposal) applyDefaults() {
	if p.EncryptionAlgorithm == "" {
		p.EncryptionAlgorithm = "aes-256-cbc"
	}
	if p.HashAlgorithm == "" {
		p.HashAlgorithm = "hmac-sha2-256-128"
	}
	if p.DHGroup == "" {
		p.DHGroup = "group14"
	}
	if p.LifetimeSeconds == 0 {
		p.LifetimeSeconds = DefaultIKELifetimeSeconds
	}
}

func (p *IPsecProposal) applyDefaults() {
	if p.Protocol == "" {
		p.Protocol = "esp"
	}
	if p.EncryptionAlgorithm == "" {
		p.EncryptionAlgorithm = "aes-256-cbc"
	}
	if p.AuthenticationAlgorithm == "" {
		p.AuthenticationAlgorithm = "hmac-sha2-256-128"
	}
	if p.LifetimeSeconds == 0 {
		p.LifetimeSeconds = 3600
	}
}

func (c *Config) normalizeIKEIPsecHierarchy() {
	if c.IKEProposals == nil && c.IKEPolicies == nil && c.IKEGateways == nil && c.IPsecProposals == nil && c.IPsecPolicies == nil && c.IPsecVPNs == nil {
		return
	}
	c.ensureIKEIPsecMaps()
	for _, p := range c.IKEProposals {
		if p == nil {
			continue
		}
		p.applyDefaults()
	}
	for _, p := range c.IKEPolicies {
		if p == nil {
			continue
		}
		if p.AuthMethod != "" {
			p.AuthMethod = p.EffectiveAuthMethod()
		}
	}
	for _, g := range c.IKEGateways {
		if g == nil {
			continue
		}
		g.LocalAddress = normalizeIPAny(g.LocalAddress)
		g.RemoteAddress = normalizeIPAny(g.RemoteAddress)
	}
	for _, p := range c.IPsecProposals {
		if p == nil {
			continue
		}
		p.applyDefaults()
	}
	for _, v := range c.IPsecVPNs {
		if v == nil {
			continue
		}
		v.BindInterface = strings.TrimSpace(v.BindInterface)
		if v.Protocol == "" {
			v.Protocol = "any"
		}
		if v.PortRangeStart == 0 && v.PortRangeEnd == 0 {
			v.PortRangeEnd = 65535
		}
		seen := map[string]bool{}
		selectors := make([]IPsecTrafficSelector, 0, len(v.TrafficSelectors))
		for _, sel := range v.TrafficSelectors {
			sel.Local = normalizeCIDR(sel.Local)
			sel.Remote = normalizeCIDR(sel.Remote)
			key := sel.Local + "|" + sel.Remote
			if seen[key] {
				continue
			}
			seen[key] = true
			selectors = append(selectors, sel)
		}
		v.TrafficSelectors = selectors
	}
}

func (c Config) validateIKEIPsecHierarchy() error {
	for name, p := range c.IKEProposals {
		where := fmt.Sprintf("ike proposal %q", name)
		if !ipsecNameRe.MatchString(name) || len(name) > 48 {
			return fmt.Errorf("%s: invalid name (use up to 48 characters: letters, digits, underscore)", where)
		}
		if p == nil {
			return fmt.Errorf("%s: empty proposal", where)
		}
		if _, err := normalizeIKEEncryption(p.EncryptionAlgorithm); err != nil {
			return fmt.Errorf("%s: %v", where, err)
		}
		if _, err := normalizeIKEIntegrity(p.HashAlgorithm); err != nil {
			return fmt.Errorf("%s: %v", where, err)
		}
		if _, err := normalizeDHGroup(p.DHGroup); err != nil {
			return fmt.Errorf("%s: %v", where, err)
		}
		if p.LifetimeSeconds < 60 || p.LifetimeSeconds > 86400 {
			return fmt.Errorf("%s: lifetime-seconds must be 60..86400", where)
		}
	}
	for name, p := range c.IKEPolicies {
		where := fmt.Sprintf("ike policy %q", name)
		if !ipsecNameRe.MatchString(name) || len(name) > 48 {
			return fmt.Errorf("%s: invalid name (use up to 48 characters: letters, digits, underscore)", where)
		}
		if p == nil || len(p.Proposals) == 0 {
			return fmt.Errorf("%s: at least one proposal is required", where)
		}
		for _, prop := range p.Proposals {
			if _, ok := c.IKEProposals[prop]; !ok {
				return fmt.Errorf("%s: references undefined ike proposal %q", where, prop)
			}
		}
		switch p.EffectiveAuthMethod() {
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
	}
	for name, g := range c.IKEGateways {
		where := fmt.Sprintf("ike gateway %q", name)
		if !ipsecNameRe.MatchString(name) || len(name) > 48 {
			return fmt.Errorf("%s: invalid name (use up to 48 characters: letters, digits, underscore)", where)
		}
		if g == nil {
			return fmt.Errorf("%s: empty gateway", where)
		}
		if g.Policy == "" {
			return fmt.Errorf("%s: ike-policy is required", where)
		}
		if _, ok := c.IKEPolicies[g.Policy]; !ok {
			return fmt.Errorf("%s: references undefined ike policy %q", where, g.Policy)
		}
		if !ifaceRe.MatchString(g.LocalInterface) {
			return fmt.Errorf("%s: invalid local-interface %q", where, g.LocalInterface)
		}
		if _, ok := c.Interfaces[g.LocalInterface]; !ok {
			return fmt.Errorf("%s: local-interface %q is not assigned to a zone", where, g.LocalInterface)
		}
		if g.RemoteAddress != "" {
			if err := validateIPAddressAny(g.RemoteAddress); err != nil {
				return fmt.Errorf("%s: remote-address: %v", where, err)
			}
		}
		if g.LocalAddress != "" {
			if err := validateIPAddressAny(g.LocalAddress); err != nil {
				return fmt.Errorf("%s: local-address: %v", where, err)
			}
		}
		if g.LocalAddress != "" && g.RemoteAddress != "" {
			if ipFamily(g.LocalAddress) != ipFamily(g.RemoteAddress) {
				return fmt.Errorf("%s: local-address and remote-address must use the same address family", where)
			}
			if normalizeIPAny(g.LocalAddress) == normalizeIPAny(g.RemoteAddress) {
				return fmt.Errorf("%s: local-address and remote-address must differ", where)
			}
		}
		for label, val := range map[string]string{"local-id": g.LocalID, "remote-id": g.RemoteID} {
			if val != "" && (strings.ContainsAny(val, " \t\r\n") || len(val) > 255) {
				return fmt.Errorf("%s: invalid %s %q", where, label, val)
			}
		}
	}
	for name, p := range c.IPsecProposals {
		where := fmt.Sprintf("ipsec proposal %q", name)
		if !ipsecNameRe.MatchString(name) || len(name) > 48 {
			return fmt.Errorf("%s: invalid name (use up to 48 characters: letters, digits, underscore)", where)
		}
		if p == nil {
			return fmt.Errorf("%s: empty proposal", where)
		}
		if p.Protocol != "" && p.Protocol != "esp" {
			return fmt.Errorf("%s: unsupported protocol %q (want esp)", where, p.Protocol)
		}
		if _, err := normalizeIKEEncryption(p.EncryptionAlgorithm); err != nil {
			return fmt.Errorf("%s: %v", where, err)
		}
		if _, err := normalizeESPIntegrity(p.AuthenticationAlgorithm); err != nil {
			return fmt.Errorf("%s: %v", where, err)
		}
		if p.LifetimeSeconds < 60 || p.LifetimeSeconds > 86400 {
			return fmt.Errorf("%s: lifetime-seconds must be 60..86400", where)
		}
	}
	for name, p := range c.IPsecPolicies {
		where := fmt.Sprintf("ipsec policy %q", name)
		if !ipsecNameRe.MatchString(name) || len(name) > 48 {
			return fmt.Errorf("%s: invalid name (use up to 48 characters: letters, digits, underscore)", where)
		}
		if p == nil || len(p.Proposals) == 0 {
			return fmt.Errorf("%s: at least one proposal is required", where)
		}
		for _, prop := range p.Proposals {
			if _, ok := c.IPsecProposals[prop]; !ok {
				return fmt.Errorf("%s: references undefined ipsec proposal %q", where, prop)
			}
		}
		if p.PerfectForwardSecrecy != "" {
			if _, err := normalizeDHGroup(p.PerfectForwardSecrecy); err != nil {
				return fmt.Errorf("%s: perfect-forward-secrecy: %v", where, err)
			}
		}
	}
	legacyNames := map[string]bool{}
	legacyEndpoints := map[string]string{}
	for _, p := range c.IPsecProfiles {
		legacyNames[p.Name] = true
		legacyEndpoints[normalizeIPAny(p.LocalAddress)+"->"+normalizeIPAny(p.RemoteAddress)] = p.Name
	}
	bindSeen := map[string]string{}
	for name, v := range c.IPsecVPNs {
		where := fmt.Sprintf("ipsec vpn %q", name)
		if !ipsecNameRe.MatchString(name) || len(name) > 48 {
			return fmt.Errorf("%s: invalid name (use up to 48 characters: letters, digits, underscore)", where)
		}
		if v == nil {
			return fmt.Errorf("%s: empty vpn", where)
		}
		if legacyNames[name] {
			return fmt.Errorf("%s: name conflicts with legacy ipsec profile", where)
		}
		if !vpnBindInterfaceRe.MatchString(v.BindInterface) {
			return fmt.Errorf("%s: bind-interface must be st<N> or st<N>.0 (for example st0.0)", where)
		}
		logical := vpnBindLogicalInterface(v.BindInterface)
		if prev, ok := bindSeen[logical]; ok {
			return fmt.Errorf("%s: bind-interface %s is already used by vpn %q", where, v.BindInterface, prev)
		}
		bindSeen[logical] = name
		if v.Zone != "" && (!zonesHas(c, v.Zone) || v.Zone == LocalZone) {
			return fmt.Errorf("%s: zone %q is undefined", where, v.Zone)
		}
		if v.Gateway == "" {
			return fmt.Errorf("%s: ike gateway is required", where)
		}
		if _, ok := c.IKEGateways[v.Gateway]; !ok {
			return fmt.Errorf("%s: references undefined ike gateway %q", where, v.Gateway)
		}
		if v.IPsecPolicy == "" {
			return fmt.Errorf("%s: ike ipsec-policy is required", where)
		}
		if _, ok := c.IPsecPolicies[v.IPsecPolicy]; !ok {
			return fmt.Errorf("%s: references undefined ipsec policy %q", where, v.IPsecPolicy)
		}
		if len(v.TrafficSelectors) == 0 {
			return fmt.Errorf("%s: traffic-selector local <cidr> remote <cidr> is required", where)
		}
		selectorFamily := 0
		seenSel := map[string]bool{}
		for _, sel := range v.TrafficSelectors {
			lf, err := validateIPCIDRFamily(sel.Local)
			if err != nil {
				return fmt.Errorf("%s: local selector: %v", where, err)
			}
			rf, err := validateIPCIDRFamily(sel.Remote)
			if err != nil {
				return fmt.Errorf("%s: remote selector: %v", where, err)
			}
			if lf != rf {
				return fmt.Errorf("%s: local and remote selectors must use the same address family", where)
			}
			if selectorFamily == 0 {
				selectorFamily = lf
			} else if selectorFamily != lf {
				return fmt.Errorf("%s: all traffic selectors must use the same address family", where)
			}
			key := normalizeCIDR(sel.Local) + "|" + normalizeCIDR(sel.Remote)
			if seenSel[key] {
				return fmt.Errorf("%s: duplicate traffic selector %s <-> %s", where, sel.Local, sel.Remote)
			}
			seenSel[key] = true
		}
		if v.Protocol == "" {
			v.Protocol = "any"
		}
		proto, err := ipsecProtocolNumber(v.Protocol)
		if err != nil {
			return fmt.Errorf("%s: %v", where, err)
		}
		if v.PortRangeStart != 0 || (v.PortRangeEnd != 0 && v.PortRangeEnd != 65535) {
			if proto != 6 && proto != 17 {
				return fmt.Errorf("%s: port-range requires protocol tcp or udp", where)
			}
			if v.PortRangeStart < 1 || v.PortRangeStart > 65535 || v.PortRangeEnd < 1 || v.PortRangeEnd > 65535 || v.PortRangeStart > v.PortRangeEnd {
				return fmt.Errorf("%s: port-range must be 1..65535 with start <= end", where)
			}
		}
		p, err := c.effectiveIPsecVPNProfile(v)
		if err != nil {
			return fmt.Errorf("%s: %v", where, err)
		}
		// Reuse legacy profile validation for the derived effective profile.
		tmp := c
		tmp.IPsecProfiles = []IPsecProfile{p}
		if err := tmp.validateIPsecProfiles(); err != nil {
			return fmt.Errorf("%s: %v", where, err)
		}
		key := normalizeIPAny(p.LocalAddress) + "->" + normalizeIPAny(p.RemoteAddress)
		if prev, ok := legacyEndpoints[key]; ok {
			return fmt.Errorf("%s: duplicate ipsec endpoint pair %s -> %s (already used by profile %q)", where, p.LocalAddress, p.RemoteAddress, prev)
		}
		legacyEndpoints[key] = name
	}
	raNames := make([]string, 0, len(c.IKERemoteAccesses))
	for name := range c.IKERemoteAccesses {
		raNames = append(raNames, name)
	}
	sort.Strings(raNames)
	for _, name := range raNames {
		ra := c.IKERemoteAccesses[name]
		if ra == nil {
			continue
		}
		where := fmt.Sprintf("ike remote-access %q", name)
		p, err := c.effectiveIKERemoteAccessProfile(ra)
		if err != nil {
			return fmt.Errorf("%s: %v", where, err)
		}
		tmp := c
		tmp.IPsecProfiles = []IPsecProfile{p}
		if err := tmp.validateIPsecProfiles(); err != nil {
			return fmt.Errorf("%s: %v", where, err)
		}
		if !ra.Revoked && !ra.Disabled {
			key := normalizeIPAny(p.LocalAddress) + "->" + normalizeIPAny(p.RemoteAddress)
			if prev, ok := legacyEndpoints[key]; ok {
				return fmt.Errorf("%s: duplicate ipsec endpoint pair %s -> %s (already used by profile %q)", where, p.LocalAddress, p.RemoteAddress, prev)
			}
			legacyEndpoints[key] = name
		}
	}
	return nil
}

func (c Config) effectiveIPsecVPNProfile(v *IPsecVPN) (IPsecProfile, error) {
	gw := c.IKEGateways[v.Gateway]
	if gw == nil {
		return IPsecProfile{}, fmt.Errorf("references undefined ike gateway %q", v.Gateway)
	}
	pol := c.IKEPolicies[gw.Policy]
	if pol == nil {
		return IPsecProfile{}, fmt.Errorf("ike gateway %q references undefined ike policy %q", v.Gateway, gw.Policy)
	}
	ipsecPol := c.IPsecPolicies[v.IPsecPolicy]
	if ipsecPol == nil {
		return IPsecProfile{}, fmt.Errorf("references undefined ipsec policy %q", v.IPsecPolicy)
	}
	logical := vpnBindLogicalInterface(v.BindInterface)
	localAddr := gw.LocalAddress
	remoteAddr := gw.RemoteAddress
	if ic := c.InterfaceConfigs[logical]; ic != nil && ic.Tunnel != nil {
		if localAddr == "" {
			localAddr = ic.Tunnel.Source
		}
		if remoteAddr == "" {
			remoteAddr = ic.Tunnel.Destination
		}
		if ic.Tunnel.Source != "" && gw.LocalAddress != "" && normalizeIPAny(ic.Tunnel.Source) != normalizeIPAny(gw.LocalAddress) {
			return IPsecProfile{}, fmt.Errorf("gateway local-address %s does not match interface %s tunnel source %s", gw.LocalAddress, logical, ic.Tunnel.Source)
		}
		if ic.Tunnel.Destination != "" && gw.RemoteAddress != "" && normalizeIPAny(ic.Tunnel.Destination) != normalizeIPAny(gw.RemoteAddress) {
			return IPsecProfile{}, fmt.Errorf("gateway remote-address %s does not match interface %s tunnel destination %s", gw.RemoteAddress, logical, ic.Tunnel.Destination)
		}
	}
	if localAddr == "" || remoteAddr == "" {
		return IPsecProfile{}, fmt.Errorf("local and remote addresses must be set on gateway or tunnel interface %s", logical)
	}
	zone := v.Zone
	if zone == "" {
		zone = c.Interfaces[logical]
	}
	if zone == "" {
		return IPsecProfile{}, fmt.Errorf("zone is not set on vpn or interface %s", logical)
	}
	selectors := append([]IPsecTrafficSelector(nil), v.TrafficSelectors...)
	prof := IPsecProfile{
		Name: v.Name, Zone: zone, Interface: gw.LocalInterface,
		LocalAddress: localAddr, RemoteAddress: remoteAddr,
		LocalID: gw.LocalID, RemoteID: gw.RemoteID,
		PreSharedKey: pol.PreSharedKey, AuthMethod: pol.EffectiveAuthMethod(), CertificateFile: pol.CertificateFile,
		DisableNATTraversal: gw.DisableNATTraversal, UDPEncapsulation: gw.UDPEncapsulation,
		Protocol: v.Protocol, PortRangeStart: v.PortRangeStart, PortRangeEnd: v.PortRangeEnd,
		Initiator:           v.Initiator || gw.Initiator,
		TunnelInterfaceName: logical,
		TrafficSelectors:    selectors,
	}
	if len(selectors) > 0 {
		prof.LocalTrafficSelector = selectors[0].Local
		prof.RemoteTrafficSelector = selectors[0].Remote
	}
	if len(pol.Proposals) > 0 {
		if prop := c.IKEProposals[pol.Proposals[0]]; prop != nil {
			prof.IKEEncryption = prop.EncryptionAlgorithm
			prof.IKEIntegrity = prop.HashAlgorithm
			prof.IKEDHGroup = prop.DHGroup
		}
	}
	if ipsecPol != nil && len(ipsecPol.Proposals) > 0 {
		if prop := c.IPsecProposals[ipsecPol.Proposals[0]]; prop != nil {
			prof.ESPEncryption = prop.EncryptionAlgorithm
			prof.ESPIntegrity = prop.AuthenticationAlgorithm
			prof.ESPLifetimeSeconds = prop.LifetimeSeconds
		}
	}
	return prof, nil
}

// EffectiveIPsecProfiles returns legacy profiles plus profiles derived from
// security ike/ipsec proposal, policy, gateway and vpn hierarchies.
func (c Config) EffectiveIPsecProfiles() []IPsecProfile {
	out := make([]IPsecProfile, len(c.IPsecProfiles))
	copy(out, c.IPsecProfiles)
	names := make([]string, 0, len(c.IPsecVPNs))
	for name := range c.IPsecVPNs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		v := c.IPsecVPNs[name]
		if v == nil {
			continue
		}
		p, err := c.effectiveIPsecVPNProfile(v)
		if err != nil {
			continue
		}
		out = append(out, p)
	}
	raNames := make([]string, 0, len(c.IKERemoteAccesses))
	for name := range c.IKERemoteAccesses {
		raNames = append(raNames, name)
	}
	sort.Strings(raNames)
	for _, name := range raNames {
		ra := c.IKERemoteAccesses[name]
		if ra == nil || ra.Revoked || ra.Disabled {
			continue
		}
		p, err := c.effectiveIKERemoteAccessProfile(ra)
		if err != nil {
			continue
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (c Config) RenderIKEIPsecSet() string {
	var b strings.Builder
	names := make([]string, 0, len(c.IKEProposals))
	for name := range c.IKEProposals {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		p := c.IKEProposals[name]
		if p == nil {
			continue
		}
		fmt.Fprintf(&b, "set security ike proposal %s encryption-algorithm %s hash-algorithm %s dh-group %s lifetime-seconds %d\n", name, p.EncryptionAlgorithm, p.HashAlgorithm, p.DHGroup, p.LifetimeSeconds)
	}
	names = names[:0]
	for name := range c.IKEPolicies {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		p := c.IKEPolicies[name]
		if p == nil {
			continue
		}
		fmt.Fprintf(&b, "set security ike policy %s", name)
		for _, prop := range p.Proposals {
			fmt.Fprintf(&b, " proposals %s", prop)
		}
		if p.EffectiveAuthMethod() == "rsa-sig" {
			fmt.Fprintf(&b, " auth-method rsa-sig certificate %s", p.CertificateFile)
		} else {
			fmt.Fprintf(&b, " auth-method psk pre-shared-key %s", p.PreSharedKey)
		}
		b.WriteString("\n")
	}
	names = names[:0]
	for name := range c.IKEGateways {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		g := c.IKEGateways[name]
		if g == nil {
			continue
		}
		fmt.Fprintf(&b, "set security ike gateway %s", name)
		if g.Policy != "" {
			fmt.Fprintf(&b, " ike-policy %s", g.Policy)
		}
		if g.LocalInterface != "" {
			fmt.Fprintf(&b, " local-interface %s", g.LocalInterface)
		}
		if g.LocalAddress != "" {
			fmt.Fprintf(&b, " local-address %s", g.LocalAddress)
		}
		if g.RemoteAddress != "" {
			fmt.Fprintf(&b, " remote-address %s", g.RemoteAddress)
		}
		if g.LocalID != "" {
			fmt.Fprintf(&b, " local-id %s", g.LocalID)
		}
		if g.RemoteID != "" {
			fmt.Fprintf(&b, " remote-id %s", g.RemoteID)
		}
		if g.DisableNATTraversal {
			b.WriteString(" nat-traversal false")
		}
		if g.UDPEncapsulation {
			b.WriteString(" udp-encapsulation")
		}
		if g.Initiator {
			b.WriteString(" initiator")
		}
		b.WriteString("\n")
	}
	names = names[:0]
	for name := range c.IPsecProposals {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		p := c.IPsecProposals[name]
		if p == nil {
			continue
		}
		fmt.Fprintf(&b, "set security ipsec proposal %s protocol %s encryption-algorithm %s authentication-algorithm %s lifetime-seconds %d\n", name, p.Protocol, p.EncryptionAlgorithm, p.AuthenticationAlgorithm, p.LifetimeSeconds)
	}
	names = names[:0]
	for name := range c.IPsecPolicies {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		p := c.IPsecPolicies[name]
		if p == nil {
			continue
		}
		fmt.Fprintf(&b, "set security ipsec policy %s", name)
		for _, prop := range p.Proposals {
			fmt.Fprintf(&b, " proposals %s", prop)
		}
		if p.PerfectForwardSecrecy != "" {
			fmt.Fprintf(&b, " perfect-forward-secrecy keys %s", p.PerfectForwardSecrecy)
		}
		b.WriteString("\n")
	}
	names = names[:0]
	for name := range c.IPsecVPNs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		v := c.IPsecVPNs[name]
		if v == nil {
			continue
		}
		fmt.Fprintf(&b, "set security ipsec vpn %s", name)
		if v.BindInterface != "" {
			fmt.Fprintf(&b, " bind-interface %s", v.BindInterface)
		}
		if v.Gateway != "" {
			fmt.Fprintf(&b, " ike gateway %s", v.Gateway)
		}
		if v.IPsecPolicy != "" {
			fmt.Fprintf(&b, " ike ipsec-policy %s", v.IPsecPolicy)
		}
		if v.Zone != "" {
			fmt.Fprintf(&b, " zone %s", v.Zone)
		}
		for _, sel := range v.TrafficSelectors {
			fmt.Fprintf(&b, " traffic-selector local %s remote %s", sel.Local, sel.Remote)
		}
		if v.Protocol != "" && v.Protocol != "any" {
			fmt.Fprintf(&b, " protocol %s", v.Protocol)
		}
		if v.PortRangeStart != 0 || (v.PortRangeEnd != 0 && v.PortRangeEnd != 65535) {
			fmt.Fprintf(&b, " port-range %d-%d", v.PortRangeStart, v.PortRangeEnd)
		}
		if v.Initiator {
			b.WriteString(" initiate")
		}
		b.WriteString("\n")
	}
	b.WriteString(c.RenderIKERemoteAccessSet())
	return b.String()
}

func (c Config) renderIKEHuman(b *strings.Builder) {
	if len(c.IKEProposals) == 0 && len(c.IKEPolicies) == 0 && len(c.IKEGateways) == 0 {
		return
	}
	b.WriteString("    ike {\n")
	names := make([]string, 0, len(c.IKEProposals))
	for name := range c.IKEProposals {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) > 0 {
		b.WriteString("        proposals {\n")
		for _, name := range names {
			p := c.IKEProposals[name]
			if p == nil {
				continue
			}
			fmt.Fprintf(b, "            %s {\n                encryption-algorithm %s;\n                hash-algorithm %s;\n                dh-group %s;\n                lifetime-seconds %d;\n            }\n", name, p.EncryptionAlgorithm, p.HashAlgorithm, p.DHGroup, p.LifetimeSeconds)
		}
		b.WriteString("        }\n")
	}
	names = names[:0]
	for name := range c.IKEPolicies {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) > 0 {
		b.WriteString("        policies {\n")
		for _, name := range names {
			p := c.IKEPolicies[name]
			if p == nil {
				continue
			}
			fmt.Fprintf(b, "            %s {\n", name)
			for _, prop := range p.Proposals {
				fmt.Fprintf(b, "                proposals %s;\n", prop)
			}
			if p.EffectiveAuthMethod() == "rsa-sig" {
				fmt.Fprintf(b, "                auth-method rsa-sig;\n                certificate %s;\n", p.CertificateFile)
			} else {
				b.WriteString("                pre-shared-key ********;\n")
			}
			b.WriteString("            }\n")
		}
		b.WriteString("        }\n")
	}
	names = names[:0]
	for name := range c.IKEGateways {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) > 0 {
		b.WriteString("        gateways {\n")
		for _, name := range names {
			g := c.IKEGateways[name]
			if g == nil {
				continue
			}
			fmt.Fprintf(b, "            %s {\n", name)
			if g.Policy != "" {
				fmt.Fprintf(b, "                ike-policy %s;\n", g.Policy)
			}
			if g.LocalInterface != "" {
				fmt.Fprintf(b, "                local-interface %s;\n", g.LocalInterface)
			}
			if g.LocalAddress != "" {
				fmt.Fprintf(b, "                local-address %s;\n", g.LocalAddress)
			}
			if g.RemoteAddress != "" {
				fmt.Fprintf(b, "                remote-address %s;\n", g.RemoteAddress)
			}
			if g.LocalID != "" {
				fmt.Fprintf(b, "                local-id %s;\n", g.LocalID)
			}
			if g.RemoteID != "" {
				fmt.Fprintf(b, "                remote-id %s;\n", g.RemoteID)
			}
			if g.DisableNATTraversal {
				b.WriteString("                nat-traversal false;\n")
			}
			if g.UDPEncapsulation {
				b.WriteString("                udp-encapsulation;\n")
			}
			if g.Initiator {
				b.WriteString("                initiator;\n")
			}
			b.WriteString("            }\n")
		}
		b.WriteString("        }\n")
	}
	b.WriteString("    }\n")
	c.renderIKERemoteAccessHuman(b)
}

func (c Config) renderIPsecHierarchyHuman(b *strings.Builder) {
	names := make([]string, 0, len(c.IPsecProposals))
	for name := range c.IPsecProposals {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) > 0 {
		b.WriteString("        proposals {\n")
		for _, name := range names {
			p := c.IPsecProposals[name]
			if p == nil {
				continue
			}
			fmt.Fprintf(b, "            %s {\n                protocol %s;\n                encryption-algorithm %s;\n                authentication-algorithm %s;\n                lifetime-seconds %d;\n            }\n", name, p.Protocol, p.EncryptionAlgorithm, p.AuthenticationAlgorithm, p.LifetimeSeconds)
		}
		b.WriteString("        }\n")
	}
	names = names[:0]
	for name := range c.IPsecPolicies {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) > 0 {
		b.WriteString("        policies {\n")
		for _, name := range names {
			p := c.IPsecPolicies[name]
			if p == nil {
				continue
			}
			fmt.Fprintf(b, "            %s {\n", name)
			for _, prop := range p.Proposals {
				fmt.Fprintf(b, "                proposals %s;\n", prop)
			}
			if p.PerfectForwardSecrecy != "" {
				fmt.Fprintf(b, "                perfect-forward-secrecy keys %s;\n", p.PerfectForwardSecrecy)
			}
			b.WriteString("            }\n")
		}
		b.WriteString("        }\n")
	}
	names = names[:0]
	for name := range c.IPsecVPNs {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) > 0 {
		b.WriteString("        vpns {\n")
		for _, name := range names {
			v := c.IPsecVPNs[name]
			if v == nil {
				continue
			}
			fmt.Fprintf(b, "            %s {\n", name)
			if v.BindInterface != "" {
				fmt.Fprintf(b, "                bind-interface %s;\n", v.BindInterface)
			}
			if v.Gateway != "" {
				fmt.Fprintf(b, "                ike gateway %s;\n", v.Gateway)
			}
			if v.IPsecPolicy != "" {
				fmt.Fprintf(b, "                ike ipsec-policy %s;\n", v.IPsecPolicy)
			}
			if v.Zone != "" {
				fmt.Fprintf(b, "                zone %s;\n", v.Zone)
			}
			for _, sel := range v.TrafficSelectors {
				fmt.Fprintf(b, "                traffic-selector local %s remote %s;\n", sel.Local, sel.Remote)
			}
			if v.Protocol != "" && v.Protocol != "any" {
				fmt.Fprintf(b, "                protocol %s;\n", v.Protocol)
			}
			if v.PortRangeStart != 0 || (v.PortRangeEnd != 0 && v.PortRangeEnd != 65535) {
				fmt.Fprintf(b, "                port-range %d-%d;\n", v.PortRangeStart, v.PortRangeEnd)
			}
			if v.Initiator {
				b.WriteString("                initiate;\n")
			}
			b.WriteString("            }\n")
		}
		b.WriteString("        }\n")
	}
}
