package config

import (
	"encoding/hex"
	"fmt"
	"net"
	"strings"
)

// SNMPConfig configures the built-in SNMPv3 read-only agent.
type SNMPConfig struct {
	Enabled  bool                 `json:"enabled,omitempty"`
	Listen   string               `json:"listen,omitempty"`
	EngineID string               `json:"engine_id,omitempty"`
	Users    map[string]*SNMPUser `json:"users,omitempty"`
}

// SNMPUser is one SNMPv3 USM user.
type SNMPUser struct {
	AuthProtocol  string `json:"auth_protocol,omitempty"`
	AuthPassword  string `json:"auth_password,omitempty"`
	PrivProtocol  string `json:"priv_protocol,omitempty"`
	PrivPassword  string `json:"priv_password,omitempty"`
	SecurityLevel string `json:"security_level,omitempty"`
}

var snmpAuthProtocols = []string{"SHA", "SHA-256", "NONE"}
var snmpPrivProtocols = []string{"AES", "NONE"}
var snmpSecurityLevels = []string{"noAuthNoPriv", "authNoPriv", "authPriv"}

func normalizeSNMPProtocol(v, def string) string {
	s := strings.ToUpper(strings.TrimSpace(v))
	if s == "" {
		return def
	}
	switch s {
	case "SHA1", "SHA-1":
		return "SHA"
	case "SHA256", "SHA-256":
		return "SHA-256"
	case "AES128", "AES-128", "CFB128-AES-128":
		return "AES"
	case "NONE", "NOAUTHNOPRIV", "AUTHNOPRIV", "AUTHPRIV":
		return strings.ToUpper(s)
	}
	return s
}

func normalizeSNMPSecurityLevel(v string) string {
	s := strings.ToLower(strings.TrimSpace(v))
	switch s {
	case "", "noauthnopriv":
		return "noAuthNoPriv"
	case "authnopriv":
		return "authNoPriv"
	case "authpriv":
		return "authPriv"
	}
	return s
}

func (c *Config) ensureSNMP() *SNMPConfig {
	if c.SNMP == nil {
		c.SNMP = &SNMPConfig{Listen: "127.0.0.1:1161", Users: map[string]*SNMPUser{}}
	}
	if c.SNMP.Users == nil {
		c.SNMP.Users = map[string]*SNMPUser{}
	}
	return c.SNMP
}

func (c *Config) setSystemSNMP(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: set system snmp enabled <on|off> | listen <addr> | engine-id <hex> | v3 user <name> ...")
	}
	kw, err := resolveKeyword(args[0], "enabled", "listen", "engine-id", "v3")
	if err != nil {
		return err
	}
	sn := c.ensureSNMP()
	switch kw {
	case "enabled":
		if len(args) != 2 {
			return fmt.Errorf("usage: set system snmp enabled <on|off>")
		}
		v, err := parseOnOff(args[1])
		if err != nil {
			return err
		}
		sn.Enabled = v
		return nil
	case "listen":
		if len(args) != 2 {
			return fmt.Errorf("usage: set system snmp listen <host:port>")
		}
		sn.Listen = args[1]
		return nil
	case "engine-id":
		if len(args) != 2 {
			return fmt.Errorf("usage: set system snmp engine-id <hex>")
		}
		sn.EngineID = strings.ToLower(args[1])
		return nil
	case "v3":
		if len(args) < 4 || args[1] != "user" {
			return fmt.Errorf("usage: set system snmp v3 user <name> auth-protocol <SHA|SHA-256|NONE> auth-password <secret> priv-protocol <AES|NONE> priv-password <secret> [security-level <level>]")
		}
		name := args[2]
		if !identRe.MatchString(name) {
			return fmt.Errorf("invalid snmp user name %q", name)
		}
		u := sn.Users[name]
		if u == nil {
			u = &SNMPUser{}
			sn.Users[name] = u
		}
		rest := args[3:]
		for i := 0; i < len(rest); {
			key, err := resolveKeyword(rest[i], "auth-protocol", "auth-password", "priv-protocol", "priv-password", "security-level")
			if err != nil {
				return err
			}
			if i+1 >= len(rest) {
				return fmt.Errorf("missing value for %s", key)
			}
			val := rest[i+1]
			i += 2
			switch key {
			case "auth-protocol":
				u.AuthProtocol = normalizeSNMPProtocol(val, "SHA")
			case "auth-password":
				u.AuthPassword = val
			case "priv-protocol":
				u.PrivProtocol = normalizeSNMPProtocol(val, "AES")
			case "priv-password":
				u.PrivPassword = val
			case "security-level":
				u.SecurityLevel = normalizeSNMPSecurityLevel(val)
			}
		}
		return nil
	}
	return nil
}

func (c *Config) deleteSystemSNMP(args []string) error {
	if c.SNMP == nil {
		return nil
	}
	if len(args) == 0 {
		c.SNMP = nil
		return nil
	}
	kw, err := resolveKeyword(args[0], "enabled", "listen", "engine-id", "v3")
	if err != nil {
		return err
	}
	switch kw {
	case "enabled":
		c.SNMP.Enabled = false
	case "listen":
		c.SNMP.Listen = ""
	case "engine-id":
		c.SNMP.EngineID = ""
	case "v3":
		if len(args) == 2 && args[1] == "users" {
			c.SNMP.Users = map[string]*SNMPUser{}
		} else if len(args) == 3 && args[1] == "user" {
			delete(c.SNMP.Users, args[2])
		} else {
			return fmt.Errorf("usage: delete system snmp v3 user <name> | delete system snmp v3 users")
		}
	}
	if !c.SNMP.Enabled && c.SNMP.Listen == "" && c.SNMP.EngineID == "" && len(c.SNMP.Users) == 0 {
		c.SNMP = nil
	}
	return nil
}

func (c Config) validateSNMP() error {
	if c.SNMP == nil {
		return nil
	}
	if strings.TrimSpace(c.SNMP.Listen) != "" {
		host, port, err := net.SplitHostPort(c.SNMP.Listen)
		if err != nil || port == "" {
			return fmt.Errorf("snmp: invalid listen address %q", c.SNMP.Listen)
		}
		_ = host
		if p, err := parseIntRange(port, 1, 65535, "port"); err != nil || p < 1 {
			return fmt.Errorf("snmp: invalid listen port %q", c.SNMP.Listen)
		}
	}
	if c.SNMP.EngineID != "" {
		b, err := hex.DecodeString(c.SNMP.EngineID)
		if err != nil || len(b) < 5 || len(b) > 32 {
			return fmt.Errorf("snmp: engine-id must be hex encoding 5..32 bytes")
		}
	}
	for name, u := range c.SNMP.Users {
		if !identRe.MatchString(name) || u == nil {
			return fmt.Errorf("snmp: invalid user %q", name)
		}
		auth := strings.ToUpper(u.AuthProtocol)
		if auth == "" {
			auth = "SHA"
		}
		if auth != "SHA" && auth != "SHA-256" && auth != "NONE" {
			return fmt.Errorf("snmp: user %q unsupported auth-protocol %q", name, u.AuthProtocol)
		}
		priv := strings.ToUpper(u.PrivProtocol)
		if priv == "" {
			priv = "AES"
		}
		if priv != "AES" && priv != "NONE" {
			return fmt.Errorf("snmp: user %q unsupported priv-protocol %q", name, u.PrivProtocol)
		}
		level := u.SecurityLevel
		if level == "" {
			if priv == "AES" && u.PrivPassword != "" {
				level = "authPriv"
			} else if auth != "NONE" && u.AuthPassword != "" {
				level = "authNoPriv"
			} else {
				level = "noAuthNoPriv"
			}
		}
		switch level {
		case "noAuthNoPriv":
		case "authNoPriv":
			if auth == "NONE" || len(u.AuthPassword) < 8 {
				return fmt.Errorf("snmp: user %q authNoPriv requires auth-protocol SHA/SHA-256 and auth-password >= 8 chars", name)
			}
		case "authPriv":
			if auth == "NONE" || len(u.AuthPassword) < 8 {
				return fmt.Errorf("snmp: user %q authPriv requires auth-protocol SHA/SHA-256 and auth-password >= 8 chars", name)
			}
			if priv != "AES" || len(u.PrivPassword) < 8 {
				return fmt.Errorf("snmp: user %q authPriv requires priv-protocol AES and priv-password >= 8 chars", name)
			}
		default:
			return fmt.Errorf("snmp: user %q invalid security-level %q", name, u.SecurityLevel)
		}
	}
	return nil
}

func (c *Config) normalizeSNMP() {
	if c.SNMP == nil {
		return
	}
	if strings.TrimSpace(c.SNMP.Listen) == "" {
		c.SNMP.Listen = "127.0.0.1:1161"
	}
	c.SNMP.EngineID = strings.ToLower(strings.TrimSpace(c.SNMP.EngineID))
	if c.SNMP.Users == nil {
		c.SNMP.Users = map[string]*SNMPUser{}
	}
	for _, u := range c.SNMP.Users {
		if u == nil {
			continue
		}
		u.AuthProtocol = normalizeSNMPProtocol(u.AuthProtocol, "SHA")
		u.PrivProtocol = normalizeSNMPProtocol(u.PrivProtocol, "AES")
		u.SecurityLevel = normalizeSNMPSecurityLevel(u.SecurityLevel)
		if u.SecurityLevel == "" {
			if u.PrivProtocol == "AES" && u.PrivPassword != "" {
				u.SecurityLevel = "authPriv"
			} else if u.AuthProtocol != "NONE" && u.AuthPassword != "" {
				u.SecurityLevel = "authNoPriv"
			} else {
				u.SecurityLevel = "noAuthNoPriv"
			}
		}
	}
}
