package config

import (
	"fmt"
	"sort"
	"strings"
)

// TelemetryConfig configures IPFIX flow export and Syslog session logging.
type TelemetryConfig struct {
	IPFIX  *IPFIXConfig  `json:"ipfix,omitempty"`
	Syslog *SyslogConfig `json:"syslog,omitempty"`
}

// IPFIXConfig configures an IPFIX collector.
type IPFIXConfig struct {
	Collector string `json:"collector"`
	Port      int    `json:"port"`
	Protocol  string `json:"protocol,omitempty"`
	SourceID  int    `json:"source_id,omitempty"`
	Interval  int    `json:"interval,omitempty"`
}

// SyslogConfig configures a Syslog receiver for session events.
type SyslogConfig struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol,omitempty"`
	Facility string `json:"facility,omitempty"`
}

var syslogFacilities = []string{"kern", "user", "mail", "daemon", "auth", "syslog", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7"}

// SyslogFacilityCode returns the numeric syslog facility code.
func SyslogFacilityCode(name string) int {
	switch name {
	case "kern":
		return 0
	case "user":
		return 1
	case "mail":
		return 2
	case "daemon":
		return 3
	case "auth", "authpriv":
		return 4
	case "syslog":
		return 5
	case "local0":
		return 16
	case "local1":
		return 17
	case "local2":
		return 18
	case "local3":
		return 19
	case "local4":
		return 20
	case "local5":
		return 21
	case "local6":
		return 22
	case "local7":
		return 23
	}
	return 16
}

func validateTelemetryHost(where, host string) error {
	if host == "" || strings.ContainsAny(host, " \t\r\n") {
		return fmt.Errorf("%s: invalid host %q", where, host)
	}
	return nil
}

func (c *Config) validateTelemetry() error {
	if c.Telemetry == nil {
		return nil
	}
	if c.Telemetry.IPFIX != nil {
		p := c.Telemetry.IPFIX
		if err := validateTelemetryHost("telemetry ipfix", p.Collector); err != nil {
			return err
		}
		if p.Port < 1 || p.Port > 65535 {
			return fmt.Errorf("telemetry ipfix: port must be 1..65535")
		}
		if p.Protocol != "" && p.Protocol != "udp" && p.Protocol != "tcp" {
			return fmt.Errorf("telemetry ipfix: protocol must be udp or tcp")
		}
		if p.SourceID < 0 || p.SourceID > 0xffffffff {
			return fmt.Errorf("telemetry ipfix: invalid source-id")
		}
		if p.Interval < 0 || p.Interval > 3600 {
			return fmt.Errorf("telemetry ipfix: interval must be 1..3600 seconds")
		}
	}
	if c.Telemetry.Syslog != nil {
		s := c.Telemetry.Syslog
		if err := validateTelemetryHost("telemetry syslog", s.Host); err != nil {
			return err
		}
		if s.Port < 1 || s.Port > 65535 {
			return fmt.Errorf("telemetry syslog: port must be 1..65535")
		}
		if s.Protocol != "" && s.Protocol != "udp" && s.Protocol != "tcp" {
			return fmt.Errorf("telemetry syslog: protocol must be udp or tcp")
		}
		if s.Facility != "" {
			valid := false
			for _, f := range syslogFacilities {
				if s.Facility == f {
					valid = true
				}
			}
			if !valid {
				return fmt.Errorf("telemetry syslog: invalid facility %q", s.Facility)
			}
		}
	}
	return nil
}

// NormalizeTelemetry fills telemetry defaults.
func (c *Config) NormalizeTelemetry() {
	if c.Telemetry == nil {
		return
	}
	if p := c.Telemetry.IPFIX; p != nil {
		if p.Protocol == "" {
			p.Protocol = "udp"
		}
		if p.SourceID == 0 {
			p.SourceID = 1
		}
		if p.Interval == 0 {
			p.Interval = 30
		}
	}
	if s := c.Telemetry.Syslog; s != nil {
		if s.Protocol == "" {
			s.Protocol = "udp"
		}
		if s.Facility == "" {
			s.Facility = "local0"
		}
	}
}

// RenderTelemetrySet renders telemetry set commands.
func (c Config) RenderTelemetrySet() string {
	if c.Telemetry == nil {
		return ""
	}
	var b strings.Builder
	if p := c.Telemetry.IPFIX; p != nil {
		fmt.Fprintf(&b, "set telemetry ipfix collector %s port %d protocol %s source-id %d interval %d\n",
			p.Collector, p.Port, p.Protocol, p.SourceID, p.Interval)
	}
	if s := c.Telemetry.Syslog; s != nil {
		fmt.Fprintf(&b, "set telemetry syslog host %s port %d protocol %s facility %s\n",
			s.Host, s.Port, s.Protocol, s.Facility)
	}
	return b.String()
}

func (c *Config) setTelemetry(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: set telemetry ipfix collector <host> port <port> ... | syslog host <host> port <port> ...")
	}
	kind, err := resolveKeyword(args[0], "ipfix", "syslog")
	if err != nil {
		return err
	}
	if c.Telemetry == nil {
		c.Telemetry = &TelemetryConfig{}
	}
	switch kind {
	case "ipfix":
		if len(args) < 2 {
			return fmt.Errorf("usage: set telemetry ipfix collector <host> port <port> [protocol <udp|tcp>] [source-id <n>] [interval <seconds>]")
		}
		cfg := c.Telemetry.IPFIX
		if cfg == nil {
			cfg = &IPFIXConfig{}
		}
		i := 1
		for i < len(args) {
			kw, err := resolveKeyword(args[i], "collector", "host", "port", "protocol", "source-id", "interval")
			if err != nil {
				return err
			}
			if i+1 >= len(args) {
				return fmt.Errorf("missing value for %s", kw)
			}
			val := args[i+1]
			i += 2
			switch kw {
			case "collector", "host":
				cfg.Collector = val
			case "port":
				n, err := parseIntRange(val, 1, 65535, "port")
				if err != nil {
					return err
				}
				cfg.Port = n
			case "protocol":
				proto, err := resolveKeyword(val, "udp", "tcp")
				if err != nil {
					return err
				}
				cfg.Protocol = proto
			case "source-id":
				n, err := parseIntRange(val, 1, 0xffffffff, "source-id")
				if err != nil {
					return err
				}
				cfg.SourceID = n
			case "interval":
				n, err := parseIntRange(val, 1, 3600, "interval")
				if err != nil {
					return err
				}
				cfg.Interval = n
			}
		}
		c.NormalizeTelemetry()
		c.Telemetry.IPFIX = cfg
		return nil
	case "syslog":
		if len(args) < 2 {
			return fmt.Errorf("usage: set telemetry syslog host <host> port <port> [protocol <udp|tcp>] [facility <name>]")
		}
		cfg := c.Telemetry.Syslog
		if cfg == nil {
			cfg = &SyslogConfig{}
		}
		i := 1
		for i < len(args) {
			kw, err := resolveKeyword(args[i], "host", "server", "port", "protocol", "facility")
			if err != nil {
				return err
			}
			if i+1 >= len(args) {
				return fmt.Errorf("missing value for %s", kw)
			}
			val := args[i+1]
			i += 2
			switch kw {
			case "host", "server":
				cfg.Host = val
			case "port":
				n, err := parseIntRange(val, 1, 65535, "port")
				if err != nil {
					return err
				}
				cfg.Port = n
			case "protocol":
				proto, err := resolveKeyword(val, "udp", "tcp")
				if err != nil {
					return err
				}
				cfg.Protocol = proto
			case "facility":
				fac, err := resolveKeyword(val, syslogFacilities...)
				if err != nil {
					return err
				}
				cfg.Facility = fac
			}
		}
		c.NormalizeTelemetry()
		c.Telemetry.Syslog = cfg
		return nil
	}
	return nil
}

func (c *Config) deleteTelemetry(args []string) error {
	if c.Telemetry == nil {
		return nil
	}
	if len(args) == 0 {
		c.Telemetry = nil
		return nil
	}
	kind, err := resolveKeyword(args[0], "ipfix", "syslog")
	if err != nil {
		return err
	}
	switch kind {
	case "ipfix":
		c.Telemetry.IPFIX = nil
	case "syslog":
		c.Telemetry.Syslog = nil
	}
	if c.Telemetry.IPFIX == nil && c.Telemetry.Syslog == nil {
		c.Telemetry = nil
	}
	return nil
}

// sortedTelemetryKeys is kept for deterministic helper usage in tests.
func sortedTelemetryKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
