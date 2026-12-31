package config

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

const DefaultPKIWarnDays = 30

// PKIConfig holds CA bundles/CRLs and local certificate/key pairs.
type PKIConfig struct {
	CAs          map[string]*PKICA          `json:"cas,omitempty"`
	Certificates map[string]*PKICertificate `json:"certificates,omitempty"`
}

// PKICA configures a trusted CA bundle and optional CRL file.
type PKICA struct {
	CertificateFile string `json:"certificate_file"`
	CRLFile         string `json:"crl_file,omitempty"`
	WarnDays        int    `json:"warn_days,omitempty"`
}

// PKICertificate configures a local certificate/key pair used by management
// services or VPNs.
type PKICertificate struct {
	CertificateFile string   `json:"certificate_file"`
	PrivateKeyFile  string   `json:"private_key_file"`
	CA              string   `json:"ca,omitempty"`
	CRLFile         string   `json:"crl_file,omitempty"`
	WarnDays        int      `json:"warn_days,omitempty"`
	Services        []string `json:"services,omitempty"`
}

var pkiServices = []string{"web", "rest", "vpn", "management", "auth"}

func (c *Config) ensurePKI() *PKIConfig {
	if c.PKI == nil {
		c.PKI = &PKIConfig{}
	}
	if c.PKI.CAs == nil {
		c.PKI.CAs = map[string]*PKICA{}
	}
	if c.PKI.Certificates == nil {
		c.PKI.Certificates = map[string]*PKICertificate{}
	}
	return c.PKI
}

func (p *PKIConfig) Empty() bool {
	return p == nil || (len(p.CAs) == 0 && len(p.Certificates) == 0)
}

func validatePKIPath(label, value string, required bool) error {
	if value == "" {
		if required {
			return fmt.Errorf("%s is required", label)
		}
		return nil
	}
	if strings.ContainsAny(value, " \t\r\n") {
		return fmt.Errorf("%s must not contain whitespace", label)
	}
	if !filepath.IsAbs(value) {
		return fmt.Errorf("%s must be an absolute path", label)
	}
	return nil
}

func (c *Config) setSecurityPKI(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: set security pki ca <name> certificate <file> [crl <file>] [warn-days <n>] | local <name> certificate <file> private-key <file> [ca <name>] [crl <file>] [warn-days <n>] [service <web|rest|vpn|management|auth>]")
	}
	kind, err := resolveKeyword(args[0], "ca", "local")
	if err != nil {
		return err
	}
	name := args[1]
	if !identRe.MatchString(name) {
		return fmt.Errorf("invalid pki %s name %q", kind, name)
	}
	p := c.ensurePKI()
	switch kind {
	case "ca":
		ca := p.CAs[name]
		if ca == nil {
			ca = &PKICA{WarnDays: DefaultPKIWarnDays}
		}
		rest := args[2:]
		for i := 0; i < len(rest); {
			kw, err := resolveKeyword(rest[i], "certificate", "crl", "warn-days")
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
			case "certificate":
				ca.CertificateFile = val
			case "crl":
				ca.CRLFile = val
			case "warn-days":
				n, err := parseIntRange(val, 0, 3650, "warn-days")
				if err != nil {
					return err
				}
				ca.WarnDays = n
			}
		}
		p.CAs[name] = ca
		return nil
	case "local":
		cert := p.Certificates[name]
		if cert == nil {
			cert = &PKICertificate{WarnDays: DefaultPKIWarnDays}
		}
		rest := args[2:]
		for i := 0; i < len(rest); {
			kw, err := resolveKeyword(rest[i], "certificate", "private-key", "key", "ca", "crl", "warn-days", "service")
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
			case "certificate":
				cert.CertificateFile = val
			case "private-key", "key":
				cert.PrivateKeyFile = val
			case "ca":
				cert.CA = val
			case "crl":
				cert.CRLFile = val
			case "warn-days":
				n, err := parseIntRange(val, 0, 3650, "warn-days")
				if err != nil {
					return err
				}
				cert.WarnDays = n
			case "service":
				svc, err := resolveKeyword(strings.ToLower(val), pkiServices...)
				if err != nil {
					return err
				}
				found := false
				for _, existing := range cert.Services {
					if existing == svc {
						found = true
					}
				}
				if !found {
					cert.Services = append(cert.Services, svc)
				}
			}
		}
		p.Certificates[name] = cert
		return nil
	}
	return nil
}

func (c *Config) deleteSecurityPKI(args []string) error {
	if c.PKI == nil {
		return nil
	}
	if len(args) != 2 {
		return fmt.Errorf("usage: delete security pki ca|local <name>")
	}
	kind, err := resolveKeyword(args[0], "ca", "local")
	if err != nil {
		return err
	}
	switch kind {
	case "ca":
		if _, ok := c.PKI.CAs[args[1]]; !ok {
			return fmt.Errorf("pki ca %q not found", args[1])
		}
		delete(c.PKI.CAs, args[1])
	case "local":
		if _, ok := c.PKI.Certificates[args[1]]; !ok {
			return fmt.Errorf("pki local %q not found", args[1])
		}
		delete(c.PKI.Certificates, args[1])
	}
	if c.PKI.Empty() {
		c.PKI = nil
	}
	return nil
}

func (c *Config) normalizePKI() {
	if c.PKI == nil {
		return
	}
	for _, ca := range c.PKI.CAs {
		if ca == nil {
			continue
		}
		ca.CertificateFile = strings.TrimSpace(ca.CertificateFile)
		ca.CRLFile = strings.TrimSpace(ca.CRLFile)
		if ca.WarnDays == 0 {
			ca.WarnDays = DefaultPKIWarnDays
		}
	}
	for _, cert := range c.PKI.Certificates {
		if cert == nil {
			continue
		}
		cert.CertificateFile = strings.TrimSpace(cert.CertificateFile)
		cert.PrivateKeyFile = strings.TrimSpace(cert.PrivateKeyFile)
		cert.CA = strings.TrimSpace(cert.CA)
		cert.CRLFile = strings.TrimSpace(cert.CRLFile)
		if cert.WarnDays == 0 {
			cert.WarnDays = DefaultPKIWarnDays
		}
		seen := map[string]bool{}
		var svcs []string
		for _, svc := range cert.Services {
			svc = strings.ToLower(strings.TrimSpace(svc))
			if svc != "" && !seen[svc] {
				seen[svc] = true
				svcs = append(svcs, svc)
			}
		}
		sort.Strings(svcs)
		cert.Services = svcs
	}
}

func (c Config) validatePKI() error {
	if c.PKI == nil {
		return nil
	}
	for name, ca := range c.PKI.CAs {
		where := fmt.Sprintf("pki ca %q", name)
		if !identRe.MatchString(name) {
			return fmt.Errorf("%s: invalid name", where)
		}
		if ca == nil {
			return fmt.Errorf("%s: empty configuration", where)
		}
		if err := validatePKIPath("certificate", ca.CertificateFile, true); err != nil {
			return fmt.Errorf("%s: %v", where, err)
		}
		if err := validatePKIPath("crl", ca.CRLFile, false); err != nil {
			return fmt.Errorf("%s: %v", where, err)
		}
		if ca.WarnDays < 0 || ca.WarnDays > 3650 {
			return fmt.Errorf("%s: warn-days must be 0..3650", where)
		}
	}
	for name, cert := range c.PKI.Certificates {
		where := fmt.Sprintf("pki local %q", name)
		if !identRe.MatchString(name) {
			return fmt.Errorf("%s: invalid name", where)
		}
		if cert == nil {
			return fmt.Errorf("%s: empty configuration", where)
		}
		if err := validatePKIPath("certificate", cert.CertificateFile, true); err != nil {
			return fmt.Errorf("%s: %v", where, err)
		}
		if err := validatePKIPath("private-key", cert.PrivateKeyFile, true); err != nil {
			return fmt.Errorf("%s: %v", where, err)
		}
		if err := validatePKIPath("crl", cert.CRLFile, false); err != nil {
			return fmt.Errorf("%s: %v", where, err)
		}
		if cert.CA != "" {
			if !identRe.MatchString(cert.CA) {
				return fmt.Errorf("%s: invalid ca name %q", where, cert.CA)
			}
			if _, ok := c.PKI.CAs[cert.CA]; !ok {
				return fmt.Errorf("%s: references undefined ca %q", where, cert.CA)
			}
		}
		if cert.WarnDays < 0 || cert.WarnDays > 3650 {
			return fmt.Errorf("%s: warn-days must be 0..3650", where)
		}
		for _, svc := range cert.Services {
			valid := false
			for _, allowed := range pkiServices {
				if svc == allowed {
					valid = true
				}
			}
			if !valid {
				return fmt.Errorf("%s: unsupported service %q", where, svc)
			}
		}
	}
	return nil
}

// RenderPKISet renders set commands for security pki.
func (c Config) RenderPKISet() string {
	if c.PKI == nil || c.PKI.Empty() {
		return ""
	}
	var b strings.Builder
	for _, name := range sortedKeys(c.PKI.CAs) {
		ca := c.PKI.CAs[name]
		if ca == nil {
			continue
		}
		fmt.Fprintf(&b, "set security pki ca %s certificate %s", name, ca.CertificateFile)
		if ca.CRLFile != "" {
			fmt.Fprintf(&b, " crl %s", ca.CRLFile)
		}
		if ca.WarnDays != 0 && ca.WarnDays != DefaultPKIWarnDays {
			fmt.Fprintf(&b, " warn-days %d", ca.WarnDays)
		}
		b.WriteByte('\n')
	}
	for _, name := range sortedKeys(c.PKI.Certificates) {
		cert := c.PKI.Certificates[name]
		if cert == nil {
			continue
		}
		fmt.Fprintf(&b, "set security pki local %s certificate %s private-key %s", name, cert.CertificateFile, cert.PrivateKeyFile)
		if cert.CA != "" {
			fmt.Fprintf(&b, " ca %s", cert.CA)
		}
		if cert.CRLFile != "" {
			fmt.Fprintf(&b, " crl %s", cert.CRLFile)
		}
		if cert.WarnDays != 0 && cert.WarnDays != DefaultPKIWarnDays {
			fmt.Fprintf(&b, " warn-days %d", cert.WarnDays)
		}
		for _, svc := range cert.Services {
			fmt.Fprintf(&b, " service %s", svc)
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func (c Config) renderPKIHuman(b *strings.Builder) {
	if c.PKI == nil || c.PKI.Empty() {
		return
	}
	b.WriteString("    pki {\n")
	for _, name := range sortedKeys(c.PKI.CAs) {
		ca := c.PKI.CAs[name]
		if ca == nil {
			continue
		}
		fmt.Fprintf(b, "        ca %s {\n            certificate %s;\n", name, ca.CertificateFile)
		if ca.CRLFile != "" {
			fmt.Fprintf(b, "            crl %s;\n", ca.CRLFile)
		}
		fmt.Fprintf(b, "            warn-days %d;\n        }\n", ca.WarnDays)
	}
	for _, name := range sortedKeys(c.PKI.Certificates) {
		cert := c.PKI.Certificates[name]
		if cert == nil {
			continue
		}
		fmt.Fprintf(b, "        local %s {\n            certificate %s;\n            private-key %s;\n", name, cert.CertificateFile, cert.PrivateKeyFile)
		if cert.CA != "" {
			fmt.Fprintf(b, "            ca %s;\n", cert.CA)
		}
		if cert.CRLFile != "" {
			fmt.Fprintf(b, "            crl %s;\n", cert.CRLFile)
		}
		fmt.Fprintf(b, "            warn-days %d;\n", cert.WarnDays)
		for _, svc := range cert.Services {
			fmt.Fprintf(b, "            service %s;\n", svc)
		}
		b.WriteString("        }\n")
	}
	b.WriteString("    }\n")
}
