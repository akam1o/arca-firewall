package config

import (
	"strings"
	"testing"
)

func TestSecurityPKIConfigParseRenderValidate(t *testing.T) {
	c := NewDefault()
	c.EnsureDefaults()
	cmds := []string{
		"set security pki ca root certificate /etc/arca/root-ca.pem crl /etc/arca/root.crl warn-days 30",
		"set security pki local web certificate /etc/arca/web.pem private-key /etc/arca/web.key ca root crl /etc/arca/web.crl warn-days 14 service web service rest",
		"set security pki local vpn certificate /etc/arca/vpn.pem private-key /etc/arca/vpn.key ca root service vpn",
	}
	for _, cmd := range cmds {
		if err := c.Set(strings.Fields(cmd)[1:]); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.PKI == nil || len(c.PKI.CAs) != 1 || len(c.PKI.Certificates) != 2 {
		t.Fatalf("PKI config: %+v", c.PKI)
	}
	web := c.PKI.Certificates["web"]
	if web == nil || web.CA != "root" || web.WarnDays != 14 || strings.Join(web.Services, ",") != "rest,web" || web.CRLFile != "/etc/arca/web.crl" {
		t.Fatalf("web cert: %+v", web)
	}
	vpn := c.PKI.Certificates["vpn"]
	if vpn == nil || vpn.WarnDays != DefaultPKIWarnDays || strings.Join(vpn.Services, ",") != "vpn" {
		t.Fatalf("vpn cert: %+v", vpn)
	}
	set := c.RenderSet()
	for _, want := range []string{
		"set security pki ca root certificate /etc/arca/root-ca.pem crl /etc/arca/root.crl",
		"set security pki local web certificate /etc/arca/web.pem private-key /etc/arca/web.key ca root crl /etc/arca/web.crl warn-days 14 service rest service web",
		"set security pki local vpn certificate /etc/arca/vpn.pem private-key /etc/arca/vpn.key ca root service vpn",
	} {
		if !strings.Contains(set, want) {
			t.Errorf("RenderSet missing %q:\n%s", want, set)
		}
	}
	human := c.Render()
	for _, want := range []string{"pki {", "ca root {", "local web {", "private-key /etc/arca/web.key ca root", "service rest service web;"} {
		if !strings.Contains(human, want) {
			t.Errorf("Render missing %q:\n%s", want, human)
		}
	}
	c2 := NewDefault()
	c2.EnsureDefaults()
	for _, line := range strings.Split(strings.TrimSpace(set), "\n") {
		if !strings.HasPrefix(line, "set security pki ") {
			continue
		}
		if err := c2.Set(strings.Fields(line)[1:]); err != nil {
			t.Fatalf("replay %q: %v", line, err)
		}
	}
	c2.Normalize()
	if err := c2.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := c2.PKI.Certificates["web"]; got == nil || got.WarnDays != 14 || strings.Join(got.Services, ",") != "rest,web" {
		t.Fatalf("round-tripped PKI: %+v", c2.PKI)
	}
	if err := c2.Delete([]string{"security", "pki", "local", "web"}); err != nil {
		t.Fatal(err)
	}
	if err := c2.Delete([]string{"security", "pki", "local", "vpn"}); err != nil {
		t.Fatal(err)
	}
	if err := c2.Delete([]string{"security", "pki", "ca", "root"}); err != nil {
		t.Fatal(err)
	}
	if c2.PKI != nil {
		t.Fatalf("empty PKI should be nil: %+v", c2.PKI)
	}
	bad := c.Clone()
	bad.PKI.Certificates["web"].CA = "missing"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "undefined ca") {
		t.Fatalf("undefined CA validation: %v", err)
	}
	bad = c.Clone()
	bad.PKI.CAs["root"].CertificateFile = "relative.pem"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "absolute path") {
		t.Fatalf("relative path validation: %v", err)
	}
	bad = c.Clone()
	bad.PKI.Certificates["web"].PrivateKeyFile = ""
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "private-key is required") {
		t.Fatalf("missing key validation: %v", err)
	}
	bad = c.Clone()
	bad.PKI.Certificates["web"].Services = []string{"bogus"}
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "unsupported service") {
		t.Fatalf("service validation: %v", err)
	}
}
