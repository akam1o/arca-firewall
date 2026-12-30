package config

import (
	"strings"
	"testing"
)

func TestSNMPConfigParseRenderRoundTripAndDelete(t *testing.T) {
	c := NewDefault()
	applyLines(t, &c,
		"set system snmp enabled true",
		"set system snmp listen 127.0.0.1:1161",
		"set system snmp engine-id 80001f8880a1b2c3d4e5f6",
		"set system snmp v3 user monitor auth-protocol SHA-256 auth-password authpass123 priv-protocol AES priv-password privpass123 security-level authPriv",
		"set system snmp v3 user ro auth-protocol SHA auth-password authpass123 priv-protocol NONE security-level authNoPriv",
	)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if c.SNMP == nil || !c.SNMP.Enabled || len(c.SNMP.Users) != 2 || c.SNMP.Users["monitor"].AuthProtocol != "SHA-256" || c.SNMP.Users["monitor"].PrivProtocol != "AES" {
		t.Fatalf("unexpected snmp config: %+v", c.SNMP)
	}
	human := c.Render()
	if strings.Contains(human, "authpass123") || strings.Contains(human, "privpass123") {
		t.Fatalf("human render leaked SNMP secret:\n%s", human)
	}
	set := c.RenderSet()
	for _, want := range []string{
		"set system snmp enabled true",
		"set system snmp listen 127.0.0.1:1161",
		"set system snmp engine-id 80001f8880a1b2c3d4e5f6",
		"set system snmp v3 user monitor auth-protocol SHA-256 auth-password authpass123 priv-protocol AES priv-password privpass123 security-level authPriv",
	} {
		if !strings.Contains(set, want) {
			t.Errorf("RenderSet missing %q:\n%s", want, set)
		}
	}
	loaded := NewDefault()
	applyLines(t, &loaded, strings.Split(strings.TrimSpace(set), "\n")...)
	loaded.Normalize()
	if err := loaded.Validate(); err != nil {
		t.Fatalf("round-trip validate: %v", err)
	}
	if loaded.RenderSet() != set {
		t.Fatalf("round-trip changed RenderSet:\nwant:\n%s\ngot:\n%s", set, loaded.RenderSet())
	}
	cloned := c.Clone()
	cloned.SNMP.Users["monitor"].AuthPassword = "changed"
	if c.SNMP.Users["monitor"].AuthPassword != "authpass123" {
		t.Fatal("Clone shared SNMP users")
	}
	applyLines(t, &c, "delete system snmp v3 user ro", "delete system snmp engine-id")
	if c.SNMP.Users["ro"] != nil || c.SNMP.EngineID != "" {
		t.Fatalf("delete snmp failed: %+v", c.SNMP)
	}
	applyLines(t, &c, "delete system snmp")
	if c.SNMP != nil {
		t.Fatalf("delete system snmp failed: %+v", c.SNMP)
	}
}

func TestSNMPConfigValidationFailures(t *testing.T) {
	base := NewDefault()
	applyLines(t, &base,
		"set system snmp enabled true",
		"set system snmp v3 user monitor auth-protocol SHA auth-password authpass123 priv-protocol AES priv-password privpass123 security-level authPriv",
	)
	base.Normalize()
	if err := base.Validate(); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		edit func(*Config)
	}{
		{"bad listen", func(c *Config) { c.SNMP.Listen = "not-an-address" }},
		{"bad engine id", func(c *Config) { c.SNMP.EngineID = "zz" }},
		{"short auth", func(c *Config) { c.SNMP.Users["monitor"].AuthPassword = "short" }},
		{"bad auth protocol", func(c *Config) { c.SNMP.Users["monitor"].AuthProtocol = "MD5" }},
		{"bad priv protocol", func(c *Config) { c.SNMP.Users["monitor"].PrivProtocol = "DES" }},
		{"authPriv missing priv", func(c *Config) { c.SNMP.Users["monitor"].PrivPassword = "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base.Clone()
			tc.edit(&c)
			if err := c.Validate(); err == nil {
				t.Fatal("expected validation failure")
			}
		})
	}
}
