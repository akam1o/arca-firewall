package netconf

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestSNMPConfigXMLRoundTrip(t *testing.T) {
	c := config.NewDefault()
	for _, line := range []string{
		"set system snmp enabled true",
		"set system snmp listen 127.0.0.1:1161",
		"set system snmp engine-id 80001f8880a1b2c3d4e5f6",
		"set system snmp v3 user monitor auth-protocol SHA-256 auth-password authpass123 priv-protocol AES priv-password privpass123 security-level authPriv",
	} {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	back := ConfigFromXML(ConfigToXML(c))
	back.Normalize()
	if err := back.Validate(); err != nil {
		t.Fatalf("round-trip validate: %v", err)
	}
	if back.RenderSet() != c.RenderSet() {
		t.Fatalf("XML round-trip changed config:\nwant:\n%s\ngot:\n%s", c.RenderSet(), back.RenderSet())
	}
	if !strings.Contains(back.RenderSet(), "set system snmp v3 user monitor auth-protocol SHA-256") {
		t.Fatalf("missing SNMP user in round-trip:\n%s", back.RenderSet())
	}
}
