package netconf

import (
	"encoding/xml"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestSourceNATInterfaceXMLRoundTrip(t *testing.T) {
	c := config.NewDefault()
	for _, line := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security nat source rule-set out from zone trust",
		"set security nat source rule-set out to zone untrust",
		"set security nat source rule-set out rule iface match source-address 192.0.2.0/24",
		"set security nat source rule-set out rule iface then source-nat interface port-range 20000-20999",
		"set security nat source rule-set out rule fixed match source-address 192.0.3.0/24",
		"set security nat source rule-set out rule fixed then source-nat address 198.51.100.1",
	} {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	raw, err := xml.Marshal(ConfigToXML(c))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(raw), `translate-source-interface="true"`); n != 1 {
		t.Fatalf("the attribute appears %d times, want once on the interface rule:\n%s", n, raw)
	}
	var x XMLConfig
	if err := xml.Unmarshal(raw, &x); err != nil {
		t.Fatal(err)
	}
	back := ConfigFromXML(x)
	back.Normalize()
	if err := back.Validate(); err != nil {
		t.Fatalf("round-trip validate: %v", err)
	}
	if back.RenderSet() != c.RenderSet() {
		t.Fatalf("XML round-trip changed config:\nwant:\n%s\ngot:\n%s", c.RenderSet(), back.RenderSet())
	}
}
