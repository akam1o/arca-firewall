package netconf

import (
	"encoding/xml"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestLogicalSystemXMLRoundTrip(t *testing.T) {
	c := config.NewDefault()
	for _, line := range []string{
		"set system security-profile gold policy maximum 10 reserved 2",
		"set system security-profile gold flow-session maximum 1000",
		"set system security-profile gold logical-system LS1",
		"set system security-profile base zone maximum 8",
		"set system security-profile base root-logical-system",
		"set system login class ls1-admin logical-system LS1",
		"set system login user alice class ls1-admin",
		"set security zones security-zone trust interfaces eth0",
		"set logical-systems LS1 interfaces eth1 unit 0",
		"set logical-systems LS1 interfaces eth2 unit 100",
		"set logical-systems LS1 security zones security-zone trust interfaces eth1",
		"set logical-systems LS1 security zones security-zone untrust interfaces eth2.100",
		"set logical-systems LS1 security address-book global address web 10.1.0.10/32",
		"set logical-systems LS1 applications application app8080 protocol tcp destination-port 8080",
		"set logical-systems LS1 security policies from-zone trust to-zone untrust policy p match source-address any destination-address web application app8080",
		"set logical-systems LS1 security policies from-zone trust to-zone untrust policy p then permit",
		"set logical-systems LS1 security nat source rule-set rs from zone trust",
		"set logical-systems LS1 security nat source rule-set rs to zone untrust",
		"set logical-systems LS1 security nat source rule-set rs rule r1 match source-address 10.1.0.0/24",
		"set logical-systems LS1 security nat source rule-set rs rule r1 then source-nat interface",
		"set logical-systems LS1 routing-options static route 0.0.0.0/0 next-hop 10.2.0.1",
		"set logical-systems LS2 interfaces eth3 unit 0",
		"set logical-systems LS2 security zones security-zone trust interfaces eth3",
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
	var x XMLConfig
	if err := xml.Unmarshal(raw, &x); err != nil {
		t.Fatal(err)
	}
	back := ConfigFromXML(x)
	if err := back.Validate(); err != nil {
		t.Fatalf("round-trip validate: %v", err)
	}
	if back.RenderSet() != c.RenderSet() {
		t.Fatalf("XML round-trip changed config:\nwant:\n%s\ngot:\n%s", c.RenderSet(), back.RenderSet())
	}
	// A configuration without logical systems has none of the elements.
	raw, err = xml.Marshal(ConfigToXML(config.NewDefault()))
	if err != nil {
		t.Fatal(err)
	}
	for _, element := range []string{"logical-systems", "security-profiles", "<login"} {
		if strings.Contains(string(raw), element) {
			t.Errorf("%s in the XML of a configuration without it", element)
		}
	}
}
