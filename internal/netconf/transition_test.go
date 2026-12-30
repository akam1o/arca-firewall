package netconf

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestTransitionConfigXMLRoundTrip(t *testing.T) {
	c := config.NewDefault()
	for _, line := range []string{
		"set security zones security-zone inside",
		"set security zones security-zone outside",
		"set security zones security-zone v6",
		"set interfaces host-eth1 unit 0 zone inside",
		"set interfaces host-eth2 unit 0 zone outside",
		"set interfaces host-eth3 unit 0 zone v6",
		"set security nat64 prefix 64:ff9b::/96",
		"set security nat64 pool 203.0.113.10-203.0.113.12",
		"set security nat64 inside-interface host-eth1",
		"set security nat64 outside-interface host-eth2",
		"set security nat64 static-bib web ipv6 2001:db8:64::10 ipv6-port 80 ipv4 192.0.2.10 ipv4-port 8080 protocol tcp",
		"set security nat64 dns64",
		"set security nptv6 binding site interface host-eth3 internal fd00:1::/48 external 2001:db8:1::/48",
		"set security cgnat rule cgn1 inside-prefix 10.0.0.0/30 outside-pool 203.0.113.10-203.0.113.11 block-size 64 from-zone inside to-zone outside",
	} {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatal(err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	got := ConfigFromXML(ConfigToXML(c))
	got.Normalize()
	if err := got.Validate(); err != nil {
		t.Fatal(err)
	}
	if got.RenderSet() != c.RenderSet() {
		t.Fatalf("XML round-trip changed config:\nwant:\n%s\ngot:\n%s", c.RenderSet(), got.RenderSet())
	}
	if !strings.Contains(got.RenderSet(), "set security nat64 prefix 64:ff9b::/96") || !strings.Contains(got.RenderSet(), "set security nptv6 binding site") || !strings.Contains(got.RenderSet(), "set security cgnat rule cgn1") {
		t.Fatalf("missing transition config in round-trip:\n%s", got.RenderSet())
	}
}
