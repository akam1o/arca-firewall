package dataplane_test

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/dataplane"
	"github.com/akam1o/arca-firewall/internal/netconf"
)

func natConfig(t *testing.T, lines ...string) config.Config {
	t.Helper()
	c := config.NewDefault()
	base := []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
	}
	for _, line := range append(base, lines...) {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

func natLines(c config.Config) []string {
	var out []string
	for _, line := range strings.Split(dataplane.RenderVPPConfig(c), "\n") {
		switch strings.SplitN(line, " ", 2)[0] {
		case "SNAT", "SNAT_POOL", "SNAT_IFACE", "TWICE", "STATIC", "DNAT":
			out = append(out, line)
		}
	}
	return out
}

func TestSourceNATWithoutPortRangeTranslatesIntoTheDefaultRange(t *testing.T) {
	for _, tc := range []struct {
		name  string
		lines []string
		want  string
	}{
		{"address", []string{
			"set security nat source rule-set rs from zone trust",
			"set security nat source rule-set rs to zone untrust",
			"set security nat source rule-set rs rule r match source-address 192.0.2.0/24",
			"set security nat source rule-set rs rule r then source-nat address 198.51.100.9",
		}, "SNAT r trust untrust any 0 192.0.2.0/24 any 198.51.100.9 1024 65535"},
		{"address with its own range", []string{
			"set security nat source rule-set rs from zone trust",
			"set security nat source rule-set rs to zone untrust",
			"set security nat source rule-set rs rule r match source-address 192.0.2.0/24",
			"set security nat source rule-set rs rule r then source-nat address 198.51.100.9 port-range 20000-20999",
		}, "SNAT r trust untrust any 0 192.0.2.0/24 any 198.51.100.9 20000 20999"},
		{"pool", []string{
			"set security nat source pool p address 198.51.100.1",
			"set security nat source pool p address 198.51.100.2",
			"set security nat source rule-set rs from zone trust",
			"set security nat source rule-set rs to zone untrust",
			"set security nat source rule-set rs rule r match source-address 192.0.2.0/24",
			"set security nat source rule-set rs rule r then source-nat pool p",
		}, "SNAT_POOL r trust untrust any 0 192.0.2.0/24 any 198.51.100.1,198.51.100.2 1024 65535"},
		{"pool with its own range", []string{
			"set security nat source pool p address 198.51.100.1",
			"set security nat pool p port-range 30000-30099",
			"set security nat source rule-set rs from zone trust",
			"set security nat source rule-set rs to zone untrust",
			"set security nat source rule-set rs rule r match source-address 192.0.2.0/24",
			"set security nat source rule-set rs rule r then source-nat pool p",
		}, "SNAT_POOL r trust untrust any 0 192.0.2.0/24 any 198.51.100.1 30000 30099"},
		{"interface", []string{
			"set security nat source rule-set rs from zone trust",
			"set security nat source rule-set rs to zone untrust",
			"set security nat source rule-set rs rule r match source-address 192.0.2.0/24",
			"set security nat source rule-set rs rule r then source-nat interface",
		}, "SNAT_IFACE r trust untrust any 0 192.0.2.0/24 any 1024 65535"},
		{"interface with its own range", []string{
			"set security nat source rule-set rs from zone trust",
			"set security nat source rule-set rs to zone untrust",
			"set security nat source rule-set rs rule r match source-address 192.0.2.0/24 destination-address 203.0.113.0/24 protocol tcp destination-port 443",
			"set security nat source rule-set rs rule r then source-nat interface port-range 20000-20999",
		}, "SNAT_IFACE r trust untrust tcp 443 192.0.2.0/24 203.0.113.0/24 20000 20999"},
		{"twice", []string{
			"set security nat twice t from-zone trust to-zone untrust protocol tcp destination-port 8080 destination-address 203.0.113.10 translate source 192.0.2.1 translate destination 10.0.0.20 translate-port 80",
		}, "TWICE t trust untrust tcp 8080 any 203.0.113.10/32 192.0.2.1 10.0.0.20 80 1024 65535"},
		{"hairpin", []string{
			"set security nat hairpin h from-zone trust to-zone trust protocol tcp destination-port 443 destination-address 198.51.100.10 translate source 192.0.2.1 translate destination 10.0.0.30",
		}, "TWICE h trust trust tcp 443 any 198.51.100.10/32 192.0.2.1 10.0.0.30 0 1024 65535"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := natLines(natConfig(t, tc.lines...))
			if len(got) != 1 || got[0] != tc.want {
				t.Fatalf("NAT lines = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestStaticAndDestinationNATCarryNoSourcePortRange(t *testing.T) {
	c := natConfig(t,
		"set security nat static rule-set ss from zone untrust",
		"set security nat static rule-set ss to zone trust",
		"set security nat static rule-set ss rule s match destination-address 203.0.113.10",
		"set security nat static rule-set ss rule s then static-nat prefix 192.0.2.40",
		"set security nat destination rule-set ds from zone untrust",
		"set security nat destination rule-set ds to zone trust",
		"set security nat destination rule-set ds rule d match destination-address 198.51.100.10 destination-port 443",
		"set security nat destination rule-set ds rule d then destination-nat address 192.0.2.30 port 8443",
	)
	got := strings.Join(natLines(c), "\n")
	want := "STATIC s trust untrust 192.0.2.40 203.0.113.10\nDNAT d untrust trust any 443 any 198.51.100.10/32 192.0.2.30 8443"
	if got != want {
		t.Fatalf("NAT lines:\n%s\nwant:\n%s", got, want)
	}
	for _, n := range c.NATRules {
		if start, end := c.SNATPortRange(n); start != 0 || end != 0 {
			t.Errorf("%s %s has source port range %d-%d", n.Kind, n.Name, start, end)
		}
	}
}

func TestDefaultSourcePortRangeIsNotWrittenIntoTheConfiguration(t *testing.T) {
	c := natConfig(t,
		"set security nat source pool p address 198.51.100.1",
		"set security nat source rule-set rs from zone trust",
		"set security nat source rule-set rs to zone untrust",
		"set security nat source rule-set rs rule a match source-address 192.0.2.0/24",
		"set security nat source rule-set rs rule a then source-nat address 198.51.100.9",
		"set security nat source rule-set rs rule b match source-address 192.0.3.0/24",
		"set security nat source rule-set rs rule b then source-nat pool p",
		"set security nat twice t from-zone trust to-zone untrust protocol tcp destination-port 8080 destination-address 203.0.113.10 translate source 192.0.2.1 translate destination 10.0.0.20",
	)
	before := c.RenderSet()
	if !strings.Contains(dataplane.RenderVPPConfig(c), " 1024 65535\n") {
		t.Fatal("default range was not rendered for the data plane")
	}
	for _, text := range []string{c.RenderSet(), c.Render()} {
		if strings.Contains(text, "port-range") {
			t.Fatalf("configuration shows a port-range nobody configured:\n%s", text)
		}
	}
	if c.RenderSet() != before {
		t.Fatal("rendering for the data plane changed the configuration")
	}
	stored, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stored), "port_range") {
		t.Fatalf("stored configuration carries the default range:\n%s", stored)
	}

	reloaded := config.NewDefault()
	for _, line := range strings.Split(strings.TrimSpace(before), "\n") {
		if err := reloaded.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	reloaded.Normalize()
	if diff := config.Diff(c, reloaded); diff != "" {
		t.Fatalf("reloading the rendered configuration differs:\n%s", diff)
	}
	viaXML := netconf.ConfigFromXML(netconf.ConfigToXML(c))
	viaXML.Normalize()
	if diff := config.Diff(c, viaXML); diff != "" {
		t.Fatalf("NETCONF XML round trip differs:\n%s", diff)
	}
	if dataplane.RenderVPPConfig(viaXML) != dataplane.RenderVPPConfig(c) {
		t.Fatal("NETCONF XML round trip changes what the data plane receives")
	}
}

func TestNATListingShowsTheEffectiveSourcePortRange(t *testing.T) {
	c := natConfig(t,
		"set security nat source rule-set rs from zone trust",
		"set security nat source rule-set rs to zone untrust",
		"set security nat source rule-set rs rule a match source-address 192.0.2.0/24",
		"set security nat source rule-set rs rule a then source-nat address 198.51.100.9",
		"set security nat static rule-set ss from zone untrust",
		"set security nat static rule-set ss to zone trust",
		"set security nat static rule-set ss rule s match destination-address 203.0.113.10",
		"set security nat static rule-set ss rule s then static-nat prefix 192.0.2.40",
	)
	got := map[string]string{}
	for _, n := range c.NATRules {
		got[n.Name] = c.NATTranslationText(n)
	}
	if got["a"] != "source 198.51.100.9:1024-65535" {
		t.Errorf("source NAT translation = %q", got["a"])
	}
	if strings.Contains(got["s"], "1024") {
		t.Errorf("static NAT translation = %q", got["s"])
	}
}

// The address of source-nat interface is the one the output interface has
// when the session starts, so the configuration of the interface must not
// reach the NAT line: a line with an address would keep translating to it
// after the interface lost it.
func TestSourceNATInterfaceLineCarriesNoAddress(t *testing.T) {
	lines := []string{
		"set interfaces host-eth2 unit 0 family inet address 198.51.100.1/24",
		"set security zones security-zone untrust interfaces host-eth2",
		"set security nat source rule-set rs from zone trust",
		"set security nat source rule-set rs to zone untrust",
		"set security nat source rule-set rs rule r match source-address 192.0.2.0/24",
		"set security nat source rule-set rs rule r then source-nat interface",
	}
	got := natLines(natConfig(t, lines...))
	want := "SNAT_IFACE r trust untrust any 0 192.0.2.0/24 any 1024 65535"
	if len(got) != 1 || got[0] != want {
		t.Fatalf("NAT lines = %q, want %q", got, want)
	}
	moved := natLines(natConfig(t, append(lines,
		"delete interfaces host-eth2 unit 0 family inet address 198.51.100.1/24",
		"set interfaces host-eth2 unit 0 family inet address 198.51.100.77/24",
	)...))
	if len(moved) != 1 || moved[0] != want {
		t.Fatalf("NAT lines after the address change = %q, want %q", moved, want)
	}
}
