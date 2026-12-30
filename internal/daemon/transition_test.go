package daemon

import (
	"strings"
	"testing"
)

func TestTransitionDaemonStatusAndMetrics(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	base := strings.Join([]string{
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
	}, "\n")
	if _, err := e.LoadFor("", "load set", base); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	out, err := e.Execute("show security nat64", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"NAT64: enabled", "Prefix: 64:ff9b::/96", "Inside interface: host-eth1", "DNS64: enabled (prefix 64:ff9b::/96)", "203.0.113.10", "web", "2001:db8:64::10", "192.0.2.10"} {
		if !strings.Contains(out, want) {
			t.Errorf("show security nat64 missing %q:\n%s", want, out)
		}
	}
	out, err = e.Execute("show security nptv6", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "site") || !strings.Contains(out, "host-eth3") || !strings.Contains(out, "fd00:1::/48") {
		t.Fatalf("show security nptv6:\n%s", out)
	}
	out, err = e.Execute("show security cgnat", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"cgn1", "10.0.0.0/30", "203.0.113.10-203.0.113.11", "64", "inside->outside", "capacity=4"} {
		if !strings.Contains(out, want) {
			t.Errorf("show security cgnat missing %q:\n%s", want, out)
		}
	}
	metrics, err := e.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"arca_firewall_nat64_enabled 1",
		"arca_firewall_nptv6_bindings 1",
		"arca_firewall_cgnat_rules 1",
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics missing %q:\n%s", want, metrics)
		}
	}
}
