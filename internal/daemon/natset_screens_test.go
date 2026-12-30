package daemon

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/dataplane"
)

func TestShowSecurityScreenAndNATRuleSets(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	base := strings.Join([]string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone mgmt",
		"set interfaces eth0 zone mgmt",
		"set security screen ids-option edge tcp syn-flood attack-threshold 100",
		"set security screen ids-option edge icmp ping-of-death",
		"set security zones security-zone trust screen edge",
		"set security zones security-zone untrust screen edge",
		"set security zones security-zone mgmt host-inbound-traffic system-services ssh",
		"set security zones security-zone mgmt host-inbound-traffic protocols tcp",
		"set security nat source rule-set rs1 from zone trust",
		"set security nat source rule-set rs1 to zone untrust",
		"set security nat source rule-set rs1 rule r1 match source-address 192.0.2.0/24 protocol tcp destination-port 443",
		"set security nat source rule-set rs1 rule r1 then source-nat address 198.51.100.1",
		"set security policies from-zone mgmt to-zone local policy allow-ssh match protocol tcp destination-port 22",
		"set security policies from-zone mgmt to-zone local policy allow-ssh then permit",
	}, "\n")
	if _, err := e.LoadFor("", "load set", base); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	dp.counters = map[string]uint64{dataplane.ZoneCounterKey("trust", "screen-drops"): 7}
	out, err := e.Execute("show security screen", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"edge", "trust,untrust", "tcp syn-flood attack-threshold 100", "icmp ping-of-death"} {
		if !strings.Contains(out, want) {
			t.Errorf("show security screen missing %q:\n%s", want, out)
		}
	}
	out, err = e.Execute("show security nat", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "r1") || !strings.Contains(out, "snat") {
		t.Errorf("show security nat missing rule-set rule:\n%s", out)
	}
	metrics, err := e.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(metrics, `arca_firewall_zone_drops_total{zone="trust",reason="screen"} 7`) {
		t.Errorf("metrics missing screen drops:\n%s", metrics)
	}
}
