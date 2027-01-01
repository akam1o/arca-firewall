package config

import (
	"strings"
	"testing"
)

func TestPolicyFirstMatchAndNATTranslationEquivalence(t *testing.T) {
	c := NewDefault()
	c.EnsureDefaults()
	for _, cmd := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set interfaces eth1 zone trust",
		"set interfaces eth2 zone untrust",
		"set security policies from-zone trust to-zone untrust policy p-first match protocol tcp destination-port 443 source-address 192.0.2.0/24",
		"set security policies from-zone trust to-zone untrust policy p-first then permit",
		"set security policies from-zone trust to-zone untrust policy p-second match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy p-second then deny",
		"set security policies from-zone trust to-zone untrust policy p-third match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy p-third then permit",
		"set security nat source rule-set rs1 from zone trust to zone untrust",
		"set security nat source rule-set rs1 rule r1 match destination-address 198.51.100.0/24 then source-nat pool web-pool",
		"set security nat source rule-set rs1 rule r2 match destination-address 0.0.0.0/0 then source-nat pool web-pool",
		"set security nat source pool web-pool address 198.51.100.10",
	} {
		if err := c.Set(strings.Fields(cmd)[1:]); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	q := FlowQuery{FromZone: "trust", ToZone: "untrust", Protocol: "tcp", Source: "192.0.2.10", Destination: "198.51.100.10", DestinationPort: 443}
	res := c.MatchFlow(q)
	if res.Action != "permit" || res.Winner == nil || res.Winner.Name != "p-first" {
		t.Fatalf("first-match policy result: %+v", res)
	}
	if len(res.Matches) != 3 {
		t.Fatalf("expected 3 matching rules, got %d", len(res.Matches))
	}
	trace, err := c.TraceFlow(TraceQuery{InInterface: "eth1", ToZone: "untrust", Protocol: "tcp", Source: "192.0.2.10", SourcePort: 40000, Destination: "198.51.100.10", DestinationPort: 443})
	if err != nil || trace.Action != "permit" || trace.NATRule == "" {
		t.Fatalf("translation trace: %+v", trace)
	}
	// Adding many rules in other zone pairs / non-matching matches must not change
	// first-match or translation results.
	for i := 0; i < 50; i++ {
		port := 10000 + i
		cmd := "set security policies from-zone trust to-zone untrust policy extra" + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26)) + " match protocol tcp destination-port " + itoa(port)
		if err := c.Set(strings.Fields(cmd)[1:]); err != nil {
			t.Fatal(err)
		}
		if err := c.Set([]string{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "extra" + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26)), "then", "deny"}); err != nil {
			t.Fatal(err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	res2 := c.MatchFlow(q)
	if res2.Action != res.Action || res2.Winner.Name != res.Winner.Name || len(res2.Matches) != len(res.Matches) {
		t.Fatalf("policy equivalence broken: %+v vs %+v", res, res2)
	}
	trace2, err := c.TraceFlow(TraceQuery{InInterface: "eth1", ToZone: "untrust", Protocol: "tcp", Source: "192.0.2.10", SourcePort: 40000, Destination: "198.51.100.10", DestinationPort: 443})
	if err != nil || trace2.Action != trace.Action || trace2.NATRule != trace.NATRule || trace2.TranslatedSource != trace.TranslatedSource {
		t.Fatalf("NAT equivalence broken: %+v vs %+v", trace, trace2)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
