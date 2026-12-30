package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func transitionTestConfig(t *testing.T) Config {
	t.Helper()
	c := NewDefault()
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
			t.Fatalf("%s: %v", line, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNAT64NPTv6CGNATConfigRoundTripAndDNS64(t *testing.T) {
	c := transitionTestConfig(t)
	if c.NAT64 == nil || c.NAT64.Prefix != "64:ff9b::/96" || !c.NAT64.DNS64 || len(c.NAT64.Pools) != 1 || len(c.NAT64.StaticBIB) != 1 {
		t.Fatalf("NAT64 config: %+v", c.NAT64)
	}
	// DNS64 AAAA synthesis and inverse extraction use the configured prefix.
	v6, err := NAT64SynthesizeIPv6(c.NAT64.Prefix, "192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	if v6 != "64:ff9b::c000:20a" {
		t.Fatalf("DNS64 synthesis: got %s", v6)
	}
	back, err := NAT64ExtractIPv4(c.NAT64.Prefix, v6)
	if err != nil || back != "192.0.2.10" {
		t.Fatalf("NAT64 extract: %s %v", back, err)
	}
	v6b, err := NAT64SynthesizeIPv6("2001:db8:64::/64", "203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	back, err = NAT64ExtractIPv4("2001:db8:64::/64", v6b)
	if err != nil || back != "203.0.113.9" {
		t.Fatalf("NAT64 /64 round-trip: %s %s %v", v6b, back, err)
	}
	if b := c.NPTv6Bindings["site"]; b == nil || b.Interface != "host-eth3" || b.Internal != "fd00:1::/48" || b.External != "2001:db8:1::/48" {
		t.Fatalf("NPTv6 binding: %+v", b)
	}
	rule := c.CGNATRules["cgn1"]
	if rule == nil || rule.InsidePrefix != "10.0.0.0/30" || rule.BlockSize != 64 || rule.FromZone != "inside" || rule.ToZone != "outside" {
		t.Fatalf("CGNAT rule: %+v", rule)
	}
	// Deterministic port-block allocation: 4 inside hosts across 2 outside IPs.
	wants := []struct {
		in, out    string
		start, end int
	}{
		{"10.0.0.0", "203.0.113.10", 1024, 1087},
		{"10.0.0.1", "203.0.113.11", 1024, 1087},
		{"10.0.0.2", "203.0.113.10", 1088, 1151},
		{"10.0.0.3", "203.0.113.11", 1088, 1151},
	}
	for _, w := range wants {
		m, ok := rule.Mapping(w.in)
		if !ok || m.OutsideIP != w.out || m.PortStart != w.start || m.PortEnd != w.end {
			t.Errorf("mapping %s: %+v ok=%v", w.in, m, ok)
		}
	}
	if _, ok := rule.Mapping("10.0.0.4"); ok {
		t.Fatal("outside inside prefix should not map")
	}
	// Exhaustion: 2 blocks total for 4 inside hosts (block-size 32256 => 2 blocks/IP).
	small := CGNATRule{Name: "small", InsidePrefix: "10.0.0.0/30", OutsideStart: "203.0.113.10", OutsideEnd: "203.0.113.10", BlockSize: 32256}
	if m, ok := small.Mapping("10.0.0.0"); !ok || m.PortStart != 1024 || m.PortEnd != 33279 {
		t.Fatalf("small .0: %+v %v", m, ok)
	}
	if m, ok := small.Mapping("10.0.0.1"); !ok || m.PortStart != 33280 || m.PortEnd != 65535 {
		t.Fatalf("small .1: %+v %v", m, ok)
	}
	if m, ok := small.Mapping("10.0.0.2"); ok || m.TotalBlocks != 2 {
		t.Fatalf("small .2 should be exhausted: %+v %v", m, ok)
	}
	if m, ok := small.Mapping("10.0.0.3"); ok || m.TotalBlocks != 2 {
		t.Fatalf("small .3 should be exhausted: %+v %v", m, ok)
	}
	set := c.RenderSet()
	for _, want := range []string{
		"set security nat64 prefix 64:ff9b::/96",
		"set security nat64 pool 203.0.113.10-203.0.113.12",
		"set security nat64 inside-interface host-eth1",
		"set security nat64 outside-interface host-eth2",
		"set security nat64 static-bib web ipv6 2001:db8:64::10 ipv6-port 80 ipv4 192.0.2.10 ipv4-port 8080 protocol tcp",
		"set security nat64 dns64",
		"set security nptv6 binding site interface host-eth3 internal fd00:1::/48 external 2001:db8:1::/48",
		"set security cgnat rule cgn1 inside-prefix 10.0.0.0/30 outside-pool 203.0.113.10-203.0.113.11 block-size 64 from-zone inside to-zone outside",
	} {
		if !strings.Contains(set, want) {
			t.Errorf("RenderSet missing %q:\n%s", want, set)
		}
	}
	human := c.Render()
	for _, want := range []string{"nat64 {", "nptv6 {", "cgnat {", "static-bib web {", "binding site {", "rule cgn1 {"} {
		if !strings.Contains(human, want) {
			t.Errorf("human render missing %q:\n%s", want, human)
		}
	}
	loaded := NewDefault()
	applyLines(t, &loaded, strings.Split(strings.TrimSpace(set), "\n")...)
	loaded.Normalize()
	if err := loaded.Validate(); err != nil {
		t.Fatalf("round-trip validate: %v\n%s", err, set)
	}
	if loaded.RenderSet() != set {
		t.Fatalf("round-trip changed RenderSet:\nwant:\n%s\ngot:\n%s", set, loaded.RenderSet())
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Config
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.NAT64 == nil || decoded.NAT64.Prefix != "64:ff9b::/96" || len(decoded.NPTv6Bindings) != 1 || len(decoded.CGNATRules) != 1 {
		t.Fatalf("JSON round-trip lost transition config: %s", raw)
	}
	cloned := c.Clone()
	cloned.NAT64.Pools[0].Start = "203.0.113.99"
	cloned.NPTv6Bindings["site"].Interface = "host-eth1"
	cloned.CGNATRules["cgn1"].BlockSize = 128
	if c.NAT64.Pools[0].Start != "203.0.113.10" || c.NPTv6Bindings["site"].Interface != "host-eth3" || c.CGNATRules["cgn1"].BlockSize != 64 {
		t.Fatal("Clone did not deep-copy transition config")
	}
}

func TestTransitionConfigValidationAndDelete(t *testing.T) {
	bad := transitionTestConfig(t)
	bad.NAT64.Prefix = "2001:db8::/33"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "prefix length") {
		t.Fatalf("NAT64 prefix length: %v", err)
	}
	bad = transitionTestConfig(t)
	bad.NAT64.InsideInterface = "host-eth2"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "must differ") {
		t.Fatalf("NAT64 same interfaces: %v", err)
	}
	bad = transitionTestConfig(t)
	bad.NAT64.StaticBIB[0].Protocol = "esp"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "protocol") {
		t.Fatalf("NAT64 static protocol: %v", err)
	}
	bad = transitionTestConfig(t)
	bad.NPTv6Bindings["site"].Internal = "fd00:1::/65"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "1..64") {
		t.Fatalf("NPTv6 prefix length: %v", err)
	}
	bad = transitionTestConfig(t)
	bad.NPTv6Bindings["other"] = &NPTv6Binding{Name: "other", Interface: "host-eth3", Internal: "fd00:2::/48", External: "2001:db8:2::/48"}
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("NPTv6 duplicate interface: %v", err)
	}
	bad = transitionTestConfig(t)
	bad.CGNATRules["cgn1"].BlockSize = 64513
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "block-size") {
		t.Fatalf("CGNAT block-size: %v", err)
	}
	bad = transitionTestConfig(t)
	bad.CGNATRules["cgn1"].OutsideStart = "203.0.113.20"
	bad.CGNATRules["cgn1"].OutsideEnd = "203.0.113.10"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "start must not exceed") {
		t.Fatalf("CGNAT range: %v", err)
	}
	c := transitionTestConfig(t)
	for _, line := range []string{
		"delete security nat64 static-bib web",
		"delete security nat64 pool 203.0.113.10-203.0.113.12",
		"delete security nptv6 binding site",
		"delete security cgnat rule cgn1",
	} {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	if len(c.NAT64.StaticBIB) != 0 || len(c.NAT64.Pools) != 0 || len(c.NPTv6Bindings) != 0 || len(c.CGNATRules) != 0 {
		t.Fatalf("delete did not clear entries: nat64=%+v nptv6=%+v cgnat=%+v", c.NAT64, c.NPTv6Bindings, c.CGNATRules)
	}
	if err := c.ApplyConfigLine("delete security nat64"); err != nil {
		t.Fatal(err)
	}
	if c.NAT64 != nil {
		t.Fatalf("delete nat64 did not clear: %+v", c.NAT64)
	}
}
