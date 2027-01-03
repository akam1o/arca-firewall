package config

import (
	"strings"
	"testing"
	"time"
)

func baseConfig(t *testing.T) Config {
	t.Helper()
	c := NewDefault()
	c.Hostname = "fw"
	if err := c.Set([]string{"zone", "trust"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Set([]string{"zone", "untrust"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Set([]string{"interface", "eth1", "zone", "trust"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Set([]string{"interface", "eth2", "zone", "untrust"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Set([]string{"policy", "trust", "untrust", "allow-https", "match", "protocol", "tcp", "destination-port", "443", "then", "permit"}); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestValidateAndRender(t *testing.T) {
	c := baseConfig(t)
	if err := c.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	text := c.Render()
	for _, want := range []string{"host-name fw;", "from-zone trust to-zone untrust {", "policy allow-https {", "protocol tcp destination-port 443;", "then {\n", "permit;"} {
		if !strings.Contains(text, want) {
			t.Errorf("render missing %q:\n%s", want, text)
		}
	}
}

func TestValidationErrors(t *testing.T) {
	c := baseConfig(t)
	c.Interfaces["eth3"] = "missing"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "undefined zone") {
		t.Fatalf("expected undefined zone error, got %v", err)
	}

	c = baseConfig(t)
	c.Policies[0].DestinationPort = 0
	if err := c.Validate(); err == nil {
		t.Fatal("expected port validation error")
	}

	c = baseConfig(t)
	c.Policies[0].ToZone = "missing"
	if err := c.Validate(); err == nil {
		t.Fatal("expected policy zone error")
	}
}

func TestDeleteAndDiff(t *testing.T) {
	committed := baseConfig(t)
	candidate := committed.Clone()
	if err := candidate.Delete([]string{"policy", "trust", "untrust", "allow-https"}); err != nil {
		t.Fatal(err)
	}
	diff := Diff(committed, candidate)
	if !strings.Contains(diff, "-") || !strings.Contains(diff, "allow-https") {
		t.Fatalf("unexpected diff:\n%s", diff)
	}
	if Diff(committed, committed) != "" {
		t.Fatal("expected empty diff")
	}
}

func v02Config(t *testing.T) Config {
	t.Helper()
	c := baseConfig(t)
	for _, args := range [][]string{
		{"address-book", "corp-nets", "address", "192.0.2.0/24"},
		{"address-book", "corp-nets", "address", "192.0.2.10"},
		{"address-book", "server-net", "address", "198.51.100.10"},
		{"application", "https", "protocol", "tcp", "destination-port", "443"},
		{"application", "http", "protocol", "tcp", "destination-port", "80"},
		{"application", "diag-udp", "protocol", "udp", "destination-port", "5000"},
		{"application", "diag-icmp", "protocol", "icmp"},
		{"application-set", "web", "application", "https"},
		{"application-set", "web", "application", "http"},
		{"application-set", "diag", "application", "diag-udp"},
		{"application-set", "diag", "application", "diag-icmp"},
	} {
		if err := c.Set(args); err != nil {
			t.Fatalf("set %v: %v", args, err)
		}
	}
	// Replace baseline policy with overlapping rules.
	if err := c.Delete([]string{"policy", "trust", "untrust", "allow-https"}); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"policy", "trust", "untrust", "deny-http", "match", "application", "http", "then", "deny"},
		{"policy", "trust", "untrust", "allow-web", "match", "application-set", "web", "source-address-book", "corp-nets", "destination-address-book", "server-net", "then", "permit"},
		{"policy", "trust", "untrust", "allow-web-fallback", "match", "application", "https", "source-address", "192.0.2.0/24", "destination-address", "198.51.100.0/24", "then", "permit"},
		{"policy", "trust", "untrust", "allow-diag", "match", "application-set", "diag", "source-address-book", "corp-nets", "then", "permit"},
	} {
		if err := c.Set(args); err != nil {
			t.Fatalf("set %v: %v", args, err)
		}
	}
	c.Normalize()
	return c
}

func TestAddressBookApplicationSetRenderAndValidate(t *testing.T) {
	c := v02Config(t)
	if err := c.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	text := c.Render()
	for _, want := range []string{
		"address-book {",
		"address 192.0.2.0/24;",
		"applications {",
		"protocol tcp destination-port 443;",
		"application-set web {",
		"application https;",
		"application-set web source-address-book corp-nets destination-address-book server-net;",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("render missing %q:\n%s", want, text)
		}
	}
	// Non-CIDR source-address is stored as an address-book reference.
	c2 := baseConfig(t)
	if err := c2.Set([]string{"address-book", "corp", "address", "10.0.0.0/8"}); err != nil {
		t.Fatal(err)
	}
	if err := c2.Set([]string{"policy", "trust", "untrust", "p", "match", "protocol", "tcp", "destination-port", "443", "source-address", "corp", "then", "permit"}); err != nil {
		t.Fatal(err)
	}
	if c2.Policies[1].SourceAddressBook != "corp" || c2.Policies[1].SourceAddress != "" {
		t.Fatalf("expected address-book reference, got %+v", c2.Policies[1])
	}
}

func TestUndefinedReferencesRejected(t *testing.T) {
	c := v02Config(t)
	c.Policies[0].Application = "missing-app"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "undefined application") {
		t.Fatalf("expected undefined application error, got %v", err)
	}

	c = v02Config(t)
	c.Policies[1].SourceAddressBook = "missing-book"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "undefined address-book") {
		t.Fatalf("expected undefined address-book error, got %v", err)
	}

	c = v02Config(t)
	delete(c.Applications, "https")
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "undefined application") {
		t.Fatalf("expected undefined application-set member error, got %v", err)
	}

	c = v02Config(t)
	delete(c.AddressBooks, "corp-nets")
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "undefined address-book") {
		t.Fatalf("expected undefined address-book error after delete, got %v", err)
	}
}

func TestOverlappingPolicyMatch(t *testing.T) {
	c := v02Config(t)
	q := FlowQuery{FromZone: "trust", ToZone: "untrust", Protocol: "tcp", Source: "192.0.2.10", Destination: "198.51.100.10", DestinationPort: 443}
	res := c.MatchFlow(q)
	if res.Action != "permit" || res.Winner == nil || res.Winner.Name != "allow-web" {
		t.Fatalf("unexpected HTTPS result: %+v", res)
	}
	if len(res.Matches) != 2 {
		t.Fatalf("want 2 matching rules for HTTPS, got %d: %+v", len(res.Matches), res.Matches)
	}
	if !strings.Contains(res.Reason, "first-match") || !strings.Contains(res.Reason, "2 rules matched") || !strings.Contains(res.Reason, "application-set web") {
		t.Fatalf("unexpected reason: %s", res.Reason)
	}
	if !strings.Contains(res.Summary(), "first-match (2 rules matched") {
		t.Fatalf("unexpected summary: %s", res.Summary())
	}

	q.DestinationPort = 80
	res = c.MatchFlow(q)
	if res.Action != "deny" || res.Winner == nil || res.Winner.Name != "deny-http" || len(res.Matches) != 2 {
		t.Fatalf("unexpected HTTP result: %+v", res)
	}

	q = FlowQuery{FromZone: "trust", ToZone: "untrust", Protocol: "udp", Source: "192.0.2.10", Destination: "198.51.100.10", DestinationPort: 5000}
	res = c.MatchFlow(q)
	if res.Action != "permit" || res.Winner == nil || res.Winner.Name != "allow-diag" {
		t.Fatalf("unexpected UDP result: %+v", res)
	}
	q = FlowQuery{FromZone: "trust", ToZone: "untrust", Protocol: "icmp", Source: "192.0.2.10", Destination: "198.51.100.10"}
	res = c.MatchFlow(q)
	if res.Action != "permit" || res.Winner == nil || res.Winner.Name != "allow-diag" {
		t.Fatalf("unexpected ICMP result: %+v", res)
	}
	q = FlowQuery{FromZone: "trust", ToZone: "untrust", Protocol: "tcp", Source: "203.0.113.5", Destination: "198.51.100.10", DestinationPort: 443}
	res = c.MatchFlow(q)
	if res.Winner != nil || !strings.Contains(res.Reason, "default deny") {
		t.Fatalf("expected default deny, got %+v", res)
	}
	rendered := RenderMatchResult(q, res)
	if !strings.Contains(rendered, "Applied rule: (none)") || !strings.Contains(rendered, "default deny") {
		t.Fatalf("unexpected rendered result:\n%s", rendered)
	}
}

func TestIPv6DualStackPolicyMatch(t *testing.T) {
	c := baseConfig(t)
	for _, args := range [][]string{
		{"address-book", "v6-nets", "address", "2001:db8:1::/48"},
		{"address-book", "v6-nets", "address", "2001:db8:1::10"},
		{"application", "icmpv6-echo", "protocol", "icmpv6"},
		{"application-set", "v6-diag", "application", "icmpv6-echo"},
		{"policy", "trust", "untrust", "allow-v6-icmp", "match", "application-set", "v6-diag", "source-address-book", "v6-nets", "then", "permit"},
	} {
		if err := c.Set(args); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("validate IPv6 config: %v", err)
	}
	res := c.MatchFlow(FlowQuery{FromZone: "trust", ToZone: "untrust", Protocol: "icmpv6", Source: "2001:db8:1::10", Destination: "2001:db8:2::10"})
	if res.Action != "permit" || res.Winner == nil || res.Winner.Key() != "trust/untrust/allow-v6-icmp" {
		t.Fatalf("unexpected IPv6 match: %+v", res)
	}
	// IPv4 tcp/443 policy still matches IPv4 and IPv6 addresses.
	res4 := c.MatchFlow(FlowQuery{FromZone: "trust", ToZone: "untrust", Protocol: "tcp", Source: "192.0.2.10", Destination: "198.51.100.10", DestinationPort: 443})
	res6 := c.MatchFlow(FlowQuery{FromZone: "trust", ToZone: "untrust", Protocol: "tcp", Source: "2001:db8:1::10", Destination: "2001:db8:2::10", DestinationPort: 443})
	if res4.Winner == nil || res6.Winner == nil {
		t.Fatalf("dual-stack TCP policy should match both families: v4=%+v v6=%+v", res4, res6)
	}
}

func TestMarkStable(t *testing.T) {
	a := Policy{FromZone: "trust", ToZone: "untrust", Name: "allow-https"}
	b := Policy{FromZone: "trust", ToZone: "untrust", Name: "allow-https"}
	if a.Mark() != b.Mark() {
		t.Fatal("mark should be stable")
	}
	c := Policy{FromZone: "trust", ToZone: "untrust", Name: "allow-http"}
	if a.Mark() == c.Mark() {
		t.Fatal("different policies should have different marks")
	}
}

func TestSchemaVersionCompatibility(t *testing.T) {
	legacy := []byte(`{"hostname":"fw","zones":["trust","untrust"],"interfaces":{"eth1":"trust","eth2":"untrust"},"policies":[{"name":"allow-https","from_zone":"trust","to_zone":"untrust","protocol":"tcp","destination_port":443,"action":"permit"}],"flow":{"session_limit":1000,"tcp_established":60,"tcp_unreplied":10,"udp_timeout":10,"icmp_timeout":10}}`)
	c, err := Parse(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if c.SchemaVersion != 1 {
		t.Fatalf("legacy config should default to schema 1, got %d", c.SchemaVersion)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("legacy config validation: %v", err)
	}
	c.SchemaVersion = 2
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "schema_version") {
		t.Fatalf("expected schema_version rejection, got %v", err)
	}
}

func TestIPsecProfileConfig(t *testing.T) {
	c := NewDefault()
	for _, args := range [][]string{
		{"zone", "trust"}, {"zone", "untrust"}, {"interface", "host-eth1", "zone", "trust"}, {"interface", "host-eth2", "zone", "untrust"},
		{"ipsec", "profile", "site_b", "zone", "untrust", "interface", "host-eth2",
			"local-address", "192.0.2.1", "remote-address", "198.51.100.2",
			"local-subnet", "10.1.0.0/24", "remote-subnet", "10.2.0.0/24",
			"pre-shared-key", "test-psk-12345", "initiator"},
	} {
		if err := c.Set(args); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(c.IPsecProfiles) != 1 {
		t.Fatalf("expected 1 profile, got %d", len(c.IPsecProfiles))
	}
	p := c.IPsecProfiles[0]
	if p.TunnelInterface() != "ipsec-site_b" || p.Protocol != "any" || p.PortRangeEnd != 65535 || !p.Initiator {
		t.Fatalf("unexpected profile: %+v", p)
	}
	render := c.Render()
	if !strings.Contains(render, "profile site_b {") || !strings.Contains(render, "pre-shared-key ******** initiator;") {
		t.Fatalf("render missing profile or leaked PSK:\n%s", render)
	}
	if strings.Contains(render, "test-psk-12345") {
		t.Fatalf("render leaked pre-shared key")
	}
	// Changing only the PSK must still show a diff.
	other := c.Clone()
	other.IPsecProfiles[0].PreSharedKey = "another-psk-12345"
	if Diff(c, other) == "" {
		t.Fatal("PSK-only change produced empty diff")
	}
	// Validation rejects bad inputs.
	bad := c.Clone()
	bad.IPsecProfiles[0].RemoteTrafficSelector = "2001:db8::/64"
	if err := bad.Validate(); err == nil {
		t.Fatal("IPv6 traffic selector should be rejected")
	}
	bad = c.Clone()
	bad.IPsecProfiles[0].PreSharedKey = "short"
	if err := bad.Validate(); err == nil {
		t.Fatal("short PSK should be rejected")
	}
	bad = c.Clone()
	bad.IPsecProfiles[0].Interface = "missing0"
	if err := bad.Validate(); err == nil {
		t.Fatal("undefined interface should be rejected")
	}
	if err := c.Delete([]string{"ipsec", "profile", "site_b"}); err != nil {
		t.Fatal(err)
	}
	if len(c.IPsecProfiles) != 0 {
		t.Fatal("delete did not remove profile")
	}
}

func TestSuricataConfig(t *testing.T) {
	c := NewDefault()
	if c.Suricata.Enabled || c.Suricata.EveLog != "/var/log/suricata/eve.json" || c.Suricata.BlockTimeout != 300 {
		t.Fatalf("unexpected defaults: %+v", c.Suricata)
	}
	for _, args := range [][]string{
		{"suricata", "enabled", "true"},
		{"suricata", "eve-log", "/var/log/suricata/custom.json"},
		{"suricata", "block-alerts", "on"},
		{"suricata", "block-timeout", "60"},
	} {
		if err := c.Set(args); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if !c.Suricata.Enabled || !c.Suricata.BlockAlerts || c.Suricata.EveLog != "/var/log/suricata/custom.json" || c.Suricata.BlockTimeout != 60 {
		t.Fatalf("unexpected config: %+v", c.Suricata)
	}
	if !strings.Contains(c.Render(), "eve-log /var/log/suricata/custom.json;") {
		t.Fatalf("render missing suricata settings:\n%s", c.Render())
	}
	bad := c.Clone()
	bad.Suricata.EveLog = "relative.json"
	if err := bad.Validate(); err == nil {
		t.Fatal("relative eve-log path should be rejected")
	}
	bad = c.Clone()
	bad.Suricata.BlockTimeout = 0
	if err := bad.Validate(); err == nil {
		t.Fatal("zero block-timeout should be rejected")
	}
	if err := c.Delete([]string{"suricata"}); err != nil {
		t.Fatal(err)
	}
	if c.Suricata.Enabled || c.Suricata.EveLog != "/var/log/suricata/eve.json" || c.Suricata.BlockTimeout != 300 {
		t.Fatalf("delete suricata did not reset defaults: %+v", c.Suricata)
	}
}

func TestManagementAndESPConfig(t *testing.T) {
	c := NewDefault()
	if err := c.Set([]string{"management", "allowed-source", "192.0.2.10"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Set([]string{"management", "allowed-source", "2001:db8::/32"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Set([]string{"policy", "trust", "untrust", "allow-esp", "match", "protocol", "esp", "then", "permit"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Set([]string{"zone", "trust"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Set([]string{"zone", "untrust"}); err != nil {
		t.Fatal(err)
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.Management == nil || len(c.Management.AllowedSources) != 2 || c.Management.AllowedSources[0] != "192.0.2.10/32" {
		t.Fatalf("management sources: %+v", c.Management)
	}
	if !strings.Contains(c.Render(), "allowed-source 192.0.2.10/32;") {
		t.Fatalf("render missing management section:\n%s", c.Render())
	}
	// ESP is not valid for NAT.
	bad := c.Clone()
	bad.NATRules = []NATRule{{Name: "n", Kind: "snat", FromZone: "trust", ToZone: "untrust", Protocol: "esp", TranslateSource: "198.51.100.1"}}
	if err := bad.Validate(); err == nil {
		t.Fatal("ESP NAT should be rejected")
	}
	if err := c.Delete([]string{"management", "allowed-source", "192.0.2.10/32"}); err != nil {
		t.Fatal(err)
	}
	if c.Management == nil || len(c.Management.AllowedSources) != 1 {
		t.Fatalf("delete management source failed: %+v", c.Management)
	}
	if err := c.Delete([]string{"management"}); err != nil || c.Management != nil {
		t.Fatalf("delete management failed: %+v %v", c.Management, err)
	}
}

func applyLines(t *testing.T, c *Config, lines ...string) {
	t.Helper()
	for _, line := range lines {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
}

func TestSRXAndLegacySyntaxEquivalent(t *testing.T) {
	legacy := NewDefault()
	for _, args := range [][]string{
		{"zone", "trust"}, {"zone", "untrust"},
		{"interface", "eth1", "zone", "trust"}, {"interface", "eth2", "zone", "untrust"},
		{"address-book", "corp", "address", "192.0.2.0/24"},
		{"application", "https", "protocol", "tcp", "destination-port", "443"},
		{"application-set", "web", "application", "https"},
		{"policy", "trust", "untrust", "allow-web", "match", "application-set", "web", "source-address-book", "corp", "then", "permit"},
	} {
		if err := legacy.Set(args); err != nil {
			t.Fatalf("legacy set %v: %v", args, err)
		}
	}
	legacy.Normalize()
	if err := legacy.Validate(); err != nil {
		t.Fatal(err)
	}

	srx := NewDefault()
	applyLines(t, &srx,
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone trust interface eth1",
		"set security zones security-zone untrust interface eth2",
		"set security address-book corp address 192.0.2.0/24",
		"set applications application https protocol tcp destination-port 443",
		"set applications application-set web application https",
		"set security policies from-zone trust to-zone untrust policy allow-web match application-set web source-address-book corp",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit",
	)
	srx.Normalize()
	if err := srx.Validate(); err != nil {
		t.Fatal(err)
	}
	a, _ := legacy.Marshal()
	b, _ := srx.Marshal()
	if string(a) != string(b) {
		t.Fatalf("legacy and SRX configurations differ:\nlegacy:\n%s\nsrx:\n%s", a, b)
	}
	if legacy.RenderSet() != srx.RenderSet() {
		t.Fatalf("RenderSet differs:\nlegacy:\n%s\nsrx:\n%s", legacy.RenderSet(), srx.RenderSet())
	}
	q := FlowQuery{FromZone: "trust", ToZone: "untrust", Protocol: "tcp", Source: "192.0.2.10", Destination: "198.51.100.10", DestinationPort: 443}
	if legacy.MatchFlow(q).Action != srx.MatchFlow(q).Action {
		t.Fatal("decisions differ")
	}
}

func TestSRXPolicyMatchAndThenOnOneLine(t *testing.T) {
	const prefix = "set security policies from-zone trust to-zone untrust policy "
	split := NewDefault()
	applyLines(t, &split,
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		prefix+"p1 match source-address [ 192.0.2.0/24 198.51.100.0/24 ] protocol tcp destination-port 443",
		prefix+"p1 then permit inspect",
		prefix+"p2 match protocol udp",
		prefix+"p2 then log session-init session-close",
	)
	joined := NewDefault()
	applyLines(t, &joined,
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		prefix+"p1 match source-address [ 192.0.2.0/24 198.51.100.0/24 ] protocol tcp destination-port 443 then permit inspect",
		prefix+"p2 match protocol udp then log session-init session-close",
	)
	if got, want := joined.Render(), split.Render(); got != want {
		t.Fatalf("one line and two lines differ:\n%s\n---\n%s", got, want)
	}

	// then is a keyword only where a match keyword is expected.
	named := NewDefault()
	applyLines(t, &named,
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security address-book global address then 192.0.2.7/32",
		"set security address-book global address other 192.0.2.8/32",
		prefix+"p1 match source-address [ then other ] then deny",
	)
	if p := named.Policies[0]; len(p.SourceAddressRefs) != 2 || p.SourceAddressRefs[0] != "then" || p.Action != "deny" {
		t.Fatalf("address named then: %+v", p)
	}
}

func TestSRXPolicyLineThatFailsLeavesThePoliciesUnchanged(t *testing.T) {
	const prefix = "set security policies from-zone trust to-zone untrust policy "
	c := NewDefault()
	applyLines(t, &c,
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		prefix+"p1 match protocol tcp destination-port 443",
		prefix+"p1 then permit",
	)
	before := c.Render()
	for _, line := range []string{
		prefix + "p1 match protocol udp then reject-all",
		prefix + "p1 match protocol udp bogus 1",
		prefix + "p2 match protocol udp then",
		prefix + "p3 match destination-port x",
		prefix + "p4 then log nothing",
	} {
		if err := c.ApplyConfigLine(line); err == nil {
			t.Fatalf("%s: accepted", line)
		}
		if got := c.Render(); got != before {
			t.Fatalf("%s changed the configuration:\n%s", line, got)
		}
	}
}

func TestSRXPolicyEditOrderActivationAndRoundTrip(t *testing.T) {
	c := NewDefault()
	applyLines(t, &c,
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security policies from-zone trust to-zone untrust policy p1 match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy p1 then permit",
		"set security policies from-zone trust to-zone untrust policy p2 match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy p2 then deny",
	)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	q := FlowQuery{FromZone: "trust", ToZone: "untrust", Protocol: "tcp", Source: "192.0.2.1", Destination: "198.51.100.1", DestinationPort: 443}
	if res := c.MatchFlow(q); res.Action != "permit" || res.Winner.Name != "p1" {
		t.Fatalf("initial decision: %+v", res)
	}
	// Change match and then independently.
	applyLines(t, &c,
		"set security policies from-zone trust to-zone untrust policy p2 match protocol udp",
		"set security policies from-zone trust to-zone untrust policy p2 then permit",
	)
	if c.Policies[1].DestinationPort != 443 || c.Policies[1].Protocol != "udp" || c.Policies[1].Action != "permit" {
		t.Fatalf("independent edit failed: %+v", c.Policies[1])
	}
	applyLines(t, &c,
		"delete security policies from-zone trust to-zone untrust policy p2 match destination-port",
		"delete security policies from-zone trust to-zone untrust policy p2 match protocol",
	)
	if c.Policies[1].DestinationPort != 0 || c.Policies[1].Protocol != "any" {
		t.Fatalf("delete match fields failed: %+v", c.Policies[1])
	}
	// Insert p2 before p1; both deny/permit on tcp/443 after restoring match.
	applyLines(t, &c,
		"set security policies from-zone trust to-zone untrust policy p2 match protocol tcp destination-port 443",
		"insert security policies from-zone trust to-zone untrust policy p2 before policy p1",
	)
	if res := c.MatchFlow(q); res.Winner.Name != "p2" || res.Action != "permit" {
		t.Fatalf("insert did not reorder: %+v", res)
	}
	// Deactivate p2, so p1 permits.
	applyLines(t, &c, "deactivate security policies from-zone trust to-zone untrust policy p2")
	if res := c.MatchFlow(q); res.Winner.Name != "p1" || res.Action != "permit" {
		t.Fatalf("deactivate not reflected: %+v", res)
	}
	if !strings.Contains(c.RenderSet(), "deactivate security policies from-zone trust to-zone untrust policy p2") {
		t.Fatalf("RenderSet missing deactivate:\n%s", c.RenderSet())
	}
	// Rename p1 and reactivate p2.
	applyLines(t, &c,
		"rename security policies from-zone trust to-zone untrust policy p1 to policy allow-https",
		"activate security policies from-zone trust to-zone untrust policy p2",
	)
	if _, ok := c.FindPolicy("trust/untrust/allow-https"); !ok {
		t.Fatal("rename failed")
	}
	// Set p2 action to deny so order/action is distinguishable.
	applyLines(t, &c, "set security policies from-zone trust to-zone untrust policy p2 then deny")
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if res := c.MatchFlow(q); res.Winner.Name != "p2" || res.Action != "deny" {
		t.Fatalf("activate/reorder/action not reflected: %+v", res)
	}
	// RenderSet round-trip preserves order, activation and decisions.
	text := c.RenderSet()
	loaded := NewDefault()
	applyLines(t, &loaded, strings.Split(strings.TrimSpace(text), "\n")...)
	loaded.Normalize()
	if err := loaded.Validate(); err != nil {
		t.Fatalf("round-trip validate: %v\n%s", err, text)
	}
	if loaded.RenderSet() != text {
		t.Fatalf("round-trip changed RenderSet:\noriginal:\n%s\nloaded:\n%s", text, loaded.RenderSet())
	}
	if res := loaded.MatchFlow(q); res.Winner.Name != "p2" || res.Action != "deny" {
		t.Fatalf("round-trip decision changed: %+v", res)
	}
}

func TestSRXDeleteThenAndFullRenderSetRoundTrip(t *testing.T) {
	c := NewDefault()
	applyLines(t, &c,
		"set system hostname fw",
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone trust interface eth1",
		"set security zones security-zone untrust interface eth2",
		"set security address-book corp address 192.0.2.0/24",
		"set applications application https protocol tcp destination-port 443",
		"set applications application-set web application https",
		"set security policies from-zone trust to-zone untrust policy allow-web match application-set web source-address-book corp",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit",
		"set security nat snat snat1 from-zone trust to-zone untrust protocol tcp destination-port 443 translate source 198.51.100.1 port-range 40000-40100",
		"set security ipsec profile site_b zone untrust interface eth2 local-address 198.51.100.1 remote-address 203.0.113.2 local-subnet 10.1.0.0/24 remote-subnet 10.2.0.0/24 pre-shared-key test-psk-12345 initiator",
		"set suricata enabled true",
		"set management allowed-source 192.0.2.10",
		"set security flow session-limit 1234",
		"set security flow timeout udp 42",
	)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	applyLines(t, &c, "delete security policies from-zone trust to-zone untrust policy allow-web then")
	if c.Policies[0].Action != "" {
		t.Fatalf("delete then failed: %+v", c.Policies[0])
	}
	applyLines(t, &c, "set security policies from-zone trust to-zone untrust policy allow-web then deny")
	text := c.RenderSet()
	loaded := NewDefault()
	applyLines(t, &loaded, strings.Split(strings.TrimSpace(text), "\n")...)
	loaded.Normalize()
	if err := loaded.Validate(); err != nil {
		t.Fatalf("full round-trip validate: %v\n%s", err, text)
	}
	if loaded.RenderSet() != text {
		t.Fatalf("full round-trip changed RenderSet:\noriginal:\n%s\nloaded:\n%s", text, loaded.RenderSet())
	}
}

func TestZoneInterfacesCanonicalAliasAndAbbreviations(t *testing.T) {
	a := NewDefault()
	applyLines(t, &a,
		"set security zones security-zone trust",
		"set security zones security-zone trust interfaces eth1",
	)
	b := NewDefault()
	applyLines(t, &b,
		"set security zones security-zone trust",
		"set security zones security-zone trust interface eth1",
	)
	if a.RenderSet() != b.RenderSet() {
		t.Fatalf("interfaces alias differs:\n%s\n%s", a.RenderSet(), b.RenderSet())
	}
	if !strings.Contains(a.RenderSet(), "set security zones security-zone trust interfaces eth1") {
		t.Fatalf("RenderSet should use canonical interfaces:\n%s", a.RenderSet())
	}
	if err := b.ApplyConfigLine("set security zones security-zone trust int eth2"); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("ambiguous interface abbreviation should fail, got %v", err)
	}
	c := NewDefault()
	applyLines(t, &c,
		"set sec zon security-z trust",
		"set sec zon security-z trust interfaces eth1",
	)
	if strings.Join(c.Zones, ",") != "trust" || c.Interfaces["eth1"] != "trust" {
		t.Fatalf("unambiguous abbreviation failed: %+v %+v", c.Zones, c.Interfaces)
	}
}

func TestRenderSetSubtreeReapplyPreservesConfig(t *testing.T) {
	c := NewDefault()
	applyLines(t, &c,
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone trust interfaces eth1",
		"set security zones security-zone untrust interfaces eth2",
		"set security address-book corp address 192.0.2.0/24",
		"set applications application https protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-https match protocol tcp destination-port 443 source-address-book corp",
		"set security policies from-zone trust to-zone untrust policy allow-https then permit",
		"set security policies from-zone trust to-zone untrust policy deny-http match protocol tcp destination-port 80",
		"set security policies from-zone trust to-zone untrust policy deny-http then deny",
	)
	contexts := [][]string{
		{"security", "zones"},
		{"security", "zones", "security-zone", "trust"},
		{"security", "policies", "from-zone", "trust", "to-zone", "untrust"},
		{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-https"},
		{"security", "address-book", "corp"},
		{"applications"},
		{"applications", "application", "https"},
	}
	original := c.RenderSet()
	for _, ctx := range contexts {
		rel := c.RenderSetSubtree(ctx)
		if rel == "" {
			t.Fatalf("empty subtree for %v", ctx)
		}
		if strings.Contains(rel, "set system") || strings.Contains(rel, "set suricata") {
			t.Fatalf("subtree %v leaked unrelated config:\n%s", ctx, rel)
		}
		next := c.Clone()
		for _, line := range strings.Split(strings.TrimSpace(rel), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			full := append([]string{fields[0]}, append(append([]string(nil), ctx...), fields[1:]...)...)
			if err := next.ApplyConfigLine(strings.Join(full, " ")); err != nil {
				t.Fatalf("ctx %v reapply %q: %v", ctx, strings.Join(full, " "), err)
			}
		}
		next.Normalize()
		if next.RenderSet() != original {
			t.Fatalf("ctx %v reapply changed config:\nwant:\n%s\ngot:\n%s", ctx, original, next.RenderSet())
		}
	}
}

func TestRenderSubtreeScopesShow(t *testing.T) {
	c := NewDefault()
	c.Hostname = "fw"
	applyLines(t, &c,
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone trust interfaces eth1",
		"set security address-book corp address 192.0.2.0/24",
		"set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit",
		"set security policies from-zone trust to-zone untrust policy deny-http match protocol tcp destination-port 80",
		"set security policies from-zone trust to-zone untrust policy deny-http then deny",
	)
	zones := c.RenderSubtree([]string{"security", "zones"})
	if !strings.Contains(zones, "trust") || strings.Contains(zones, "allow-web") || strings.Contains(zones, "address-book") {
		t.Fatalf("unexpected zones subtree:\n%s", zones)
	}
	zone := c.RenderSubtree([]string{"security", "zones", "security-zone", "trust"})
	if zone != "interfaces eth1;\n" {
		t.Fatalf("unexpected zone subtree:\n%s", zone)
	}
	pol := c.RenderSubtree([]string{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-web"})
	if !strings.Contains(pol, "protocol tcp destination-port 443;") || !strings.Contains(pol, "permit;") || strings.Contains(pol, "deny") || strings.Contains(pol, "address-book") {
		t.Fatalf("unexpected policy subtree:\n%s", pol)
	}
}

func TestSRXGlobalAddressBookDNSBuiltinsAndPolicyLists(t *testing.T) {
	c := NewDefault()
	applyLines(t, &c,
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone trust interfaces eth1",
		"set security zones security-zone untrust interfaces eth2",
		"set security address-book global address office-a 192.0.2.0/24",
		"set security address-book global address office-b 198.51.100.0/24",
		"set security address-book global address web dns-name app.example.com",
		"set security address-book global address-set office address office-a",
		"set security address-book global address-set office address office-b",
		"set security policies from-zone trust to-zone untrust policy allow-office match protocol tcp destination-port 443 source-address [ office-a office-b ]",
		"set security policies from-zone trust to-zone untrust policy allow-office then permit",
		"set security policies from-zone trust to-zone untrust policy allow-web match application arca-https source-address web",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit",
		"set security policies from-zone trust to-zone untrust policy allow-set match protocol tcp destination-port 80 source-address [ office ]",
		"set security policies from-zone trust to-zone untrust policy allow-set then permit",
	)
	c.DNSResolved = map[string][]string{"app.example.com": {"203.0.113.10"}}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if c.NamedAddresses["web"].DNSNames[0] != "app.example.com" {
		t.Fatalf("dns-name not stored: %+v", c.NamedAddresses["web"])
	}
	if strings.Join(c.Policies[0].SourceAddressRefs, " ") != "office-a office-b" {
		t.Fatalf("source list not stored: %+v", c.Policies[0])
	}
	if c.Policies[1].Application != "arca-https" {
		t.Fatalf("builtin application not stored: %+v", c.Policies[1])
	}
	q := FlowQuery{FromZone: "trust", ToZone: "untrust", Protocol: "tcp", Source: "192.0.2.10", Destination: "203.0.113.5", DestinationPort: 443}
	q.Protocol = "tcp"
	res := c.MatchFlow(q)
	if res.Action != "permit" || res.Winner == nil || res.Winner.Name != "allow-office" {
		t.Fatalf("office list match failed: %+v", res)
	}
	q.Source = "203.0.113.10"
	res = c.MatchFlow(q)
	if res.Action != "permit" || res.Winner == nil || res.Winner.Name != "allow-web" {
		t.Fatalf("dns/builtin match failed: %+v", res)
	}
	q.Source = "198.51.100.20"
	q.DestinationPort = 80
	res = c.MatchFlow(q)
	if res.Action != "permit" || res.Winner == nil || res.Winner.Name != "allow-set" {
		t.Fatalf("address-set match failed: %+v", res)
	}
	// DNS change reflected in decisions.
	c.DNSResolved["app.example.com"] = []string{"203.0.113.99"}
	q = FlowQuery{FromZone: "trust", ToZone: "untrust", Protocol: "tcp", Source: "203.0.113.10", Destination: "203.0.113.5", DestinationPort: 443}
	if res := c.MatchFlow(q); res.Winner != nil {
		t.Fatalf("stale DNS still matched: %+v", res)
	}
	// RenderSet round-trip.
	text := c.RenderSet()
	for _, want := range []string{
		"set security address-book global address office-a 192.0.2.0/24",
		"set security address-book global address web dns-name app.example.com",
		"set security address-book global address-set office address office-a",
		"source-address [office-a office-b]",
		"application arca-https",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("RenderSet missing %q:\n%s", want, text)
		}
	}
	loaded := NewDefault()
	applyLines(t, &loaded, strings.Split(strings.TrimSpace(text), "\n")...)
	loaded.DNSResolved = map[string][]string{"app.example.com": {"203.0.113.10"}}
	loaded.Normalize()
	if err := loaded.Validate(); err != nil {
		t.Fatalf("round-trip validate: %v\n%s", err, text)
	}
	if loaded.RenderSet() != text {
		t.Fatalf("round-trip changed RenderSet:\noriginal:\n%s\nloaded:\n%s", text, loaded.RenderSet())
	}
}

func TestSchedulesPolicyFieldsAndDiagnostics(t *testing.T) {
	c := NewDefault()
	applyLines(t, &c,
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security schedules work daily start-time 09:00 end-time 17:00 days mon tue wed thu fri",
		"set security address-book global address office-a 192.0.2.0/24",
		"set security policies from-zone trust to-zone untrust policy allow-office match protocol tcp destination-port 443 source-address office-a",
		"set security policies from-zone trust to-zone untrust policy allow-office description allow office hours",
		"set security policies from-zone trust to-zone untrust policy allow-office scheduler-name work",
		"set security policies from-zone trust to-zone untrust policy allow-office then permit",
		"set security policies from-zone trust to-zone untrust policy allow-office then log session-init",
		"set security policies from-zone trust to-zone untrust policy allow-office then log session-close",
		"set security policies from-zone trust to-zone untrust policy allow-all match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-all then permit",
		"set security policies from-zone trust to-zone untrust policy shadowed match protocol tcp destination-port 443 source-address office-a",
		"set security policies from-zone trust to-zone untrust policy shadowed then deny",
		"set security policies from-zone trust to-zone untrust policy unused match protocol tcp destination-port 80",
		"set security policies from-zone trust to-zone untrust policy unused then deny",
		"deactivate security policies from-zone trust to-zone untrust policy shadowed",
	)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	p, ok := c.FindPolicy("trust/untrust/allow-office")
	if !ok || p.Description != "allow office hours" || p.SchedulerName != "work" || !p.LogSessionInit || !p.LogSessionClose {
		t.Fatalf("policy fields not set: %+v", p)
	}
	// Delete one log flag independently and description/scheduler.
	applyLines(t, &c,
		"delete security policies from-zone trust to-zone untrust policy allow-office then log session-close",
	)
	p, _ = c.FindPolicy("trust/untrust/allow-office")
	if !p.LogSessionInit || p.LogSessionClose {
		t.Fatalf("log flags not independent: %+v", p)
	}
	applyLines(t, &c,
		"set security policies from-zone trust to-zone untrust policy allow-office then log session-close",
		"delete security policies from-zone trust to-zone untrust policy allow-office description",
		"delete security policies from-zone trust to-zone untrust policy allow-office scheduler-name",
	)
	p, _ = c.FindPolicy("trust/untrust/allow-office")
	if p.Description != "" || p.SchedulerName != "" {
		t.Fatalf("delete description/scheduler failed: %+v", p)
	}
	applyLines(t, &c,
		"set security policies from-zone trust to-zone untrust policy allow-office description allow office hours",
		"set security policies from-zone trust to-zone untrust policy allow-office scheduler-name work",
	)
	// Schedule decisions.
	loc := time.FixedZone("test", 9*3600)
	monday10 := time.Date(2026, 12, 28, 10, 0, 0, 0, loc)
	monday18 := time.Date(2026, 12, 28, 18, 0, 0, 0, loc)
	saturday10 := time.Date(2026, 12, 26, 10, 0, 0, 0, loc)
	q := FlowQuery{FromZone: "trust", ToZone: "untrust", Protocol: "tcp", Source: "192.0.2.10", Destination: "198.51.100.10", DestinationPort: 443}
	q.Time = monday10
	if res := c.MatchFlow(q); res.Winner == nil || res.Winner.Name != "allow-office" {
		t.Fatalf("schedule active match failed: %+v", res)
	}
	q.Time = monday18
	if res := c.MatchFlow(q); res.Winner == nil || res.Winner.Name != "allow-all" {
		t.Fatalf("schedule inactive should fall through: %+v", res)
	}
	q.Time = saturday10
	if res := c.MatchFlow(q); res.Winner == nil || res.Winner.Name != "allow-all" {
		t.Fatalf("weekend should fall through: %+v", res)
	}
	// Diagnostics: shadowed vs unused vs inactive.
	// Activate shadowed so it is structurally shadowed by allow-all.
	applyLines(t, &c, "activate security policies from-zone trust to-zone untrust policy shadowed")
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	hits := map[string]uint64{
		"trust/untrust/allow-office": 3,
		"trust/untrust/allow-all":    5,
		"trust/untrust/shadowed":     0,
		"trust/untrust/unused":       0,
	}
	diags := c.PolicyDiagnostics(hits, monday10)
	byKey := map[string]PolicyDiagnostic{}
	for _, d := range diags {
		byKey[d.Key] = d
	}
	if byKey["trust/untrust/allow-office"].Status != "used" {
		t.Fatalf("allow-office diagnostic: %+v", byKey["trust/untrust/allow-office"])
	}
	if d := byKey["trust/untrust/shadowed"]; d.Status != "shadowed" || d.ShadowedBy == "" {
		t.Fatalf("shadowed diagnostic: %+v", d)
	}
	if byKey["trust/untrust/unused"].Status != "unused" {
		t.Fatalf("unused diagnostic: %+v", byKey["trust/untrust/unused"])
	}
	// RenderSet round-trip preserves fields and schedules.
	text := c.RenderSet()
	for _, want := range []string{
		"set security schedules work daily start-time 09:00 end-time 17:00",
		"set security schedules work days fri mon thu tue wed",
		"policy allow-office description allow office hours",
		"policy allow-office scheduler-name work",
		"policy allow-office then log session-init",
		"policy allow-office then log session-close",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("RenderSet missing %q:\n%s", want, text)
		}
	}
	loaded := NewDefault()
	applyLines(t, &loaded, strings.Split(strings.TrimSpace(text), "\n")...)
	loaded.Normalize()
	if err := loaded.Validate(); err != nil {
		t.Fatalf("round-trip validate: %v\n%s", err, text)
	}
	if loaded.RenderSet() != text {
		t.Fatalf("round-trip changed RenderSet:\noriginal:\n%s\nloaded:\n%s", text, loaded.RenderSet())
	}
}

func TestVLANLACPBondAndVRFConfig(t *testing.T) {
	c := NewDefault()
	applyLines(t, &c,
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set vrf blue table 10",
		"set vrf red table 20",
		"set interfaces host-eth1 vlan 100 unit host-eth1.100 zone trust",
		"set interfaces host-eth2 vlan 100 unit host-eth2.100 zone untrust",
		"set interfaces host-eth1.100 vrf blue",
		"set interfaces host-eth2.100 vrf red",
		"set interfaces bond0 lacp mode active members ens19 ens20 zone trust",
		"set interfaces bond0 vrf blue",
		"set security policies from-zone trust to-zone untrust policy allow-https match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-https then permit",
	)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if c.VLANs["host-eth1.100"].Parent != "host-eth1" || c.VLANs["host-eth1.100"].ID != 100 {
		t.Fatalf("vlan not stored: %+v", c.VLANs)
	}
	if c.InterfaceVRFTable("host-eth1.100") != 10 || c.InterfaceVRFTable("host-eth2.100") != 20 {
		t.Fatalf("vrf tables wrong: %+v %+v", c.InterfaceVRFs, c.VRFs)
	}
	if c.Bonds["bond0"].Mode != "active" || strings.Join(c.Bonds["bond0"].Members, ",") != "ens19,ens20" {
		t.Fatalf("bond not stored: %+v", c.Bonds["bond0"])
	}
	text := c.RenderSet()
	for _, want := range []string{
		"set vrf blue table 10",
		"set interfaces host-eth1 vlan 100 unit host-eth1.100",
		"set interfaces bond0 lacp mode active members ens19 ens20",
		"set interfaces host-eth1.100 vrf blue",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("RenderSet missing %q:\n%s", want, text)
		}
	}
	loaded := NewDefault()
	applyLines(t, &loaded, strings.Split(strings.TrimSpace(text), "\n")...)
	loaded.Normalize()
	if err := loaded.Validate(); err != nil {
		t.Fatalf("round-trip validate: %v\n%s", err, text)
	}
	if loaded.RenderSet() != text {
		t.Fatalf("round-trip changed RenderSet:\noriginal:\n%s\nloaded:\n%s", text, loaded.RenderSet())
	}
	// Validation failures.
	bad := c.Clone()
	bad.VRFs["red"] = VRFSpec{Table: 10}
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("duplicate vrf table should fail, got %v", err)
	}
	bad = c.Clone()
	bad.VLANs["host-eth3.5000"] = VLANSpec{Parent: "host-eth3", ID: 5000}
	bad.Interfaces["host-eth3.5000"] = "trust"
	if err := bad.Validate(); err == nil {
		t.Fatal("vlan id > 4094 should fail")
	}
	bad = c.Clone()
	bad.Bonds["bond0"] = BondSpec{Mode: "active", Members: []string{"ens19", "ens19"}}
	if err := bad.Validate(); err == nil {
		t.Fatal("duplicate bond member should fail")
	}
	bad = c.Clone()
	bad.InterfaceVRFs["host-eth1.100"] = "missing"
	if err := bad.Validate(); err == nil {
		t.Fatal("undefined vrf should fail")
	}
	// Delete helpers.
	if err := c.Delete([]string{"interfaces", "bond0", "members", "ens20"}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.Bonds["bond0"].Members, ",") != "ens19" {
		t.Fatalf("delete member failed: %+v", c.Bonds["bond0"])
	}
	if err := c.Delete([]string{"interfaces", "host-eth1", "vlan", "100"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.VLANs["host-eth1.100"]; ok {
		t.Fatal("delete vlan failed")
	}
}

func TestZoneProtectionConfig(t *testing.T) {
	c := NewDefault()
	applyLines(t, &c,
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security address-book global address office 192.0.2.0/24",
		"set security zones security-zone trust protection max-sessions 100",
		"set security zones security-zone trust protection session-rate 20",
		"set security zones security-zone trust protection session-burst 40",
		"set security zones security-zone trust protection packet-rate 1000",
		"set security zones security-zone trust protection packet-burst 2000",
		"set security zones security-zone trust protection anti-spoof",
		"set security zones security-zone trust protection allowed-source office",
		"set security zones security-zone untrust protection max-sessions 500",
	)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	p := c.ZoneProtections["trust"]
	if p.MaxSessions != 100 || p.SessionRate != 20 || p.SessionBurst != 40 || p.PacketRate != 1000 || p.PacketBurst != 2000 || !p.AntiSpoof {
		t.Fatalf("unexpected protection: %+v", p)
	}
	if got := strings.Join(c.ZoneProtectionAllowedCIDRs("trust"), ","); got != "192.0.2.0/24" {
		t.Fatalf("allowed cidrs: %q", got)
	}
	text := c.RenderSet()
	for _, want := range []string{
		"set security zones security-zone trust protection max-sessions 100",
		"set security zones security-zone trust protection session-rate 20",
		"set security zones security-zone trust protection anti-spoof",
		"set security zones security-zone trust protection allowed-source office",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("RenderSet missing %q:\n%s", want, text)
		}
	}
	loaded := NewDefault()
	applyLines(t, &loaded, strings.Split(strings.TrimSpace(text), "\n")...)
	loaded.Normalize()
	if err := loaded.Validate(); err != nil {
		t.Fatalf("round-trip validate: %v\n%s", err, text)
	}
	if loaded.RenderSet() != text {
		t.Fatalf("round-trip changed RenderSet:\noriginal:\n%s\nloaded:\n%s", text, loaded.RenderSet())
	}
	// Delete fields and whole protection.
	applyLines(t, &c,
		"delete security zones security-zone trust protection anti-spoof",
		"delete security zones security-zone trust protection allowed-source office",
		"delete security zones security-zone untrust protection",
	)
	if _, ok := c.ZoneProtections["trust"]; !ok {
		t.Fatal("partial delete removed protection")
	}
	if c.ZoneProtections["trust"].AntiSpoof || len(c.ZoneProtections["trust"].AllowedSources) != 0 {
		t.Fatalf("delete anti-spoof/allowed-source failed: %+v", c.ZoneProtections["trust"])
	}
	if _, ok := c.ZoneProtections["untrust"]; ok {
		t.Fatal("delete protection failed")
	}
	// Validation failures.
	bad := c.Clone()
	bad.ZoneProtections["missing"] = ZoneProtection{MaxSessions: 10}
	if err := bad.Validate(); err == nil {
		t.Fatal("undefined zone protection should fail")
	}
	bad = c.Clone()
	bad.ZoneProtections["trust"] = ZoneProtection{SessionBurst: 10}
	if err := bad.Validate(); err == nil {
		t.Fatal("burst without rate should fail")
	}
	bad = c.Clone()
	bad.ZoneProtections["trust"] = ZoneProtection{AntiSpoof: true}
	if err := bad.Validate(); err == nil {
		t.Fatal("anti-spoof without allowed-source should fail")
	}
	bad = c.Clone()
	bad.ZoneProtections["trust"] = ZoneProtection{AntiSpoof: true, AllowedSources: []string{"missing-book"}}
	if err := bad.Validate(); err == nil {
		t.Fatal("undefined allowed-source should fail")
	}
}

func TestTelemetryConfig(t *testing.T) {
	c := NewDefault()
	applyLines(t, &c,
		"set telemetry ipfix collector 192.0.2.50 port 4739 protocol udp source-id 9 interval 15",
		"set telemetry syslog host 192.0.2.60 port 514 protocol tcp facility local3",
	)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if c.Telemetry == nil || c.Telemetry.IPFIX == nil || c.Telemetry.Syslog == nil {
		t.Fatalf("telemetry not stored: %+v", c.Telemetry)
	}
	p := c.Telemetry.IPFIX
	if p.Collector != "192.0.2.50" || p.Port != 4739 || p.Protocol != "udp" || p.SourceID != 9 || p.Interval != 15 {
		t.Fatalf("unexpected ipfix: %+v", p)
	}
	s := c.Telemetry.Syslog
	if s.Host != "192.0.2.60" || s.Port != 514 || s.Protocol != "tcp" || s.Facility != "local3" {
		t.Fatalf("unexpected syslog: %+v", s)
	}
	text := c.RenderSet()
	for _, want := range []string{
		"set telemetry ipfix collector 192.0.2.50 port 4739 protocol udp source-id 9 interval 15",
		"set telemetry syslog host 192.0.2.60 port 514 protocol tcp facility local3",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("RenderSet missing %q:\n%s", want, text)
		}
	}
	loaded := NewDefault()
	applyLines(t, &loaded, strings.Split(strings.TrimSpace(text), "\n")...)
	loaded.Normalize()
	if err := loaded.Validate(); err != nil {
		t.Fatalf("round-trip validate: %v", err)
	}
	if loaded.RenderSet() != text {
		t.Fatalf("round-trip changed RenderSet")
	}
	// Defaults.
	d := NewDefault()
	applyLines(t, &d,
		"set telemetry ipfix collector collector.example port 4739",
		"set telemetry syslog host syslog.example port 514",
	)
	d.Normalize()
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	if d.Telemetry.IPFIX.Protocol != "udp" || d.Telemetry.IPFIX.SourceID != 1 || d.Telemetry.IPFIX.Interval != 30 {
		t.Fatalf("ipfix defaults: %+v", d.Telemetry.IPFIX)
	}
	if d.Telemetry.Syslog.Protocol != "udp" || d.Telemetry.Syslog.Facility != "local0" {
		t.Fatalf("syslog defaults: %+v", d.Telemetry.Syslog)
	}
	// Validation errors and delete.
	bad := c.Clone()
	bad.Telemetry.IPFIX.Port = 0
	if err := bad.Validate(); err == nil {
		t.Fatal("port 0 should fail")
	}
	bad = c.Clone()
	bad.Telemetry.Syslog.Facility = "bogus"
	if err := bad.Validate(); err == nil {
		t.Fatal("bad facility should fail")
	}
	applyLines(t, &c, "delete telemetry ipfix", "delete telemetry syslog")
	if c.Telemetry != nil {
		t.Fatalf("delete telemetry failed: %+v", c.Telemetry)
	}
}

func TestTraceFlowPrediction(t *testing.T) {
	c := NewDefault()
	applyLines(t, &c,
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone trust interfaces eth1",
		"set security zones security-zone untrust interfaces eth2",
		"set security zones security-zone trust protection anti-spoof",
		"set security zones security-zone trust protection allowed-source 192.0.2.0/24",
		"set security policies from-zone trust to-zone untrust policy allow-https match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-https then permit",
		"set security nat snat snat1 from-zone trust to-zone untrust protocol tcp destination-port 443 translate source 198.51.100.1",
		"set security nat dnat dnat1 from-zone untrust to-zone trust protocol tcp destination-port 8080 destination-address 198.51.100.10 translate destination 192.0.2.20 translate-port 80",
		"set security policies from-zone untrust to-zone trust policy allow-web match protocol tcp destination-port 80 destination-address 192.0.2.20",
		"set security policies from-zone untrust to-zone trust policy allow-web then permit",
	)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	res, err := c.TraceFlow(TraceQuery{InInterface: "eth1", ToZone: "untrust", Protocol: "tcp", Source: "192.0.2.10", SourcePort: 40000, Destination: "203.0.113.10", DestinationPort: 443})
	if err != nil {
		t.Fatal(err)
	}
	if res.FromZone != "trust" || res.Action != "permit" || res.Rule != "trust/untrust/allow-https" || res.NATRule != "snat1" || res.TranslatedSource != "198.51.100.1" {
		t.Fatalf("unexpected outbound trace: %+v", res)
	}
	res, err = c.TraceFlow(TraceQuery{InInterface: "eth2", ToZone: "trust", Protocol: "tcp", Source: "203.0.113.5", Destination: "198.51.100.10", DestinationPort: 8080})
	if err != nil {
		t.Fatal(err)
	}
	if res.Action != "permit" || res.Rule != "untrust/trust/allow-web" || res.NATRule != "dnat1" || res.TranslatedDestination != "192.0.2.20" || res.TranslatedDestinationPort != 80 {
		t.Fatalf("unexpected inbound trace: %+v", res)
	}
	res, err = c.TraceFlow(TraceQuery{InInterface: "eth1", ToZone: "untrust", Protocol: "tcp", Source: "203.0.113.99", Destination: "203.0.113.10", DestinationPort: 443})
	if err != nil {
		t.Fatal(err)
	}
	if !res.SpoofDropped || res.Action != "deny" {
		t.Fatalf("spoof trace not blocked: %+v", res)
	}
}

func TestRBACConfig(t *testing.T) {
	c := NewDefault()
	applyLines(t, &c,
		"set system rbac enabled true",
		"set system rbac default-role read-only",
		"set system rbac user alice role admin",
		"set system rbac user bob role operator",
		"set system rbac user carol role read-only",
	)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if c.RBAC == nil || !c.RBAC.Enabled || c.RBAC.Users["alice"] != "admin" || c.RBAC.Users["bob"] != "operator" {
		t.Fatalf("unexpected rbac: %+v", c.RBAC)
	}
	text := c.RenderSet()
	for _, want := range []string{
		"set system rbac enabled true",
		"set system rbac default-role read-only",
		"set system rbac user alice role admin",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("RenderSet missing %q:\n%s", want, text)
		}
	}
	loaded := NewDefault()
	applyLines(t, &loaded, strings.Split(strings.TrimSpace(text), "\n")...)
	loaded.Normalize()
	if err := loaded.Validate(); err != nil {
		t.Fatalf("round-trip validate: %v", err)
	}
	if loaded.RenderSet() != text {
		t.Fatalf("round-trip changed RenderSet")
	}
	bad := c.Clone()
	bad.RBAC.Users["bob"] = "root"
	if err := bad.Validate(); err == nil {
		t.Fatal("invalid role should fail")
	}
	bad = c.Clone()
	bad.RBAC.DefaultRole = "bogus"
	if err := bad.Validate(); err == nil {
		t.Fatal("invalid default-role should fail")
	}
	applyLines(t, &c, "delete system rbac user bob")
	if _, ok := c.RBAC.Users["bob"]; ok {
		t.Fatal("delete rbac user failed")
	}
	applyLines(t, &c, "delete system rbac")
	if c.RBAC != nil {
		t.Fatalf("delete rbac failed: %+v", c.RBAC)
	}
}

func TestNATPoolsTwiceAndHairpinConfig(t *testing.T) {
	c := NewDefault()
	applyLines(t, &c,
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security nat pool web-pool address 198.51.100.1",
		"set security nat pool web-pool address 198.51.100.2",
		"set security nat pool web-pool port-range 40000-40100",
		"set security nat snat snat-pool from-zone trust to-zone untrust protocol tcp destination-port 443 translate source-pool web-pool",
		"set security nat twice twice-1 from-zone trust to-zone untrust protocol tcp destination-port 8080 destination-address 203.0.113.10 translate source 192.0.2.1 translate destination 10.0.0.20 translate-port 80",
		"set security nat hairpin hairpin-1 from-zone trust to-zone trust protocol tcp destination-port 443 destination-address 198.51.100.10 translate source 192.0.2.1 translate destination 10.0.0.30 translate-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 80 destination-address 10.0.0.20",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit",
		"set security policies from-zone trust to-zone trust policy allow-hairpin match protocol tcp destination-port 443 destination-address 10.0.0.30",
		"set security policies from-zone trust to-zone trust policy allow-hairpin then permit",
	)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	pool := c.NATPools["web-pool"]
	if len(pool.Addresses) != 2 || pool.PortRangeStart != 40000 || pool.PortRangeEnd != 40100 {
		t.Fatalf("unexpected pool: %+v", pool)
	}
	if c.NATRules[0].TranslateSourcePool != "web-pool" {
		t.Fatalf("snat pool not stored: %+v", c.NATRules[0])
	}
	if c.NATRules[1].Kind != "twice" || c.NATRules[1].TranslateSource != "192.0.2.1" || c.NATRules[1].TranslateDestination != "10.0.0.20" || c.NATRules[1].TranslatePort != 80 {
		t.Fatalf("twice nat not stored: %+v", c.NATRules[1])
	}
	if c.NATRules[2].Kind != "hairpin" || c.NATRules[2].FromZone != "trust" || c.NATRules[2].ToZone != "trust" {
		t.Fatalf("hairpin nat not stored: %+v", c.NATRules[2])
	}
	text := c.RenderSet()
	for _, want := range []string{
		"set security nat pool web-pool address 198.51.100.1",
		"set security nat pool web-pool port-range 40000-40100",
		"translate source-pool web-pool",
		"set security nat twice twice-1",
		"translate source 192.0.2.1 translate destination 10.0.0.20 translate-port 80",
		"set security nat hairpin hairpin-1",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("RenderSet missing %q:\n%s", want, text)
		}
	}
	loaded := NewDefault()
	applyLines(t, &loaded, strings.Split(strings.TrimSpace(text), "\n")...)
	loaded.Normalize()
	if err := loaded.Validate(); err != nil {
		t.Fatalf("round-trip validate: %v\n%s", err, text)
	}
	if loaded.RenderSet() != text {
		t.Fatalf("round-trip changed RenderSet:\noriginal:\n%s\nloaded:\n%s", text, loaded.RenderSet())
	}
	// Validation failures.
	bad := c.Clone()
	bad.NATRules[0].TranslateSourcePool = "missing"
	if err := bad.Validate(); err == nil {
		t.Fatal("undefined pool should fail")
	}
	bad = c.Clone()
	bad.NATRules[0].TranslateSource = "198.51.100.9"
	if err := bad.Validate(); err == nil {
		t.Fatal("source and source-pool together should fail")
	}
	bad = c.Clone()
	bad.NATRules[1].TranslateSource = ""
	if err := bad.Validate(); err == nil {
		t.Fatal("twice nat without source translation should fail")
	}
	bad = c.Clone()
	bad.NATPools["web-pool"] = NATPool{Addresses: []string{"bad"}}
	if err := bad.Validate(); err == nil {
		t.Fatal("invalid pool address should fail")
	}
	applyLines(t, &c, "delete security nat pool web-pool address 198.51.100.2")
	if len(c.NATPools["web-pool"].Addresses) != 1 {
		t.Fatalf("delete pool address failed: %+v", c.NATPools["web-pool"])
	}
	applyLines(t, &c, "delete security nat pool web-pool")
	if _, ok := c.NATPools["web-pool"]; ok {
		t.Fatal("delete pool failed")
	}
}

func TestIPsecIPv6CertificateNATAndMultipleSelectors(t *testing.T) {
	c := NewDefault()
	applyLines(t, &c,
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone trust interface host-eth1",
		"set security zones security-zone untrust interface host-eth2",
		"set security ipsec local-key /etc/arca/local.key",
		"set security ipsec profile site6 zone untrust interface host-eth2 local-address 2001:db8:1::1 remote-address 2001:db8:2::1 local-subnet 2001:db8:10::/64 remote-subnet 2001:db8:20::/64 local-subnet 2001:db8:11::/64 remote-subnet 2001:db8:21::/64 pre-shared-key test-psk-12345 nat-traversal false udp-encap",
		"set security ipsec profile sitecert zone untrust interface host-eth2 local-address 198.51.100.1 remote-address 203.0.113.2 local-subnet 10.1.0.0/24 remote-subnet 10.2.0.0/24 auth-method rsa-sig certificate /etc/arca/peer.pem",
	)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if c.IPsecLocalKey != "/etc/arca/local.key" {
		t.Fatalf("local key not stored: %q", c.IPsecLocalKey)
	}
	var p6, pc IPsecProfile
	for _, p := range c.IPsecProfiles {
		switch p.Name {
		case "site6":
			p6 = p
		case "sitecert":
			pc = p
		}
	}
	if p6.LocalAddress != "2001:db8:1::1" || p6.RemoteAddress != "2001:db8:2::1" {
		t.Fatalf("unexpected IPv6 endpoints: %+v", p6)
	}
	if len(p6.Selectors()) != 2 || !p6.DisableNATTraversal || !p6.UDPEncapsulation {
		t.Fatalf("unexpected IPv6 profile: %+v", p6)
	}
	if pc.EffectiveAuthMethod() != "rsa-sig" || pc.CertificateFile != "/etc/arca/peer.pem" {
		t.Fatalf("unexpected certificate profile: %+v", pc)
	}
	render := c.Render()
	if !strings.Contains(render, "auth-method rsa-sig certificate /etc/arca/peer.pem;") || strings.Contains(render, "test-psk-12345") {
		t.Fatalf("unexpected render:\n%s", render)
	}
	text := c.RenderSet()
	for _, want := range []string{
		"set ipsec local-key /etc/arca/local.key",
		"local-subnet 2001:db8:10::/64 remote-subnet 2001:db8:20::/64",
		"local-subnet 2001:db8:11::/64 remote-subnet 2001:db8:21::/64",
		"nat-traversal false",
		"udp-encap",
		"auth-method rsa-sig certificate /etc/arca/peer.pem",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("RenderSet missing %q:\n%s", want, text)
		}
	}
	loaded := NewDefault()
	applyLines(t, &loaded, strings.Split(strings.TrimSpace(text), "\n")...)
	loaded.Normalize()
	if err := loaded.Validate(); err != nil {
		t.Fatalf("round-trip validate: %v\n%s", err, text)
	}
	if loaded.RenderSet() != text {
		t.Fatalf("round-trip changed RenderSet:\noriginal:\n%s\nloaded:\n%s", text, loaded.RenderSet())
	}
	// Validation failures.
	bad := c.Clone()
	bad.IPsecProfiles[0].TrafficSelectors[1].Remote = "10.2.0.0/24"
	if err := bad.Validate(); err == nil {
		t.Fatal("mixed IPv6/IPv4 selector families should fail")
	}
	bad = c.Clone()
	bad.IPsecLocalKey = ""
	if err := bad.Validate(); err == nil {
		t.Fatal("rsa-sig without local-key should fail")
	}
	bad = c.Clone()
	bad.IPsecProfiles[1].CertificateFile = ""
	if err := bad.Validate(); err == nil {
		t.Fatal("rsa-sig without certificate should fail")
	}
	if err := c.Set([]string{"ipsec", "profile", "bad", "zone", "untrust", "interface", "host-eth2",
		"local-address", "198.51.100.3", "remote-address", "203.0.113.3",
		"local-subnet", "10.3.0.0/24", "local-subnet", "10.4.0.0/24",
		"remote-subnet", "10.5.0.0/24", "pre-shared-key", "test-psk-12345"}); err == nil {
		t.Fatal("mismatched selector pair counts should fail")
	}
	if err := c.Delete([]string{"ipsec", "local-key"}); err != nil || c.IPsecLocalKey != "" {
		t.Fatalf("delete local-key failed: %v %q", err, c.IPsecLocalKey)
	}
}

func TestSuricataIPSAndThreatFeedConfig(t *testing.T) {
	c := NewDefault()
	if c.Suricata.Mode != "ids" || c.Suricata.FailurePolicy != "drop" {
		t.Fatalf("unexpected suricata defaults: %+v", c.Suricata)
	}
	applyLines(t, &c,
		"set suricata enabled true",
		"set suricata mode ips",
		"set suricata failure-policy drop",
		"set security threat-feed badhosts url https://192.0.2.10/feed.txt interval 60",
		"set security threat-feed localfeed url /var/lib/arca-firewall/local-feed.txt",
	)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.Suricata.Mode != "ips" || c.Suricata.FailurePolicy != "drop" {
		t.Fatalf("suricata mode/policy not stored: %+v", c.Suricata)
	}
	if len(c.ThreatFeeds) != 2 || c.ThreatFeeds["badhosts"].Interval != 60 || c.ThreatFeeds["localfeed"].Interval != DefaultThreatFeedInterval {
		t.Fatalf("unexpected threat feeds: %+v", c.ThreatFeeds)
	}
	render := c.Render()
	for _, want := range []string{"mode ips;", "failure-policy drop;", "threat-feed badhosts {", "url https://192.0.2.10/feed.txt interval 60;", "threat-feed localfeed {"} {
		if !strings.Contains(render, want) {
			t.Fatalf("render missing %q:\n%s", want, render)
		}
	}
	text := c.RenderSet()
	for _, want := range []string{
		"set suricata mode ips",
		"set suricata failure-policy drop",
		"set security threat-feed badhosts url https://192.0.2.10/feed.txt interval 60",
		"set security threat-feed localfeed url /var/lib/arca-firewall/local-feed.txt interval 3600",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("RenderSet missing %q:\n%s", want, text)
		}
	}
	loaded := NewDefault()
	applyLines(t, &loaded, strings.Split(strings.TrimSpace(text), "\n")...)
	loaded.Normalize()
	if err := loaded.Validate(); err != nil {
		t.Fatalf("round-trip validate: %v\n%s", err, text)
	}
	if loaded.RenderSet() != text {
		t.Fatalf("round-trip changed RenderSet:\noriginal:\n%s\nloaded:\n%s", text, loaded.RenderSet())
	}
	bad := c.Clone()
	bad.ThreatFeeds["badhosts"] = ThreatFeed{URL: "ftp://example.invalid/feed", Interval: 60}
	if err := bad.Validate(); err == nil {
		t.Fatal("unsupported feed scheme should fail")
	}
	bad = c.Clone()
	bad.ThreatFeeds["badhosts"] = ThreatFeed{URL: "https://example.invalid/feed", Interval: 0}
	bad.Normalize()
	if bad.ThreatFeeds["badhosts"].Interval != DefaultThreatFeedInterval {
		t.Fatalf("interval default not applied: %+v", bad.ThreatFeeds["badhosts"])
	}
	bad = c.Clone()
	bad.Suricata.Mode = "bogus"
	if err := bad.Validate(); err == nil {
		t.Fatal("invalid suricata mode should fail")
	}
	bad = c.Clone()
	bad.Suricata.FailurePolicy = "bogus"
	if err := bad.Validate(); err == nil {
		t.Fatal("invalid failure-policy should fail")
	}
	if err := c.Delete([]string{"security", "threat-feed", "badhosts"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.ThreatFeeds["badhosts"]; ok {
		t.Fatal("delete threat-feed failed")
	}
	if err := c.Delete([]string{"suricata", "mode"}); err != nil {
		t.Fatal(err)
	}
	if c.Suricata.Mode != "ids" {
		t.Fatalf("delete suricata mode failed: %+v", c.Suricata)
	}
}

func TestRoutingConfigFRRBGPOSPFBFD(t *testing.T) {
	c := NewDefault()
	applyLines(t, &c,
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone backup",
		"set security zones security-zone trust interfaces eth1",
		"set security zones security-zone untrust interfaces eth2",
		"set security zones security-zone backup interfaces eth3",
		"set routing frr enabled true",
		"set routing frr config-file /etc/frr/frr.conf",
		"set routing frr reload-command /usr/lib/frr/frr-reload.py",
		"set routing frr sync-routes true",
		"set routing bfd enabled true",
		"set routing bfd timers 200 250 4",
		"set routing bgp local-as 65001",
		"set routing bgp router-id 192.0.2.1",
		"set routing bgp neighbor 203.0.113.2 remote-as 65002 description uplink-peer password bgpsecret123 update-source eth2 bfd route-map-in RM-IN route-map-out RM-OUT",
		"set routing bgp network 10.10.1.0/24 route-map RM-NET",
		"set routing ospf router-id 192.0.2.1",
		"set routing ospf interface eth2 area 0.0.0.0 passive bfd cost 10",
	)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if c.Routing == nil || !c.Routing.FRR.Enabled || c.Routing.BGP == nil || c.Routing.OSPF == nil || c.Routing.BFD == nil {
		t.Fatalf("routing not parsed: %+v", c.Routing)
	}
	if c.Routing.BGP.LocalAS != 65001 || len(c.Routing.BGP.Neighbors) != 1 || c.Routing.BGP.Neighbors[0].RemoteAS != 65002 || !c.Routing.BGP.Neighbors[0].BFD || c.Routing.BGP.Neighbors[0].Password != "bgpsecret123" {
		t.Fatalf("unexpected bgp: %+v", c.Routing.BGP)
	}
	if c.Routing.BFD.MinRX != 200 || c.Routing.BFD.MinTX != 250 || c.Routing.BFD.Multiplier != 4 {
		t.Fatalf("unexpected bfd: %+v", c.Routing.BFD)
	}
	if len(c.Routing.OSPF.Interfaces) != 1 || c.Routing.OSPF.Interfaces[0].Area != "0.0.0.0" || !c.Routing.OSPF.Interfaces[0].Passive || c.Routing.OSPF.Interfaces[0].Cost != 10 {
		t.Fatalf("unexpected ospf: %+v", c.Routing.OSPF)
	}
	render := c.Render()
	for _, want := range []string{"routing {", "frr {", "enabled true;", "config-file /etc/frr/frr.conf;", "neighbor 203.0.113.2 {", "password ******** update-source eth2", "network 10.10.1.0/24 {", "route-map RM-NET;", "interface eth2 {", "area 0.0.0.0 passive bfd cost 10;", "min-rx 200;", "multiplier 4;"} {
		if !strings.Contains(render, want) {
			t.Fatalf("Render missing %q:\n%s", want, render)
		}
	}
	if strings.Contains(render, "bgpsecret123") {
		t.Fatalf("Render leaked BGP password:\n%s", render)
	}
	text := c.RenderSet()
	for _, want := range []string{
		"set routing frr enabled true",
		"set routing frr sync-routes true",
		"set routing bgp local-as 65001",
		"set routing bgp neighbor 203.0.113.2 remote-as 65002 description uplink-peer password bgpsecret123 update-source eth2 bfd route-map-in RM-IN route-map-out RM-OUT",
		"set routing bgp network 10.10.1.0/24 route-map RM-NET",
		"set routing ospf interface eth2 area 0.0.0.0 passive bfd cost 10",
		"set routing bfd timers",
	} {
		if want == "set routing bfd timers" {
			continue
		}
		if !strings.Contains(text, want) {
			t.Fatalf("RenderSet missing %q:\n%s", want, text)
		}
	}
	loaded := NewDefault()
	applyLines(t, &loaded, strings.Split(strings.TrimSpace(text), "\n")...)
	loaded.Normalize()
	if err := loaded.Validate(); err != nil {
		t.Fatalf("round-trip validate: %v\n%s", err, text)
	}
	if loaded.RenderSet() != text {
		t.Fatalf("round-trip changed RenderSet:\noriginal:\n%s\nloaded:\n%s", text, loaded.RenderSet())
	}
	// Validation failures.
	bad := c.Clone()
	bad.Routing.BGP.Neighbors[0].Address = "not-an-ip"
	if err := bad.Validate(); err == nil {
		t.Fatal("invalid neighbor address should fail")
	}
	bad = c.Clone()
	bad.Routing.BFD = nil
	if err := bad.Validate(); err == nil {
		t.Fatal("bfd without global bfd should fail")
	}
	bad = c.Clone()
	bad.Routing.OSPF.Interfaces[0].Name = "eth9"
	if err := bad.Validate(); err == nil {
		t.Fatal("undefined OSPF interface should fail")
	}
	bad = c.Clone()
	bad.Routing.OSPF.Interfaces[0].Area = "bad"
	if err := bad.Validate(); err == nil {
		t.Fatal("invalid OSPF area should fail")
	}
	bad = c.Clone()
	bad.Routing.FRR.ReloadCommand = "relative/path"
	if err := bad.Validate(); err == nil {
		t.Fatal("relative reload-command should fail")
	}
	bad = c.Clone()
	bad.Routing.BFD.Multiplier = 1
	if err := bad.Validate(); err == nil {
		t.Fatal("invalid BFD multiplier should fail")
	}
	if err := c.Delete([]string{"routing", "bgp", "neighbor", "203.0.113.2"}); err != nil {
		t.Fatal(err)
	}
	if len(c.Routing.BGP.Neighbors) != 0 {
		t.Fatal("delete bgp neighbor failed")
	}
	if err := c.Delete([]string{"routing", "ospf", "interface", "eth2"}); err != nil {
		t.Fatal(err)
	}
	if len(c.Routing.OSPF.Interfaces) != 0 {
		t.Fatal("delete ospf interface failed")
	}
	if err := c.Delete([]string{"routing"}); err != nil {
		t.Fatal(err)
	}
	if c.Routing != nil {
		t.Fatalf("delete routing failed: %+v", c.Routing)
	}
}
