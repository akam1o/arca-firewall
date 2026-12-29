package config

import (
	"strings"
	"testing"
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
	for _, want := range []string{"hostname fw;", "from-zone trust to-zone untrust", "policy allow-https", "destination-port 443;", "then permit;"} {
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
	// Replace baseline policy with overlapping v0.2 rules.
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
		"destination-port 443;",
		"application-sets {",
		"application https;",
		"application-set web;",
		"source-address-book corp-nets;",
		"destination-address-book server-net;",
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
	if !strings.Contains(render, "profile site_b") || !strings.Contains(render, "pre-shared-key ********;") {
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
