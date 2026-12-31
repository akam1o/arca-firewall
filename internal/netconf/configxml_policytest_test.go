package netconf

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestConfigXMLPolicyTestsRoundTrip(t *testing.T) {
	c := config.NewDefault()
	c.PolicyTests["https-ok"] = config.PolicyTest{
		FromZone: "trust", ToZone: "untrust", Protocol: "tcp",
		Source: "192.0.2.10", Destination: "198.51.100.10", DestinationPort: 443,
		Expect: "permit", Description: "allow https",
	}
	c.PolicyTests["http-denied"] = config.PolicyTest{
		FromZone: "trust", ToZone: "untrust", Protocol: "tcp",
		Source: "192.0.2.10", Destination: "198.51.100.10", DestinationPort: 80,
		Expect: "deny",
	}
	x := ConfigToXML(c)
	if len(x.PolicyTests.Test) != 2 {
		t.Fatalf("policy tests in XML: %d", len(x.PolicyTests.Test))
	}
	back := ConfigFromXML(x)
	if got := back.PolicyTests["https-ok"]; got.Expect != "permit" || got.Description != "allow https" || got.DestinationPort != 443 || got.Source != "192.0.2.10" {
		t.Fatalf("round-tripped https-ok: %+v", got)
	}
	if got := back.PolicyTests["http-denied"]; got.Expect != "deny" || got.DestinationPort != 80 {
		t.Fatalf("round-tripped http-denied: %+v", got)
	}
	if err := back.Validate(); err != nil && !strings.Contains(err.Error(), "policy-test") {
		t.Fatalf("unexpected validation error: %v", err)
	}
}
