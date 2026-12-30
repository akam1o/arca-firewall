package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func bridgeTestConfig(t *testing.T) Config {
	t.Helper()
	c := NewDefault()
	for _, line := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit",
		"set interfaces host-eth1 unit 0 family inet address 192.0.2.1/24",
		"set interfaces host-eth1 unit 0 zone trust",
		"set interfaces host-eth2 unit 0 family inet address 198.51.100.1/24",
		"set interfaces host-eth2 unit 0 zone untrust",
		"set bridge-domain trunk domain-id 100 interface host-eth1 host-eth2",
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

func TestBridgeDomainConfigRenderRoundTripAndJSON(t *testing.T) {
	c := bridgeTestConfig(t)
	bd := c.BridgeDomains["trunk"]
	if bd == nil || bd.DomainID != 100 || strings.Join(bd.Members, ",") != "host-eth1,host-eth2" {
		t.Fatalf("bridge domain: %+v", bd)
	}
	if !strings.Contains(c.RenderSet(), "set bridge-domain trunk domain-id 100") {
		t.Fatalf("RenderSet missing bridge domain:\n%s", c.RenderSet())
	}
	if !strings.Contains(c.RenderSet(), "set bridge-domain trunk interface host-eth1") {
		t.Fatalf("RenderSet missing bridge member:\n%s", c.RenderSet())
	}
	human := c.Render()
	if !strings.Contains(human, "bridge-domain trunk {") {
		t.Fatalf("human render missing bridge domain:\n%s", human)
	}
	var loaded Config
	if err := loaded.ApplyConfigLine("set bridge-domain trunk domain-id 100 interface host-eth2 host-eth1"); err != nil {
		t.Fatal(err)
	}
	if err := loaded.ApplyConfigLine("set security zones security-zone trust"); err != nil {
		t.Fatal(err)
	}
	// Round-trip the full set rendering into a fresh config.
	reloaded := NewDefault()
	applyLines(t, &reloaded, strings.Split(strings.TrimSpace(c.RenderSet()), "\n")...)
	reloaded.Normalize()
	if err := reloaded.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := reloaded.BridgeDomains["trunk"]; got == nil || got.DomainID != 100 || strings.Join(got.Members, ",") != "host-eth1,host-eth2" {
		t.Fatalf("reloaded bridge domain: %+v", got)
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Config
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.BridgeDomains["trunk"] == nil || decoded.BridgeDomains["trunk"].DomainID != 100 {
		t.Fatalf("JSON round-trip lost bridge domain: %s", raw)
	}
}

func TestBridgeDomainDeleteMemberAndValidation(t *testing.T) {
	c := bridgeTestConfig(t)
	if err := c.ApplyConfigLine("delete bridge-domain trunk interface host-eth2"); err != nil {
		t.Fatal(err)
	}
	if got := c.BridgeDomains["trunk"].Members; len(got) != 1 || got[0] != "host-eth1" {
		t.Fatalf("members after delete: %v", got)
	}
	if err := c.ApplyConfigLine("delete bridge-domain trunk"); err != nil {
		t.Fatal(err)
	}
	if c.BridgeDomains["trunk"] != nil {
		t.Fatalf("bridge domain not deleted: %+v", c.BridgeDomains)
	}

	bad := bridgeTestConfig(t)
	if err := bad.ApplyConfigLine("set bridge-domain other domain-id 100 interface host-eth1"); err != nil {
		t.Fatal(err)
	}
	bad.Normalize()
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("expected duplicate domain-id validation error, got %v", err)
	}
	bad = bridgeTestConfig(t)
	if err := bad.ApplyConfigLine("set bridge-domain other domain-id 200 interface host-eth1"); err != nil {
		t.Fatal(err)
	}
	bad.Normalize()
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "already belongs") {
		t.Fatalf("expected duplicate member validation error, got %v", err)
	}
	bad = bridgeTestConfig(t)
	if err := bad.ApplyConfigLine("set bridge-domain other domain-id 200 interface host-eth9"); err != nil {
		t.Fatal(err)
	}
	bad.Normalize()
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "not assigned to a zone") {
		t.Fatalf("expected unassigned member validation error, got %v", err)
	}
}
