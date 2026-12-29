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
