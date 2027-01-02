package config

import (
	"strings"
	"testing"
)

func TestInspectionFailurePolicyDefaultsToDrop(t *testing.T) {
	c := NewDefault()
	if got := c.Suricata.FailurePolicy; got != SuricataFailureDrop {
		t.Fatalf("default failure-policy = %q", got)
	}
	if !strings.Contains(c.RenderSet(), "set suricata failure-policy drop\n") {
		t.Fatalf("default is not rendered:\n%s", c.RenderSet())
	}
	for _, s := range []SuricataConfig{{}, {FailurePolicy: "drop"}, {FailurePolicy: "bogus"}} {
		if got := s.EffectiveFailurePolicy(); got != SuricataFailureDrop {
			t.Errorf("effective policy of %q = %q", s.FailurePolicy, got)
		}
	}
	if got := (SuricataConfig{FailurePolicy: "pass"}).EffectiveFailurePolicy(); got != SuricataFailurePass {
		t.Errorf("effective policy of pass = %q", got)
	}
}

func TestInspectionFailurePolicyPassHasToBeConfigured(t *testing.T) {
	c := NewDefault()
	applyLines(t, &c, "set suricata failure-policy pass")
	if c.Suricata.FailurePolicy != SuricataFailurePass {
		t.Fatalf("failure-policy = %q", c.Suricata.FailurePolicy)
	}
	rendered := c.RenderSet()
	if !strings.Contains(rendered, "set suricata failure-policy pass\n") {
		t.Fatalf("pass is not rendered:\n%s", rendered)
	}
	reloaded := NewDefault()
	applyLines(t, &reloaded, strings.Split(strings.TrimSpace(rendered), "\n")...)
	if reloaded.Suricata.FailurePolicy != SuricataFailurePass {
		t.Fatalf("pass lost on reload: %q", reloaded.Suricata.FailurePolicy)
	}
	if err := c.Delete(strings.Fields("suricata failure-policy")); err != nil {
		t.Fatal(err)
	}
	if c.Suricata.FailurePolicy != SuricataFailureDrop {
		t.Fatalf("delete left failure-policy %q", c.Suricata.FailurePolicy)
	}
}

func TestStoredInspectionFailurePolicyIsKept(t *testing.T) {
	pass := NewDefault()
	pass.Suricata.FailurePolicy = SuricataFailurePass
	data, err := pass.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Suricata.FailurePolicy != SuricataFailurePass {
		t.Fatalf("stored pass became %q", loaded.Suricata.FailurePolicy)
	}
	// A stored configuration that names no policy gets the default.
	unset, err := Parse([]byte(`{"suricata":{"mode":"inline"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if unset.Suricata.FailurePolicy != SuricataFailureDrop {
		t.Fatalf("unset policy became %q", unset.Suricata.FailurePolicy)
	}
}
