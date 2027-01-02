package daemon

import (
	"io"
	"log"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestGNMIApplyIdempotentInvalidAndConfig(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	setBasic(t, e)
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	// With RBAC disabled gNMI is read-only.
	applyCalls := dp.applyCalls
	if _, _, _, err := e.GNMIApply("gnmi", func(c *config.Config) error {
		c.Zones = append(c.Zones, "dmz")
		return nil
	}, "gnmi add zone"); err == nil || !strings.Contains(err.Error(), "require RBAC to be enabled") {
		t.Fatalf("gnmi apply with RBAC disabled: %v", err)
	}
	if dp.applyCalls != applyCalls || len(e.Committed.Zones) != 2 {
		t.Fatalf("gnmi apply with RBAC disabled changed state: zones=%v", e.Committed.Zones)
	}
	for _, cmd := range []string{"set system rbac enabled true", "set system rbac user gnmi role admin", "commit"} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	cfg, hash, rev, err := e.GNMIConfig("gnmi")
	if err != nil || hash == "" || rev == 0 || len(cfg.Zones) == 0 {
		t.Fatalf("gnmi config: %+v hash=%q rev=%d err=%v", cfg, hash, rev, err)
	}
	applyCalls = dp.applyCalls
	changed, newHash, newRev, err := e.GNMIApply("gnmi", func(c *config.Config) error {
		c.Zones = append(c.Zones, "dmz")
		return nil
	}, "gnmi add zone")
	if err != nil || !changed || newHash == hash || newRev != rev+1 || dp.applyCalls != applyCalls+1 {
		t.Fatalf("gnmi apply: changed=%v hash=%q rev=%d err=%v applyCalls=%d", changed, newHash, newRev, err, dp.applyCalls)
	}
	// Idempotent reapply.
	changed, h2, r2, err := e.GNMIApply("gnmi", func(c *config.Config) error {
		for _, z := range c.Zones {
			if z == "dmz" {
				return nil
			}
		}
		c.Zones = append(c.Zones, "dmz")
		return nil
	}, "gnmi add zone")
	if err != nil || changed || h2 != newHash || r2 != newRev || dp.applyCalls != applyCalls+1 {
		t.Fatalf("gnmi idempotent apply: changed=%v h=%q r=%d err=%v", changed, h2, r2, err)
	}
	// Invalid mutation rejected before apply.
	before := e.Committed.Clone()
	if _, _, _, err := e.GNMIApply("gnmi", func(c *config.Config) error {
		c.Policies = append(c.Policies, config.Policy{Name: "bad", FromZone: "trust", ToZone: "missing", Action: "permit"})
		return nil
	}, "bad"); err == nil || !strings.Contains(err.Error(), "undefined") {
		t.Fatalf("invalid gnmi apply should fail: %v", err)
	}
	if len(e.Committed.Policies) != len(before.Policies) || dp.applyCalls != applyCalls+1 {
		t.Fatal("invalid gnmi apply mutated state")
	}
}
