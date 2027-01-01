package daemon

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestRESTConfigSecretsAndValidationRBAC(t *testing.T) {
	dp := &fakeDP{}
	e := setupWebRBACEngine(t, dp)
	// Read-only viewer gets redacted set and cannot request secrets.
	resp, err := e.RESTConfig("viewer", false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(resp.Set, "supersecret123") || !strings.Contains(resp.Set, "pre-shared-key ********") || resp.Config != nil {
		t.Fatalf("viewer config response leaked/missing secrets: %+v", resp)
	}
	if _, err := e.RESTConfig("viewer", true); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("viewer include_secrets should fail: %v", err)
	}
	// Admin can request full config.
	full, err := e.RESTConfig("admin", true)
	if err != nil {
		t.Fatal(err)
	}
	if full.Config == nil || full.Config.IPsecProfiles[0].PreSharedKey != "supersecret123" || full.Hash == "" || full.Revision == 0 {
		t.Fatalf("admin full config missing: %+v", full)
	}
	// Invalid proposed config: validate returns valid=false with path/reason and changes nothing.
	before := e.Committed.Clone()
	bad := e.Committed.Clone()
	bad.Policies = append(bad.Policies, config.Policy{Name: "bad", FromZone: "trust", ToZone: "untrust", Application: "missing-app", Action: "permit"})
	res, err := e.RESTValidate("op", bad)
	if err != nil {
		t.Fatal(err)
	}
	if res.Valid || !strings.Contains(res.Error, "undefined application") || !res.Changed {
		t.Fatalf("invalid validate result: %+v", res)
	}
	if len(e.Committed.Policies) != len(before.Policies) || e.Pending != nil || dp.applied.Hostname != before.Hostname {
		t.Fatal("validate mutated state")
	}
	// Viewer cannot validate; operator can validate valid config.
	if _, err := e.RESTValidate("viewer", before); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("viewer validate should fail: %v", err)
	}
	res, err = e.RESTValidate("op", before)
	if err != nil || !res.Valid || res.Changed || res.Error != "" {
		t.Fatalf("valid identical validate: %+v %v", res, err)
	}
}

func TestRESTApplyIdempotentInvalidAndFailureSafe(t *testing.T) {
	dp := &fakeDP{}
	e := setupWebRBACEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	initialApplyCalls := dp.applyCalls
	initialRev := e.currentRevisionLocked()
	initialPolicies := len(e.Committed.Policies)

	// Reapplying identical committed configuration produces no changes.
	res, err := e.RESTApply("admin", e.Committed.Clone(), "terraform apply")
	if err != nil {
		t.Fatal(err)
	}
	if res.Changed || res.Revision != initialRev || res.Message != "no changes" || dp.applyCalls != initialApplyCalls {
		t.Fatalf("identical apply changed state: %+v applyCalls %d->%d rev %d->%d", res, initialApplyCalls, dp.applyCalls, initialRev, res.Revision)
	}
	// Invalid update leaves candidate, committed, pending and running config intact.
	if _, err := e.ExecuteForAuthorContext("test", "admin", "set zone candidate-only", "configure", nil); err != nil {
		t.Fatal(err)
	}
	candidateBefore := e.Candidate.Clone()
	bad := e.Committed.Clone()
	bad.Zones = append(bad.Zones, "dmz")
	bad.Policies = append(bad.Policies, config.Policy{Name: "bad", FromZone: "dmz", ToZone: "missing-zone", Action: "permit"})
	if _, err := e.RESTApply("admin", bad, "bad apply"); err == nil || !strings.Contains(err.Error(), "undefined") {
		t.Fatalf("invalid REST apply should fail: %v", err)
	}
	if dp.applyCalls != initialApplyCalls || len(e.Committed.Policies) != initialPolicies || len(e.Candidate.Policies) != len(candidateBefore.Policies) || e.Pending != nil {
		t.Fatalf("invalid update mutated state: applyCalls=%d committed=%d candidate=%d pending=%v", dp.applyCalls, len(e.Committed.Policies), len(e.Candidate.Policies), e.Pending)
	}
	if e.Candidate.Zones[len(e.Candidate.Zones)-1] != "candidate-only" {
		t.Fatalf("candidate was not preserved: %+v", e.Candidate.Zones)
	}
	// Viewer cannot apply.
	if _, err := e.RESTApply("viewer", e.Committed.Clone(), "viewer"); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("viewer apply should fail: %v", err)
	}
	// Valid update applies and appends a revision.
	next := e.Committed.Clone()
	next.Hostname = "rest-applied"
	if _, err := e.RESTApply("admin", next, "terraform apply"); err == nil || !strings.Contains(err.Error(), "uncommitted") {
		t.Fatalf("expected conflict with candidate-only: %v", err)
	}
	if err := e.DiscardCandidate("test"); err != nil {
		t.Fatal(err)
	}
	res, err = e.RESTApply("admin", next, "terraform apply")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Changed || res.Revision != initialRev+1 || dp.applyCalls != initialApplyCalls+1 || e.Committed.Hostname != "rest-applied" || dp.applied.Hostname != "rest-applied" {
		t.Fatalf("valid apply failed: %+v applyCalls=%d rev=%d committed=%q applied=%q", res, dp.applyCalls, res.Revision, e.Committed.Hostname, dp.applied.Hostname)
	}
	if !strings.Contains(res.Diff, "rest-applied") {
		t.Fatalf("apply diff missing change: %q", res.Diff)
	}
	// Reapplying the same new config again is a no-op.
	applyAfter := dp.applyCalls
	revAfter := res.Revision
	res, err = e.RESTApply("admin", next, "terraform apply")
	if err != nil || res.Changed || dp.applyCalls != applyAfter || res.Revision != revAfter {
		t.Fatalf("second identical apply not idempotent: %+v err=%v applyCalls=%d rev=%d", res, err, dp.applyCalls, res.Revision)
	}
	// Data-plane apply failure restores previous running config and keeps committed config.
	if err := os.WriteFile(filepath.Join(e.HookDir, "fail-apply"), []byte("1"), 0644); err != nil {
		t.Fatal(err)
	}
	failing := e.Committed.Clone()
	failing.Hostname = "should-not-stick"
	if _, err := e.RESTApply("admin", failing, "failing"); err == nil || !strings.Contains(err.Error(), "apply failed") {
		t.Fatalf("expected apply failure: %v", err)
	}
	if e.Committed.Hostname != "rest-applied" || dp.applied.Hostname != "rest-applied" || e.currentRevisionLocked() != revAfter {
		t.Fatalf("apply failure changed committed state: committed=%q applied=%q rev=%d", e.Committed.Hostname, dp.applied.Hostname, e.currentRevisionLocked())
	}
}

func TestRESTRequiresRBACEnabled(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	// Reads work without RBAC; writes/validate are denied.
	cfg, err := e.RESTConfig("anyone", false)
	if err != nil || cfg.Hash == "" {
		t.Fatalf("REST read without RBAC: %+v %v", cfg, err)
	}
	next := e.Committed.Clone()
	next.Hostname = "no-rbac"
	if _, err := e.RESTValidate("anyone", next); err == nil || !strings.Contains(err.Error(), "RBAC") {
		t.Fatalf("REST validate without RBAC should fail: %v", err)
	}
	if _, err := e.RESTApply("anyone", next, ""); err == nil || !strings.Contains(err.Error(), "RBAC") {
		t.Fatalf("REST apply without RBAC should fail: %v", err)
	}
}

func TestRESTPartialZonePolicyConflictIdempotentAndPreservesUnrelated(t *testing.T) {
	dp := &fakeDP{}
	e := setupWebRBACEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	before := e.Committed.Clone()
	beforeHash := candidateHashLocked(e.Committed)
	applyCalls := dp.applyCalls
	rev := e.currentRevisionLocked()

	// Add zone independently; unrelated policies/IPsec/config remain.
	res, err := e.RESTPartialApply("admin", beforeHash, func(cfg *config.Config) error {
		cfg.Zones = append(cfg.Zones, "dmz")
		return nil
	}, "add zone dmz")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Changed || res.Revision != rev+1 || dp.applyCalls != applyCalls+1 || res.Hash == beforeHash {
		t.Fatalf("zone apply: %+v applyCalls=%d rev=%d", res, dp.applyCalls, res.Revision)
	}
	exists, hash, _, err := e.RESTZoneGet("viewer", "dmz")
	if err != nil || !exists || hash != res.Hash {
		t.Fatalf("zone get: exists=%v hash=%q err=%v", exists, hash, err)
	}
	if len(e.Committed.Policies) != len(before.Policies) || len(e.Committed.IPsecProfiles) != len(before.IPsecProfiles) {
		t.Fatal("zone update changed unrelated configuration")
	}
	// Idempotent reapply of same zone mutation is a no-op.
	applyCalls = dp.applyCalls
	res2, err := e.RESTPartialApply("admin", "", func(cfg *config.Config) error {
		for _, z := range cfg.Zones {
			if z == "dmz" {
				return nil
			}
		}
		cfg.Zones = append(cfg.Zones, "dmz")
		return nil
	}, "add zone dmz")
	if err != nil || res2.Changed || dp.applyCalls != applyCalls || res2.Revision != res.Revision {
		t.Fatalf("idempotent zone apply: %+v err=%v applyCalls=%d", res2, err, dp.applyCalls)
	}
	// Add policy independently preserving policy order and unrelated config.
	beforePolicies := append([]config.Policy(nil), e.Committed.Policies...)
	res, err = e.RESTPartialApply("admin", "", func(cfg *config.Config) error {
		cfg.Policies = append(cfg.Policies, config.Policy{Name: "allow-dmz", FromZone: "trust", ToZone: "dmz", Protocol: "tcp", DestinationPort: 443, Action: "permit"})
		return nil
	}, "add policy")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Changed || len(e.Committed.Policies) != len(beforePolicies)+1 {
		t.Fatalf("policy apply: %+v policies=%d", res, len(e.Committed.Policies))
	}
	for i, p := range beforePolicies {
		if e.Committed.Policies[i].Key() != p.Key() {
			t.Fatalf("policy order changed at %d", i)
		}
	}
	p, found, _, _, err := e.RESTPolicyGet("viewer", "trust", "dmz", "allow-dmz")
	if err != nil || !found || p == nil || p.DestinationPort != 443 {
		t.Fatalf("policy get: %+v found=%v err=%v", p, found, err)
	}
	// Stale expected hash is rejected as conflict without mutation.
	applyCalls = dp.applyCalls
	oldHash := beforeHash
	if _, err := e.RESTPartialApply("admin", oldHash, func(cfg *config.Config) error {
		cfg.Hostname = "should-not-apply"
		return nil
	}, "stale"); err == nil || !strings.Contains(err.Error(), "conflict") {
		t.Fatalf("stale hash should conflict: %v", err)
	}
	if e.Committed.Hostname == "should-not-apply" || dp.applyCalls != applyCalls {
		t.Fatal("conflict mutated state")
	}
	// Invalid partial mutation (undefined zone) leaves committed state untouched.
	beforeInvalid := e.Committed.Clone()
	if _, err := e.RESTPartialApply("admin", "", func(cfg *config.Config) error {
		cfg.Policies = append(cfg.Policies, config.Policy{Name: "bad", FromZone: "trust", ToZone: "missing", Action: "permit"})
		return nil
	}, "bad"); err == nil || !strings.Contains(err.Error(), "undefined") {
		t.Fatalf("invalid partial mutation should fail: %v", err)
	}
	if len(e.Committed.Policies) != len(beforeInvalid.Policies) || dp.applyCalls != applyCalls {
		t.Fatal("invalid partial mutation changed committed state")
	}
	// Viewer cannot mutate.
	if _, err := e.RESTPartialApply("viewer", "", func(cfg *config.Config) error { return nil }, "viewer"); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("viewer partial apply should fail: %v", err)
	}
}
