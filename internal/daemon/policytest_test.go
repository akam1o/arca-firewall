package daemon

import (
	"io"
	"log"
	"strings"
	"testing"
)

func TestCommitCheckDetailPolicyRegressionTests(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	for _, cmd := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set interfaces eth1 zone trust",
		"set interfaces eth2 zone untrust",
		"set security policies from-zone trust to-zone untrust policy allow-https match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-https then permit",
		"set security regression-test https-ok from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443 expect permit",
		"set security regression-test http-denied from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 80 expect deny",
	} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	// Passing regression tests appear in detail output and do not alter state.
	out, err := e.Execute("commit check detail", "configure")
	if err != nil {
		t.Fatalf("passing detail check: %v\n%s", err, out)
	}
	for _, want := range []string{
		"Policy regression tests: 2 run, 2 passed, 0 failed",
		"PASS https-ok: expected=permit actual=permit rule=trust/untrust/allow-https",
		"PASS http-denied: expected=deny actual=deny rule=(none)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("detail output missing %q:\n%s", want, out)
		}
	}
	if len(e.Committed.Policies) != 0 || len(e.Committed.PolicyTests) != 0 {
		t.Fatal("commit check detail changed committed state")
	}
	// Plain commit check does not run regression tests and succeeds.
	if plain, err := e.Execute("commit check", "configure"); err != nil || plain != "configuration check succeeds" {
		t.Fatalf("plain check: %q %v", plain, err)
	}
	// Candidate now denies HTTPS; mismatch reports name, expected/actual, rule
	// and does not commit or modify the candidate.
	if _, err := e.Execute("set security policies from-zone trust to-zone untrust policy allow-https then deny", "configure"); err != nil {
		t.Fatal(err)
	}
	candidateBefore := e.Candidate.RenderSet()
	_, err = e.Execute("commit check detail", "configure")
	if err == nil {
		t.Fatal("mismatch should fail commit check detail")
	}
	for _, want := range []string{
		"policy regression tests failed",
		"https-ok: expected permit, actual deny, rule trust/untrust/allow-https",
		"from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("mismatch error missing %q: %v", want, err)
		}
	}
	if len(e.Committed.Policies) != 0 {
		t.Fatal("mismatch changed committed configuration")
	}
	if e.Candidate.RenderSet() != candidateBefore {
		t.Fatal("commit check detail modified candidate configuration")
	}
	// Normal commit still succeeds despite diagnostic regression test mismatch.
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatalf("commit after failed regression tests: %v", err)
	}
	// Invalid policy-test syntax is rejected during config validation.
	if _, err := e.Execute("set security regression-test broken from-zone trust to-zone untrust protocol tcp source not-an-ip destination 198.51.100.10 expect permit", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit check detail", "configure"); err == nil || !strings.Contains(err.Error(), "configuration check failed") {
		t.Fatalf("invalid policy test should fail validation: %v", err)
	}
}
