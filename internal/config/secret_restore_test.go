package config

import (
	"strings"
	"testing"
)

func TestSecretRestorerGivesBackTheValueOfTheSameStatement(t *testing.T) {
	const profile = "set security ipsec profile site_b zone untrust interface eth2 local-address 198.51.100.1 remote-address 203.0.113.2 local-subnet 10.1.0.0/24 remote-subnet 10.2.0.0/24 pre-shared-key restorer-psk-1 initiator"
	candidate := NewDefault()
	applyLines(t, &candidate, "set security zones security-zone untrust interfaces eth2", profile)
	candidate.Normalize()
	active := candidate.Clone()
	applyLines(t, &active, strings.Replace(profile, "restorer-psk-1", "restorer-psk-0", 1),
		strings.Replace(strings.Replace(profile, "site_b", "site_c", 1), "restorer-psk-1", "restorer-psk-2", 1))
	active.Normalize()

	var masked, maskedC string
	for _, line := range strings.Split(candidate.RenderSetMasked(nil), "\n") {
		if strings.Contains(line, "profile site_b") {
			masked = line
		}
	}
	for _, line := range strings.Split(active.RenderSetMasked(nil), "\n") {
		if strings.Contains(line, "profile site_c") {
			maskedC = line
		}
	}
	if !strings.Contains(masked, MaskedSecret) || strings.Contains(masked, "restorer-psk") || maskedC == "" {
		t.Fatalf("masked statements: %q %q", masked, maskedC)
	}

	r := NewSecretRestorer(candidate, active)
	// The first configuration that has the statement gives the value.
	got, ok := r.Restore(masked)
	if !ok || !strings.Contains(got, "pre-shared-key restorer-psk-1 ") {
		t.Fatalf("Restore = %q, %v", got, ok)
	}
	got, ok = r.Restore("  " + strings.ReplaceAll(masked, " ", "  "))
	if !ok || !strings.Contains(got, "restorer-psk-1") {
		t.Fatalf("spacing must not matter: %q, %v", got, ok)
	}
	// A statement that only the second configuration has.
	if got, ok = r.Restore(maskedC); !ok || !strings.Contains(got, "restorer-psk-2") {
		t.Fatalf("Restore from the second configuration = %q, %v", got, ok)
	}
	// Any other difference makes it another statement.
	for _, other := range []string{
		strings.Replace(masked, "203.0.113.2", "203.0.113.9", 1),
		strings.Replace(masked, "site_b", "site_x", 1),
		strings.Replace(masked, " initiator", "", 1),
		"set security ipsec profile site_b pre-shared-key " + MaskedSecret,
		"delete security ipsec profile site_b pre-shared-key " + MaskedSecret,
	} {
		if got, ok := r.Restore(other); ok {
			t.Errorf("Restore(%q) = %q", other, got)
		}
	}
}

func TestSecretRestorerRefusesAMaskThatStandsForSeveralStatements(t *testing.T) {
	// Two statements whose only difference is the secret give the same masked
	// text, as the items of a list of secrets do.
	r := &SecretRestorer{sources: []map[string]string{
		secretSource("set x token first\nset x token second\nset y token third\n"),
		secretSource("set x token fourth\n"),
	}}
	if got, ok := r.Restore("set x token " + MaskedSecret); ok {
		t.Fatalf("Restore = %q", got)
	}
	if got, ok := r.Restore("set y token " + MaskedSecret); !ok || got != "set y token third" {
		t.Fatalf("Restore = %q, %v", got, ok)
	}
}

func TestHoldsMaskedSecret(t *testing.T) {
	for _, tc := range []struct {
		stmt string
		want bool
	}{
		{"set security ipsec profile p zone untrust pre-shared-key ******** initiator", true},
		{"set security ipsec profile p zone untrust pre-shared-key real-value initiator", false},
		{"set security policies from-zone a to-zone b policy p description ********", false},
		{"set security pki local fw certificate /etc/fw.crt private-key ********", false},
		{"set system host-name fw1", false},
	} {
		if got := HoldsMaskedSecret(tc.stmt); got != tc.want {
			t.Errorf("HoldsMaskedSecret(%q) = %v, want %v", tc.stmt, got, tc.want)
		}
	}
}
