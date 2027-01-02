package dataplane

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func inlineFailureLine(t *testing.T, c config.Config) string {
	t.Helper()
	var got []string
	for _, line := range strings.Split(RenderVPPConfig(c), "\n") {
		if strings.HasPrefix(line, "INLINE_FAILURE ") {
			got = append(got, line)
		}
	}
	if len(got) != 1 {
		t.Fatalf("INLINE_FAILURE lines: %q", got)
	}
	return got[0]
}

func TestInlineIPSFailsClosedUnlessPassIsConfigured(t *testing.T) {
	c := transitionDataplaneConfig(t)
	for _, line := range []string{
		"set suricata enabled true",
		"set suricata mode inline",
		"set suricata verdict-command /usr/local/bin/arca-verdict",
		"set security policies from-zone inside to-zone outside policy allow-web match protocol tcp destination-port 443",
		"set security policies from-zone inside to-zone outside policy allow-web then permit inspect",
	} {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := inlineFailureLine(t, c); got != "INLINE_FAILURE drop" {
		t.Fatalf("no failure-policy configured: %q", got)
	}
	// A configuration that never went through the defaults must not fail open.
	raw := c.Clone()
	raw.Suricata.FailurePolicy = ""
	if got := inlineFailureLine(t, raw); got != "INLINE_FAILURE drop" {
		t.Fatalf("empty failure-policy: %q", got)
	}
	if err := c.ApplyConfigLine("set suricata failure-policy pass"); err != nil {
		t.Fatal(err)
	}
	c.Normalize()
	if got := inlineFailureLine(t, c); got != "INLINE_FAILURE pass" {
		t.Fatalf("failure-policy pass: %q", got)
	}
	if err := c.Delete(strings.Fields("suricata failure-policy")); err != nil {
		t.Fatal(err)
	}
	if got := inlineFailureLine(t, c); got != "INLINE_FAILURE drop" {
		t.Fatalf("after deleting failure-policy: %q", got)
	}
}
