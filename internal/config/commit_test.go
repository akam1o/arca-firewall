package config

import (
	"strings"
	"testing"
)

func screenConfig(t *testing.T, lines ...string) Config {
	t.Helper()
	c := NewDefault()
	applyLines(t, &c, "set security zones security-zone untrust", "set interfaces eth1 zone untrust")
	applyLines(t, &c, lines...)
	applyLines(t, &c, "set security zones security-zone untrust screen edge")
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("stored configuration must stay loadable and editable: %v", err)
	}
	return c
}

func TestCommitAcceptsScreenOptionsTheDataPlaneEnforces(t *testing.T) {
	c := screenConfig(t,
		"set security screen ids-option edge tcp land",
		"set security screen ids-option edge tcp syn-flood attack-threshold 200",
		"set security screen ids-option edge udp flood threshold 300",
		"set security screen ids-option edge icmp ip-sweep threshold 50",
	)
	if problems := c.CommitProblems(); len(problems) != 0 {
		t.Fatalf("enforced options reported: %v", problems)
	}
	if err := c.ValidateCommit(); err != nil {
		t.Fatal(err)
	}
}

func TestCommitRejectsEachUnenforcedScreenOptionByName(t *testing.T) {
	for _, tc := range []struct{ line, want string }{
		{"tcp winnuke", "ids-option edge tcp winnuke is not enforced"},
		{"tcp tcp-sync", "ids-option edge tcp tcp-sync is not enforced"},
		{"icmp ping-of-death", "ids-option edge icmp ping-of-death is not enforced"},
		{"icmp fragment", "ids-option edge icmp fragment is not enforced"},
		{"icmp large", "ids-option edge icmp large is not enforced"},
		{"ip source-route-option", "ids-option edge ip source-route-option is not enforced"},
		{"ip tear-drop", "ids-option edge ip tear-drop is not enforced"},
		{"ip unknown-protocol", "ids-option edge ip unknown-protocol is not enforced"},
		{"ip spoofing", "ids-option edge ip spoofing is not enforced"},
		{"tcp syn-flood attack-threshold 100 source-threshold 10", "ids-option edge tcp syn-flood source-threshold is not enforced"},
		{"tcp syn-flood attack-threshold 100 destination-threshold 10", "ids-option edge tcp syn-flood destination-threshold is not enforced"},
		{"tcp syn-flood attack-threshold 100 timeout 60", "ids-option edge tcp syn-flood timeout is not enforced"},
		{"tcp syn-flood", "ids-option edge tcp syn-flood without attack-threshold"},
		{"udp flood", "ids-option edge udp flood without threshold"},
		{"icmp ip-sweep", "ids-option edge icmp ip-sweep without threshold"},
	} {
		t.Run(tc.line, func(t *testing.T) {
			c := screenConfig(t, "set security screen ids-option edge "+tc.line)
			problems := c.CommitProblems()
			if len(problems) != 1 || !strings.Contains(problems[0], tc.want) {
				t.Fatalf("problems = %q, want one naming %q", problems, tc.want)
			}
			if err := c.ValidateCommit(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ValidateCommit = %v", err)
			}
		})
	}
}

func TestCommitReportsEveryUnenforcedScreenOptionOfEveryProfile(t *testing.T) {
	c := screenConfig(t,
		"set security screen ids-option edge tcp land",
		"set security screen ids-option edge icmp ping-of-death",
		"set security screen ids-option edge ip spoofing",
		"set security screen ids-option spare tcp winnuke",
	)
	got := strings.Join(c.CommitProblems(), "\n")
	for _, want := range []string{"edge icmp ping-of-death", "edge ip spoofing", "spare tcp winnuke"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "tcp land") {
		t.Errorf("enforced option reported:\n%s", got)
	}
}

func TestScreenListingMarksUnenforcedOptions(t *testing.T) {
	p := ScreenProfile{
		TCPSynFlood: true, TCPSynFloodAttack: 100, TCPSynFloodTimeout: 60, TCPSynFloodSource: 5,
		TCPLand: true, ICMPPingOfDeath: true, ICMPIPSweep: true, UDPFlood: true, UDPFloodThreshold: 300,
	}
	got := p.MarkUnenforcedOptions([]string{
		"tcp syn-flood attack-threshold 100", "tcp land", "icmp ping-of-death", "icmp ip-sweep", "udp flood threshold 300",
	})
	want := []string{
		"tcp syn-flood attack-threshold 100 (source-threshold, timeout not enforced)",
		"tcp land",
		"icmp ping-of-death (not enforced)",
		"icmp ip-sweep (not enforced: no threshold)",
		"udp flood threshold 300",
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	if got := (ScreenProfile{TCPSynFlood: true}).MarkUnenforcedOptions([]string{"tcp syn-flood"}); got[0] != "tcp syn-flood (not enforced: no attack-threshold)" {
		t.Fatalf("syn-flood without a rate: %q", got)
	}
}
