package daemon

import (
	"strings"
	"testing"
)

func showConfigurationEngine(t *testing.T) *Engine {
	t.Helper()
	e, _ := newTestEngine(t, &fakeDP{})
	executeAll(t, e,
		"set system host-name fw1",
		"set security zones security-zone trust interfaces eth1",
		"set security zones security-zone untrust interfaces eth2",
		"set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit",
		"set security policies from-zone trust to-zone untrust policy old-rule then deny",
		"set security policies from-zone trust to-zone untrust policy allow-dns match protocol udp destination-port 53",
		"set security policies from-zone trust to-zone untrust policy allow-dns then permit",
		"deactivate security policies from-zone trust to-zone untrust policy old-rule",
		"set security ipsec profile site_b zone untrust interface eth2 local-address 198.51.100.1 remote-address 203.0.113.2 local-subnet 10.1.0.0/24 remote-subnet 10.2.0.0/24 pre-shared-key configuration-path-secret initiator",
		"commit",
	)
	return e
}

func mustShow(t *testing.T, e *Engine, line, mode string, ctx ...string) string {
	t.Helper()
	out, err := e.ExecuteForContext("", line, mode, ctx)
	if err != nil {
		t.Fatalf("%s: %v", line, err)
	}
	return out
}

func TestShowConfigurationAtAPath(t *testing.T) {
	e := showConfigurationEngine(t)
	for _, tc := range []struct {
		line, want string
	}{
		{"show configuration system", "host-name fw1;\n"},
		{"show configuration system host-name", "host-name fw1;\n"},
		{"show configuration security zones", "security-zone trust {\n    interfaces eth1;\n}\nsecurity-zone untrust {\n    interfaces eth2;\n}\n"},
		{"show configuration security zones security-zone", "security-zone trust {\n    interfaces eth1;\n}\nsecurity-zone untrust {\n    interfaces eth2;\n}\n"},
		{"show configuration security zones security-zone trust", "interfaces eth1;\n"},
		{"show configuration security zones security-zone trust interfaces", "interfaces eth1;\n"},
		{"show configuration security zones security-zone trust interfaces eth1", "interfaces eth1;\n"},
		{"show configuration security zones security-zone trust interfaces eth9", ""},
		{"show configuration security policies from-zone trust to-zone untrust policy allow-web", "match {\n    protocol tcp destination-port 443;\n}\nthen {\n    permit;\n}\n"},
		{"show configuration security policies from-zone trust to-zone untrust policy allow-web then", "permit;\n"},
		{"show conf sec pol from-zone trust to-zone untrust pol allow-web th", "permit;\n"},
		// The legacy shorthand names the same level.
		{"show configuration zone trust", "interfaces eth1;\n"},
	} {
		if got := mustShow(t, e, tc.line, "operational"); got != tc.want {
			t.Errorf("%s:\n got %q\nwant %q", tc.line, got, tc.want)
		}
	}
}

func TestShowConfigurationAtAPathKeepsOrderAndInactive(t *testing.T) {
	e := showConfigurationEngine(t)
	out := mustShow(t, e, "show configuration security policies", "operational")
	web, old, dns := strings.Index(out, "policy allow-web {"), strings.Index(out, "inactive: policy old-rule {"), strings.Index(out, "policy allow-dns {")
	if web < 0 || old < 0 || dns < 0 || !(web < old && old < dns) {
		t.Fatalf("policies are not in their order with the inactive marker:\n%s", out)
	}
	if !strings.HasPrefix(out, "from-zone trust to-zone untrust {\n") {
		t.Fatalf("the part must start at the level below the path:\n%s", out)
	}

	set := mustShow(t, e, "show configuration security policies | display set", "operational")
	want := []string{
		"set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit",
		"set security policies from-zone trust to-zone untrust policy old-rule match protocol any",
		"set security policies from-zone trust to-zone untrust policy old-rule then deny",
		"deactivate security policies from-zone trust to-zone untrust policy old-rule",
		"set security policies from-zone trust to-zone untrust policy allow-dns match protocol udp destination-port 53",
		"set security policies from-zone trust to-zone untrust policy allow-dns then permit",
	}
	if set != strings.Join(want, "\n")+"\n" {
		t.Fatalf("display set at a path must print complete commands in their order:\n%s", set)
	}

	// The deactivated policy itself: the marker is a comment, as its level is
	// the one that is shown.
	out = mustShow(t, e, "show configuration security policies from-zone trust to-zone untrust policy old-rule", "operational")
	if out != "##\n## inactive: security policies from-zone trust to-zone untrust policy old-rule\n##\nmatch {\n    protocol any;\n}\nthen {\n    deny;\n}\n" {
		t.Fatalf("unexpected output for a deactivated policy:\n%s", out)
	}
}

func TestShowConfigurationAtAPathIsPartOfTheWholeDisplay(t *testing.T) {
	e := showConfigurationEngine(t)
	whole := mustShow(t, e, "show configuration | display set", "operational")
	for _, path := range []string{"system", "security", "security zones", "security policies", "security ipsec", "interfaces", "security zones security-zone trust"} {
		part := mustShow(t, e, "show configuration "+path+" | display set", "operational")
		var want []string
		for _, line := range strings.Split(strings.TrimRight(whole, "\n"), "\n") {
			fields := strings.Fields(line)
			if strings.HasPrefix(strings.Join(fields[1:], " ")+" ", path+" ") {
				want = append(want, line)
			}
		}
		got := strings.TrimRight(part, "\n")
		if got != strings.Join(want, "\n") {
			t.Errorf("%s: the part is not the lines of the whole display below the path\n got:\n%s\nwant:\n%s", path, got, strings.Join(want, "\n"))
		}
	}
}

func TestShowConfigurationAtAPathMasksSecrets(t *testing.T) {
	e := showConfigurationEngine(t)
	for _, line := range []string{
		"show configuration security ipsec",
		"show configuration security ipsec | display set",
		"show configuration security",
		"show configuration security ipsec profile site_b",
		"show configuration security ipsec profile site_b | display set | match pre-shared",
	} {
		out := mustShow(t, e, line, "operational")
		if strings.Contains(out, "configuration-path-secret") {
			t.Errorf("%s shows the secret:\n%s", line, out)
		}
		if !strings.Contains(out, "********") {
			t.Errorf("%s does not show the masked statement:\n%s", line, out)
		}
	}
}

func TestShowConfigurationPathErrorsAndEmptyParts(t *testing.T) {
	e := showConfigurationEngine(t)
	// A path the schema does not have is an error.
	for _, line := range []string{
		"show configuration bogus",
		"show configuration security bogus",
		"show configuration security policies from-zone trust bogus",
		"show configuration secu poli bogus | display set",
		// A path is a descent; a set command may go on with a statement of
		// an enclosing level, a path may not.
		"show configuration security zones system host-name",
		"show configuration security policies from-zone trust to-zone untrust policy allow-web match protocol tcp then permit",
		"show configuration system host-name fw1 interfaces",
	} {
		if out, err := e.Execute(line, "operational"); err == nil || !strings.Contains(err.Error(), "invalid configuration path") {
			t.Errorf("%s: err = %v, output %q", line, err, out)
		}
	}
	// A path the schema has and the configuration does not use is empty.
	for _, line := range []string{
		"show configuration security nat",
		"show configuration security nat | display set",
		"show configuration security zones security-zone dmz",
		"show configuration security policies from-zone untrust to-zone trust | display set",
	} {
		if out := mustShow(t, e, line, "operational"); out != "" {
			t.Errorf("%s: want no output, got %q", line, out)
		}
	}
	// A level is matched as a whole: "tru" is not the zone "trust".
	if out := mustShow(t, e, "show configuration security zones security-zone tru", "operational"); out != "" {
		t.Errorf("a zone name was matched by a part of it: %q", out)
	}
	for _, line := range []string{
		"show configuration security | display",
		"show configuration security | display set extra",
		"show configuration security | compare",
	} {
		if _, err := e.Execute(line, "operational"); err == nil || !strings.Contains(err.Error(), "usage: show configuration") {
			t.Errorf("%s: err = %v", line, err)
		}
	}
	for _, line := range []string{"show configuration security | display json", "show configuration security | display xml"} {
		if _, err := e.Execute(line, "operational"); err == nil || !strings.Contains(err.Error(), "not available with a path") {
			t.Errorf("%s: err = %v", line, err)
		}
	}
}

func TestShowConfigurationPathWithFilters(t *testing.T) {
	e := showConfigurationEngine(t)
	out := mustShow(t, e, "show configuration security policies | display set | match permit", "operational")
	if out != "set security policies from-zone trust to-zone untrust policy allow-web then permit\nset security policies from-zone trust to-zone untrust policy allow-dns then permit\n" {
		t.Fatalf("display set | match:\n%s", out)
	}
	if out = mustShow(t, e, "show configuration security policies | display set | except allow | count", "operational"); out != "Count: 3\n" {
		t.Fatalf("display set | except | count: %q", out)
	}
	if out = mustShow(t, e, "show configuration security zones | match interfaces | count", "operational"); out != "Count: 2\n" {
		t.Fatalf("| match | count: %q", out)
	}
	if out = mustShow(t, e, "show configuration security policies | disp set | match allow-dns | count", "operational"); out != "Count: 2\n" {
		t.Fatalf("abbreviated display: %q", out)
	}
}

func TestShowConfigurationPathUsesCommittedOrCandidate(t *testing.T) {
	e := showConfigurationEngine(t)
	executeAll(t, e, "set security zones security-zone dmz interfaces eth3")

	if out := mustShow(t, e, "show configuration security zones security-zone dmz", "operational"); out != "" {
		t.Fatalf("operational mode shows an uncommitted change: %q", out)
	}
	if out := mustShow(t, e, "run show configuration security zones security-zone dmz", "configure"); out != "" {
		t.Fatalf("run shows an uncommitted change: %q", out)
	}
	if out := mustShow(t, e, "show configuration security zones security-zone dmz", "configure"); out != "interfaces eth3;\n" {
		t.Fatalf("configuration mode must show the candidate: %q", out)
	}

	// In configuration mode the path is below the edit level, and display set
	// is relative to that level as show | display set is.
	if out := mustShow(t, e, "show configuration security-zone dmz", "configure", "security", "zones"); out != "interfaces eth3;\n" {
		t.Fatalf("path below the edit level: %q", out)
	}
	if out := mustShow(t, e, "show configuration security-zone dmz | display set", "configure", "security", "zones"); out != "set security-zone dmz\nset security-zone dmz interfaces eth3\n" {
		t.Fatalf("display set below the edit level: %q", out)
	}
	// A path from the top is not one below the edit level.
	if _, err := e.ExecuteForContext("", "show configuration system host-name", "configure", []string{"security", "zones"}); err == nil || !strings.Contains(err.Error(), "invalid configuration path") {
		t.Fatalf("a path from the top must not be accepted below an edit level: %v", err)
	}
	// The edit level of a client does not apply to operational mode.
	if out := mustShow(t, e, "show configuration security zones security-zone trust", "operational", "security", "zones"); out != "interfaces eth1;\n" {
		t.Fatalf("operational mode with a context: %q", out)
	}

	// Without a path nothing changes.
	if a, b := mustShow(t, e, "show configuration", "operational"), e.activeConfigLocked().Render(); a != b {
		t.Fatalf("show configuration changed:\n%s", a)
	}
	if a, b := mustShow(t, e, "show configuration | display set", "operational"), e.activeConfigLocked().RenderSetMasked(nil); a != b {
		t.Fatalf("show configuration | display set changed:\n%s", a)
	}
	if a, b := mustShow(t, e, "show configuration", "configure", "security", "zones"), e.Candidate.RenderSubtree([]string{"security", "zones"}); a != b {
		t.Fatalf("show configuration inside an edit level changed:\n%s", a)
	}
}
