package schema

import (
	"strings"
	"testing"
)

func TestContainerDividesAPathAtItsInnermostLevel(t *testing.T) {
	for _, tc := range []struct {
		path, container, rest string
	}{
		{"", "", ""},
		{"security", "security", ""},
		{"security zones", "security zones", ""},
		{"security zones security-zone", "security zones", "security-zone"},
		{"security zones security-zone trust", "security zones security-zone trust", ""},
		{"security zones security-zone trust interfaces", "security zones security-zone trust", "interfaces"},
		{"security zones security-zone trust interfaces eth1", "security zones security-zone trust", "interfaces eth1"},
		{"system host-name", "system", "host-name"},
		{"system host-name fw1", "system", "host-name fw1"},
		{"security policies from-zone trust", "security policies from-zone trust", ""},
		{"security policies from-zone trust to-zone", "security policies from-zone trust", "to-zone"},
		{"security policies from-zone trust to-zone untrust policy p match", "security policies from-zone trust to-zone untrust policy p match", ""},
		{"security policies from-zone trust to-zone untrust policy p match protocol tcp destination-port 443", "security policies from-zone trust to-zone untrust policy p match", "protocol tcp destination-port 443"},
		// Abbreviations resolve to the canonical keywords.
		{"sec zon security-z trust", "security zones security-zone trust", ""},
	} {
		container, rest, err := Container(strings.Fields(tc.path))
		if err != nil {
			t.Errorf("%q: %v", tc.path, err)
			continue
		}
		if got := strings.Join(container, " "); got != tc.container {
			t.Errorf("%q: container %q, want %q", tc.path, got, tc.container)
		}
		if got := strings.Join(rest, " "); got != tc.rest {
			t.Errorf("%q: rest %q, want %q", tc.path, got, tc.rest)
		}
	}
}

func TestContainerRejectsWhatIsNotADescent(t *testing.T) {
	for _, tc := range []struct {
		path, want string
	}{
		{"bogus", `unknown keyword "bogus"`},
		{"security bogus", `unknown keyword "bogus"`},
		{"security zones security-zone trust bogus", `unknown keyword "bogus"`},
		// A set command may go on with a statement of an enclosing level.
		{"security zones system host-name", `"system" is not a statement of security zones`},
		{"security policies from-zone a to-zone b policy p match protocol tcp then permit", `"then" is not a statement of security policies from-zone a to-zone b policy p match`},
		{"system host-name fw1 interfaces", `"interfaces" is not a statement of system`},
		{"system host-name fw1 interfaces eth0", `"interfaces" is not a statement of system`},
	} {
		_, _, err := Container(strings.Fields(tc.path))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: err = %v, want %s", tc.path, err, tc.want)
		}
	}
}

func TestTakesText(t *testing.T) {
	for _, tc := range []struct {
		path string
		want bool
	}{
		{"security policies from-zone a to-zone b policy p description", true},
		{"security policies from-zone a to-zone b policy p description web", true},
		{"interfaces eth1 description", true},
		{"system host-name", false},
		{"security policies from-zone a to-zone b policy p", false},
		{"security ipsec profile p pre-shared-key", false},
		{"no-such-statement", false},
		{"", false},
	} {
		if got := TakesText(strings.Fields(tc.path)); got != tc.want {
			t.Errorf("TakesText(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}
