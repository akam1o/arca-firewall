package schema

import (
	"strings"
	"testing"
)

func TestHostNameIsTheNameOfBothSpellings(t *testing.T) {
	for _, in := range []string{"system host-name fw1", "system hostname fw1", "system host fw1", "system h fw1", "system hostn fw1"} {
		levels, stmt, _, ok := Split(strings.Fields(in))
		if !ok {
			t.Fatalf("%s: not a statement of the schema", in)
		}
		if len(levels) != 1 || strings.Join(levels[0], " ") != "system" {
			t.Fatalf("%s: levels = %v", in, levels)
		}
		if got := strings.Join(stmt, " "); got != "host-name fw1" && got != strings.TrimPrefix(in, "system ") {
			t.Fatalf("%s: statement = %q", in, got)
		}
	}
	// The abbreviation of a name and its alias stays ambiguous for the
	// statements that are not marked as respelled.
	if _, err := NormalizePath(strings.Fields("security zones security-zone trust int eth1")); err == nil {
		t.Fatal("int is no longer ambiguous between interfaces and interface")
	}
}
