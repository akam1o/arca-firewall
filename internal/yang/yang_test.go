package yang

import (
	"regexp"
	"testing"
	"time"
)

func TestEmbeddedModuleHeaderMatchesAdvertisedConstants(t *testing.T) {
	for _, tc := range []struct {
		name, pattern, want string
	}{
		{"module", `(?m)^module ([^\s{]+) \{$`, Module},
		{"namespace", `(?m)^  namespace "([^"]+)";$`, Namespace},
		// The first revision statement of a module is its latest revision.
		{"revision", `(?m)^  revision (\S+) \{$`, Revision},
	} {
		m := regexp.MustCompile(tc.pattern).FindStringSubmatch(Source)
		if m == nil {
			t.Fatalf("embedded module has no %s statement", tc.name)
		}
		if m[1] != tc.want {
			t.Errorf("embedded %s is %q, advertised constant is %q", tc.name, m[1], tc.want)
		}
	}
	if _, err := time.Parse("2006-01-02", Revision); err != nil {
		t.Errorf("Revision %q is not a YANG revision date: %v", Revision, err)
	}
	if want := Namespace + "?module=" + Module + "&revision=" + Revision; Capability() != want {
		t.Errorf("Capability() = %q, want %q", Capability(), want)
	}
}
