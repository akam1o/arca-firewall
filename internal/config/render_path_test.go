package config

import (
	"strings"
	"testing"
)

func TestRenderPathOfALevelIsThatLevel(t *testing.T) {
	c := richHierarchyConfig(t)
	applyLines(t, &c, "deactivate security policies from-zone trust to-zone untrust policy allow-web")
	c.Normalize()
	for _, path := range [][]string{
		{"system"},
		{"security"},
		{"security", "zones"},
		{"security", "zones", "security-zone", "trust"},
		{"security", "policies"},
		{"security", "policies", "from-zone", "trust", "to-zone", "untrust"},
		{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-web"},
		{"security", "nat"},
		{"applications"},
		{"routing", "bgp"},
	} {
		hier, set, err := c.RenderPath(nil, path)
		if err != nil {
			t.Errorf("%v: %v", path, err)
			continue
		}
		if want := c.RenderSubtree(path); hier != want {
			t.Errorf("%v: the part differs from the level shown by edit and show:\n%s", path, DiffText(want, hier))
		}
		// The set lines are complete commands: they are lines of the whole
		// display, in its order, and loading them changes nothing.
		whole := c.RenderSetMasked(nil)
		pos := 0
		for _, line := range strings.Split(strings.TrimRight(set, "\n"), "\n") {
			i := strings.Index(whole[pos:], line+"\n")
			if i < 0 {
				t.Errorf("%v: %q is not a line of the whole display, or is out of order", path, line)
				break
			}
			pos += i + len(line) + 1
		}
		if strings.Contains(set, MaskedSecret) {
			continue
		}
		next := c.Clone()
		for _, line := range strings.Split(strings.TrimRight(set, "\n"), "\n") {
			if err := next.ApplyConfigLine(line); err != nil {
				t.Errorf("%v: %s: %v", path, line, err)
			}
		}
		next.Normalize()
		if next.RenderSet() != c.RenderSet() {
			t.Errorf("%v: loading the set lines changed the configuration:\n%s", path, DiffText(c.RenderSet(), next.RenderSet()))
		}
	}
}

func TestRenderPathBelowAnEditLevel(t *testing.T) {
	c := richHierarchyConfig(t)
	ctx := []string{"security", "zones"}
	rel := []string{"security-zone", "trust"}
	hier, set, err := c.RenderPath(ctx, rel)
	if err != nil {
		t.Fatal(err)
	}
	topHier, topSet, err := c.RenderPath(nil, append(append([]string(nil), ctx...), rel...))
	if err != nil {
		t.Fatal(err)
	}
	if hier != topHier || strings.TrimSpace(hier) == "" {
		t.Fatalf("the part differs below an edit level:\n%s", DiffText(topHier, hier))
	}
	// The set lines are relative to the edit level, as show | display set is.
	var want strings.Builder
	for _, line := range strings.Split(strings.TrimRight(topSet, "\n"), "\n") {
		want.WriteString(strings.Replace(line, " security zones", "", 1) + "\n")
	}
	if set != want.String() {
		t.Fatalf("set lines below an edit level:\n%s", DiffText(want.String(), set))
	}
	if _, _, err := c.RenderPath(ctx, []string{"bogus"}); err == nil || !strings.Contains(err.Error(), `invalid configuration path "bogus"`) {
		t.Fatalf("err = %v", err)
	}
}
