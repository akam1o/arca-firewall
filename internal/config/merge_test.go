package config

import (
	"strings"
	"testing"
)

const mergePair = "security policies from-zone trust to-zone untrust"

func mergeBase(t *testing.T) Config {
	t.Helper()
	c := richHierarchyConfig(t)
	applyLines(t, &c,
		"set security zones security-zone dmz",
		"set "+mergePair+" policy p1 match application any",
		"set "+mergePair+" policy p1 then permit",
		"set "+mergePair+" policy p2 match application any",
		"set "+mergePair+" policy p2 then deny",
		"set security policies from-zone untrust to-zone trust policy in1 match application any",
		"set security policies from-zone untrust to-zone trust policy in1 then deny",
	)
	c.EnsureDefaults()
	c.Normalize()
	return c
}

func mergeEdit(t *testing.T, base Config, lines ...string) Config {
	t.Helper()
	c := base.Clone()
	applyLines(t, &c, lines...)
	c.EnsureDefaults()
	c.Normalize()
	return c
}

func newPolicy(pair, name, action string) []string {
	return []string{
		"set " + pair + " policy " + name + " match application any",
		"set " + pair + " policy " + name + " then " + action,
	}
}

func mustMerge(t *testing.T, base, mine, theirs Config) Config {
	t.Helper()
	out, conflicts, err := Merge3(base, mine, theirs)
	if err != nil || len(conflicts) > 0 {
		t.Fatalf("Merge3: err=%v conflicts=%v", err, conflicts)
	}
	return out
}

func wantConflict(t *testing.T, base, mine, theirs Config, path, reason string) {
	t.Helper()
	out, conflicts, err := Merge3(base, mine, theirs)
	if err != nil {
		t.Fatalf("Merge3: %v", err)
	}
	if len(conflicts) != 1 || conflicts[0].Path != path || conflicts[0].Reason != reason {
		t.Fatalf("conflicts = %v, want %s: %s", conflicts, path, reason)
	}
	if out.RenderSet() != (Config{}).RenderSet() {
		t.Fatalf("a configuration was returned with a conflict")
	}
}

func hasLine(c Config, line string) bool {
	for _, l := range strings.Split(c.RenderSet(), "\n") {
		if l == line {
			return true
		}
	}
	return false
}

func policyOrder(c Config, from, to string) string {
	var names []string
	for _, p := range c.Policies {
		if p.FromZone == from && p.ToZone == to {
			names = append(names, p.Name)
		}
	}
	return strings.Join(names, " ")
}

func TestMerge3KeepsChangesToDifferentStatements(t *testing.T) {
	base := mergeBase(t)
	mine := mergeEdit(t, base,
		"set system host-name fw2",
		"set security zones security-zone lab",
		"deactivate "+mergePair+" policy p2",
	)
	theirs := mergeEdit(t, base,
		"set security address-book global address web 192.0.2.77/32",
		"set "+mergePair+" policy p1 then log session-init",
		"delete security zones security-zone dmz",
	)
	out := mustMerge(t, base, mine, theirs)
	for _, line := range []string{
		"set system host-name fw2",
		"set security zones security-zone lab",
		"deactivate " + mergePair + " policy p2",
		"set security address-book global address web 192.0.2.77/32",
		"set " + mergePair + " policy p1 then log session-init",
	} {
		if !hasLine(out, line) {
			t.Errorf("merged configuration lacks %q", line)
		}
	}
	if hasLine(out, "set security zones security-zone dmz") || hasLine(out, "set system host-name fw") {
		t.Errorf("merged configuration kept a statement one side removed:\n%s", out.RenderSet())
	}
	if err := out.Validate(); err != nil {
		t.Fatalf("merged configuration is not valid: %v", err)
	}
	// Nothing else moved: undoing both changes gives the base again.
	want := mergeEdit(t, mergeEdit(t, base,
		"set system host-name fw2",
		"set security zones security-zone lab",
		"deactivate "+mergePair+" policy p2",
	),
		"set security address-book global address web 192.0.2.77/32",
		"set "+mergePair+" policy p1 then log session-init",
		"delete security zones security-zone dmz",
	)
	if got := out.RenderSet(); got != want.RenderSet() {
		t.Fatalf("merge differs from applying both changes in turn:\n%s", DiffText(want.RenderSet(), got))
	}
}

func TestMerge3ReturnsTheOtherSideWhenOneSideIsUnchanged(t *testing.T) {
	base := mergeBase(t)
	changed := mergeEdit(t, base, "set system host-name fw2")
	for name, tc := range map[string][3]Config{
		"mine unchanged":   {base, base, changed},
		"theirs unchanged": {base, changed, base},
		"same change":      {base, changed, changed},
	} {
		out := mustMerge(t, tc[0], tc[1], tc[2])
		a, _ := out.Marshal()
		b, _ := changed.Marshal()
		if string(a) != string(b) {
			t.Errorf("%s: result is not the changed configuration", name)
		}
	}
}

func TestMerge3ConflictsOnTheSameStatement(t *testing.T) {
	base := mergeBase(t)
	wantConflict(t, base,
		mergeEdit(t, base, "set system host-name a"),
		mergeEdit(t, base, "set system host-name b"),
		"system host-name", mergeBothChanged)
	wantConflict(t, base,
		mergeEdit(t, base, "set security flow session-limit 2000"),
		mergeEdit(t, base, "set security flow session-limit 3000"),
		"security flow session-limit", mergeBothChanged)
	wantConflict(t, base,
		mergeEdit(t, base, "set "+mergePair+" policy p1 match application https"),
		mergeEdit(t, base, "set "+mergePair+" policy p1 match application dns"),
		mergePair+" policy p1 match application", mergeBothChanged)
}

func TestMerge3ConflictsOnASingleValueBothSidesAdd(t *testing.T) {
	base := mergeBase(t)
	applyLines(t, &base, "delete system host-name")
	base.Normalize()
	if hasLine(base, "set system host-name fw") {
		t.Fatal("host-name was not deleted")
	}
	out, conflicts, err := Merge3(base,
		mergeEdit(t, base, "set system host-name a"),
		mergeEdit(t, base, "set system host-name b"))
	if err != nil || len(conflicts) != 1 || conflicts[0].Path != "system host-name b" || conflicts[0].Reason != mergeSingleValue {
		t.Fatalf("err=%v conflicts=%v out=%q", err, conflicts, out.Hostname)
	}
}

func TestMerge3ConflictsOnDeleteAndChange(t *testing.T) {
	base := mergeBase(t)
	del := mergeEdit(t, base, "delete "+mergePair+" policy p1")
	upd := mergeEdit(t, base, "set "+mergePair+" policy p1 then log session-init")
	wantConflict(t, base, del, upd, mergePair+" policy p1", mergeMineDeleted)
	wantConflict(t, base, upd, del, mergePair+" policy p1", mergeTheirsDeleted)
	// Deleting a level conflicts with a change below it.
	wantConflict(t, base,
		mergeEdit(t, base, "delete security zones security-zone dmz"),
		mergeEdit(t, base, "set security zones security-zone dmz interfaces eth9"),
		"security zones security-zone dmz", mergeMineDeleted)
	// Both sides deleting the same entry is not a conflict.
	out := mustMerge(t, base, del, mergeEdit(t, del, "set system host-name fw2"))
	if strings.Contains(out.RenderSet(), "policy p1 ") || out.Hostname != "fw2" {
		t.Fatalf("unexpected merge:\n%s", out.RenderSet())
	}
}

func TestMerge3KeepsAReorderingOfOneSide(t *testing.T) {
	base := mergeBase(t)
	if got := policyOrder(base, "trust", "untrust"); got != "allow-web p1 p2" {
		t.Fatalf("base order = %q", got)
	}
	moved := mergeEdit(t, base, "insert "+mergePair+" policy p2 before policy allow-web")
	other := mergeEdit(t, base,
		"set system host-name fw2",
		"set "+mergePair+" policy p1 then log session-init")
	for name, tc := range map[string][2]Config{"mine": {moved, other}, "theirs": {other, moved}} {
		out := mustMerge(t, base, tc[0], tc[1])
		if got := policyOrder(out, "trust", "untrust"); got != "p2 allow-web p1" {
			t.Errorf("%s reordered: order = %q", name, got)
		}
		if !hasLine(out, "set "+mergePair+" policy p1 then log session-init") || out.Hostname != "fw2" {
			t.Errorf("%s reordered: the change of the other side is missing", name)
		}
	}
	// An entry the other side appended stays after the entries it followed.
	appended := mergeEdit(t, base, newPolicy(mergePair, "p3", "deny")...)
	out := mustMerge(t, base, moved, appended)
	if got := policyOrder(out, "trust", "untrust"); got != "p2 allow-web p1 p3" {
		t.Errorf("order = %q", got)
	}
}

func TestMerge3ConflictsOnOrder(t *testing.T) {
	base := mergeBase(t)
	moved := mergeEdit(t, base, "insert "+mergePair+" policy p2 before policy allow-web")
	wantConflict(t, base, moved,
		mergeEdit(t, base, "insert "+mergePair+" policy allow-web after policy p2"),
		mergePair, mergeBothReordered)
	// The same reordering on both sides is not a conflict.
	out := mustMerge(t, base, moved, mergeEdit(t, moved, "set system host-name fw2"))
	if got := policyOrder(out, "trust", "untrust"); got != "p2 allow-web p1" {
		t.Errorf("order = %q", got)
	}
	// An entry placed between two entries the other side swapped has no place.
	between := mergeEdit(t, base, append(newPolicy(mergePair, "mid", "deny"),
		"insert "+mergePair+" policy mid before policy p2")...)
	if got := policyOrder(between, "trust", "untrust"); got != "allow-web p1 mid p2" {
		t.Fatalf("order = %q", got)
	}
	wantConflict(t, base, moved, between, mergePair, mergeReorderedAdded)
	// Entries both sides add to one ordered list have no order between them.
	mine := mergeEdit(t, base, newPolicy(mergePair, "mine", "permit")...)
	theirs := mergeEdit(t, base, newPolicy(mergePair, "theirs", "deny")...)
	wantConflict(t, base, mine, theirs, mergePair, mergeSamePosition)
}

func TestMerge3KeepsAdditionsToDifferentListsAndToUnorderedEntries(t *testing.T) {
	base := mergeBase(t)
	out := mustMerge(t, base,
		mergeEdit(t, base, newPolicy(mergePair, "mine", "permit")...),
		mergeEdit(t, base, newPolicy("security policies from-zone untrust to-zone trust", "theirs", "deny")...))
	if policyOrder(out, "trust", "untrust") != "allow-web p1 p2 mine" || policyOrder(out, "untrust", "trust") != "in1 theirs" {
		t.Fatalf("unexpected policies:\n%s", out.RenderSet())
	}
	out = mustMerge(t, base,
		mergeEdit(t, base, "set security zones security-zone z1", "set security address-book global address a1 192.0.2.1/32"),
		mergeEdit(t, base, "set security zones security-zone z2", "set security address-book global address a2 192.0.2.2/32"))
	for _, line := range []string{
		"set security zones security-zone z1",
		"set security zones security-zone z2",
		"set security address-book global address a1 192.0.2.1/32",
		"set security address-book global address a2 192.0.2.2/32",
	} {
		if !hasLine(out, line) {
			t.Errorf("merged configuration lacks %q", line)
		}
	}
}

func TestRebaseKeepsMineAndReportsWhere(t *testing.T) {
	base := mergeBase(t)
	mine := mergeEdit(t, base, append(newPolicy(mergePair, "mine", "permit"),
		"set system host-name a",
		"delete security zones security-zone dmz")...)
	theirs := mergeEdit(t, base, append(newPolicy(mergePair, "theirs", "deny"),
		"set system host-name b",
		"set security zones security-zone dmz interfaces eth9",
		"set security zones security-zone z2")...)
	out, notes, err := Rebase(base, mine, theirs)
	if err != nil {
		t.Fatalf("Rebase: %v", err)
	}
	if out.Hostname != "a" || hasLine(out, "set security zones security-zone dmz") {
		t.Errorf("the change of mine was not kept:\n%s", out.RenderSet())
	}
	if !hasLine(out, "set security zones security-zone z2") {
		t.Errorf("a change of theirs that does not conflict is missing")
	}
	if got := policyOrder(out, "trust", "untrust"); got != "allow-web p1 p2 theirs mine" {
		t.Errorf("order = %q", got)
	}
	var got []string
	for _, n := range notes {
		got = append(got, n.String())
	}
	want := []string{
		mergePair + ": " + mergeSamePosition,
		"security zones security-zone dmz: " + mergeMineDeleted,
		"system host-name: " + mergeBothChanged,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("notes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// Once rebased, the changes merge without a conflict.
	again := mustMerge(t, theirs, out, theirs)
	if again.RenderSet() != out.RenderSet() {
		t.Errorf("merging the rebased configuration changed it")
	}
}

func TestMerge3RefusesAnOrderTheStatementsDoNotKeep(t *testing.T) {
	base := mergeBase(t)
	theirs := mergeEdit(t, base, join(
		sourceRuleSet("a", "trust", "untrust", "r1", "r2"),
		sourceRuleSet("b", "trust", "untrust", "r1"),
	)...)
	mine := mergeEdit(t, base, "set system host-name fw2")
	if out := mustMerge(t, base, mine, theirs); !strings.HasSuffix(natKeys(out), "source/a/r1 source/a/r2 source/b/r1") {
		t.Fatalf("order = %s", natKeys(out))
	}
	// The rules of two rule-sets that match the same traffic alternate,
	// which only an API can write and statements cannot express: they would
	// be regrouped by rule-set.
	n := len(theirs.NATRules)
	theirs.NATRules[n-2], theirs.NATRules[n-1] = theirs.NATRules[n-1], theirs.NATRules[n-2]
	_, conflicts, err := Merge3(base, mine, theirs)
	if err == nil || len(conflicts) != 0 || !strings.Contains(err.Error(), "nat_rules") {
		t.Fatalf("err=%v conflicts=%v", err, conflicts)
	}
	// Rule-sets of other zone pairs never meet, so their order is free.
	theirs.NATRuleSets[natRuleSetKey("source", "b")].FromZone = "dmz"
	theirs.Normalize()
	out := mustMerge(t, base, mine, theirs)
	if !strings.HasSuffix(natKeys(out), "source/a/r1 source/a/r2 source/b/r1") || out.Hostname != "fw2" {
		t.Fatalf("order = %s, host-name %q", natKeys(out), out.Hostname)
	}
}

// The flat NAT rules of the base come before the rule-sets, and the kinds of
// NAT are levels of their own: rules that no packet can match together merge
// whatever their order.
func TestMerge3MergesNATRulesOfBothSides(t *testing.T) {
	base := mergeEdit(t, mergeBase(t), sourceRuleSet("a", "trust", "untrust", "r1")...)
	mine := mergeEdit(t, base, sourceRuleSet("m", "dmz", "untrust", "r1")...)
	theirs := mergeEdit(t, base, join(
		destinationRuleSet("d", "dmz", "r1"),
		sourceRuleSet("t", "trust", "dmz", "r1"),
		sourceRule("a", "r2"),
	)...)
	out := mustMerge(t, base, mine, theirs)
	for _, key := range []string{"//snat1", "//dnat1", "//st1", "source/a/r1", "source/a/r2", "source/m/r1", "source/t/r1", "destination/d/r1"} {
		if !strings.Contains(" "+natKeys(out)+" ", " "+key+" ") {
			t.Errorf("%s is missing: %s", key, natKeys(out))
		}
	}
	if err := out.Validate(); err != nil {
		t.Errorf("Validate: %v", err)
	}
	for _, side := range []Config{mine, theirs} {
		if !natOrderKept(side.NATRules, strings.Fields(natKeys(out))) {
			t.Errorf("the merge changes the rule a packet matches: %s, merged %s", natKeys(side), natKeys(out))
		}
	}
	// Both sides add a rule-set for the same zone pair: which one is
	// evaluated first is not for the merge to decide.
	theirs = mergeEdit(t, base, sourceRuleSet("t", "dmz", "untrust", "r1")...)
	wantConflict(t, base, mine, theirs, "security nat source", mergeSamePosition)
}

func TestJSONLossFindsWhatIsMissing(t *testing.T) {
	a := map[string]any{"name": "x", "list": []any{"b", "a"}, "rules": []any{map[string]any{"id": 1.0}, map[string]any{"id": 2.0}}, "unset": ""}
	b := map[string]any{"name": "x", "list": []any{"a", "b"}, "rules": []any{map[string]any{"id": 1.0, "kind": "d"}, map[string]any{"id": 2.0}}, "more": true}
	if at := jsonLoss(a, b, ""); at != "" {
		t.Fatalf("loss reported at %s", at)
	}
	b["rules"] = []any{map[string]any{"id": 2.0}, map[string]any{"id": 1.0}}
	if at := jsonLoss(a, b, ""); at != "rules[0].id" {
		t.Fatalf("loss reported at %q", at)
	}
	delete(b, "name")
	if at := jsonLoss(a, b, ""); at != "name" {
		t.Fatalf("loss reported at %q", at)
	}
}

// A conflict between a change and a deletion names the entry that was
// changed, not the level that disappeared with it.
func TestMerge3NamesTheEntryOfADeleteConflict(t *testing.T) {
	base := mergeBase(t)
	mine := mergeEdit(t, base, "set security policies from-zone untrust to-zone trust policy in1 match destination-port 8443")
	theirs := mergeEdit(t, base, "delete security policies from-zone untrust to-zone trust policy in1")
	for _, tc := range []struct {
		mine, theirs Config
		reason       string
	}{{mine, theirs, mergeTheirsDeleted}, {theirs, mine, mergeMineDeleted}} {
		_, conflicts, err := Merge3(base, tc.mine, tc.theirs)
		if err != nil {
			t.Fatal(err)
		}
		if len(conflicts) != 1 || conflicts[0].Path != "security policies from-zone untrust to-zone trust policy in1" || conflicts[0].Reason != tc.reason {
			t.Fatalf("conflicts %v", conflicts)
		}
	}
}
