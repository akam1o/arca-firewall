package config

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/cli"
)

// loadHierarchy parses hierarchical text and applies it to c at ctx.
func loadHierarchy(t *testing.T, c *Config, text string, ctx []string) {
	t.Helper()
	stmts, err := ParseHierarchy(text)
	if err != nil {
		t.Fatalf("ParseHierarchy: %v\n%s", err, text)
	}
	for _, st := range stmts {
		full := cli.ApplyContext(st.Text, ctx)
		if err := c.ApplyConfigLine(full); err != nil {
			t.Fatalf("line %d: %s: %v", st.Line, full, err)
		}
	}
	c.Normalize()
}

func TestRenderHierarchyFormat(t *testing.T) {
	c := NewDefault()
	applyLines(t, &c,
		"set system hostname fw",
		"set security zones security-zone trust interfaces eth1",
		"set security zones security-zone untrust interfaces eth2",
		"set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit",
		"set security policies from-zone trust to-zone untrust policy old-rule match protocol udp destination-port 53",
		"set security policies from-zone trust to-zone untrust policy old-rule then deny",
		"deactivate security policies from-zone trust to-zone untrust policy old-rule",
	)
	got := c.RenderSubtree([]string{"security", "policies"})
	want := `from-zone trust to-zone untrust {
    policy allow-web {
        match {
            protocol tcp destination-port 443;
        }
        then {
            permit;
        }
    }
    inactive: policy old-rule {
        match {
            protocol udp destination-port 53;
        }
        then {
            deny;
        }
    }
}
`
	if got != want {
		t.Fatalf("policies subtree:\n%s\nwant:\n%s", got, want)
	}
	full := c.Render()
	for _, want := range []string{
		"system {\n    host-name fw;\n}\n",
		"    zones {\n        security-zone trust {\n            interfaces eth1;\n        }\n",
		"    policies {\n        from-zone trust to-zone untrust {\n            policy allow-web {\n",
	} {
		if !strings.Contains(full, want) {
			t.Errorf("Render missing %q:\n%s", want, full)
		}
	}
	// A level shows what is below it, without repeating its own name.
	if zone := c.RenderSubtree([]string{"security", "zones", "security-zone", "trust"}); zone != "interfaces eth1;\n" {
		t.Errorf("zone subtree = %q", zone)
	}
}

func TestRenderHierarchyKeepsSectionOrderStable(t *testing.T) {
	a := NewDefault()
	b := NewDefault()
	applyLines(t, &b, "set security zones security-zone trust interfaces eth1")
	top := func(c Config) []string {
		var out []string
		for _, line := range strings.Split(c.Render(), "\n") {
			if strings.HasSuffix(line, " {") && !strings.HasPrefix(line, " ") {
				out = append(out, line)
			}
		}
		return out
	}
	if got, want := strings.Join(top(b), ","), strings.Join(top(a), ","); got != want {
		t.Fatalf("top-level sections moved when a zone was added: %s, was %s", got, want)
	}
	diff := Diff(a, b)
	for _, line := range strings.Split(diff, "\n") {
		if strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "---") {
			t.Fatalf("adding a zone shows a removed line %q:\n%s", line, diff)
		}
	}
}

func TestRenderHierarchyQuotesSpecialTokens(t *testing.T) {
	got := RenderHierarchy("set security policies from-zone a to-zone b policy p description x;y {z} #tag \"q\" back\\slash\n", nil)
	want := `description "x;y {z} #tag \"q\" back\\slash";`
	if !strings.Contains(got, want) {
		t.Fatalf("got:\n%s\nwant a line with %s", got, want)
	}
	stmts, err := ParseHierarchy(got)
	if err != nil {
		t.Fatal(err)
	}
	if len(stmts) != 1 || stmts[0].Text != `set security policies from-zone a to-zone b policy p description x;y {z} #tag "q" back\slash` {
		t.Fatalf("read back %+v", stmts)
	}
	if got, want := stmts[0].Spaced, "set security policies from-zone a to-zone b policy p description"; got != want {
		t.Fatalf("Spaced = %q, want %q", got, want)
	}
}

// Free text is one value: it is quoted when it holds spaces, and a value of
// one plain word is not.
func TestRenderHierarchyWritesFreeTextAsOneValue(t *testing.T) {
	got := RenderHierarchy("set security policies from-zone a to-zone b policy p description web servers only\n"+
		"set security policies from-zone a to-zone b policy q description web\n"+
		"set interfaces eth1 description uplink to isp\n", nil)
	for _, want := range []string{`description "web servers only";`, "description web;", `description "uplink to isp";`} {
		if !strings.Contains(got, want+"\n") {
			t.Errorf("no line %s in:\n%s", want, got)
		}
	}
	stmts, err := ParseHierarchy(got)
	if err != nil {
		t.Fatal(err)
	}
	spaced := map[string]string{}
	for _, st := range stmts {
		spaced[st.Text] = st.Spaced
	}
	for text, want := range map[string]string{
		"set security policies from-zone a to-zone b policy p description web servers only": "set security policies from-zone a to-zone b policy p description",
		"set security policies from-zone a to-zone b policy q description web":              "",
		"set interfaces eth1 description uplink to isp":                                     "set interfaces eth1 description",
	} {
		if got, ok := spaced[text]; !ok || got != want {
			t.Errorf("%q: Spaced = %q (read: %v), want %q", text, got, ok, want)
		}
	}
}

func TestParseHierarchyRejectsSpacesInALevelName(t *testing.T) {
	_, err := ParseHierarchy("security {\n    zones {\n        security-zone \"a b\" {\n            interfaces eth1;\n        }\n    }\n}\n")
	if err == nil || err.Error() != "line 3: the name of a level cannot hold spaces" {
		t.Fatalf("err = %v", err)
	}
}

func TestHierarchyRoundTripIsLossless(t *testing.T) {
	c := richHierarchyConfig(t)
	applyLines(t, &c, "deactivate security policies from-zone trust to-zone untrust policy allow-web")
	c.Normalize()
	text := RenderHierarchy(c.RenderSet(), nil)
	loaded := NewDefault()
	loadHierarchy(t, &loaded, text, nil)
	if got, want := loaded.RenderSet(), c.RenderSet(); got != want {
		t.Fatalf("set statements differ after a round trip:\n%s", DiffText(want, got))
	}
	a, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	b, err := loaded.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Fatalf("stored configuration differs after a round trip:\n%s", DiffText(string(a), string(b)))
	}
	if again := RenderHierarchy(loaded.RenderSet(), nil); again != text {
		t.Fatalf("second rendering differs:\n%s", DiffText(text, again))
	}
}

func TestHierarchyRoundTripAtEveryLevel(t *testing.T) {
	c := richHierarchyConfig(t)
	original := c.RenderSet()
	for _, ctx := range [][]string{
		{"system"},
		{"system", "rbac"},
		{"security"},
		{"security", "zones"},
		{"security", "zones", "security-zone", "trust"},
		{"security", "policies"},
		{"security", "policies", "from-zone", "trust", "to-zone", "untrust"},
		{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-web"},
		{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-web", "match"},
		{"security", "address-book", "global"},
		{"security", "nat"},
		{"security", "nat", "pool", "p1"},
		{"security", "flow", "timeout"},
		{"applications"},
		{"applications", "application", "https"},
		{"routing", "bgp"},
		{"interfaces"},
	} {
		text := RenderHierarchy(c.RenderSetSubtree(ctx), ctx)
		if strings.TrimSpace(text) == "" {
			t.Errorf("ctx %v: nothing rendered", ctx)
			continue
		}
		next := c.Clone()
		loadHierarchy(t, &next, text, ctx)
		if next.RenderSet() != original {
			t.Errorf("ctx %v: reloading the level changed the configuration:\n%s", ctx, DiffText(original, next.RenderSet()))
		}
	}
}

func TestRenderMasksSecretsAndKeepsTheSyntax(t *testing.T) {
	c := richHierarchyConfig(t)
	out := c.Render()
	if strings.Contains(out, "test-psk-12345") {
		t.Fatalf("Render shows a pre-shared key:\n%s", out)
	}
	if !strings.Contains(out, "pre-shared-key "+MaskedSecret+";\n") {
		t.Fatalf("Render does not end the masked statement with a semicolon:\n%s", out)
	}
	if _, err := ParseHierarchy(out); err != nil {
		t.Fatalf("masked output is not well formed: %v", err)
	}
	if set := c.RenderSetMasked(nil); strings.Contains(set, "test-psk-12345") || !strings.Contains(set, "pre-shared-key "+MaskedSecret) {
		t.Fatalf("RenderSetMasked:\n%s", set)
	}
	sub := c.RenderSubtree([]string{"security", "ipsec", "profile", "site_b"})
	if strings.Contains(sub, "test-psk-12345") || !strings.Contains(sub, MaskedSecret) {
		t.Fatalf("subtree shows a pre-shared key:\n%s", sub)
	}
}

func TestParseHierarchySyntax(t *testing.T) {
	text := `
# leading comment
system {
    /* block
       comment */
    hostname fw;   # trailing comment
}

security {
    zones {
        security-zone trust { interfaces eth1; }
        security-zone dmz {
        }
    }
    policies {
        from-zone trust to-zone untrust {
            policy p1 {
                description "allow web; really";
                match { protocol tcp destination-port 443; }
                then { permit; }
            }
            inactive: policy p2 {
                match {
                    inactive: source-address 192.0.2.0/24;
                }
                then { deny; }
            }
        }
    }
}
`
	stmts, err := ParseHierarchy(text)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, st := range stmts {
		got = append(got, st.Text)
	}
	want := []string{
		"set system hostname fw",
		"set security zones security-zone trust interfaces eth1",
		"set security zones security-zone dmz",
		"set security policies from-zone trust to-zone untrust policy p1 description allow web; really",
		"set security policies from-zone trust to-zone untrust policy p1 match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy p1 then permit",
		"set security policies from-zone trust to-zone untrust policy p2 match source-address 192.0.2.0/24",
		"deactivate security policies from-zone trust to-zone untrust policy p2 match source-address 192.0.2.0/24",
		"set security policies from-zone trust to-zone untrust policy p2 then deny",
		"deactivate security policies from-zone trust to-zone untrust policy p2",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("statements:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if stmts[0].Line != 6 || stmts[1].Line != 11 || stmts[2].Line != 12 {
		t.Fatalf("line numbers: %+v", stmts[:3])
	}
}

func TestParseHierarchyErrorsNameTheLine(t *testing.T) {
	deep := strings.Repeat("a {\n", maxHierarchyDepth+1) + strings.Repeat("}\n", maxHierarchyDepth+1)
	for _, tc := range []struct {
		name, text, want string
	}{
		{"missing semicolon", "system {\n    hostname fw\n}\n", `line 2: missing ";" before "}"`},
		{"missing semicolon at end", "system {\n}\nhostname fw\n", `line 3: missing ";" at the end of the statement`},
		{"unbalanced close", "system {\n}\n}\n", `line 3: "}" without a matching "{"`},
		{"unclosed block", "system {\n  rbac {\n    enabled true;\n", `line 2: "{" is not closed`},
		{"unclosed quote", "system {\n  hostname \"fw;\n}\n", "line 2: quoted string is not closed"},
		{"unclosed comment", "system {\n/* never ends\n}\n", "line 2: comment is not closed"},
		{"empty statement", "system {\n  ;\n}\n", `line 2: ";" without a statement`},
		{"nameless block", "{\n}\n", `line 1: "{" without a statement name`},
		{"unknown prefix", "system {\n  protect: hostname fw;\n}\n", `line 2: unsupported statement prefix "protect:"`},
		{"blank value", "system {\n  hostname \" \";\n}\n", "line 2: empty quoted string"},
		{"too deep", deep, "line 33: hierarchy is nested deeper than 32 levels"},
	} {
		stmts, err := ParseHierarchy(tc.text)
		if err == nil || err.Error() != tc.want {
			t.Errorf("%s: err = %v, want %s", tc.name, err, tc.want)
		}
		if len(stmts) != 0 {
			t.Errorf("%s: returned %d statements with an error", tc.name, len(stmts))
		}
	}
}

func TestIsHierarchyText(t *testing.T) {
	for _, tc := range []struct {
		text string
		want bool
	}{
		{"set system hostname fw\n", false},
		{"# comment\n\nset system hostname fw\ndelete security zones\n", false},
		{"deactivate security policies from-zone a to-zone b policy p\n", false},
		{"", false},
		{"system {\n    hostname fw;\n}\n", true},
		{"/* c */\nsystem { hostname fw; }\n", true},
		{"hostname fw;\n", true},
		{"set {\n    x;\n}\n", true},
		// A value of a set command can hold the characters of the format.
		{"set security policies from-zone a to-zone b policy p description x;y {z}\nset system host-name fw\n", false},
		{"##\n## inactive: security policies from-zone a to-zone b policy p\n##\nmatch {\n    protocol any;\n}\n", true},
		{"# only a comment\n", false},
	} {
		if got := IsHierarchyText(tc.text); got != tc.want {
			t.Errorf("IsHierarchyText(%q) = %v, want %v", tc.text, got, tc.want)
		}
	}
}
