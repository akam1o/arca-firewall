package daemon

import (
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

// roundTripLines is a configuration that uses lists, ordered policies, a
// deactivated policy, named items and values with special characters. It
// holds no secret.
var roundTripLines = []string{
	"set system host-name fw1",
	"set management allowed-source 192.0.2.10/32",
	"set telemetry syslog host 192.0.2.60 port 514 protocol udp facility local0",
	"set routing bgp local-as 65001",
	"set routing bgp router-id 192.0.2.1",
	"set routing bgp neighbor 192.0.2.2 remote-as 65002 description peer",
	"set security zones security-zone trust interfaces eth1",
	"set security zones security-zone untrust interfaces eth2",
	"set security zones security-zone trust protection max-sessions 100",
	"set security zones security-zone trust host-inbound-traffic system-services ssh ping",
	"set security address-book global address office 192.0.2.0/24",
	"set security address-book global address branch 198.51.100.0/24",
	"set security address-book global address-set office-set address office",
	"set security address-book global address-set office-set address branch",
	"set security schedules work daily start-time 09:00 end-time 17:00 days mon tue",
	"set security nat pool p1 address 198.51.100.10",
	"set security nat pool p1 port-range 10000-20000",
	"set security nat snat snat1 from-zone trust to-zone untrust protocol tcp destination-port 443 translate source-pool p1",
	"set security flow session-limit 1000",
	"set security flow timeout udp 60",
	"set applications application https protocol tcp destination-port 443",
	"set applications application dns protocol udp destination-port 53",
	"set applications application-set web application https",
	"set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443",
	"set security policies from-zone trust to-zone untrust policy allow-web description web;site {1} #first",
	"set security policies from-zone trust to-zone untrust policy allow-web then permit",
	"set security policies from-zone trust to-zone untrust policy old-rule match source-address office",
	"set security policies from-zone trust to-zone untrust policy old-rule then deny",
	"set security policies from-zone trust to-zone untrust policy allow-dns match application dns",
	"set security policies from-zone trust to-zone untrust policy allow-dns then permit",
	"set security policies from-zone untrust to-zone trust policy drop-all then deny",
	"deactivate security policies from-zone trust to-zone untrust policy old-rule",
}

func quietEngine(t *testing.T) *Engine {
	t.Helper()
	e, _ := newTestEngine(t, &fakeDP{})
	e.Logger = log.New(io.Discard, "", 0)
	return e
}

func roundTripEngine(t *testing.T, extra ...string) *Engine {
	t.Helper()
	e := quietEngine(t)
	executeAll(t, e, roundTripLines...)
	executeAll(t, e, extra...)
	executeAll(t, e, "commit")
	return e
}

func storedConfig(t *testing.T, c config.Config) string {
	t.Helper()
	data, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestShowConfigurationLoadsBackWithLoadOverride(t *testing.T) {
	src := roundTripEngine(t)
	for _, show := range []string{"show configuration", "show configuration | display set"} {
		text := mustShow(t, src, show, "operational")
		dst := quietEngine(t)
		if _, err := dst.LoadFor("", "load override", text); err != nil {
			t.Fatalf("%s: load override: %v\n%s", show, err, text)
		}
		if got, want := dst.Candidate.RenderSet(), src.Committed.RenderSet(); got != want {
			t.Fatalf("%s: the statements differ after a round trip:\n%s", show, config.DiffText(want, got))
		}
		if got, want := storedConfig(t, dst.Candidate), storedConfig(t, src.Committed); got != want {
			t.Fatalf("%s: the stored configuration differs after a round trip:\n%s", show, config.DiffText(want, got))
		}
		executeAll(t, dst, "commit")
		if again := mustShow(t, dst, show, "operational"); again != text {
			t.Fatalf("%s: the display differs after a round trip:\n%s", show, config.DiffText(text, again))
		}
		// The order of the policies and the deactivated policy survive.
		var names []string
		for _, p := range dst.Committed.Policies {
			name := p.Name
			if p.Inactive {
				name += " (inactive)"
			}
			names = append(names, name)
		}
		if got := strings.Join(names, ", "); got != "allow-web, old-rule (inactive), allow-dns, drop-all" {
			t.Fatalf("%s: policies after a round trip: %s", show, got)
		}
	}
}

// The text puts the zones in name order, the policies of a zone pair in one
// block and the NAT rule-sets of a kind in one block, which is not the order
// these statements store them in.
var regroupedLines = []string{
	"set security zones security-zone dmz interfaces eth3",
	"set security policies from-zone trust to-zone untrust policy late then deny",
	"set security policies from-zone dmz to-zone untrust policy out then permit",
	"set security nat source rule-set a from zone trust",
	"set security nat source rule-set a to zone untrust",
	"set security nat source rule-set a rule r1 match source-address 192.0.2.0/24",
	"set security nat source rule-set a rule r1 then source-nat address 198.51.100.1",
	"set security nat destination rule-set d from zone untrust",
	"set security nat destination rule-set d to zone trust",
	"set security nat destination rule-set d rule r1 match destination-address 198.51.100.20/32",
	"set security nat destination rule-set d rule r1 then destination-nat address 192.0.2.20",
	"set security nat source rule-set b from zone dmz",
	"set security nat source rule-set b to zone untrust",
	"set security nat source rule-set b rule r1 match source-address 192.0.2.0/24",
	"set security nat source rule-set b rule r1 then source-nat address 198.51.100.2",
}

func TestLoadOverrideOnTheSameConfigurationChangesNothing(t *testing.T) {
	loadsBackUnchanged(t, roundTripEngine(t))
	e := roundTripEngine(t, regroupedLines...)
	if got := strings.Join(e.Committed.Zones, " "); got != "trust untrust dmz" {
		t.Fatalf("zones = %s", got)
	}
	loadsBackUnchanged(t, e)
}

func loadsBackUnchanged(t *testing.T, e *Engine) {
	t.Helper()
	for _, show := range []string{"show configuration", "show configuration | display set"} {
		text := mustShow(t, e, show, "operational")
		for _, action := range []string{"load override", "load merge"} {
			if _, err := e.LoadFor("", action, text); err != nil {
				t.Fatalf("%s, %s: %v", show, action, err)
			}
			if out := mustShow(t, e, "show | compare", "configure"); strings.TrimSpace(out) != "No changes." {
				t.Fatalf("%s, %s: the candidate differs from the committed configuration:\n%s", show, action, out)
			}
			if out := mustShow(t, e, "show system status", "operational"); !strings.Contains(out, "Candidate: no uncommitted changes") {
				t.Fatalf("%s, %s: the candidate is reported as changed:\n%s", show, action, out)
			}
		}
	}
}

func TestLoadMergeAndOverrideReadTheCurlyBraceFormat(t *testing.T) {
	e := roundTripEngine(t)
	text := `
/* a new zone and a policy for it */
security {
    zones {
        security-zone dmz {
            interfaces eth3;   # the DMZ port
        }
    }
    policies {
        from-zone trust to-zone dmz {
            policy to-dmz {
                match {
                    protocol tcp destination-port 8443;
                }
                then {
                    permit;
                }
            }
            inactive: policy later {
                then {
                    deny;
                }
            }
        }
    }
}
`
	before := e.Candidate.RenderSet()
	if out, err := e.LoadFor("", "load merge", text); err != nil || out != "load complete" {
		t.Fatalf("load merge: %q %v", out, err)
	}
	after := e.Candidate.RenderSet()
	// Everything that was there is kept, in its order.
	pos := 0
	for _, line := range strings.Split(strings.TrimRight(before, "\n"), "\n") {
		i := strings.Index(after[pos:], line+"\n")
		if i < 0 {
			t.Fatalf("load merge dropped or reordered %q", line)
		}
		pos += i + len(line) + 1
	}
	for _, want := range []string{
		"set security zones security-zone dmz interfaces eth3",
		"set security policies from-zone trust to-zone dmz policy to-dmz match protocol tcp destination-port 8443",
		"set security policies from-zone trust to-zone dmz policy to-dmz then permit",
		"set security policies from-zone trust to-zone dmz policy later then deny",
		"deactivate security policies from-zone trust to-zone dmz policy later",
	} {
		if !strings.Contains(after, want+"\n") {
			t.Errorf("load merge did not add %q", want)
		}
	}
	executeAll(t, e, "commit check")

	// load override replaces the whole candidate.
	if _, err := e.LoadFor("", "load override", text); err != nil {
		t.Fatalf("load override: %v", err)
	}
	if got := e.Candidate.RenderSet(); strings.Contains(got, "allow-web") || strings.Contains(got, "host-name") || !strings.Contains(got, "policy to-dmz") {
		t.Fatalf("load override did not replace the candidate:\n%s", got)
	}

	// load set reads set commands only, and says so.
	before = e.Candidate.RenderSet()
	if _, err := e.LoadFor("", "load set", text); err == nil || !strings.Contains(err.Error(), "load merge or load override") {
		t.Fatalf("load set with the curly-brace format: %v", err)
	}
	if e.Candidate.RenderSet() != before {
		t.Fatal("a rejected load set changed the candidate")
	}
	// load merge still reads set commands, delete included.
	if _, err := e.LoadFor("", "load merge", "# a comment\n\nset security zones security-zone lab interfaces eth4\ndelete security policies from-zone trust to-zone dmz policy later\n"); err != nil {
		t.Fatalf("load merge with set commands: %v", err)
	}
	if got := e.Candidate.RenderSet(); !strings.Contains(got, "security-zone lab interfaces eth4") || strings.Contains(got, "policy later") || !strings.Contains(got, "policy to-dmz") {
		t.Fatalf("load merge with set commands:\n%s", got)
	}
}

func TestLoadCurlyBraceFormatAtAnEditLevel(t *testing.T) {
	e := roundTripEngine(t)
	ctx := []string{"security", "zones"}
	text := "security-zone dmz {\n    interfaces eth3;\n}\n"
	if _, err := e.LoadForAuthorContext("", "", "load merge", text, ctx); err != nil {
		t.Fatalf("load merge at an edit level: %v", err)
	}
	if !strings.Contains(e.Candidate.RenderSet(), "set security zones security-zone dmz interfaces eth3\n") {
		t.Fatalf("the text was not read below the edit level:\n%s", e.Candidate.RenderSet())
	}
	// What show prints at a level loads back at that level without a change.
	for _, ctx := range [][]string{
		{"security", "zones"},
		{"security", "policies"},
		{"security", "policies", "from-zone", "trust", "to-zone", "untrust"},
		{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "old-rule"},
		{"security", "nat"},
		{"system"},
		{"applications"},
	} {
		before := e.Candidate.RenderSet()
		shown, err := e.ExecuteForContext("", "show", "configure", ctx)
		if err != nil || strings.TrimSpace(shown) == "" {
			t.Fatalf("show at %v: %q %v", ctx, shown, err)
		}
		if _, err := e.LoadForAuthorContext("", "", "load merge", shown, ctx); err != nil {
			t.Fatalf("load merge at %v: %v\n%s", ctx, err, shown)
		}
		if got := e.Candidate.RenderSet(); got != before {
			t.Fatalf("loading the display of %v back changed the candidate:\n%s", ctx, config.DiffText(before, got))
		}
	}
	if _, err := e.LoadForAuthorContext("", "", "load merge", text, []string{"security", "bogus"}); err == nil || !strings.Contains(err.Error(), "invalid edit level") {
		t.Fatalf("an unknown edit level: %v", err)
	}
}

func TestLoadCurlyBraceFormatErrorsApplyNothing(t *testing.T) {
	e := roundTripEngine(t)
	before := e.Candidate.RenderSet()
	deep := strings.Repeat("a {\n", 40) + strings.Repeat("}\n", 40)
	for _, tc := range []struct {
		name, text, want string
	}{
		{"missing semicolon", "security {\n    zones {\n        security-zone dmz {\n            interfaces eth3\n        }\n    }\n}\n", `line 4: missing ";" before "}"`},
		{"unclosed block", "security {\n    zones {\n        security-zone dmz {\n            interfaces eth3;\n    }\n}\n", `line 1: "{" is not closed`},
		{"unbalanced close", "system {\n    host-name fw2;\n}\n}\n", `line 4: "}" without a matching "{"`},
		{"unclosed quote", "system {\n    host-name \"fw2;\n}\n", "line 2: quoted string is not closed"},
		{"too deep", deep, "line 33: hierarchy is nested deeper than 32 levels"},
		{"unknown statement", "system {\n    host-name fw2;\n}\nsecurity {\n    zones {\n        bogus-statement x;\n    }\n}\n", "line 6: set security zones bogus-statement x: "},
		{"invalid value after valid ones", "security {\n    zones {\n        security-zone dmz {\n            interfaces eth3;\n        }\n    }\n    flow {\n        session-limit many;\n    }\n}\n", "line 8: set security flow session-limit many: "},
		{"unsupported prefix", "system {\n    replace: host-name fw2;\n}\n", `line 2: unsupported statement prefix "replace:"`},
		{"inactive statement that cannot be deactivated", "system {\n    inactive: host-name fw2;\n}\n", "line 2: deactivate system host-name fw2: "},
		{"spaces in a value that is not text", "system {\n    host-name \"fw2 domain-name example.com\";\n}\n", "line 2: set system host-name: a quoted value with spaces is read for a description only"},
		{"spaces in the name of a level", "security {\n    zones {\n        security-zone \"dmz a\" {\n            interfaces eth3;\n        }\n    }\n}\n", "line 3: the name of a level cannot hold spaces"},
	} {
		for _, action := range []string{"load merge", "load override"} {
			_, err := e.LoadFor("", action, tc.text)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s, %s: err = %v, want %s", tc.name, action, err, tc.want)
			}
			if e.Candidate.RenderSet() != before {
				t.Fatalf("%s, %s: a failed load changed the candidate", tc.name, action)
			}
		}
	}
	// The text is bounded.
	big := "system {\n" + strings.Repeat("    # padding padding padding padding padding padding padding\n", maxLoadBytes/60+1) + "}\n"
	if _, err := e.LoadFor("", "load merge", big); err == nil || !strings.Contains(err.Error(), "larger than 8 MiB") {
		t.Fatalf("an oversized text: %v", err)
	}
	if e.Candidate.RenderSet() != before {
		t.Fatal("an oversized load changed the candidate")
	}
}

// A description is free text. It is shown as one quoted value and read back as
// the same text, at the top level and at an edit level.
func TestLoadReadsAQuotedDescription(t *testing.T) {
	e := roundTripEngine(t)
	text := "security {\n    policies {\n        from-zone trust to-zone untrust {\n            policy allow-web {\n                description \"web; servers only\";\n            }\n        }\n    }\n}\n"
	if _, err := e.LoadFor("", "load merge", text); err != nil {
		t.Fatal(err)
	}
	const want = "set security policies from-zone trust to-zone untrust policy allow-web description web; servers only\n"
	if got := e.Candidate.RenderSet(); !strings.Contains(got, want) {
		t.Fatalf("no line %q in:\n%s", want, got)
	}
	shown := mustShow(t, e, "show configuration security policies", "configure")
	if !strings.Contains(shown, "description \"web; servers only\";\n") {
		t.Fatalf("the description is not shown as one quoted value:\n%s", shown)
	}
	before := e.Candidate.RenderSet()
	ctx := []string{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-web"}
	if _, err := e.LoadForAuthorContext("", "", "load merge", "description \"web and dns\";\n", ctx); err != nil {
		t.Fatal(err)
	}
	if got := e.Candidate.RenderSet(); got != strings.Replace(before, "description web; servers only", "description web and dns", 1) {
		t.Fatalf("after a load at the edit level:\n%s", config.DiffText(before, got))
	}
	// Below an edit level, too, only free text holds spaces.
	if _, err := e.LoadForAuthorContext("", "", "load merge", "host-name \"a b\";\n", []string{"system"}); err == nil || err.Error() != "line 1: set system host-name: a quoted value with spaces is read for a description only" {
		t.Fatalf("err = %v", err)
	}
}

const (
	roundTripSecretProfile = "set security ipsec profile site_b zone untrust interface eth2 local-address 198.51.100.1 remote-address 203.0.113.2 local-subnet 10.1.0.0/24 remote-subnet 10.2.0.0/24 pre-shared-key load-round-trip-psk initiator"
	roundTripSecret        = "load-round-trip-psk"
)

func TestLoadKeepsTheSecretOfAnUnchangedStatement(t *testing.T) {
	e := roundTripEngine(t, roundTripSecretProfile)
	for _, show := range []string{"show configuration", "show configuration | display set"} {
		text := mustShow(t, e, show, "operational")
		if strings.Contains(text, roundTripSecret) || !strings.Contains(text, config.MaskedSecret) {
			t.Fatalf("%s must mask the secret:\n%s", show, text)
		}
		for _, action := range []string{"load override", "load merge"} {
			if _, err := e.LoadFor("", action, text); err != nil {
				t.Fatalf("%s, %s: %v", show, action, err)
			}
			if got, want := e.Candidate.RenderSet(), e.Committed.RenderSet(); got != want {
				t.Fatalf("%s, %s: the candidate differs:\n%s", show, action, config.DiffText(want, got))
			}
			if len(e.Candidate.IPsecProfiles) != 1 || e.Candidate.IPsecProfiles[0].PreSharedKey != roundTripSecret {
				t.Fatalf("%s, %s: the pre-shared key was not kept: %d profiles", show, action, len(e.Candidate.IPsecProfiles))
			}
		}
	}
}

func TestLoadNeverStoresTheMaskAsASecret(t *testing.T) {
	src := roundTripEngine(t, roundTripSecretProfile)
	for _, show := range []string{"show configuration", "show configuration | display set"} {
		text := mustShow(t, src, show, "operational")

		// A system that does not have the statement cannot restore its value.
		dst := quietEngine(t)
		before := dst.Candidate.RenderSet()
		for _, action := range []string{"load override", "load merge", "load set"} {
			if action == "load set" && config.IsHierarchyText(text) {
				continue
			}
			_, err := dst.LoadFor("", action, text)
			if err == nil || !strings.Contains(err.Error(), "the value is masked, and the configuration has no such statement to take the value from; enter the value, or use backup and restore to move a configuration to another device") {
				t.Fatalf("%s, %s: err = %v", show, action, err)
			}
			if !strings.Contains(err.Error(), "line ") {
				t.Fatalf("%s, %s: the error does not name the line: %v", show, action, err)
			}
			if dst.Candidate.RenderSet() != before {
				t.Fatalf("%s, %s: a rejected load changed the candidate", show, action)
			}
		}

		// A statement that differs from the one the configuration has does not
		// take its secret.
		changed := strings.Replace(text, "203.0.113.2", "203.0.113.99", 1)
		if changed == text {
			t.Fatalf("%s: the remote address is not in the display", show)
		}
		before = src.Candidate.RenderSet()
		if _, err := src.LoadFor("", "load merge", changed); err == nil || !strings.Contains(err.Error(), "the value is masked") {
			t.Fatalf("%s: a changed statement with a masked value: %v", show, err)
		}
		if src.Candidate.RenderSet() != before {
			t.Fatalf("%s: a rejected load changed the candidate", show)
		}
	}
	for _, c := range []config.Config{src.Candidate, src.Committed} {
		if strings.Contains(storedConfig(t, c), config.MaskedSecret) {
			t.Fatal("the mask was stored as a value")
		}
	}
}

func TestLoadErrorsDoNotShowSecrets(t *testing.T) {
	e := roundTripEngine(t)
	before := e.Candidate.RenderSet()
	bad := strings.Replace(roundTripSecretProfile, "zone untrust", "zone nosuch bogus-keyword x", 1)
	for _, text := range []string{
		bad + "\n",
		"security {\n    ipsec {\n        " + strings.TrimPrefix(bad, "set security ipsec ") + ";\n    }\n}\n",
	} {
		_, err := e.LoadFor("", "load merge", text)
		if err == nil {
			t.Fatalf("the statement was accepted:\n%s", text)
		}
		if strings.Contains(err.Error(), roundTripSecret) {
			t.Fatalf("the error shows the secret: %v", err)
		}
		if !strings.Contains(err.Error(), "line ") || !strings.Contains(err.Error(), config.MaskedSecret) {
			t.Fatalf("the error must name the line and mask the value: %v", err)
		}
	}
	if e.Candidate.RenderSet() != before {
		t.Fatal("a failed load changed the candidate")
	}
	if len(e.AuditLog) == 0 {
		t.Fatal("the failed loads are not in the audit log")
	}
	for _, entry := range e.AuditLog {
		if strings.Contains(entry.Detail, roundTripSecret) {
			t.Fatalf("the audit log shows the secret: %+v", entry)
		}
	}
}

// The CLI socket carries the edit level of the session with the text, and a
// show at that level reads back through it.
func TestLoadCurlyBraceFormatThroughTheSocket(t *testing.T) {
	e := roundTripEngine(t)
	dir, err := os.MkdirTemp("/tmp", "arca-sock-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	addr := filepath.Join(dir, "test.sock")
	ln, err := Serve(addr, e)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conn, err := net.Dial("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if resp := sendRequest(t, conn, Request{Line: "configure", Mode: "operational"}); !resp.OK {
		t.Fatalf("configure: %+v", resp)
	}
	ctx := []string{"security", "zones"}
	resp := sendRequest(t, conn, Request{Line: "load merge", Mode: "configure", Context: ctx, Content: "security-zone dmz {\n    interfaces eth3;\n}\n"})
	if !resp.OK || resp.Output != "load complete" {
		t.Fatalf("load merge: %+v", resp)
	}
	resp = sendRequest(t, conn, Request{Line: "show | compare", Mode: "configure"})
	if !resp.OK || !strings.Contains(resp.Output, "security-zone dmz") {
		t.Fatalf("show | compare: %+v", resp)
	}
	resp = sendRequest(t, conn, Request{Line: "show", Mode: "configure", Context: ctx})
	if !resp.OK || !strings.Contains(resp.Output, "security-zone dmz {\n    interfaces eth3;\n}\n") {
		t.Fatalf("show at the edit level: %+v", resp)
	}
	shown := resp.Output
	resp = sendRequest(t, conn, Request{Line: "load merge", Mode: "configure", Context: ctx, Content: shown})
	if !resp.OK {
		t.Fatalf("loading the display back: %+v", resp)
	}
	if again := sendRequest(t, conn, Request{Line: "show", Mode: "configure", Context: ctx}); again.Output != shown {
		t.Fatalf("the level changed:\n%s", config.DiffText(shown, again.Output))
	}
	resp = sendRequest(t, conn, Request{Line: "load merge", Mode: "configure", Context: ctx, Content: "security-zone dmz {\n    interfaces eth3\n}\n"})
	if resp.OK || !strings.Contains(resp.Error, `line 2: missing ";" before "}"`) {
		t.Fatalf("a syntax error: %+v", resp)
	}
	// Set commands that an earlier client has already placed at the edit
	// level are not placed again.
	resp = sendRequest(t, conn, Request{Line: "load set", Mode: "configure", Context: ctx, Content: "set security zones security-zone lab interfaces eth4\n"})
	if !resp.OK {
		t.Fatalf("load set: %+v", resp)
	}
	if got := e.Candidate.RenderSet(); !strings.Contains(got, "set security zones security-zone lab interfaces eth4\n") {
		t.Fatalf("load set at an edit level:\n%s", got)
	}
}

// The set command and the Web UI edit treat the mask as a load does: an
// unchanged statement keeps its value, and any other statement is an error.
func TestSetNeverStoresTheMaskAsASecret(t *testing.T) {
	e := roundTripEngine(t, roundTripSecretProfile)
	masked := strings.Replace(roundTripSecretProfile, roundTripSecret, config.MaskedSecret, 1)
	const wantErr = "the value is masked, and the configuration has no such statement to take the value from"

	before := e.Candidate.RenderSet()
	executeAll(t, e, masked)
	if got := e.Candidate.RenderSet(); got != before {
		t.Fatalf("the masked form of an unchanged statement changed the candidate:\n%s", config.DiffText(before, got))
	}
	changed := strings.Replace(masked, "203.0.113.2", "203.0.113.99", 1)
	if _, err := e.Execute(changed, "configure"); err == nil || !strings.Contains(err.Error(), wantErr) {
		t.Fatalf("set of a changed statement with a masked value: %v", err)
	}
	if _, err := e.Execute("set security ipsec profile site_c zone untrust interface eth2 local-address 198.51.100.1 remote-address 203.0.113.3 local-subnet 10.1.0.0/24 remote-subnet 10.3.0.0/24 pre-shared-key "+config.MaskedSecret+" initiator", "configure"); err == nil || !strings.Contains(err.Error(), wantErr) {
		t.Fatalf("set of a new statement with a masked value: %v", err)
	}
	if got := e.Candidate.RenderSet(); got != before {
		t.Fatalf("a rejected set changed the candidate:\n%s", config.DiffText(before, got))
	}

	// The mask is ordinary text where the statement holds no secret.
	executeAll(t, e, "set security policies from-zone trust to-zone untrust policy allow-web description "+config.MaskedSecret)
	if got := e.Candidate.RenderSet(); !strings.Contains(got, "policy allow-web description "+config.MaskedSecret+"\n") {
		t.Fatalf("the description was not set:\n%s", got)
	}
	executeAll(t, e, "rollback 0")

	w := setupWebRBACEngine(t, &fakeDP{})
	w.Logger = log.New(io.Discard, "", 0)
	const owner = "web-session-1"
	if err := w.WebLock(owner, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.WebApply(owner, "admin", roundTripSecretProfile); err != nil {
		t.Fatal(err)
	}
	before = w.Candidate.RenderSet()
	if _, err := w.WebApply(owner, "admin", masked); err != nil {
		t.Fatalf("the masked form of an unchanged statement: %v", err)
	}
	if got := w.Candidate.RenderSet(); got != before {
		t.Fatalf("the masked form of an unchanged statement changed the candidate:\n%s", config.DiffText(before, got))
	}
	_, err := w.WebApply(owner, "admin", "set system host-name fw9\n"+changed)
	if err == nil || !strings.Contains(err.Error(), wantErr) {
		t.Fatalf("a Web UI edit with a masked value: %v", err)
	}
	if got := w.Candidate.RenderSet(); got != before {
		t.Fatalf("a rejected Web UI edit changed the candidate:\n%s", config.DiffText(before, got))
	}
	for _, c := range []config.Config{e.Candidate, w.Candidate} {
		stored := storedConfig(t, c)
		if strings.Contains(strings.ReplaceAll(stored, "description "+config.MaskedSecret, ""), `"`+config.MaskedSecret+`"`) {
			t.Fatal("the mask was stored as a value")
		}
		if !strings.Contains(stored, roundTripSecret) {
			t.Fatal("the secret was lost")
		}
	}
}
