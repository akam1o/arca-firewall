package daemon

import (
	"io"
	"log"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/dataplane"
	"github.com/akam1o/arca-firewall/internal/webui"
)

var lsysTestLines = []string{
	"set system host-name fw1",
	"set system security-profile gold policy maximum 10 reserved 2",
	"set system security-profile gold flow-session maximum 1000 reserved 100",
	"set system security-profile gold logical-system LS1",
	"set system login class ls1-admin logical-system LS1",
	"set system login class ls2-admin logical-system LS2",
	"set system login user alice class ls1-admin",
	"set system login user bob class ls2-admin",
	"set security zones security-zone trust interfaces eth0",
	"set security zones security-zone untrust interfaces eth9",
	"set security address-book global address web 192.0.2.10/32",
	"set security policies from-zone trust to-zone untrust policy p match source-address any destination-address web application any",
	"set security policies from-zone trust to-zone untrust policy p then permit",
	"set logical-systems LS1 interfaces eth1 unit 0",
	"set logical-systems LS1 interfaces eth2 unit 0",
	"set logical-systems LS1 security zones security-zone trust interfaces eth1",
	"set logical-systems LS1 security zones security-zone untrust interfaces eth2",
	"set logical-systems LS1 security address-book global address web 10.1.0.10/32",
	"set logical-systems LS1 security policies from-zone trust to-zone untrust policy p match source-address any destination-address web application any",
	"set logical-systems LS1 security policies from-zone trust to-zone untrust policy p then permit",
	"set logical-systems LS1 security policies from-zone trust to-zone untrust policy q match source-address any destination-address any application any",
	"set logical-systems LS1 security policies from-zone trust to-zone untrust policy q then deny",
	"set logical-systems LS1 routing-options static route 0.0.0.0/0 next-hop 10.2.0.1",
	"set logical-systems LS2 interfaces eth3 unit 0",
	"set logical-systems LS2 security zones security-zone trust interfaces eth3",
	"set logical-systems LS2 security zones security-zone untrust",
	"set logical-systems LS2 security policies from-zone trust to-zone untrust policy p match source-address any destination-address any application any",
	"set logical-systems LS2 security policies from-zone trust to-zone untrust policy p then permit",
}

// lsysEngine returns an engine with a root system and the logical systems
// LS1, which alice is bound to, and LS2, which bob is bound to.
func lsysEngine(t *testing.T, dp *fakeDP) *Engine {
	t.Helper()
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	t.Cleanup(e.Close)
	executeAll(t, e, lsysTestLines...)
	executeAll(t, e, "commit")
	dp.counters = map[string]uint64{
		"arca-rule:trust|untrust|p":         3,
		"arca-rule:LS1.trust|LS1.untrust|p": 7001,
		"arca-deny:LS1.trust|LS1.untrust|q": 7002,
		"arca-rule:LS2.trust|LS2.untrust|p": 5001,
		"lsys:root:sessions":                1,
		"lsys:LS1:sessions":                 41,
		"lsys:LS1:maximum":                  1000,
		"lsys:LS1:reserved":                 100,
		"lsys:LS1:limit-drops":              42,
		"lsys:LS2:sessions":                 51,
		"lsys:LS2:isolation-drops":          52,
	}
	dp.sessions = []dataplane.Session{
		{Protocol: "tcp", Src: "10.0.0.5", SrcPort: "1000", Dst: "192.0.2.10", DstPort: "80", Rule: "trust/untrust/p"},
		{Protocol: "tcp", Src: "10.1.0.5", SrcPort: "1001", Dst: "10.1.0.10", DstPort: "80", Rule: "LS1.trust/LS1.untrust/p"},
		{Protocol: "tcp", Src: "10.3.0.5", SrcPort: "1002", Dst: "10.3.0.10", DstPort: "80", Rule: "LS2.trust/LS2.untrust/p"},
	}
	return e
}

func (s cliSession) op(line string) (string, error) {
	return s.e.ExecuteFor(s.owner, line, "operational")
}

func (s cliSession) mustOp(line string) string {
	s.t.Helper()
	out, err := s.op(line)
	if err != nil {
		s.t.Fatalf("%s: %s: %v", s.owner, line, err)
	}
	return out
}

func (s cliSession) denied(mode, line string) {
	s.t.Helper()
	out, err := s.e.ExecuteFor(s.owner, line, mode)
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		s.t.Fatalf("%s: %s: got %q, %v; want permission denied", s.owner, line, out, err)
	}
}

func wantText(t *testing.T, what, out string, want []string, unwanted []string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Fatalf("%s: %q is missing:\n%s", what, w, out)
		}
	}
	for _, u := range unwanted {
		if strings.Contains(out, u) {
			t.Fatalf("%s: %q must not be shown:\n%s", what, u, out)
		}
	}
}

func TestLogicalSystemUserSeesOneSystem(t *testing.T) {
	e := lsysEngine(t, &fakeDP{})
	alice := beginSession(t, e, "alice")

	out := alice.mustOp("show configuration | display set")
	wantText(t, "show configuration", out,
		[]string{"set security zones security-zone trust interfaces eth1", "set security address-book global address web 10.1.0.10/32", "policy q then deny", "set routing-options static route 0.0.0.0/0 next-hop 10.2.0.1"},
		[]string{"logical-systems", "LS1", "LS2", "fw1", "192.0.2.10", "eth0", "eth3", "login", "security-profile"})
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if !strings.HasPrefix(line, "set security ") && !strings.HasPrefix(line, "set applications ") && !strings.HasPrefix(line, "set routing-options ") {
			t.Fatalf("a logical system shows %q", line)
		}
	}
	wantText(t, "show", alice.mustOp("show"), []string{"10.1.0.10/32"}, []string{"LS2", "fw1", "192.0.2.10", "logical-systems"})
	wantText(t, "show configuration security zones", alice.mustOp("show configuration security zones"), []string{"eth1"}, []string{"eth0", "eth3", "LS1"})

	wantText(t, "show security policies", alice.mustOp("show security policies"),
		[]string{"trust/untrust/p", "trust/untrust/q", "7001", "7002"}, []string{"LS1", "LS2", "5001", "192.0.2.10"})
	wantText(t, "show security flow session", alice.mustOp("show security flow session"),
		[]string{"10.1.0.5", "trust/untrust/p"}, []string{"10.0.0.5", "10.3.0.5", "LS1", "LS2"})
	wantText(t, "show security flow session logical-system LS1", alice.mustOp("show security flow session logical-system LS1"),
		[]string{"10.1.0.5"}, []string{"10.0.0.5", "10.3.0.5"})
	wantText(t, "show security zones", alice.mustOp("show security zones"), []string{"trust", "untrust"}, []string{"LS1", "LS2"})
	wantText(t, "show security address-book", alice.mustOp("show security address-book"), []string{"10.1.0.10"}, []string{"192.0.2.10", "LS1"})
	wantText(t, "show security policy-match", alice.mustOp("show security policy-match from-zone trust to-zone untrust protocol tcp source 10.1.0.5 destination 10.1.0.10 destination-port 80"),
		[]string{"trust/untrust/p"}, []string{"LS1"})
	wantText(t, "show security policies | display json", alice.mustOp("show security policies | display json"),
		[]string{"trust/untrust/q"}, []string{"LS1", "LS2", "192.0.2.10"})
	wantText(t, "show system security-profile", alice.mustOp("show system security-profile"),
		[]string{"LS1", "gold", "flow-session", "41", "1000", "42"}, []string{"LS2", rootLogicalSystemName, "51", "52"})
	wantText(t, "show system security-profile policy", alice.mustOp("show system security-profile policy logical-system LS1"),
		[]string{"policy", "10"}, []string{"flow-session", "LS2"})
	if out := alice.mustOp("show version"); out == "" {
		t.Fatal("show version shows nothing")
	}
	wantText(t, "help", alice.mustOp("help"), []string{"logical system LS1"}, []string{"configure exclusive"})

	for _, line := range []string{
		"show interfaces", "show route", "show system commit", "show system audit", "show system status",
		"show security ike", "show security flow drop-statistics", "show security dataplane consistency",
		"show security flow session logical-system LS2", "show security flow session logical-system all",
		"show system security-profile logical-system all", "show system security-profile logical-system LS2",
		"show configuration | display json", "show configuration | display xml", "show | compare rollback 1",
		"show compare rollback 1", "backup", "support-bundle", "request system reconcile", "capture start",
	} {
		alice.denied("operational", line)
	}
	if _, err := alice.op("show | compare"); err == nil || !strings.Contains(err.Error(), "configuration mode") {
		t.Fatalf("show | compare outside configuration mode: %v", err)
	}
	// Claiming configuration mode without a private candidate does not
	// show the shared candidate.
	executeAll(t, e, "set logical-systems LS1 security address-book global address pending 10.1.0.99/32")
	wantText(t, "show in a claimed configuration mode", alice.must("show | display set"), []string{"10.1.0.10/32"}, []string{"pending"})
	executeAll(t, e, "rollback")

	recorded := 0
	for _, entry := range e.AuditLog {
		if entry.Author != "alice" {
			continue
		}
		recorded++
		if !strings.Contains(entry.Detail, "[logical-system LS1]") {
			t.Fatalf("the audit record does not name the logical system: %+v", entry)
		}
	}
	if recorded == 0 {
		t.Fatal("the commands of the user are not in the audit log")
	}
}

func TestRootUserNamesTheSystemToShow(t *testing.T) {
	e := lsysEngine(t, &fakeDP{})
	root := beginSession(t, e, "cli-root")

	wantText(t, "show security flow session", root.mustOp("show security flow session"), []string{"10.0.0.5"}, []string{"10.1.0.5", "10.3.0.5"})
	wantText(t, "logical-system LS2", root.mustOp("show security flow session logical-system LS2"), []string{"10.3.0.5", "trust/untrust/p"}, []string{"10.0.0.5", "10.1.0.5", "LS2."})
	wantText(t, "abbreviated", root.mustOp("show sec fl sess logical-sys LS1"), []string{"10.1.0.5"}, []string{"10.0.0.5", "10.3.0.5"})
	out := root.mustOp("show security flow session logical-system all")
	wantText(t, "logical-system all", out,
		[]string{"Logical system: " + rootLogicalSystemName, "Logical system: LS1", "Logical system: LS2", "10.0.0.5", "10.1.0.5", "10.3.0.5"}, nil)
	if i, j := strings.Index(out, "Logical system: LS1"), strings.Index(out, "10.1.0.5"); i > j || j > strings.Index(out, "Logical system: LS2") {
		t.Fatalf("the sessions are not under their system:\n%s", out)
	}
	wantText(t, "show security policies", root.mustOp("show security policies"), []string{"trust/untrust/p", "3"}, []string{"7001", "5001", "trust/untrust/q"})
	wantText(t, "show security policies logical-system LS1", root.mustOp("show security policies logical-system LS1"),
		[]string{"trust/untrust/q", "7001", "7002"}, []string{"5001", "LS1."})
	wantText(t, "show security policies detail logical-system LS2", root.mustOp("show security policies detail logical-system LS2"), []string{"5001"}, []string{"7001"})
	wantText(t, "show security policies logical-system LS1 | display json", root.mustOp("show security policies logical-system LS1 | display json"), []string{"trust/untrust/q"}, nil)
	wantText(t, "show security policies | match", root.mustOp("show security policies logical-system all | match Logical"), []string{"LS1", "LS2"}, []string{"trust/untrust"})

	// The configuration is shown whole, and with the paths as entered.
	wantText(t, "show configuration", root.mustOp("show configuration | display set"),
		[]string{"set logical-systems LS1 security address-book global address web 10.1.0.10/32", "set system login class ls1-admin logical-system LS1"}, nil)
	wantText(t, "show configuration system login class", root.mustOp("show configuration system login class ls1-admin logical-system"), []string{"LS1"}, nil)

	wantText(t, "show system security-profile", root.mustOp("show system security-profile"), []string{rootLogicalSystemName}, []string{"LS1", "LS2"})
	out = root.mustOp("show system security-profile logical-system all")
	wantText(t, "show system security-profile logical-system all", out, []string{rootLogicalSystemName, "LS1", "LS2", "gold", "41", "51", "52"}, nil)
	wantText(t, "show system security-profile zone logical-system LS2", root.mustOp("show system security-profile zone logical-system LS2"), []string{"LS2", "zone"}, []string{"LS1", "policy"})
	wantText(t, "show system s", root.mustOp("show system s"), nil, []string{"LOGICAL SYSTEM"})

	for line, want := range map[string]string{
		"show interfaces logical-system LS1":                          "not an argument",
		"show security ike logical-system LS1":                        "unknown keyword",
		"show security policies logical-system LS9":                   "is not defined",
		"show security policies logical-system":                       "usage",
		"show security policies logical-system all | display json":    "shows one system",
		"show system security-profile logical-system LS9":             "is not defined",
		"show system security-profile sessions":                       "usage",
		"show system security-profile zone logical-system LS1 detail": "usage",
	} {
		if out, err := root.op(line); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: got %q, %v; want an error with %q", line, out, err, want)
		}
	}

	metrics, err := e.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	wantText(t, "metrics", metrics, []string{
		`arca_firewall_logical_system_sessions_active{logical_system="root"} 1`,
		`arca_firewall_logical_system_sessions_active{logical_system="LS1"} 41`,
		`arca_firewall_logical_system_sessions_maximum{logical_system="LS1"} 1000`,
		`arca_firewall_logical_system_sessions_reserved{logical_system="LS1"} 100`,
		`arca_firewall_logical_system_drops_total{logical_system="LS1",reason="maximum"} 42`,
		`arca_firewall_logical_system_drops_total{logical_system="LS2",reason="isolation"} 52`,
	}, nil)
}

func TestLogicalSystemUserEditsOneSystem(t *testing.T) {
	dp := &fakeDP{}
	e := lsysEngine(t, dp)
	alice := beginSession(t, e, "alice")

	alice.fails("set security address-book global address db 10.1.0.20/32", "configuration mode")
	alice.fails("commit", "configuration mode")
	alice.denied("configure", "configure exclusive")
	if out := alice.must("configure"); !strings.Contains(out, "Entering configuration mode") {
		t.Fatalf("configure: %q", out)
	}
	if p := e.private["alice"]; p == nil || p.Lsys != "LS1" {
		t.Fatalf("configure did not make a private candidate of the logical system: %+v", p)
	}
	alice.fails("configure", "exit first")

	alice.must("set security address-book global address db 10.1.0.20/32",
		"set security policies from-zone trust to-zone untrust policy r match source-address any destination-address db application any",
		"set security policies from-zone trust to-zone untrust policy r then permit",
		"insert security policies from-zone trust to-zone untrust policy r before policy q",
		"deactivate security policies from-zone trust to-zone untrust policy q",
		"set routing-options static route 10.9.0.0/16 next-hop 10.2.0.1")
	wantText(t, "show | compare", alice.must("show | compare"),
		[]string{"db", "10.9.0.0/16"}, []string{"logical-systems", "LS1"})
	wantText(t, "show security policies in configuration mode", alice.must("show security policies"), []string{"trust/untrust/r"}, []string{"LS1"})
	wantText(t, "run show security policies", alice.must("run show security policies"), []string{"trust/untrust/q"}, []string{"trust/untrust/r"})

	for _, line := range []string{
		"set logical-systems LS2 security zones security-zone z",
		"set logical-systems LS1 security zones security-zone z",
		"delete logical-systems LS2",
		"set interfaces eth5 unit 0",
		"delete interfaces eth1 unit 0",
		"set table 77",
		"commit confirmed 1",
		"commit check detail",
		"rollback 1",
		"rollback rescue",
	} {
		alice.denied("configure", line)
	}
	alice.fails("set system host-name evil", "a logical system configures")
	alice.fails("set system login user alice class nobody", "a logical system configures")
	alice.fails("delete", "incomplete")
	// An interface of another system is refused when the change is checked.
	alice.must("set security zones security-zone trust interfaces eth3")
	alice.fails("commit check", "eth3")
	alice.must("delete security zones security-zone trust interfaces eth3")
	if _, err := e.LoadForAuthorContext("alice", "alice", "load override", "set security zones security-zone z\n", nil); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("load override: %v", err)
	}
	for _, text := range []string{
		"set logical-systems LS2 security zones security-zone z\n",
		"set interfaces eth5 unit 0\n",
		"set system host-name evil\n",
	} {
		if _, err := e.LoadForAuthorContext("alice", "alice", "load set", text, nil); err == nil {
			t.Fatalf("load set accepted %q", text)
		}
	}

	before := e.Committed.Clone()
	calls := dp.applyCalls
	if out := alice.must("commit check"); out != "configuration check succeeds" {
		t.Fatalf("commit check: %q", out)
	}
	if dp.applyCalls != calls || config.Diff(before, e.Committed) != "" || config.Diff(before, e.Candidate) != "" {
		t.Fatal("commit check changed the configuration")
	}
	if out := alice.must("commit comment add db"); out != "commit complete" {
		t.Fatalf("commit: %q", out)
	}
	if dp.applyCalls != calls+1 {
		t.Fatalf("commit applied %d times", dp.applyCalls-calls)
	}
	if diff := before.DiffOutsideLogicalSystem(e.Committed, "LS1"); diff != "" {
		t.Fatalf("the commit changed the configuration outside the logical system:\n%s", diff)
	}
	wantText(t, "committed", e.Committed.RenderSet(), []string{
		"set logical-systems LS1 security address-book global address db 10.1.0.20/32",
		"set logical-systems LS1 routing-options static route 10.9.0.0/16 next-hop 10.2.0.1",
		"deactivate logical-systems LS1 security policies from-zone trust to-zone untrust policy q",
	}, nil)
	if config.Diff(e.Committed, dp.applied) != "" || config.Diff(e.Committed, e.Candidate) != "" {
		t.Fatal("the data plane or the shared candidate does not hold the committed configuration")
	}
	if rev := e.Revisions[len(e.Revisions)-1]; rev.Author != "alice" || rev.Comment != "add db" {
		t.Fatalf("revision: %+v", rev)
	}
	if out := alice.must("show | compare"); out != "No changes." {
		t.Fatalf("show | compare after the commit: %q", out)
	}

	// What the logical system shows as set commands loads back unchanged.
	text := alice.must("show configuration | display set")
	alice.must("delete security policies from-zone trust to-zone untrust policy r", "delete security address-book global address db")
	if out := alice.must("show | compare"); out == "No changes." {
		t.Fatal("the deletes changed nothing")
	}
	if _, err := e.LoadForAuthorContext("alice", "alice", "load set", text, nil); err != nil {
		t.Fatalf("load set: %v", err)
	}
	alice.must("insert security policies from-zone trust to-zone untrust policy r before policy q")
	if out := alice.must("show | compare"); out != "No changes." {
		t.Fatalf("the set commands of the logical system do not load back:\n%s", out)
	}

	alice.must("set security address-book global address tmp 10.1.0.30/32")
	if out := alice.must("rollback"); !strings.Contains(out, "candidate reset") {
		t.Fatalf("rollback: %q", out)
	}
	if out := alice.must("show | compare"); out != "No changes." {
		t.Fatalf("show | compare after rollback: %q", out)
	}
	alice.must("set security address-book global address tmp 10.1.0.30/32")
	if out := alice.must("commit and-quit"); out != "commit complete" || e.private["alice"] != nil {
		t.Fatalf("commit and-quit: %q, private %v", out, e.private["alice"])
	}
	alice.must("configure", "set security address-book global address tmp2 10.1.0.31/32")
	if out := alice.must("exit"); !strings.Contains(out, discardWarning) || e.private["alice"] != nil {
		t.Fatalf("exit: %q", out)
	}
}

func TestLogicalSystemCommitLeavesTheOtherSystems(t *testing.T) {
	dp := &fakeDP{}
	e := lsysEngine(t, dp)
	alice, bob, root := beginSession(t, e, "alice"), beginSession(t, e, "bob"), beginSession(t, e, "cli-root")

	alice.must("configure", "set security address-book global address a1 10.1.0.41/32")
	bob.must("configure", "set security address-book global address b1 10.3.0.41/32")
	root.must("configure private", "set system host-name fw2", "set logical-systems LS2 security address-book global address r1 10.3.0.42/32", "commit")

	// The candidate of alice was read before the commits of bob and of
	// the root system, and holds nothing of them.
	bob.must("commit")
	alice.must("commit")
	wantText(t, "committed", e.Committed.RenderSet(), []string{
		"set system host-name fw2",
		"set logical-systems LS1 security address-book global address a1 10.1.0.41/32",
		"set logical-systems LS2 security address-book global address b1 10.3.0.41/32",
		"set logical-systems LS2 security address-book global address r1 10.3.0.42/32",
	}, nil)
	wantText(t, "bob", bob.must("show | display set"), []string{"b1", "r1"}, []string{"a1", "fw2"})

	// A change outside the logical system in the private candidate, however
	// it got there, is not committed.
	p := e.private["alice"]
	p.Candidate.Hostname = "evil"
	if err := p.Candidate.ApplyConfigLine("set logical-systems LS2 security address-book global address evil 10.3.0.66/32"); err != nil {
		t.Fatal(err)
	}
	alice.must("set security address-book global address a2 10.1.0.42/32", "commit")
	wantText(t, "committed", e.Committed.RenderSet(), []string{"address a2 10.1.0.42/32", "set system host-name fw2"}, []string{"evil"})

	// One side changed the policy the other side deleted.
	const q = "security policies from-zone trust to-zone untrust policy q"
	alice.must("set " + q + " then permit")
	root.must("delete logical-systems LS1 "+q, "commit")
	alice.fails("commit", "policy q: changed here and deleted by another commit")
	if strings.Contains(e.Committed.RenderSet(), "policy q") {
		t.Fatal("a commit with a conflict changed the configuration")
	}
	wantText(t, "show | compare", alice.must("show | compare"), []string{"permit", "update"}, nil)
	if out := alice.must("update"); !strings.Contains(out, "kept") || !strings.Contains(out, "policy q") {
		t.Fatalf("update: %q", out)
	}
	alice.must("commit")
	wantText(t, "committed", e.Committed.RenderSet(), []string{"set logical-systems LS1 " + q + " then permit"}, nil)
	if out := alice.must("update"); out != "the private candidate is up to date" {
		t.Fatalf("update without other commits: %q", out)
	}
	root.must("exit")

	// The root system has uncommitted changes in the shared candidate.
	alice.must("set security address-book global address a3 10.1.0.43/32")
	root.must("configure", "set system host-name fw3")
	alice.fails("commit", "configuration is locked by cli-root")
	root.must("exit")
	alice.fails("commit", "shared candidate has uncommitted changes")
	alice.fails("commit check", "shared candidate has uncommitted changes")
	root.must("configure", "rollback")

	// A confirmed commit of the root system is pending.
	root.must("set system host-name fw4", "commit confirmed 5", "exit")
	alice.fails("commit", "confirmed commit of the root system is pending")
	alice.fails("commit check", "confirmed commit of the root system is pending")
	wantText(t, "show security policies while pending", alice.must("run show security policies"), []string{"trust/untrust/p"}, []string{"LS1"})
	root.must("configure", "commit", "exit")
	if e.Pending != nil {
		t.Fatal("the confirmed commit is still pending")
	}
	alice.must("commit")
	wantText(t, "committed", e.Committed.RenderSet(), []string{"address a3 10.1.0.43/32", "set system host-name fw4"}, nil)

	// A failed apply keeps the configuration and the private changes.
	before := e.Committed.Clone()
	alice.must("set security address-book global address a4 10.1.0.44/32")
	dp.failApply = true
	if _, err := alice.run("commit"); err == nil {
		t.Fatal("commit succeeded although the apply failed")
	}
	if config.Diff(before, e.Committed) != "" || config.Diff(before, e.Candidate) != "" {
		t.Fatal("a failed commit changed the configuration")
	}
	wantText(t, "show | compare", alice.must("show | compare"), []string{"a4"}, nil)

	// An invalid configuration of the logical system names its objects as
	// the logical system does.
	alice.must("set security policies from-zone trust to-zone untrust policy bad match source-address any destination-address nowhere application any",
		"set security policies from-zone trust to-zone untrust policy bad then permit")
	_, err := alice.run("commit check")
	if err == nil || strings.Contains(err.Error(), "LS1.") || !strings.Contains(err.Error(), "nowhere") {
		t.Fatalf("commit check of an undefined address: %v", err)
	}

	// The exclusive lock of the root system holds the commit back.
	root.must("configure exclusive")
	alice.must("delete security policies from-zone trust to-zone untrust policy bad")
	alice.fails("commit", "locked")
	root.must("exit")
	alice.must("commit")
}

func TestLogicalSystemUserIsRefusedOutsideTheCLI(t *testing.T) {
	e := lsysEngine(t, &fakeDP{})
	for _, action := range []string{"show", "set", "commit", "restore", "validate"} {
		if err := e.Authorize("alice", action); err == nil || !strings.Contains(err.Error(), "logical system") {
			t.Fatalf("Authorize %s: %v", action, err)
		}
		if err := e.Authorize("cli-root", action); err != nil {
			t.Fatalf("Authorize %s for a user of the root system: %v", action, err)
		}
		if err := e.Authorize(tokenAuthorPrefix+"alice", action); err != nil && strings.Contains(err.Error(), "logical system") {
			t.Fatalf("an API token is bound to a logical system: %v", err)
		}
	}
	refused := func(what string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "logical system") {
			t.Fatalf("%s: %v", what, err)
		}
	}
	_, err := e.WebSnapshot("alice")
	refused("WebSnapshot", err)
	_, err = e.RESTConfig("alice", false)
	refused("RESTConfig", err)
	_, _, _, err = e.RESTZoneGet("alice", "trust")
	refused("RESTZoneGet", err)
	_, _, _, _, err = e.RESTPolicyGet("alice", "trust", "untrust", "p")
	refused("RESTPolicyGet", err)
	_, err = e.WebTrace("alice", webui.TraceQuery{})
	refused("WebTrace", err)
	_, _, _, err = e.GNMIConfig("alice")
	refused("GNMIConfig", err)
	_, err = e.SupportBundle("alice", SupportBundleOptions{})
	refused("SupportBundle", err)
	_, err = e.RestoreForAuthor("alice", "alice", "{}")
	refused("RestoreForAuthor", err)
	refused("EditCandidateAs", e.EditCandidateAs("alice", "alice", func(c config.Config) (config.Config, error) {
		c.Hostname = "evil"
		return c, nil
	}))
	if e.Candidate.Hostname != "fw1" {
		t.Fatal("the candidate was edited")
	}
	if _, err := e.WebSnapshot("cli-root"); err != nil {
		t.Fatalf("WebSnapshot for a user of the root system: %v", err)
	}

	// A session without a CLI connection cannot edit.
	if _, err := e.ExecuteForAuthorContext("grpc-alice", "alice", "configure", "operational", nil); err == nil {
		t.Fatal("configure without a CLI session")
	}
	if out, err := e.ExecuteForAuthorContext("grpc-alice", "alice", "show security flow session", "operational", nil); err != nil || strings.Contains(out, "10.0.0.5") {
		t.Fatalf("show for a user of the logical system: %q, %v", out, err)
	}
}

func TestLogicalSystemBindingChange(t *testing.T) {
	e := lsysEngine(t, &fakeDP{})
	alice, root := beginSession(t, e, "alice"), beginSession(t, e, "cli-root")
	alice.must("configure", "set security address-book global address a1 10.1.0.41/32")

	root.must("configure private", "set system login user alice class ls2-admin", "commit", "exit")
	alice.fails("commit", "changed")
	if e.private["alice"] != nil {
		t.Fatal("the private candidate outlived the binding")
	}
	wantText(t, "show security flow session", alice.mustOp("show security flow session"), []string{"10.3.0.5"}, []string{"10.1.0.5"})
	alice.must("configure", "set security address-book global address a1 10.3.0.41/32", "commit and-quit")
	wantText(t, "committed", e.Committed.RenderSet(), []string{"set logical-systems LS2 security address-book global address a1 10.3.0.41/32"}, []string{"LS1 security address-book global address a1"})

	// Unbound, alice is a user of the root system, whose private candidate
	// is not one of a logical system.
	alice.must("configure")
	root.must("configure private", "delete system login user alice", "commit", "exit")
	alice.fails("show | compare", "changed")
	wantText(t, "show configuration", alice.mustOp("show configuration | display set"), []string{"set logical-systems LS1", "set system host-name fw1"}, nil)
}
