package daemon

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

// privateEngine returns an engine with the basic configuration committed.
func privateEngine(t *testing.T, dp *fakeDP) (*Engine, string) {
	t.Helper()
	e, dir := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	t.Cleanup(e.Close)
	setBasic(t, e)
	executeAll(t, e, "commit")
	return e, dir
}

// cliSession is a CLI connection in configuration mode.
type cliSession struct {
	t     *testing.T
	e     *Engine
	owner string
}

func beginSession(t *testing.T, e *Engine, owner string) cliSession {
	t.Helper()
	e.BeginSession(owner)
	return cliSession{t: t, e: e, owner: owner}
}

func (s cliSession) run(line string) (string, error) {
	return s.e.ExecuteFor(s.owner, line, "configure")
}

func (s cliSession) must(lines ...string) string {
	s.t.Helper()
	out := ""
	for _, line := range lines {
		var err error
		if out, err = s.run(line); err != nil {
			s.t.Fatalf("%s: %s: %v", s.owner, line, err)
		}
	}
	return out
}

func (s cliSession) fails(line, want string) {
	s.t.Helper()
	out, err := s.run(line)
	if err == nil || !strings.Contains(err.Error(), want) {
		s.t.Fatalf("%s: %s: got %q, %v; want an error with %q", s.owner, line, out, err, want)
	}
}

func TestPrivateCandidateIsSeparateFromTheSharedOne(t *testing.T) {
	dp := &fakeDP{}
	e, _ := privateEngine(t, dp)
	calls := dp.applyCalls
	a, b := beginSession(t, e, "cli-a"), beginSession(t, e, "cli-b")

	if out := a.must("configure private"); out != discardOnExitWarning+"\nEntering configuration mode" {
		t.Fatalf("configure private: %q", out)
	}
	a.must("set security zones security-zone mine")
	if cfgHasZone(e.Candidate, "mine") {
		t.Fatal("a private edit changed the shared candidate")
	}
	if out := a.must("show | display set"); !strings.Contains(out, "security-zone mine") {
		t.Fatalf("the private candidate does not show its edit:\n%s", out)
	}
	if out := a.must("show | compare"); !strings.Contains(out, "+") || !strings.Contains(out, "mine") {
		t.Fatalf("show | compare in the private session:\n%s", out)
	}
	if out := b.must("show | display set"); strings.Contains(out, "security-zone mine") {
		t.Fatalf("another session sees the private edit:\n%s", out)
	}
	if out := b.must("show | compare"); strings.Contains(out, "mine") {
		t.Fatalf("show | compare of another session:\n%s", out)
	}
	if out := a.must("run show system status"); !strings.Contains(out, "Private configuration sessions: 1") || !strings.Contains(out, "Candidate: no uncommitted changes") {
		t.Fatalf("show system status:\n%s", out)
	}
	if out := a.must("commit check"); out != "configuration check succeeds" {
		t.Fatalf("commit check: %q", out)
	}
	if cfgHasZone(e.Candidate, "mine") || cfgHasZone(e.Committed, "mine") || dp.applyCalls != calls {
		t.Fatal("commit check changed a configuration")
	}
	a.must("rollback 0")
	if out := a.must("show | compare"); out != "No changes." {
		t.Fatalf("after rollback 0:\n%s", out)
	}
	a.must("set security zones security-zone again")
	if out := a.must("exit"); out != discardWarning+"\nExiting configuration mode" {
		t.Fatalf("exit: %q", out)
	}
	if len(e.private) != 0 || cfgHasZone(e.Candidate, "again") || cfgHasZone(e.Committed, "again") || dp.applyCalls != calls {
		t.Fatal("exit did not discard the private candidate")
	}
	a.must("configure private")
	if out := a.must("exit"); out != "Exiting configuration mode" {
		t.Fatalf("exit without changes: %q", out)
	}
}

func TestPrivateCommitKeepsTheChangesOfOtherCommits(t *testing.T) {
	dp := &fakeDP{}
	e, _ := privateEngine(t, dp)
	a, b := beginSession(t, e, "cli-a"), beginSession(t, e, "cli-b")
	a.must("configure private")
	b.must("configure private")
	a.must(
		"set security zones security-zone a-zone",
		"set security policies from-zone trust to-zone untrust policy a-policy match application any",
		"set security policies from-zone trust to-zone untrust policy a-policy then deny",
		"insert security policies from-zone trust to-zone untrust policy a-policy before policy allow-https",
	)
	b.must("set security zones security-zone b-zone", "set system host-name b-host")
	// A commit from outside the CLI, as the REST API makes it.
	executeAll(t, e, "set security zones security-zone shared-zone", "commit")

	if out := a.must("commit"); out != "commit complete" {
		t.Fatalf("commit: %q", out)
	}
	if out := b.must("show | compare"); !strings.Contains(out, "update brings the private candidate up to date") || strings.Contains(out, "a-zone") {
		t.Fatalf("show | compare before update:\n%s", out)
	}
	if out := b.must("commit comment second"); out != "commit complete" {
		t.Fatalf("commit: %q", out)
	}
	for _, cfg := range []config.Config{e.Committed, dp.applied, e.Candidate} {
		for _, zone := range []string{"a-zone", "b-zone", "shared-zone", "trust", "untrust"} {
			if !cfgHasZone(cfg, zone) {
				t.Fatalf("zone %s is missing after the merged commits", zone)
			}
		}
		if cfg.Hostname != "b-host" {
			t.Fatalf("host-name %q", cfg.Hostname)
		}
		if len(cfg.Policies) != 2 || cfg.Policies[0].Name != "a-policy" || cfg.Policies[1].Name != "allow-https" {
			t.Fatalf("policies after the merged commits: %+v", cfg.Policies)
		}
	}
	// Each session goes on from the configuration it committed.
	if out := a.must("show | compare"); !strings.Contains(out, "update brings") {
		t.Fatalf("session a after the commit of b:\n%s", out)
	}
	if out := a.must("update"); out != "update complete" {
		t.Fatalf("update: %q", out)
	}
	if out := a.must("show | compare"); out != "No changes." {
		t.Fatalf("after update:\n%s", out)
	}
	if out := a.must("show | display set"); !strings.Contains(out, "b-zone") {
		t.Fatalf("the updated private candidate lacks the later commit:\n%s", out)
	}
	if out := a.must("update"); out != "the private candidate is up to date" {
		t.Fatalf("second update: %q", out)
	}
}

func TestPrivateCommitRefusesAConflictAndKeepsTheCandidate(t *testing.T) {
	dp := &fakeDP{}
	e, _ := privateEngine(t, dp)
	a := beginSession(t, e, "cli-a")
	executeAll(t, e, "set system host-name base", "commit")
	a.must("configure private", "set system host-name mine", "set security zones security-zone a-zone")
	executeAll(t, e, "set system host-name theirs", "commit")
	calls, revision := dp.applyCalls, e.currentRevisionLocked()

	out, err := a.run("commit")
	if err == nil {
		t.Fatalf("a conflicting commit succeeded: %q", out)
	}
	for _, want := range []string{"system host-name: changed here and by another commit", "nothing was committed", "update"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("the conflict error lacks %q:\n%v", want, err)
		}
	}
	if dp.applyCalls != calls || e.currentRevisionLocked() != revision || e.Committed.Hostname != "theirs" || cfgHasZone(e.Committed, "a-zone") || cfgHasZone(e.Candidate, "a-zone") {
		t.Fatal("a refused commit changed a configuration")
	}
	// Neither part of the private change was committed, and both are kept.
	if out := a.must("show | display set"); !strings.Contains(out, "host-name mine") || !strings.Contains(out, "a-zone") {
		t.Fatalf("the private candidate after the refused commit:\n%s", out)
	}
	a.fails("commit confirmed 1", "system host-name")
	a.fails("commit check", "system host-name")

	out = a.must("update")
	if !strings.Contains(out, "the private change was kept") || !strings.Contains(out, "system host-name") {
		t.Fatalf("update: %q", out)
	}
	if out := a.must("show | compare"); !strings.Contains(out, "mine") || !strings.Contains(out, "theirs") || strings.Contains(out, "update brings") {
		t.Fatalf("show | compare after update:\n%s", out)
	}
	a.must("commit")
	if e.Committed.Hostname != "mine" || !cfgHasZone(e.Committed, "a-zone") || dp.applied.Hostname != "mine" {
		t.Fatalf("after update and commit: host-name %q", e.Committed.Hostname)
	}
}

func TestPrivateCommitConflictsOnDeleteAndOnOrder(t *testing.T) {
	dp := &fakeDP{}
	e, _ := privateEngine(t, dp)
	pair := "security policies from-zone trust to-zone untrust policy "
	a, b := beginSession(t, e, "cli-a"), beginSession(t, e, "cli-b")

	// One side deletes an entry that the other changes.
	a.must("configure private", "set "+pair+"allow-https match destination-port 8443")
	executeAll(t, e, "delete "+pair+"allow-https", "commit")
	a.fails("commit", pair+"allow-https: changed here and deleted by another commit")
	a.must("exit")

	// Both sides add a policy at the end of the same list.
	executeAll(t, e, "set "+pair+"base match application any", "set "+pair+"base then permit", "commit")
	a.must("configure private", "set "+pair+"from-a match application any", "set "+pair+"from-a then deny")
	b.must("configure private", "set "+pair+"from-b match application any", "set "+pair+"from-b then deny")
	b.must("commit")
	a.fails("commit", "entries were added at the same position")
	out := a.must("update")
	if !strings.Contains(out, "added at the same position") {
		t.Fatalf("update: %q", out)
	}
	a.must("commit")
	var names []string
	for _, p := range e.Committed.Policies {
		names = append(names, p.Name)
	}
	if got := strings.Join(names, " "); got != "base from-b from-a" {
		t.Fatalf("policy order %q, want the earlier commit first", got)
	}
}

func TestPrivateCommitVariants(t *testing.T) {
	dp := &fakeDP{}
	e, _ := privateEngine(t, dp)
	a := beginSession(t, e, "cli-a")
	a.must("configure private", "set security zones security-zone one")

	// A commit that fails validation keeps the private candidate.
	a.must("set security policies from-zone trust to-zone nowhere policy bad match application any",
		"set security policies from-zone trust to-zone nowhere policy bad then permit")
	calls := dp.applyCalls
	a.fails("commit", "configuration check failed")
	if dp.applyCalls != calls || cfgHasZone(e.Candidate, "one") {
		t.Fatal("a failed commit changed a configuration")
	}
	a.must("delete security policies from-zone trust to-zone nowhere policy bad")

	// A dataplane failure restores the configuration and keeps it as well.
	dp.failApply = true
	if _, err := a.run("commit"); err == nil {
		t.Fatal("commit succeeded although the dataplane failed")
	}
	dp.failApply = false
	if cfgHasZone(e.Committed, "one") || cfgHasZone(e.Candidate, "one") {
		t.Fatal("a failed apply changed a configuration")
	}
	if out := a.must("show | compare"); !strings.Contains(out, "one") {
		t.Fatalf("the private candidate after the failed apply:\n%s", out)
	}

	e.mu.Lock()
	e.confirmUnit = time.Hour
	e.mu.Unlock()
	if out := a.must("commit confirmed 2"); !strings.Contains(out, "will roll back in 2 minute(s)") {
		t.Fatalf("commit confirmed: %q", out)
	}
	if e.Pending == nil || !cfgHasZone(dp.applied, "one") || cfgHasZone(e.Committed, "one") {
		t.Fatal("commit confirmed from a private session did not apply")
	}
	// Edits go on while the confirmation is pending. rollback discards them
	// and leaves the confirmation.
	a.must("set security zones security-zone two", "rollback")
	if e.Pending == nil || !cfgHasZone(dp.applied, "one") {
		t.Fatal("rollback in a private session cancelled the pending confirmation")
	}
	if out := a.must("show | compare"); out != "No changes." {
		t.Fatalf("after rollback:\n%s", out)
	}
	a.must("set security zones security-zone three")
	if out := a.must("commit and-quit"); out != "commit complete" {
		t.Fatalf("commit and-quit: %q", out)
	}
	if e.Pending != nil || !cfgHasZone(e.Committed, "one") || !cfgHasZone(e.Committed, "three") || cfgHasZone(e.Committed, "two") {
		t.Fatal("the commit did not confirm with the later edit")
	}
	if len(e.private) != 0 {
		t.Fatal("commit and-quit kept the private session")
	}
	a.fails("update", "update is a command of configure private")
}

func TestPrivateConfirmedCommitRollsBackAtTheDeadline(t *testing.T) {
	dp := &fakeDP{}
	e, _ := privateEngine(t, dp)
	a := beginSession(t, e, "cli-a")
	e.mu.Lock()
	e.confirmUnit = 20 * time.Millisecond
	e.mu.Unlock()
	a.must("configure private", "set security zones security-zone tried", "commit confirmed 1")
	a.must("set security zones security-zone later")
	waitConfirmationEnd(t, e)
	e.mu.Lock()
	applied, committed := cfgHasZone(dp.applied, "tried"), cfgHasZone(e.Committed, "tried")
	e.mu.Unlock()
	if applied || committed {
		t.Fatal("the deadline did not restore the confirmed configuration")
	}
	// The rollback is a commit made since: the session keeps what it edited
	// after its own commit, and the rolled back change is not committed again.
	if out := a.must("show | compare"); !strings.Contains(out, "later") || !strings.Contains(out, "update brings") {
		t.Fatalf("show | compare after the rollback:\n%s", out)
	}
	a.must("commit")
	if !cfgHasZone(e.Committed, "later") || cfgHasZone(e.Committed, "tried") {
		t.Fatal("the commit after the rollback did not keep only the later edit")
	}
}

func TestPrivateSessionsAndTheConfigurationLock(t *testing.T) {
	dp := &fakeDP{}
	e, _ := privateEngine(t, dp)
	a, b := beginSession(t, e, "cli-a"), beginSession(t, e, "cli-b")
	a.must("configure private")
	b.must("configure")
	if out := a.must("run show system status"); !strings.Contains(out, "Configuration lock: cli-b\n") {
		t.Fatalf("show system status:\n%s", out)
	}
	// The lock guards the shared candidate and the commit, not private edits.
	a.must("set security zones security-zone a-zone")
	if _, err := a.e.LoadFor(a.owner, "load set", "set security zones security-zone a-loaded\n"); err != nil {
		t.Fatalf("load in a private session: %v", err)
	}
	if cfgHasZone(e.Candidate, "a-loaded") {
		t.Fatal("load in a private session changed the shared candidate")
	}
	a.fails("commit", "configuration is locked by cli-b")
	a.fails("commit check", "configuration is locked by cli-b")
	a.fails("configure", "private configuration mode")
	b.fails("configure private", "the session is in configuration mode")
	b.fails("update", "update is a command of configure private")

	// Uncommitted changes of the shared candidate stop a private commit and
	// a new private session, also when the lock is released.
	b.must("set security zones security-zone b-zone", "exit")
	a.fails("commit", "the shared candidate has uncommitted changes")
	b.fails("configure private", "the shared candidate has uncommitted changes")
	if out := a.must("show | display set"); !strings.Contains(out, "a-zone") || !strings.Contains(out, "a-loaded") {
		t.Fatalf("the private candidate after the refused commits:\n%s", out)
	}
	b.must("configure", "commit and-quit")
	a.must("commit")
	for _, zone := range []string{"a-zone", "a-loaded", "b-zone"} {
		if !cfgHasZone(e.Committed, zone) {
			t.Fatalf("zone %s is missing", zone)
		}
	}
}

func TestConfigureExclusiveDiscardsUncommittedChangesOnExit(t *testing.T) {
	dp := &fakeDP{}
	e, _ := privateEngine(t, dp)
	a, b := beginSession(t, e, "cli-a"), beginSession(t, e, "cli-b")

	if out := a.must("configure exclusive"); out != discardOnExitWarning+"\nEntering configuration mode" {
		t.Fatalf("configure exclusive: %q", out)
	}
	if out := a.must("run show system status"); !strings.Contains(out, "Configuration lock: cli-a (exclusive)") {
		t.Fatalf("show system status:\n%s", out)
	}
	b.fails("configure", "configuration is locked by cli-a")
	b.fails("configure exclusive", "configuration is locked by cli-a")
	b.fails("set security zones security-zone b-zone", "configuration is locked by cli-a")
	a.must("set security zones security-zone kept", "commit", "set security zones security-zone dropped")
	if out := a.must("exit"); out != discardWarning+"\nExiting configuration mode" {
		t.Fatalf("exit: %q", out)
	}
	if !cfgHasZone(e.Candidate, "kept") || cfgHasZone(e.Candidate, "dropped") || e.lockOwner != "" || e.exclusiveOwner != "" {
		t.Fatal("exit from configure exclusive did not discard the uncommitted changes")
	}

	// configure keeps the uncommitted changes, as before.
	if out := a.must("configure"); out != "Entering configuration mode" {
		t.Fatalf("configure: %q", out)
	}
	a.must("set security zones security-zone shared")
	if out := a.must("exit"); out != "Exiting configuration mode" {
		t.Fatalf("exit: %q", out)
	}
	if !cfgHasZone(e.Candidate, "shared") {
		t.Fatal("exit from configure discarded the shared candidate")
	}
	executeAll(t, e, "rollback")

	// A connection that closes ends the session in the same way.
	a.must("configure exclusive", "set security zones security-zone closed")
	e.EndSession("cli-a")
	if cfgHasZone(e.Candidate, "closed") || e.lockOwner != "" || e.exclusiveOwner != "" {
		t.Fatal("closing the connection did not end configure exclusive")
	}
	b.must("configure private", "set security zones security-zone closed")
	e.EndSession("cli-b")
	if len(e.private) != 0 || len(e.sessions) != 0 {
		t.Fatal("closing the connection did not end the private session")
	}
	// commit and-quit leaves nothing to discard.
	c := beginSession(t, e, "cli-c")
	c.must("configure exclusive", "set security zones security-zone quit", "commit and-quit")
	if !cfgHasZone(e.Committed, "quit") || e.lockOwner != "" || e.exclusiveOwner != "" {
		t.Fatal("commit and-quit did not end configure exclusive")
	}
	c.fails("configure shared", "usage: configure [private|exclusive]")
	c.fails("configure private now", "usage: configure [private|exclusive]")
}

func TestConfigurePrivateNeedsACLISession(t *testing.T) {
	dp := &fakeDP{}
	e, _ := privateEngine(t, dp)
	if _, err := e.ExecuteFor("grpc-admin", "configure private", "configure"); err == nil || !strings.Contains(err.Error(), "requires a CLI session") {
		t.Fatalf("configure private without a connection: %v", err)
	}
	if _, err := e.Execute("configure private", "configure"); err == nil {
		t.Fatal("configure private without an owner succeeded")
	}
	for i := 0; i < maxPrivateSessions; i++ {
		beginSession(t, e, fmt.Sprintf("cli-%d", i)).must("configure private")
	}
	beginSession(t, e, "cli-over").fails("configure private", "too many private configuration sessions")
	e.EndSession("cli-0")
	beginSession(t, e, "cli-over").must("configure private")
}

func TestPrivateCandidateIsNotStored(t *testing.T) {
	dp := &fakeDP{}
	e, dir := privateEngine(t, dp)
	a := beginSession(t, e, "cli-a")
	a.must("configure private", "set security zones security-zone unstored")
	e.mu.Lock()
	err := e.persistLocked()
	e.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	// Also while the private candidate is in place for a command.
	e.mu.Lock()
	leave := e.enterPrivateLocked(e.private["cli-a"])
	err = e.persistLocked()
	leave()
	e.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "unstored") {
		t.Fatal("config.json holds the private candidate")
	}
	// The audit log in the state names the command; the stored candidate is
	// the shared one.
	var st persistentState
	if data, err = os.ReadFile(filepath.Join(dir, "state.json")); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &st); err != nil {
		t.Fatal(err)
	}
	if cfgHasZone(st.Candidate, "unstored") || cfgHasZone(st.Committed, "unstored") || !cfgHasZone(st.Candidate, "trust") {
		t.Fatal("state.json holds the private candidate")
	}
	if out := a.must("show | display set"); !strings.Contains(out, "unstored") {
		t.Fatal("the private candidate was lost")
	}
}

func TestPrivateRollbackLoadsARevision(t *testing.T) {
	dp := &fakeDP{}
	e, _ := privateEngine(t, dp)
	executeAll(t, e, "set security zones security-zone added", "commit")
	a := beginSession(t, e, "cli-a")
	a.must("configure private", "rollback 1")
	if cfgHasZone(e.Candidate, "added") != true {
		t.Fatal("rollback in a private session changed the shared candidate")
	}
	if out := a.must("show | compare"); !strings.Contains(out, "-") || !strings.Contains(out, "added") {
		t.Fatalf("show | compare after rollback 1:\n%s", out)
	}
	a.must("commit")
	if cfgHasZone(e.Committed, "added") {
		t.Fatal("the commit of the loaded revision kept the later change")
	}
}

// A write through the REST API is a commit like any other to a private
// session, and the roles apply to the commands of a private session.
func TestPrivateSessionWithRESTAndRBAC(t *testing.T) {
	dp := &fakeDP{}
	e := setupWebRBACEngine(t, dp)
	t.Cleanup(e.Close)
	e.BeginSession("cli-a")
	run := func(user, line string) (string, error) {
		return e.ExecuteForAuthorContext("cli-a", user, line, "configure", nil)
	}
	if _, err := run("viewer", "configure private"); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("a read-only user entered configure private: %v", err)
	}
	for _, line := range []string{"configure private", "set security zones security-zone by-cli", "update"} {
		if _, err := run("op", line); err != nil {
			t.Fatalf("operator: %s: %v", line, err)
		}
	}
	// The private edits do not count as uncommitted changes for a direct write.
	next := e.Committed.Clone()
	next.Hostname = "by-rest"
	if _, err := e.RESTApply("admin", next, "rest"); err != nil {
		t.Fatalf("REST apply while a private session is open: %v", err)
	}
	if _, err := run("op", "commit"); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("an operator committed: %v", err)
	}
	if cfgHasZone(e.Committed, "by-cli") {
		t.Fatal("a refused commit changed the configuration")
	}
	if out, err := run("admin", "commit"); err != nil || out != "commit complete" {
		t.Fatalf("commit: %q %v", out, err)
	}
	if !cfgHasZone(e.Committed, "by-cli") || e.Committed.Hostname != "by-rest" || dp.applied.Hostname != "by-rest" {
		t.Fatal("the private commit did not keep the REST write")
	}
	found := false
	for _, entry := range e.AuditLog {
		if entry.Action == "update" && entry.Author == "op" {
			found = true
		}
	}
	if !found {
		t.Fatal("update is not in the audit log")
	}
}

// The flat NAT rules come before the rule-sets and the kinds of NAT are
// levels of their own: a private commit keeps the NAT rules of both sides.
func TestPrivateCommitMergesNATRuleSets(t *testing.T) {
	e, _ := privateEngine(t, &fakeDP{})
	executeAll(t, e,
		"set security nat snat flat from-zone trust to-zone untrust protocol any translate source 198.51.100.1",
		"set security nat source rule-set out from zone trust",
		"set security nat source rule-set out to zone untrust",
		"set security nat source rule-set out rule r1 match source-address 192.0.2.0/24",
		"set security nat source rule-set out rule r1 then source-nat address 198.51.100.2",
		"commit",
	)
	a := beginSession(t, e, "cli-a")
	a.must("configure private",
		"set security nat source rule-set out rule r2 match source-address 192.0.2.128/25",
		"set security nat source rule-set out rule r2 then source-nat address 198.51.100.3",
	)
	executeAll(t, e,
		"set security nat destination rule-set in from zone untrust",
		"set security nat destination rule-set in to zone trust",
		"set security nat destination rule-set in rule r1 match destination-address 198.51.100.20/32",
		"set security nat destination rule-set in rule r1 then destination-nat address 192.0.2.20",
		"commit",
	)
	a.must("commit")
	var got []string
	for _, n := range e.Committed.NATRules {
		got = append(got, n.RuleSet+"/"+n.Name)
	}
	if want := "/flat out/r1 out/r2 in/r1"; strings.Join(got, " ") != want {
		t.Fatalf("NAT rules = %s, want %s", strings.Join(got, " "), want)
	}
	if out := a.must("show"); strings.Contains(out, "#") {
		t.Fatalf("show has a comment:\n%s", out)
	}
}
