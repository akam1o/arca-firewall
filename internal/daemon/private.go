package daemon

import (
	"fmt"
	"strings"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

const (
	discardOnExitWarning = "warning: uncommitted changes will be discarded on exit"
	discardWarning       = "warning: discarding uncommitted changes"
	// maxPrivateSessions bounds the private candidates held in memory.
	maxPrivateSessions = 32
)

// privateSession is the candidate of one configure private session. Base is
// the configuration in operation that Candidate was last brought up to date
// with: the changes of the session are the difference between the two.
type privateSession struct {
	Base      config.Config
	Candidate config.Config
	Since     time.Time
	Author    string
	// Lsys is the logical system the user of the session is bound to. Such a
	// session changes the configuration of that system only.
	Lsys string
}

// configureLocked enters configuration mode. configure and configure
// exclusive take the configuration lock; configure private edits a candidate
// of its own and takes no lock.
func (e *Engine) configureLocked(owner, author string, tokens []string) (string, error) {
	const usage = "usage: configure [private|exclusive]"
	kind := ""
	if len(tokens) > 2 {
		return "", fmt.Errorf(usage)
	}
	if len(tokens) == 2 {
		var err error
		if kind, err = resolveToken(tokens[1], "private", "exclusive"); err != nil {
			return "", fmt.Errorf(usage)
		}
	}
	if owner == "" {
		return "", fmt.Errorf("configure requires a session")
	}
	if kind != "private" {
		if err := e.acquireLockLocked(owner); err != nil {
			return "", err
		}
		if kind == "exclusive" {
			e.exclusiveOwner = owner
			return discardOnExitWarning + "\nEntering configuration mode", nil
		}
		return "Entering configuration mode", nil
	}
	if !e.sessions[owner] {
		return "", fmt.Errorf("configure private requires a CLI session: the private candidate ends with the session")
	}
	if e.lockOwner == owner {
		return "", fmt.Errorf("the session is in configuration mode; exit first")
	}
	if e.candidateChangedLocked() {
		return "", fmt.Errorf("the shared candidate has uncommitted changes; commit them or roll them back before configure private")
	}
	if len(e.private) >= maxPrivateSessions {
		return "", fmt.Errorf("too many private configuration sessions (limit %d)", maxPrivateSessions)
	}
	if e.private == nil {
		e.private = map[string]*privateSession{}
	}
	base := e.activeConfigLocked().Clone()
	e.private[owner] = &privateSession{Base: base, Candidate: base.Clone(), Since: e.now(), Author: author}
	return discardOnExitWarning + "\nEntering configuration mode", nil
}

// leaveConfigureLocked releases the configuration lock of owner. After
// configure exclusive the uncommitted changes of the shared candidate are
// discarded, which it reports.
func (e *Engine) leaveConfigureLocked(owner string) bool {
	if owner == "" || e.lockOwner != owner {
		return false
	}
	e.lockOwner = ""
	e.lockSince = time.Time{}
	if e.exclusiveOwner != owner {
		return false
	}
	e.exclusiveOwner = ""
	if !e.candidateChangedLocked() {
		return false
	}
	e.Candidate = e.activeConfigLocked().Clone()
	return true
}

// enterPrivateLocked puts the candidate of p in place of the shared one, so
// that the commands that read and edit the candidate work on it. The
// function it returns puts the shared candidate back.
func (e *Engine) enterPrivateLocked(p *privateSession) func() {
	shared := e.Candidate
	e.sharedCandidate = &shared
	e.privateNow = p
	e.Candidate = p.Candidate
	return func() {
		p.Candidate = e.Candidate
		e.Candidate = shared
		e.sharedCandidate = nil
		e.privateNow = nil
	}
}

// privateDispatchLocked runs a command of a configure private session.
func (e *Engine) privateDispatchLocked(p *privateSession, owner, author string, tokens []string, mode string, ctx []string, reconcile bool) (string, error) {
	switch tokens[0] {
	case "configure":
		return "", fmt.Errorf("the session is in private configuration mode; exit first")
	case "exit":
		changed := config.Diff(p.Base, p.Candidate) != ""
		delete(e.private, owner)
		if changed {
			return discardWarning + "\nExiting configuration mode", nil
		}
		return "Exiting configuration mode", nil
	case "commit":
		return e.privateCommitLocked(p, owner, author, tokens)
	case "rollback":
		return e.privateRollbackLocked(p, tokens)
	case "update":
		return e.privateUpdateLocked(p, tokens)
	case "show":
		// show reads the candidate in configuration mode only.
		if mode == "configure" {
			defer e.enterPrivateLocked(p)()
		}
	case "set", "delete", "activate", "deactivate", "insert", "rename":
		defer e.enterPrivateLocked(p)()
	}
	return e.dispatchLocked(owner, author, tokens, mode, ctx, reconcile)
}

// privateCommitLocked commits the changes of a private session: they are
// merged into the configuration in operation, which other commits can have
// changed since the session read it, and the result is committed as the
// shared candidate would be. Nothing changes when the merge finds a conflict
// or the commit fails, and the private candidate is kept.
func (e *Engine) privateCommitLocked(p *privateSession, owner, author string, tokens []string) (string, error) {
	if err := e.checkLockLocked(owner); err != nil {
		return "", err
	}
	if e.candidateChangedLocked() {
		return "", fmt.Errorf("the shared candidate has uncommitted changes; they have to be committed or rolled back before a private commit")
	}
	andQuit := false
	if len(tokens) >= 2 {
		if sub, err := resolveToken(tokens[1], "check", "confirmed", "and-quit", "comment"); err == nil && sub == "and-quit" {
			andQuit = true
		}
	}
	p.Candidate.EnsureDefaults()
	p.Candidate.Normalize()
	merged, conflicts, err := config.Merge3(p.Base, p.Candidate, e.activeConfigLocked())
	if err != nil {
		return "", fmt.Errorf("the private changes cannot be merged: %w; commit them from configure exclusive instead", err)
	}
	if len(conflicts) > 0 {
		return "", fmt.Errorf("the private changes conflict with the configuration committed since:\n%s\nnothing was committed; use update to bring the private candidate up to date, review it and commit again", renderConflicts(conflicts))
	}
	shared := e.Candidate
	seq := e.applySeq
	e.Candidate = merged
	out, err := e.commitLocked(tokens, author)
	if e.applySeq == seq {
		// A check, or a commit that did not take effect.
		e.Candidate = shared
		return out, err
	}
	p.Base = e.activeConfigLocked().Clone()
	p.Candidate = p.Base.Clone()
	if andQuit && err == nil {
		delete(e.private, owner)
	}
	return out, err
}

func renderConflicts(conflicts []config.MergeConflict) string {
	lines := make([]string, len(conflicts))
	for i, c := range conflicts {
		lines[i] = "  " + c.String()
	}
	return strings.Join(lines, "\n")
}

// privateRollbackLocked loads a configuration into the private candidate.
// Without a revision it is the configuration in operation, which discards
// the private changes. A pending confirmed commit is not cancelled from a
// private session.
func (e *Engine) privateRollbackLocked(p *privateSession, tokens []string) (string, error) {
	if len(tokens) == 1 {
		tokens = []string{"rollback", "0"}
	}
	leave := e.enterPrivateLocked(p)
	out, err := e.rollbackCommandLocked(tokens)
	leave()
	if err != nil {
		return "", err
	}
	p.Base = e.activeConfigLocked().Clone()
	return out, nil
}

// privateUpdateLocked brings the private candidate up to date with the
// commits made since it was read, keeping the private changes.
func (e *Engine) privateUpdateLocked(p *privateSession, tokens []string) (string, error) {
	if len(tokens) != 1 {
		return "", fmt.Errorf("usage: update")
	}
	p.Candidate.EnsureDefaults()
	p.Candidate.Normalize()
	active := e.activeConfigLocked()
	if config.Diff(p.Base, active) == "" {
		p.Base = active.Clone()
		return "the private candidate is up to date", nil
	}
	merged, kept, err := config.Rebase(p.Base, p.Candidate, active)
	if err != nil {
		return "", fmt.Errorf("update failed: %w", err)
	}
	p.Base = active.Clone()
	p.Candidate = merged
	if len(kept) == 0 {
		return "update complete", nil
	}
	return "update complete; the private change was kept where another commit changed the same:\n" + renderConflicts(kept), nil
}

// comparePrivateLocked is show | compare in a private session: the changes
// of the session, which are the difference from the configuration it was
// last brought up to date with.
func (e *Engine) comparePrivateLocked(p *privateSession) string {
	diff := config.Diff(p.Base, e.Candidate)
	if diff == "" {
		diff = "No changes."
	}
	if config.Diff(p.Base, e.activeConfigLocked()) != "" {
		note := "--- committed, before the commits made since; update brings the private candidate up to date\n"
		if strings.HasPrefix(diff, "--- committed\n") {
			return strings.Replace(diff, "--- committed\n", note, 1)
		}
		return diff + "\nOther commits were made since; update brings the private candidate up to date."
	}
	return diff
}
