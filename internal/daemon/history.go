package daemon

import (
	"fmt"
	"github.com/akam1o/arca-firewall/internal/auth"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

// Revision is one committed configuration revision.
type Revision struct {
	Index     int           `json:"index"`
	Timestamp time.Time     `json:"timestamp"`
	Author    string        `json:"author,omitempty"`
	Comment   string        `json:"comment,omitempty"`
	Config    config.Config `json:"config"`
}

// AuditEntry records one management action and its outcome.
type AuditEntry struct {
	Seq       uint64    `json:"seq"`
	Timestamp time.Time `json:"timestamp"`
	Author    string    `json:"author,omitempty"`
	Action    string    `json:"action"`
	Outcome   string    `json:"outcome"`
	Detail    string    `json:"detail,omitempty"`
}

// redactSecrets masks secret values in configuration statements, command
// lines and messages before they are displayed or recorded.
func redactSecrets(s string) string {
	return config.RedactSecrets(s)
}

func (e *Engine) normalizeAuthor(author, owner string) string {
	author = strings.TrimSpace(author)
	if author != "" {
		return author
	}
	owner = strings.TrimSpace(owner)
	if owner != "" {
		return owner
	}
	return "local"
}

func (e *Engine) appendRevisionLocked(author, comment string) {
	author = e.normalizeAuthor(author, "")
	comment = redactSecrets(strings.TrimSpace(comment))
	if comment == "" {
		comment = "commit"
	}
	idx := 1
	if len(e.Revisions) > 0 {
		idx = e.Revisions[len(e.Revisions)-1].Index + 1
	}
	e.Revisions = append(e.Revisions, Revision{
		Index: idx, Timestamp: e.now(), Author: author, Comment: comment,
		Config: e.Committed.Clone(),
	})
	if len(e.Revisions) > 100 {
		e.Revisions = e.Revisions[len(e.Revisions)-100:]
	}
}

func (e *Engine) appendAuditLocked(author, action, outcome, detail string) {
	author = e.normalizeAuthor(author, "")
	e.auditSeq++
	entry := AuditEntry{
		Seq: e.auditSeq, Timestamp: e.now(), Author: author,
		Action: action, Outcome: outcome, Detail: redactSecrets(detail),
	}
	e.AuditLog = append(e.AuditLog, entry)
	if len(e.AuditLog) > 1000 {
		e.AuditLog = e.AuditLog[len(e.AuditLog)-1000:]
	}
}

// RecordAudit records an audit entry for an external management interface.
func (e *Engine) RecordAudit(author, action, detail string, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	outcome := "ok"
	if err != nil {
		outcome = "error"
		if detail != "" {
			detail += ": " + err.Error()
		} else {
			detail = err.Error()
		}
	}
	e.appendAuditLocked(author, action, outcome, detail)
}

func requiredRoleForAction(action string) string {
	switch action {
	case "show", "run", "help", "exit", "quit", "save":
		return "read-only"
	case "configure", "set", "delete", "activate", "deactivate", "insert", "rename", "load", "rollback", "update", "validate":
		return "operator"
	case "commit", "restore", "backup", "request":
		return "admin"
	default:
		return "admin"
	}
}

// authorizeLocked checks whether the role of author permits action on the
// firewall as a whole. A user bound to a logical system is refused: only the
// CLI commands limit what such a user reads and changes to that system, and
// they check the role with authorizeRoleLocked.
func (e *Engine) authorizeLocked(author, action string) error {
	if err := e.denyLogicalSystemUserLocked(author); err != nil {
		return err
	}
	return e.authorizeRoleLocked(author, action)
}

func (e *Engine) authorizeRoleLocked(author, action string) error {
	role, scopes, rbacEnabled, err := e.resolveAuthorLocked(author)
	if err != nil {
		return err
	}
	if !rbacEnabled {
		return nil
	}
	required := requiredRoleForAction(action)
	if config.RoleRank(role) < config.RoleRank(required) {
		return fmt.Errorf("permission denied: user %q with role %q cannot perform %q (requires %q)", author, role, action, required)
	}
	if !auth.ScopeAllows(scopes, action) {
		return fmt.Errorf("permission denied: user %q token scope does not allow %q", author, action)
	}
	return nil
}

// Authorize checks whether author's role permits action.
func (e *Engine) Authorize(author, action string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.authorizeLocked(author, action)
}

func (e *Engine) revisionConfigLocked(n int) (config.Config, error) {
	if n < 0 {
		return config.Config{}, fmt.Errorf("invalid rollback revision %d", n)
	}
	// While a confirmed commit is pending, the configuration in operation is
	// revision 0 and the last confirmed one, which the deadline returns to,
	// is revision 1.
	if n == 0 {
		return e.activeConfigLocked().Clone(), nil
	}
	idx := len(e.Revisions) - 1 - n
	if e.Pending != nil {
		idx++
	}
	if idx < 0 || idx >= len(e.Revisions) {
		return config.Config{}, fmt.Errorf("rollback revision %d not available", n)
	}
	return e.Revisions[idx].Config.Clone(), nil
}

func (e *Engine) showCommitsLocked() (string, error) {
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "REVISION\tTIMESTAMP\tAUTHOR\tCOMMENT")
	shift := 0
	if e.Pending != nil {
		shift = 1
		remaining := time.Until(e.Pending.Deadline)
		if remaining < 0 {
			remaining = 0
		}
		stamp := "-"
		if !e.Pending.AppliedAt.IsZero() {
			stamp = e.Pending.AppliedAt.Format(time.RFC3339)
		}
		fmt.Fprintf(w, "0\t%s\t%s\tcommit confirmed, rollback to revision 1 in %s\n", stamp, e.Pending.Author, remaining.Round(time.Second))
	}
	for i := len(e.Revisions) - 1; i >= 0; i-- {
		rev := e.Revisions[i]
		rel := len(e.Revisions) - 1 - i + shift
		fmt.Fprintf(w, "%d\t%s\t%s\t%s\n", rel, rev.Timestamp.Format(time.RFC3339), rev.Author, rev.Comment)
	}
	w.Flush()
	return b.String(), nil
}

func (e *Engine) showAuditLocked(args []string) (string, error) {
	limit := 50
	for i := 0; i < len(args); i++ {
		if args[i] == "limit" && i+1 < len(args) {
			n := 0
			_, err := fmt.Sscanf(args[i+1], "%d", &n)
			if err != nil || n <= 0 {
				return "", fmt.Errorf("limit must be a positive integer")
			}
			limit = n
			i++
		}
	}
	entries := e.AuditLog
	if len(entries) > limit {
		entries = entries[len(entries)-limit:]
	}
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "SEQ\tTIMESTAMP\tAUTHOR\tACTION\tOUTCOME\tDETAIL")
	for _, en := range entries {
		fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%s\n", en.Seq, en.Timestamp.Format(time.RFC3339), en.Author, en.Action, en.Outcome, en.Detail)
	}
	w.Flush()
	return b.String(), nil
}

// ensureRevisionSeeded adds an initial revision when loading older state.
func (e *Engine) ensureRevisionSeeded() {
	if len(e.Revisions) == 0 {
		e.Revisions = append(e.Revisions, Revision{
			Index: 1, Timestamp: e.now(), Author: "system", Comment: "initial",
			Config: e.Committed.Clone(),
		})
	}
	sort.SliceStable(e.Revisions, func(i, j int) bool { return e.Revisions[i].Index < e.Revisions[j].Index })
}
