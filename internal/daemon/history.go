package daemon

import (
	"fmt"
	"github.com/akam1o/arca-firewall/internal/auth"
	"regexp"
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

// secretKeywords are the words whose following value is a secret, wherever
// they appear in a statement, a command line or a "key=value" pair.
const secretKeywords = `pre-shared-key|preshared-key|private-key|psk|password|passwd|token|secret|community`

// secretAbbreviations are the shortened spellings of the secret-bearing
// configuration keywords that are masked when typed as a word of their own.
// Shorter spellings are ordinary words elsewhere in the grammar.
var secretAbbreviations = func() string {
	var out []string
	for _, k := range []struct {
		word string
		min  int
	}{
		{"pre-shared-key", 3}, {"preshared-key", 4}, {"private-key", 4}, {"priv-password", 5},
		{"auth-password", 7}, {"client-secret", 8}, {"password", 5}, {"secret", 4}, {"token", 3}, {"psk", 2},
	} {
		for n := len(k.word) - 1; n >= k.min; n-- {
			out = append(out, regexp.QuoteMeta(k.word[:n]))
		}
	}
	return strings.Join(out, "|")
}()

var (
	// An authentication method name is a value, not a keyword: the first
	// alternative leaves "auth-method psk" alone so the mask lands on the key
	// that follows. Otherwise a keyword masks its value, and when that value
	// is itself a keyword the word after it too.
	secretRedactRe = regexp.MustCompile(`(?i)((?:^|\s)(?:auth-method|authentication|auth)\s+(?:psk|pre-shared-key|shared-key-mic|rsa-sig)(?:\s|$))|` +
		`(` + secretKeywords + `)(\s*[=:]?\s*|\s+)((?:ascii-text\s+|text\s+)?)((?:(?:` + secretKeywords + `)[ \t]+)*)([^\s]+)`)
	// The VPP command that sets an IKEv2 pre-shared key.
	sharedKeyRedactRe = regexp.MustCompile(`(?i)(shared-key-mic\s+(?:string|hex)\s+)[^\s]+`)
	secretAbbrevRe    = regexp.MustCompile(`(?i)(^|\s)(` + secretAbbreviations + `)([ \t]+)((?:(?:` + secretAbbreviations + `|` + secretKeywords + `)[ \t]+)*)([^\s]+)`)
	secretWordRe      = regexp.MustCompile(`[^\s]+`)
)

// redactSecrets masks secret values in configuration statements, command
// lines and messages before they are displayed or recorded.
func redactSecrets(s string) string {
	s = sharedKeyRedactRe.ReplaceAllString(s, "${1}********")
	s = secretRedactRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := secretRedactRe.FindStringSubmatch(m)
		if sub == nil || sub[1] != "" {
			return m
		}
		return sub[2] + sub[3] + sub[4] + secretWordRe.ReplaceAllString(sub[5], "********") + "********"
	})
	return secretAbbrevRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := secretAbbrevRe.FindStringSubmatch(m)
		if sub == nil {
			return m
		}
		return sub[1] + sub[2] + sub[3] + secretWordRe.ReplaceAllString(sub[4], "********") + "********"
	})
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
	case "configure", "set", "delete", "activate", "deactivate", "insert", "rename", "load", "rollback", "validate":
		return "operator"
	case "commit", "restore", "backup", "request":
		return "admin"
	default:
		return "admin"
	}
}

func (e *Engine) authorizeLocked(author, action string) error {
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
	if n == 0 {
		return e.Committed.Clone(), nil
	}
	idx := len(e.Revisions) - 1 - n
	if idx < 0 || idx >= len(e.Revisions) {
		return config.Config{}, fmt.Errorf("rollback revision %d not available", n)
	}
	return e.Revisions[idx].Config.Clone(), nil
}

func (e *Engine) showCommitsLocked() (string, error) {
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "REVISION\tTIMESTAMP\tAUTHOR\tCOMMENT")
	for i := len(e.Revisions) - 1; i >= 0; i-- {
		rev := e.Revisions[i]
		rel := len(e.Revisions) - 1 - i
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
