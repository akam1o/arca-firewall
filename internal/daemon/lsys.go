package daemon

import (
	"errors"
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/dataplane"
)

// rootLogicalSystemName is what the root system is called where the systems
// are listed.
const rootLogicalSystemName = "root-logical-system"

// showScope limits a show command to one system: active is the configuration
// in operation as that system shows it.
type showScope struct {
	lsys   string
	active config.Config
}

// wholeActiveLocked returns the configuration in operation of the whole
// firewall, also while a show command is limited to one system.
func (e *Engine) wholeActiveLocked() config.Config {
	if e.Pending != nil {
		return e.Pending.Applied
	}
	return e.Committed
}

// userLogicalSystemLocked returns the logical system a login class binds
// author to, and "" for a user of the root system. An API token is not a
// login user and belongs to the root system.
func (e *Engine) userLogicalSystemLocked(author string) string {
	author = strings.TrimSpace(author)
	if author == "" || strings.HasPrefix(author, tokenAuthorPrefix) {
		return ""
	}
	return e.wholeActiveLocked().UserLogicalSystem(author)
}

// denyLogicalSystemUserLocked refuses a user bound to a logical system. It
// guards what reads or changes the firewall as a whole.
func (e *Engine) denyLogicalSystemUserLocked(author string) error {
	author = e.normalizeAuthor(author, "")
	if lsys := e.userLogicalSystemLocked(author); lsys != "" {
		return &authError{msg: fmt.Sprintf("permission denied: user %q is bound to logical system %q, which is managed from the CLI", author, lsys)}
	}
	return nil
}

func lsysDenied(lsys, what string) error {
	return fmt.Errorf("permission denied: %s is not available to a user of logical system %q", what, lsys)
}

// lsysAuditDetail marks the audit record of a command that a user of a
// logical system ran.
func lsysAuditDetail(lsys, detail string) string {
	if lsys == "" {
		return detail
	}
	return "[logical-system " + lsys + "] " + detail
}

// lsysLocalError returns err with the names of the objects of lsys as the
// logical system spells them.
func lsysLocalError(lsys string, err error) error {
	if err == nil {
		return nil
	}
	if text := config.LogicalSystemLocalText(lsys, err.Error()); text != err.Error() {
		return errors.New(text)
	}
	return err
}

// scopedDataPlane answers the read requests of a show command for one
// system. cfg is the configuration of the whole firewall, which tells whose
// each counter and session is.
type scopedDataPlane struct {
	dataplane.DataPlane
	cfg  config.Config
	lsys string
}

func (d scopedDataPlane) Counters() (map[string]uint64, error) {
	counters, err := d.DataPlane.Counters()
	if err != nil {
		return nil, err
	}
	return dataplane.ScopeCounters(d.cfg, d.lsys, counters), nil
}

func (d scopedDataPlane) Sessions(config.Config) ([]dataplane.Session, error) {
	sessions, err := d.DataPlane.Sessions(d.cfg)
	if err != nil {
		return nil, err
	}
	return dataplane.ScopeSessions(d.cfg, d.lsys, sessions), nil
}

// ConntrackStats are of the session table all systems share, so a logical
// system does not get them.
func (d scopedDataPlane) ConntrackStats() (dataplane.ConntrackStats, error) {
	if d.lsys != "" {
		return dataplane.ConntrackStats{}, fmt.Errorf("not reported per logical system")
	}
	return d.DataPlane.ConntrackStats()
}

type sourceNATInterfaceReader interface {
	SourceNATInterfaces() (dataplane.SourceNATInterfaceStatus, error)
}

// scopedNATDataPlane is scopedDataPlane for a data plane that reports the
// addresses of source-nat interface.
type scopedNATDataPlane struct {
	scopedDataPlane
	nat sourceNATInterfaceReader
}

func (d scopedNATDataPlane) SourceNATInterfaces() (dataplane.SourceNATInterfaceStatus, error) {
	st, err := d.nat.SourceNATInterfaces()
	if err != nil || len(d.cfg.LogicalSystems) == 0 {
		return st, err
	}
	out := dataplane.SourceNATInterfaceStatus{}
	if d.lsys == "" {
		// The drop counter is not kept per system.
		out.NoAddressDrops = st.NoAddressDrops
	}
	for _, row := range st.Interfaces {
		if d.cfg.LogicalSystemOf(row.Zone) != d.lsys {
			continue
		}
		row.Zone = d.cfg.LogicalSystemLocalName(row.Zone)
		out.Interfaces = append(out.Interfaces, row)
	}
	return out, nil
}

// enterScopeLocked limits what the show commands read to one system, which
// "" names the root system for: the candidate, the configuration in
// operation, and the counters and sessions of the data plane. The function
// it returns lifts the limit. Within a private session it is called after
// enterPrivateLocked and lifted before it.
func (e *Engine) enterScopeLocked(lsys string) func() {
	scope, candidate, dp := e.scope, e.Candidate, e.DP
	whole := e.wholeActiveLocked()
	e.scope = &showScope{lsys: lsys, active: whole.LogicalSystemView(lsys)}
	e.Candidate = candidate.LogicalSystemView(lsys)
	scoped := scopedDataPlane{DataPlane: dp, cfg: whole, lsys: lsys}
	if nat, ok := dp.(sourceNATInterfaceReader); ok {
		e.DP = scopedNATDataPlane{scopedDataPlane: scoped, nat: nat}
	} else {
		e.DP = scoped
	}
	return func() {
		e.scope, e.Candidate, e.DP = scope, candidate, dp
	}
}

// showLogicalSystemAware reports whether a show command, with its keywords
// in full, shows what each system has of its own.
func showLogicalSystemAware(tokens []string) bool {
	if len(tokens) < 3 || tokens[1] != "security" {
		return false
	}
	switch tokens[2] {
	case "policies", "policy-match", "match-policies", "policy-diagnostics", "zones", "screen", "nat", "address-book", "applications":
		return true
	case "flow":
		return len(tokens) >= 4 && tokens[3] == "session"
	}
	return false
}

func isLogicalSystemArg(s string) bool {
	return len(s) >= 4 && strings.HasPrefix("logical-system", s)
}

// splitLogicalSystemArg takes "logical-system <name>|all" from the end of a
// show command.
func splitLogicalSystemArg(tokens []string) (rest []string, target string, has bool, err error) {
	n := len(tokens)
	if n >= 3 && isLogicalSystemArg(tokens[n-1]) && tokens[n-2] != "|" {
		return tokens[:n-1], "", false, fmt.Errorf("usage: %s logical-system <name>|all", strings.Join(tokens[:n-1], " "))
	}
	if n >= 4 && isLogicalSystemArg(tokens[n-2]) {
		return tokens[:n-2], tokens[n-1], true, nil
	}
	return tokens, "", false, nil
}

func isSecurityProfileShow(tokens []string) bool {
	return len(tokens) >= 3 && tokens[1] == "system" && tokens[2] == "security-profile"
}

// showSystemsLocked runs a show command for the system, or the systems, it
// is about. A user of the root system sees the root system in the commands
// that show what each system has of its own, and names another system or all
// of them with "logical-system <name>|all"; the other commands show the
// firewall as a whole. A user bound to a logical system sees that system
// only.
func (e *Engine) showSystemsLocked(base []string, mode string, ctx []string, format string) (string, error) {
	user := e.execLsys
	tokens, err := resolveShowTokens(base)
	if err != nil {
		if user != "" {
			return "", err
		}
		return e.showOnceLocked(base, mode, ctx, format)
	}
	if user != "" {
		return e.showLogicalSystemUserLocked(user, tokens, mode, ctx, format)
	}
	if isSecurityProfileShow(tokens) {
		return e.showOnceLocked(tokens, mode, ctx, format)
	}
	if len(tokens) < 2 || tokens[1] == "configuration" || tokens[1] == "|" {
		return e.showOnceLocked(base, mode, ctx, format)
	}
	rest, target, has, err := splitLogicalSystemArg(tokens)
	if !showLogicalSystemAware(rest) {
		if has {
			return "", fmt.Errorf("logical-system is not an argument of %q: the command shows the firewall as a whole", strings.Join(rest, " "))
		}
		return e.showOnceLocked(base, mode, ctx, format)
	}
	if err != nil {
		return "", err
	}
	cfg := e.wholeActiveLocked()
	if mode == "configure" {
		cfg = e.Candidate
	}
	if !has {
		if len(cfg.LogicalSystems) == 0 && len(e.wholeActiveLocked().LogicalSystems) == 0 {
			return e.showOnceLocked(base, mode, ctx, format)
		}
		defer e.enterScopeLocked("")()
		return e.showOnceLocked(rest, mode, nil, format)
	}
	if target != "all" {
		if _, ok := cfg.LogicalSystems[target]; !ok {
			return "", fmt.Errorf("logical system %q is not defined", target)
		}
		defer e.enterScopeLocked(target)()
		return e.showOnceLocked(rest, mode, nil, format)
	}
	if format != "" {
		return "", fmt.Errorf("| display %s shows one system; name it with logical-system <name>", format)
	}
	var b strings.Builder
	for i, name := range append([]string{""}, cfg.LogicalSystemNames()...) {
		leave := e.enterScopeLocked(name)
		out, err := e.showOnceLocked(rest, mode, nil, "")
		leave()
		if err != nil {
			return "", err
		}
		if i > 0 {
			b.WriteString("\n")
		}
		if name == "" {
			name = rootLogicalSystemName
		}
		fmt.Fprintf(&b, "Logical system: %s\n", name)
		b.WriteString(out)
		if !strings.HasSuffix(out, "\n") {
			b.WriteString("\n")
		}
	}
	return b.String(), nil
}

// showLogicalSystemUserLocked runs a show command for a user bound to
// logical system lsys. The configuration, the policies, the sessions and the
// counters are those of the logical system, under the names it gives them.
// What shows the firewall as a whole is refused.
func (e *Engine) showLogicalSystemUserLocked(lsys string, tokens []string, mode string, ctx []string, format string) (string, error) {
	if mode != "configure" || e.privateNow == nil {
		mode, ctx = "operational", nil
	}
	if isSecurityProfileShow(tokens) {
		if format != "" {
			return "", fmt.Errorf("structured output not supported for %q", strings.Join(tokens, " "))
		}
		return e.showSecurityProfileLocked(tokens[3:], lsys)
	}
	scoped := func(tokens []string) (string, error) {
		defer e.enterScopeLocked(lsys)()
		return e.showOnceLocked(tokens, mode, ctx, format)
	}
	switch {
	case len(tokens) == 1:
		if format != "" {
			break
		}
		return scoped(tokens)
	case tokens[1] == "version":
		return e.showOnceLocked(tokens, mode, ctx, format)
	case tokens[1] == "configuration":
		if format != "" {
			return "", lsysDenied(lsys, "show configuration | display "+format)
		}
		return scoped(tokens)
	case tokens[1] == "|":
		if format != "" {
			break
		}
		if len(tokens) == 3 && tokens[2] == "compare" {
			return e.logicalSystemCompareLocked(lsys)
		}
		if len(tokens) == 4 && tokens[2] == "display" && tokens[3] == "set" {
			return scoped(tokens)
		}
	case tokens[1] == "compare":
		if format == "" && len(tokens) == 2 {
			return e.logicalSystemCompareLocked(lsys)
		}
	default:
		rest, target, has, err := splitLogicalSystemArg(tokens)
		if !showLogicalSystemAware(rest) {
			break
		}
		if err != nil {
			return "", err
		}
		if has && target != lsys {
			return "", lsysDenied(lsys, "another logical system")
		}
		return scoped(rest)
	}
	return "", lsysDenied(lsys, "\""+strings.Join(tokens, " ")+"\"")
}

// logicalSystemCompareLocked is show | compare for a user of a logical
// system: the changes the private session made to the logical system.
func (e *Engine) logicalSystemCompareLocked(lsys string) (string, error) {
	p := e.privateNow
	if p == nil {
		return "", fmt.Errorf("show | compare is a command of configuration mode")
	}
	base := p.Base.LogicalSystemView(lsys)
	diff := config.Diff(base, e.Candidate.LogicalSystemView(lsys))
	if diff == "" {
		diff = "No changes."
	}
	if config.Diff(base, e.wholeActiveLocked().LogicalSystemView(lsys)) != "" {
		note := "--- committed, before the commits made since; update brings the private candidate up to date\n"
		if strings.HasPrefix(diff, "--- committed\n") {
			return strings.Replace(diff, "--- committed\n", note, 1), nil
		}
		return diff + "\nOther commits were made since; update brings the private candidate up to date.", nil
	}
	return diff, nil
}

// showSecurityProfileLocked is show system security-profile: what each
// system uses of the resources a security profile limits. user is the
// logical system of the user, who sees that system alone.
func (e *Engine) showSecurityProfileLocked(args []string, user string) (string, error) {
	const usage = "usage: show system security-profile [<resource>|all-resource] [logical-system <name>|all]"
	cfg := e.wholeActiveLocked()
	resources := config.SecurityProfileResources
	if len(args) > 0 && !isLogicalSystemArg(args[0]) {
		kw, err := resolveToken(args[0], append([]string{"all-resource"}, config.SecurityProfileResources...)...)
		if err != nil {
			return "", fmt.Errorf("%s: %v", usage, err)
		}
		if kw != "all-resource" {
			resources = []string{kw}
		}
		args = args[1:]
	}
	systems := []string{user}
	if len(args) > 0 {
		if len(args) != 2 || !isLogicalSystemArg(args[0]) {
			return "", fmt.Errorf("%s", usage)
		}
		switch target := args[1]; {
		case user != "":
			if target != user {
				return "", lsysDenied(user, "another logical system")
			}
		case target == "all":
			systems = append([]string{""}, cfg.LogicalSystemNames()...)
		default:
			if _, ok := cfg.LogicalSystems[target]; !ok {
				return "", fmt.Errorf("logical system %q is not defined", target)
			}
			systems = []string{target}
		}
	}
	counters, err := e.DP.Counters()
	if err != nil {
		return "", err
	}
	display := func(sys string) string {
		if sys == "" {
			return rootLogicalSystemName
		}
		return sys
	}
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "LOGICAL SYSTEM\tSECURITY PROFILE\tRESOURCE\tUSAGE\tRESERVED\tMAXIMUM")
	sessions := false
	reported := false
	for _, sys := range systems {
		profile, _ := cfg.SystemSecurityProfile(sys)
		if profile == "" {
			profile = "-"
		}
		for _, res := range resources {
			limit := cfg.SystemResourceLimit(sys, res)
			use := fmt.Sprint(cfg.SystemResourceUse(sys, res))
			if res == config.ResourceSession {
				sessions = true
				use = "-"
				if n, ok := counters[dataplane.LogicalSystemCounterKey(sys, "sessions")]; ok {
					use = fmt.Sprint(n)
					reported = true
				}
			}
			maximum := "-"
			if limit.Maximum > 0 {
				maximum = fmt.Sprint(limit.Maximum)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\n", display(sys), profile, res, use, limit.Reserved, maximum)
		}
	}
	w.Flush()
	if !sessions {
		return b.String(), nil
	}
	if !reported {
		b.WriteString("\nThe data plane does not report the sessions of each system.\n")
		return b.String(), nil
	}
	b.WriteString("\nPackets dropped at the limits of flow-session:\n")
	w = tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "LOGICAL SYSTEM\tMAXIMUM\tFULL OR RESERVED\tBETWEEN SYSTEMS")
	for _, sys := range systems {
		fmt.Fprintf(w, "%s\t%d\t%d\t%d\n", display(sys),
			counters[dataplane.LogicalSystemCounterKey(sys, "limit-drops")],
			counters[dataplane.LogicalSystemCounterKey(sys, "pool-drops")],
			counters[dataplane.LogicalSystemCounterKey(sys, "isolation-drops")])
	}
	w.Flush()
	return b.String(), nil
}

// logicalSystemMetrics renders the per-system values the data plane reports.
func logicalSystemMetrics(cfg config.Config, counters map[string]uint64) string {
	systems := append([]string{""}, cfg.LogicalSystemNames()...)
	value := func(sys, what string) (uint64, bool) {
		n, ok := counters[dataplane.LogicalSystemCounterKey(sys, what)]
		return n, ok
	}
	if _, ok := value("", "sessions"); !ok {
		return ""
	}
	label := func(sys string) string {
		if sys == "" {
			return dataplane.RootLogicalSystem
		}
		return sys
	}
	var b strings.Builder
	for _, m := range []struct{ name, kind, what string }{
		{"arca_firewall_logical_system_sessions_active", "gauge", "sessions"},
		{"arca_firewall_logical_system_sessions_maximum", "gauge", "maximum"},
		{"arca_firewall_logical_system_sessions_reserved", "gauge", "reserved"},
	} {
		fmt.Fprintf(&b, "# TYPE %s %s\n", m.name, m.kind)
		for _, sys := range systems {
			if n, ok := value(sys, m.what); ok {
				fmt.Fprintf(&b, "%s{logical_system=\"%s\"} %d\n", m.name, label(sys), n)
			}
		}
	}
	b.WriteString("# TYPE arca_firewall_logical_system_drops_total counter\n")
	for _, sys := range systems {
		for _, r := range []struct{ reason, what string }{
			{"maximum", "limit-drops"}, {"full_or_reserved", "pool-drops"}, {"isolation", "isolation-drops"},
		} {
			if n, ok := value(sys, r.what); ok {
				fmt.Fprintf(&b, "arca_firewall_logical_system_drops_total{logical_system=\"%s\",reason=\"%s\"} %d\n", label(sys), r.reason, n)
			}
		}
	}
	return b.String()
}

// logicalSystemArgs checks the arguments of a configuration command of a
// user of a logical system and returns them with the first keyword in full.
// The arguments are those below "logical-systems <name>".
func logicalSystemArgs(lsys, verb string, args []string) ([]string, error) {
	if len(args) == 0 {
		return nil, fmt.Errorf("incomplete %s command", verb)
	}
	if len(args[0]) >= 2 && strings.HasPrefix("logical-systems", args[0]) {
		return nil, lsysDenied(lsys, "logical-systems")
	}
	kw, err := resolveToken(args[0], "interfaces", "table", "security", "applications", "routing-options")
	if err != nil {
		return nil, fmt.Errorf("%v: a logical system configures security, applications and routing-options", err)
	}
	if kw == "interfaces" || kw == "table" {
		return nil, fmt.Errorf("permission denied: the root system gives logical system %q its %s", lsys, kw)
	}
	return append([]string{kw}, args[1:]...), nil
}

// logicalSystemStatement returns a configuration statement of a user of a
// logical system as the root system writes it: below "logical-systems
// <name>".
func logicalSystemStatement(lsys, text string) (string, error) {
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return text, nil
	}
	verb, err := resolveToken(fields[0], "set", "delete", "activate", "deactivate", "insert", "rename")
	if err != nil {
		return "", fmt.Errorf("unsupported configuration command %q", fields[0])
	}
	args, err := logicalSystemArgs(lsys, verb, fields[1:])
	if err != nil {
		return "", err
	}
	return verb + " logical-systems " + lsys + " " + strings.Join(args, " "), nil
}

// loadLogicalSystemLocked checks a load of a user of logical system lsys,
// which "" names the root system for. Such a user loads statements into the
// private candidate; they are read as statements of the logical system.
func (e *Engine) loadLogicalSystemLocked(lsys, owner, author, action string) error {
	p := e.private[owner]
	if p != nil && p.Lsys != lsys {
		delete(e.private, owner)
		return fmt.Errorf("the logical system of user %q changed; the private candidate was discarded", author)
	}
	if lsys == "" {
		return nil
	}
	if action == "override" {
		return lsysDenied(lsys, "load override")
	}
	if p == nil {
		return fmt.Errorf("load is a command of configuration mode")
	}
	return nil
}

const logicalSystemHelp = `This user is bound to logical system %s.
  configure                         edit a private candidate of the logical system
  set|delete security ...           zones, policies, NAT, address book and screen of the logical system
  set|delete applications ...       applications of the logical system
  set|delete routing-options ...    static routes of the logical system
  show | compare                    the changes of the session
  commit | commit check             commit the changes; nothing outside the logical system changes
  update                            bring the private candidate up to date with later commits
  rollback                          discard the changes of the session
  show configuration [| display set]
  show security policies|zones|screen|nat|address-book|applications|flow session
  show security policy-match ...    policy lookup in the logical system
  show system security-profile      resources used and their limits
Interfaces and the routing table are given by the root system.`

// logicalSystemDispatchLocked runs a command of a user bound to logical
// system lsys. The user edits a private candidate, in which the commands
// change the logical system only, and commits the logical system only.
func (e *Engine) logicalSystemDispatchLocked(lsys, owner, author string, tokens []string, mode string, ctx []string) (string, error) {
	e.execLsys = lsys
	defer func() { e.execLsys = "" }()
	out, err := e.logicalSystemCommandLocked(lsys, owner, author, tokens, mode, ctx)
	return out, lsysLocalError(lsys, err)
}

func (e *Engine) logicalSystemCommandLocked(lsys, owner, author string, tokens []string, mode string, ctx []string) (string, error) {
	if _, ok := e.wholeActiveLocked().LogicalSystems[lsys]; !ok {
		delete(e.private, owner)
		return "", fmt.Errorf("permission denied: logical system %q of user %q is not defined", lsys, author)
	}
	p := e.private[owner]
	switch tokens[0] {
	case "help":
		return fmt.Sprintf(logicalSystemHelp, lsys), nil
	case "configure":
		if len(tokens) > 2 {
			return "", fmt.Errorf("usage: configure")
		}
		if len(tokens) == 2 {
			kind, err := resolveToken(tokens[1], "private", "exclusive")
			if err != nil {
				return "", fmt.Errorf("usage: configure")
			}
			if kind == "exclusive" {
				return "", lsysDenied(lsys, "configure exclusive")
			}
		}
		if p != nil {
			return "", fmt.Errorf("the session is in configuration mode; exit first")
		}
		// The candidate of a logical system is always a private one: the
		// shared candidate holds the changes of every system.
		if _, err := e.configureLocked(owner, author, []string{"configure", "private"}); err != nil {
			return "", err
		}
		e.private[owner].Lsys = lsys
		return discardOnExitWarning + "\nEntering configuration mode", nil
	case "exit":
		if p == nil {
			return "", nil
		}
		changed := config.Diff(p.Base.LogicalSystemView(lsys), p.Candidate.LogicalSystemView(lsys)) != ""
		delete(e.private, owner)
		if changed {
			return discardWarning + "\nExiting configuration mode", nil
		}
		return "Exiting configuration mode", nil
	case "show":
		if p != nil && mode == "configure" {
			defer e.enterPrivateLocked(p)()
		}
		return e.showPipelineLocked(tokens, mode, ctx)
	case "run":
		if len(tokens) < 2 {
			return "", fmt.Errorf("usage: run show ...")
		}
		return e.showPipelineLocked(tokens[1:], "operational", nil)
	case "set", "delete", "activate", "deactivate", "insert", "rename":
		if p == nil {
			return "", fmt.Errorf("%s is a command of configuration mode", tokens[0])
		}
		args, err := logicalSystemArgs(lsys, tokens[0], tokens[1:])
		if err != nil {
			return "", err
		}
		line := append([]string{tokens[0], "logical-systems", lsys}, args...)
		return e.privateDispatchLocked(p, owner, author, line, mode, ctx, false)
	case "commit":
		if p == nil {
			return "", fmt.Errorf("commit is a command of configuration mode")
		}
		return e.logicalSystemCommitLocked(lsys, p, owner, author, tokens)
	case "rollback":
		if p == nil {
			return "", fmt.Errorf("rollback is a command of configuration mode")
		}
		if len(tokens) > 2 || len(tokens) == 2 && tokens[1] != "0" {
			return "", lsysDenied(lsys, "rollback to a revision of the whole firewall")
		}
		p.Base = e.wholeActiveLocked().Clone()
		p.Candidate = p.Base.Clone()
		return "candidate reset to committed configuration", nil
	case "update":
		if p == nil {
			return "", fmt.Errorf("update is a command of configuration mode")
		}
		return e.logicalSystemUpdateLocked(lsys, p, tokens)
	}
	return "", lsysDenied(lsys, tokens[0])
}

// logicalSystemCommitLocked commits what a private session changed in
// logical system lsys. The changes are merged into what the logical system
// has in the configuration in operation, and that alone is replaced: the
// root system and the other logical systems stay as they are in operation,
// whatever the private candidate holds of them.
func (e *Engine) logicalSystemCommitLocked(lsys string, p *privateSession, owner, author string, tokens []string) (string, error) {
	const usage = "usage: commit | commit check | commit and-quit | commit comment <text>"
	andQuit := false
	if len(tokens) >= 2 {
		sub, err := resolveToken(tokens[1], "check", "confirmed", "and-quit", "comment")
		if err != nil {
			return "", fmt.Errorf("%s", usage)
		}
		switch sub {
		case "confirmed":
			return "", lsysDenied(lsys, "commit confirmed, which rolls the whole firewall back,")
		case "check":
			if len(tokens) > 2 {
				return "", lsysDenied(lsys, "commit check detail")
			}
		case "and-quit":
			andQuit = true
		}
	}
	if err := e.checkLockLocked(owner); err != nil {
		return "", err
	}
	if e.Pending != nil {
		return "", fmt.Errorf("a confirmed commit of the root system is pending; commit again when it is confirmed or rolled back")
	}
	if e.candidateChangedLocked() {
		return "", fmt.Errorf("the shared candidate has uncommitted changes; they have to be committed or rolled back before a commit of a logical system")
	}
	p.Candidate.EnsureDefaults()
	p.Candidate.Normalize()
	active := e.wholeActiveLocked()
	// The views are merged: their statements are those of the logical
	// system alone, and load into a configuration of their own.
	sub, conflicts, err := config.Merge3(p.Base.LogicalSystemView(lsys), p.Candidate.LogicalSystemView(lsys), active.LogicalSystemView(lsys))
	if err != nil {
		return "", fmt.Errorf("the changes cannot be merged: %w", err)
	}
	if len(conflicts) > 0 {
		return "", fmt.Errorf("the changes conflict with the configuration committed since:\n%s\nnothing was committed; use update to bring the candidate up to date, review it and commit again", renderConflicts(conflicts))
	}
	next := active.Clone()
	if err := next.ReplaceLogicalSystem(lsys, sub); err != nil {
		return "", err
	}
	next.EnsureDefaults()
	next.Normalize()
	if diff := active.DiffOutsideLogicalSystem(next, lsys); diff != "" {
		return "", fmt.Errorf("permission denied: the commit would change the configuration outside logical system %q", lsys)
	}
	shared := e.Candidate
	seq := e.applySeq
	e.Candidate = next
	out, err := e.commitLocked(tokens, author)
	if e.applySeq == seq {
		// A check, or a commit that did not take effect.
		e.Candidate = shared
		return out, err
	}
	p.Base = e.wholeActiveLocked().Clone()
	p.Candidate = p.Base.Clone()
	if andQuit && err == nil {
		delete(e.private, owner)
	}
	return out, err
}

// logicalSystemUpdateLocked brings the private candidate of a user of a
// logical system up to date with the commits made since it was read,
// keeping the changes the session made to the logical system.
func (e *Engine) logicalSystemUpdateLocked(lsys string, p *privateSession, tokens []string) (string, error) {
	if len(tokens) != 1 {
		return "", fmt.Errorf("usage: update")
	}
	p.Candidate.EnsureDefaults()
	p.Candidate.Normalize()
	active := e.wholeActiveLocked()
	base, mine, theirs := p.Base.LogicalSystemView(lsys), p.Candidate.LogicalSystemView(lsys), active.LogicalSystemView(lsys)
	var kept []config.MergeConflict
	changed := config.Diff(base, theirs) != ""
	if changed {
		var err error
		if mine, kept, err = config.Rebase(base, mine, theirs); err != nil {
			return "", fmt.Errorf("update failed: %w", err)
		}
	}
	next := active.Clone()
	if err := next.ReplaceLogicalSystem(lsys, mine); err != nil {
		return "", fmt.Errorf("update failed: %w", err)
	}
	p.Base = active.Clone()
	p.Candidate = next
	switch {
	case !changed:
		return "the private candidate is up to date", nil
	case len(kept) == 0:
		return "update complete", nil
	}
	return "update complete; the private change was kept where another commit changed the same:\n" + renderConflicts(kept), nil
}
