package config

import "strings"

// natRuleKey identifies a NAT rule among the rules of a configuration: the
// kind of its rule-set, the rule-set and the name. A rule of the flat syntax
// has no rule-set, and its name is unique among all the rules.
func natRuleKey(n NATRule) string {
	if n.RuleSet == "" {
		return "//" + n.Name
	}
	return natRuleSetKindForRule(n.Kind) + "/" + n.RuleSet + "/" + n.Name
}

// natStatementRule returns the key of the NAT rule that the set path tokens
// configures, and the block the curly-brace format puts the rule in. Both are
// empty for a path that is not part of a rule.
func natStatementRule(tokens []string) (key, block string) {
	if lsys, rest := lsysPath(tokens); lsys != "" {
		key, block = natStatementRule(rest)
		if key == "" {
			return "", ""
		}
		// The rule is stored under the names of the logical system.
		parts := strings.Split(key, "/")
		for i := 1; i < len(parts); i++ {
			if parts[i] != "" {
				parts[i] = lsys + "." + parts[i]
			}
		}
		if i := strings.IndexByte(block, '/'); i >= 0 {
			block = block[:i+1] + lsys + "." + block[i+1:]
		} else {
			block = lsys + "." + block
		}
		return strings.Join(parts, "/"), block
	}
	if len(tokens) < 4 || tokens[0] != "security" || tokens[1] != "nat" {
		return "", ""
	}
	switch tokens[2] {
	case "snat", "dnat", "twice", "hairpin":
		return "//" + tokens[3], tokens[2]
	case "source", "destination", "static":
		if tokens[3] == "rule-set" {
			if len(tokens) < 7 || tokens[5] != "rule" {
				return "", ""
			}
			return tokens[2] + "/" + tokens[4] + "/" + tokens[6], tokens[2] + "/" + tokens[4]
		}
		if tokens[2] == "static" {
			return "//" + tokens[3], "static"
		}
	}
	return "", ""
}

// natOrderMatters reports whether a packet can match both rules, so that the
// one evaluated first decides. The data plane looks rules up twice: before
// routing by the zone the packet arrives from, where destination, twice and
// static NAT rules take part, and after routing by the zone pair, where
// source, twice and static NAT rules take part. Rules that share neither
// lookup, or that are looked up by different zones, never meet.
func natOrderMatters(a, b NATRule) bool {
	type lookups struct {
		before    string
		afterFrom string
		afterTo   string
		hasBefore bool
		hasAfter  bool
	}
	of := func(n NATRule) (lookups, bool) {
		switch n.Kind {
		case "snat":
			return lookups{afterFrom: n.FromZone, afterTo: n.ToZone, hasAfter: true}, true
		case "dnat":
			return lookups{before: n.FromZone, hasBefore: true}, true
		case "twice", "hairpin":
			return lookups{before: n.FromZone, hasBefore: true, afterFrom: n.FromZone, afterTo: n.ToZone, hasAfter: true}, true
		case "static":
			return lookups{before: n.ExternalZone, hasBefore: true, afterFrom: n.InternalZone, afterTo: n.ExternalZone, hasAfter: true}, true
		}
		return lookups{}, false
	}
	x, okX := of(a)
	y, okY := of(b)
	if !okX || !okY {
		return true
	}
	// A zone that is not set yet can become any zone.
	same := func(p, q string) bool { return p == "" || q == "" || p == q }
	if x.hasBefore && y.hasBefore && same(x.before, y.before) {
		return true
	}
	return x.hasAfter && y.hasAfter && same(x.afterFrom, y.afterFrom) && same(x.afterTo, y.afterTo)
}

// natOrderKept reports whether evaluating rules in the order of the keys
// gives every packet the rule it has now. Keys of rules that rules does not
// hold are ignored; a rule that order does not name makes the answer false.
func natOrderKept(rules []NATRule, order []string) bool {
	pos := make(map[string]int, len(order))
	for i, key := range order {
		if _, ok := pos[key]; !ok {
			pos[key] = i
		}
	}
	at := make([]int, len(rules))
	sorted := true
	for i, n := range rules {
		p, ok := pos[natRuleKey(n)]
		if !ok {
			return false
		}
		at[i] = p
		if i > 0 && at[i-1] > p {
			sorted = false
		}
	}
	if sorted {
		return true
	}
	for i := range rules {
		for j := i + 1; j < len(rules); j++ {
			if at[j] < at[i] && natOrderMatters(rules[i], rules[j]) {
				return false
			}
		}
	}
	return true
}

// natRulesOrderedLike returns rules in the order like holds the same rules
// in, when that order evaluates every packet as the order of rules does.
// Otherwise it returns rules as they are.
func natRulesOrderedLike(rules, like []NATRule) []NATRule {
	if len(rules) != len(like) {
		return rules
	}
	order := make([]string, len(like))
	pos := make(map[string]int, len(like))
	for i, n := range like {
		order[i] = natRuleKey(n)
		pos[order[i]] = i
	}
	if len(pos) != len(like) || !natOrderKept(rules, order) {
		return rules
	}
	out := make([]NATRule, len(rules))
	for _, n := range rules {
		out[pos[natRuleKey(n)]] = n
	}
	return out
}

// natOrderAfterLoad returns the order that loading statements gives the NAT
// rules they configure, as keys. A rule that is new goes after the last rule
// of its rule-set, or to the end when it is the first of its rule-set or has
// none. paths holds the full set path of each statement.
func natOrderAfterLoad(paths [][]string) []string {
	type entry struct{ key, block string }
	var order []entry
	seen := map[string]bool{}
	for _, path := range paths {
		key, block := natStatementRule(path)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		at := len(order)
		if strings.Contains(block, "/") {
			for i := len(order) - 1; i >= 0; i-- {
				if order[i].block == block {
					at = i + 1
					break
				}
			}
		}
		order = append(order, entry{})
		copy(order[at+1:], order[at:])
		order[at] = entry{key, block}
	}
	out := make([]string, len(order))
	for i, e := range order {
		out[i] = e.key
	}
	return out
}

// natLoadKeepsOrder reports whether loading statements evaluates the NAT
// rules they configure as c does now.
func (c Config) natLoadKeepsOrder(paths [][]string) bool {
	order := natOrderAfterLoad(paths)
	named := stringSet(order)
	var shown []NATRule
	for _, n := range c.NATRules {
		if named[natRuleKey(n)] {
			shown = append(shown, n)
		}
	}
	return natOrderKept(shown, order)
}

const (
	natOrderNote = "##\n" +
		"## The NAT rules follow in the order they are evaluated in, which takes more\n" +
		"## than one block for a level.\n" +
		"##\n"
	natOrderWarning = "##\n" +
		"## Warning: NAT rule-sets that match the same traffic have their rules\n" +
		"## interleaved. Loading this text puts the rules of a rule-set together, which\n" +
		"## changes the rule that such traffic matches.\n" +
		"##\n"
)

// setPaths returns the full set path of every set and deactivate line of
// text, which is relative to ctx.
func setPaths(text string, ctx []string) [][]string {
	var out [][]string
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 1 && (fields[0] == "set" || fields[0] == "deactivate") {
			out = append(out, append(ctx[:len(ctx):len(ctx)], fields[1:]...))
		}
	}
	return out
}

// natSetWarning returns the comment that goes before set-format text of c
// below ctx when loading the text would not evaluate the NAT rules as c does
// now. The rules of a rule-set are loaded together, so only a configuration
// written through an API, which takes the rules in any order, is affected.
func (c Config) natSetWarning(setText string, ctx []string) string {
	if len(c.NATRules) < 2 || c.natLoadKeepsOrder(setPaths(setText, canonicalContext(ctx))) {
		return ""
	}
	return natOrderWarning
}

// renderHierarchy is RenderHierarchy for set-format text of c below ctx. The
// curly-brace format writes the rules of one level as one block, and text
// that is loaded evaluates the NAT rules in the order it gives them. Where
// one block for each level would change the rule a packet matches, the NAT
// rules are written in the order they are evaluated in, in as many blocks as
// that takes.
func (c Config) renderHierarchy(setText string, ctx []string) string {
	ctx = canonicalContext(ctx)
	type run struct {
		block string
		lines []string
	}
	var runs []run
	var rest, ruleLines []string
	for _, line := range strings.Split(setText, "\n") {
		fields := strings.Fields(line)
		block := ""
		if len(fields) > 1 && (fields[0] == "set" || fields[0] == "deactivate") {
			_, block = natStatementRule(append(ctx[:len(ctx):len(ctx)], fields[1:]...))
		}
		if block == "" {
			rest = append(rest, line)
			continue
		}
		ruleLines = append(ruleLines, line)
		if len(runs) == 0 || runs[len(runs)-1].block != block {
			runs = append(runs, run{block: block})
		}
		last := &runs[len(runs)-1]
		last.lines = append(last.lines, line)
	}
	if len(runs) < 2 {
		return RenderHierarchy(setText, ctx)
	}
	rules := strings.Join(ruleLines, "\n")
	if stmts, err := ParseHierarchy(RenderHierarchy(rules, ctx)); err == nil {
		var text strings.Builder
		for _, st := range stmts {
			text.WriteString(st.Text + "\n")
		}
		if c.natLoadKeepsOrder(setPaths(text.String(), ctx)) {
			return RenderHierarchy(setText, ctx)
		}
	}
	var b strings.Builder
	b.WriteString(RenderHierarchy(strings.Join(rest, "\n"), ctx))
	if c.natLoadKeepsOrder(setPaths(rules, ctx)) {
		b.WriteString(natOrderNote)
	} else {
		b.WriteString(natOrderWarning)
	}
	for _, r := range runs {
		b.WriteString(RenderHierarchy(strings.Join(r.lines, "\n"), ctx))
	}
	return b.String()
}
