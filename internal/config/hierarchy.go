package config

import (
	"fmt"
	"sort"
	"strings"

	"github.com/akam1o/arca-firewall/internal/schema"
)

// MaskedSecret is the text shown in place of a secret value. It is never a
// valid value when configuration text is loaded.
const MaskedSecret = "********"

// maxHierarchyDepth bounds the nesting of loaded hierarchical configuration.
const maxHierarchyDepth = 32

type hierNode struct {
	header   []string
	order    int
	inactive bool
	children []*hierNode
	index    map[string]*hierNode
}

func (n *hierNode) child(header []string, order int) *hierNode {
	key := strings.Join(header, " ")
	if n.index == nil {
		n.index = map[string]*hierNode{}
	}
	if ch := n.index[key]; ch != nil {
		return ch
	}
	ch := &hierNode{header: header, order: order}
	n.index[key] = ch
	n.children = append(n.children, ch)
	return ch
}

// sortChildren puts the statements of every level in schema order. Statements
// of the same kind, such as the policies of a zone pair, keep their order.
func (n *hierNode) sortChildren() {
	sort.SliceStable(n.children, func(i, j int) bool { return n.children[i].order < n.children[j].order })
	for _, ch := range n.children {
		ch.sortChildren()
	}
}

// unknownOrder sorts a statement the schema does not describe after the
// others.
const unknownOrder = int(^uint(0) >> 1)

// splitRelative splits a set path written relative to ctx into the levels
// below ctx and the statement at the innermost level, with the schema
// position of each.
func splitRelative(ctx, rel []string) (levels [][]string, stmt []string, order []int) {
	full := append(append([]string(nil), ctx...), rel...)
	levels, stmt, order, ok := schema.Split(full)
	if !ok {
		return nil, rel, []int{unknownOrder}
	}
	skip := len(ctx)
	for len(levels) > 0 && skip > 0 {
		if len(levels[0]) > skip {
			// ctx ends inside a level; keep the rest of the path as one statement.
			return nil, rel, []int{unknownOrder}
		}
		skip -= len(levels[0])
		levels = levels[1:]
		order = order[1:]
	}
	if skip > 0 {
		if skip > len(stmt) {
			return nil, rel, []int{unknownOrder}
		}
		stmt = stmt[skip:]
	}
	if len(stmt) > 0 && len(order) == len(levels) {
		order = append(order, unknownOrder)
	}
	return levels, stmt, order
}

// RenderHierarchy renders set-format configuration text as the hierarchical
// curly-brace format. The lines are relative to ctx, as RenderSetSubtree
// returns them, and the result can be loaded back at the same level: each
// statement, prefixed by the levels that enclose it, is one of the set lines.
func RenderHierarchy(setText string, ctx []string) string {
	ctx = canonicalContext(ctx)
	root := &hierNode{}
	rootInactive := false
	for _, line := range strings.Split(setText, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 1 && fields[0] == "deactivate" && len(ctx) > 0 {
			rootInactive = true
			continue
		}
		if len(fields) < 2 || (fields[0] != "set" && fields[0] != "deactivate") {
			continue
		}
		levels, stmt, order := splitRelative(ctx, fields[1:])
		if len(stmt) > 2 {
			// Free text is one value, which is quoted when it holds spaces.
			full := append(append([]string(nil), ctx...), fields[1:]...)
			if schema.TakesText(full[:len(full)-len(stmt)+1]) {
				stmt = []string{stmt[0], strings.Join(stmt[1:], " ")}
			}
		}
		n := root
		for i, level := range levels {
			n = n.child(level, order[i])
		}
		if len(stmt) > 0 {
			n = n.child(stmt, order[len(levels)])
		}
		if fields[0] == "deactivate" {
			if n != root {
				n.inactive = true
			} else if len(ctx) > 0 {
				rootInactive = true
			}
		}
	}
	root.sortChildren()
	var b strings.Builder
	if rootInactive {
		// The level itself is deactivated. Its marker belongs to the enclosing
		// level, which is not shown, so it is given as a comment as Junos does.
		fmt.Fprintf(&b, "##\n## inactive: %s\n##\n", strings.Join(ctx, " "))
	}
	for _, ch := range root.children {
		writeHierNode(&b, ch, "")
	}
	return b.String()
}

// zonePairLevel reports whether n is a from-zone level that only holds
// to-zone levels, which are written together as "from-zone a to-zone b".
func zonePairLevel(n *hierNode) bool {
	if n.inactive || len(n.header) != 2 || n.header[0] != "from-zone" || len(n.children) == 0 {
		return false
	}
	for _, ch := range n.children {
		if ch.inactive || len(ch.header) != 2 || ch.header[0] != "to-zone" || len(ch.children) == 0 {
			return false
		}
	}
	return true
}

func writeHierNode(b *strings.Builder, n *hierNode, indent string) {
	if zonePairLevel(n) {
		for _, ch := range n.children {
			pair := &hierNode{header: append(append([]string(nil), n.header...), ch.header...), children: ch.children}
			writeHierNode(b, pair, indent)
		}
		return
	}
	b.WriteString(indent)
	if n.inactive {
		b.WriteString("inactive: ")
	}
	for i, tok := range n.header {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(quoteHierToken(tok))
	}
	if len(n.children) == 0 {
		b.WriteString(";\n")
		return
	}
	b.WriteString(" {\n")
	for _, ch := range n.children {
		writeHierNode(b, ch, indent+"    ")
	}
	b.WriteString(indent + "}\n")
}

func quoteHierToken(tok string) string {
	if tok != "" && !strings.ContainsAny(tok, " \t{};#\"\\") && !strings.HasPrefix(tok, "/*") && tok != "inactive:" {
		return tok
	}
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range tok {
		if r == '"' || r == '\\' {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	b.WriteByte('"')
	return b.String()
}

// Statement is one configuration command with the input line it came from.
type Statement struct {
	Line int
	Text string
	// Spaced is the part of Text before the first quoted value that holds
	// white space, or empty when the statement has no such value. The set
	// language splits a statement into words, so the words of such a value
	// are read as one value only where the statement takes free text.
	Spaced string
}

type hierToken struct {
	text   string
	quoted bool
	line   int
}

func lexHierarchy(text string) ([]hierToken, error) {
	var toks []hierToken
	line := 1
	i := 0
	for i < len(text) {
		ch := text[i]
		switch {
		case ch == '\n':
			line++
			i++
		case ch == ' ' || ch == '\t' || ch == '\r':
			i++
		case ch == '#':
			for i < len(text) && text[i] != '\n' {
				i++
			}
		case ch == '/' && i+1 < len(text) && text[i+1] == '*':
			start := line
			end := strings.Index(text[i+2:], "*/")
			if end < 0 {
				return nil, fmt.Errorf("line %d: comment is not closed", start)
			}
			line += strings.Count(text[i:i+2+end], "\n")
			i += 2 + end + 2
		case ch == '{' || ch == '}' || ch == ';':
			toks = append(toks, hierToken{text: string(ch), line: line})
			i++
		case ch == '"':
			var b strings.Builder
			j := i + 1
			closed := false
			for j < len(text) {
				c := text[j]
				if c == '\n' {
					break
				}
				if c == '\\' && j+1 < len(text) && (text[j+1] == '"' || text[j+1] == '\\') {
					b.WriteByte(text[j+1])
					j += 2
					continue
				}
				if c == '"' {
					closed = true
					j++
					break
				}
				b.WriteByte(c)
				j++
			}
			if !closed {
				return nil, fmt.Errorf("line %d: quoted string is not closed", line)
			}
			toks = append(toks, hierToken{text: b.String(), quoted: true, line: line})
			i = j
		default:
			j := i
			for j < len(text) && !strings.ContainsRune(" \t\r\n{};\"", rune(text[j])) {
				j++
			}
			toks = append(toks, hierToken{text: text[i:j], line: line})
			i = j
		}
	}
	return toks, nil
}

// ParseHierarchy converts hierarchical curly-brace configuration into the
// equivalent set and deactivate commands, relative to the level the text is
// loaded at. Nothing is applied: a syntax error reports the input line and
// returns no statements.
func ParseHierarchy(text string) ([]Statement, error) {
	toks, err := lexHierarchy(text)
	if err != nil {
		return nil, err
	}
	type frame struct {
		tokens   int
		line     int
		emitted  int
		inactive bool
	}
	var out []Statement
	var path []string
	var stack []frame
	var cur []hierToken
	emit := func(verb string, line int, words []string, spaced int) error {
		for _, w := range words {
			if strings.ContainsAny(w, "\n\r") {
				return fmt.Errorf("line %d: value spans more than one line", line)
			}
		}
		st := Statement{Line: line, Text: verb + " " + strings.Join(words, " ")}
		if spaced >= 0 {
			st.Spaced = verb + " " + strings.Join(words[:spaced], " ")
		}
		out = append(out, st)
		return nil
	}
	// statementWords returns the words of the pending statement, the index of
	// its first quoted word that holds white space (-1 without one), and
	// whether it carried the inactive: prefix.
	statementWords := func() ([]string, int, bool, error) {
		inactive := false
		spaced := -1
		words := make([]string, 0, len(cur))
		for i, t := range cur {
			if i == 0 && !t.quoted && t.text == "inactive:" {
				inactive = true
				continue
			}
			if i == 0 && !t.quoted && strings.HasSuffix(t.text, ":") && len(cur) > 1 {
				return nil, -1, false, fmt.Errorf("line %d: unsupported statement prefix %q", t.line, t.text)
			}
			if t.quoted && strings.TrimSpace(t.text) == "" {
				return nil, -1, false, fmt.Errorf("line %d: empty quoted string", t.line)
			}
			if t.quoted && spaced < 0 && strings.ContainsAny(t.text, " \t") {
				spaced = len(words)
			}
			words = append(words, t.text)
		}
		return words, spaced, inactive, nil
	}
	for _, t := range toks {
		if t.quoted {
			cur = append(cur, t)
			continue
		}
		switch t.text {
		case "{":
			words, spaced, inactive, err := statementWords()
			if err != nil {
				return nil, err
			}
			if len(words) == 0 {
				return nil, fmt.Errorf("line %d: \"{\" without a statement name", t.line)
			}
			if spaced >= 0 {
				return nil, fmt.Errorf("line %d: the name of a level cannot hold spaces", cur[spaced].line)
			}
			if len(stack) >= maxHierarchyDepth {
				return nil, fmt.Errorf("line %d: hierarchy is nested deeper than %d levels", t.line, maxHierarchyDepth)
			}
			stack = append(stack, frame{tokens: len(words), line: cur[0].line, emitted: len(out), inactive: inactive})
			path = append(path, words...)
			cur = nil
		case "}":
			if len(cur) > 0 {
				return nil, fmt.Errorf("line %d: missing \";\" before \"}\"", cur[len(cur)-1].line)
			}
			if len(stack) == 0 {
				return nil, fmt.Errorf("line %d: \"}\" without a matching \"{\"", t.line)
			}
			f := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if len(out) == f.emitted {
				// An empty block still names its level.
				if err := emit("set", f.line, path, -1); err != nil {
					return nil, err
				}
			}
			if f.inactive {
				if err := emit("deactivate", f.line, path, -1); err != nil {
					return nil, err
				}
			}
			path = path[:len(path)-f.tokens]
		case ";":
			words, spaced, inactive, err := statementWords()
			if err != nil {
				return nil, err
			}
			if len(words) == 0 {
				return nil, fmt.Errorf("line %d: \";\" without a statement", t.line)
			}
			full := append(append([]string(nil), path...), words...)
			if spaced >= 0 {
				spaced += len(path)
			}
			if err := emit("set", cur[0].line, full, spaced); err != nil {
				return nil, err
			}
			if inactive {
				if err := emit("deactivate", cur[0].line, full, -1); err != nil {
					return nil, err
				}
			}
			cur = nil
		default:
			cur = append(cur, t)
		}
	}
	if len(cur) > 0 {
		return nil, fmt.Errorf("line %d: missing \";\" at the end of the statement", cur[len(cur)-1].line)
	}
	if len(stack) > 0 {
		return nil, fmt.Errorf("line %d: \"{\" is not closed", stack[len(stack)-1].line)
	}
	return out, nil
}

// IsHierarchyText reports whether configuration text is in the hierarchical
// curly-brace format rather than a list of set commands. The first statement
// decides: a set-format file starts with a configuration command, and the
// line of that command does not end with "{" or ";".
func IsHierarchyText(text string) bool {
	toks, err := lexHierarchy(text)
	if err != nil {
		return strings.ContainsAny(text, "{}")
	}
	if len(toks) == 0 {
		return false
	}
	first := toks[0]
	if first.quoted {
		return true
	}
	switch first.text {
	case "set", "delete", "activate", "deactivate", "insert", "rename":
		last := first
		for _, t := range toks[1:] {
			if t.line != first.line {
				break
			}
			last = t
		}
		return !last.quoted && (last.text == "{" || last.text == ";")
	}
	return true
}

// ParseSetText splits set-format configuration text into statements, skipping
// blank lines and # comments.
func ParseSetText(text string) []Statement {
	var out []Statement
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, Statement{Line: i + 1, Text: line})
	}
	return out
}
