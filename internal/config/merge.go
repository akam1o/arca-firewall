package config

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/akam1o/arca-firewall/internal/schema"
)

// MergeConflict is a place where the changes made here and the changes of
// another commit to the same configuration cannot both be kept.
type MergeConflict struct {
	Path   string
	Reason string
}

func (c MergeConflict) String() string { return c.Path + ": " + c.Reason }

const (
	mergeBothChanged    = "changed here and by another commit"
	mergeTheirsDeleted  = "changed here and deleted by another commit"
	mergeMineDeleted    = "deleted here and changed by another commit"
	mergeBothReordered  = "entries were reordered here and by another commit"
	mergeReorderedAdded = "entries were added on one side where the other side reordered them"
	mergeSamePosition   = "entries were added at the same position here and by another commit"
	mergeSingleValue    = "set to different values here and by another commit"
	mergeSideEffect     = "appears only when both changes are combined"
	mergeOrderLost      = "the order of the entries cannot be kept"
)

// Merge3 applies the changes that mine makes to base on top of theirs, the
// configuration committed since base was read. Changes to different
// statements are both kept. A statement or a named entry that both sides
// changed differently, an entry one side deleted and the other changed, and
// an ordered list both sides reordered or extended at the same position are
// returned as conflicts, and no configuration is returned with them. The
// result still has to pass commit validation, which is where a reference to
// something the other side deleted is found.
func Merge3(base, mine, theirs Config) (Config, []MergeConflict, error) {
	return merge3(base, mine, theirs, false)
}

// Rebase is Merge3 for bringing uncommitted changes up to date: where both
// sides changed the same thing the change of mine is kept, and the places
// where that happened are returned with the configuration.
func Rebase(base, mine, theirs Config) (Config, []MergeConflict, error) {
	return merge3(base, mine, theirs, true)
}

// mergeNode is a level or a statement of the set-format text of a
// configuration. The children keep the order the text gives them, which is
// the order of the entries of an ordered list such as the policies of a zone
// pair.
type mergeNode struct {
	key      string
	words    []string
	verb     string
	slot     string
	leaf     bool
	named    bool
	present  bool
	inactive bool
	children []*mergeNode
	index    map[string]*mergeNode
}

func (n *mergeNode) add(ch *mergeNode) *mergeNode {
	if have := n.index[ch.key]; have != nil {
		return have
	}
	if n.index == nil {
		n.index = map[string]*mergeNode{}
	}
	n.index[ch.key] = ch
	n.children = append(n.children, ch)
	return ch
}

func (n *mergeNode) keys() []string {
	out := make([]string, len(n.children))
	for i, ch := range n.children {
		out[i] = ch.key
	}
	return out
}

func (n *mergeNode) empty() bool {
	return !n.present && !n.inactive && len(n.children) == 0
}

func (n *mergeNode) find(id string) *mergeNode {
	if id == "" {
		return n
	}
	for _, key := range strings.Split(id, "\x00") {
		if n = n.index[key]; n == nil {
			return nil
		}
	}
	return n
}

// buildMergeTree reads set-format text as RenderSet writes it. A statement is
// keyed by all its words, and statements that start with the same word share
// a slot: they are the values of one setting.
func buildMergeTree(setText string) *mergeNode {
	root := &mergeNode{}
	for _, line := range strings.Split(setText, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		raw := &mergeNode{key: "X " + strings.Join(fields, " "), words: fields, leaf: true}
		raw.slot = raw.key
		if len(fields) < 2 || (fields[0] != "set" && fields[0] != "deactivate") {
			root.add(raw)
			continue
		}
		levels, stmt, _, ok := schema.Split(fields[1:])
		if !ok {
			root.add(raw)
			continue
		}
		named := schema.NamedLevels(fields[1:])
		n := root
		for i, level := range levels {
			n = n.add(&mergeNode{key: "L " + strings.Join(level, " "), words: level, named: i < len(named) && named[i]})
		}
		switch {
		case len(stmt) > 0 && fields[0] == "set":
			n.add(&mergeNode{key: "S " + strings.Join(stmt, " "), words: stmt, verb: "set", slot: "S " + stmt[0], leaf: true})
		case len(stmt) > 0:
			key := "D " + strings.Join(stmt, " ")
			n.add(&mergeNode{key: key, words: stmt, verb: "deactivate", slot: key, leaf: true})
		case n == root:
		case fields[0] == "set":
			n.present = true
		default:
			n.inactive = true
		}
	}
	return root
}

// lines writes the tree back as set-format commands, level by level.
func (n *mergeNode) lines(path []string, out []string) []string {
	for _, ch := range n.children {
		switch {
		case ch.leaf && ch.verb == "":
			out = append(out, strings.Join(ch.words, " "))
		case ch.leaf:
			out = append(out, ch.verb+" "+strings.Join(append(path[:len(path):len(path)], ch.words...), " "))
		default:
			p := append(path[:len(path):len(path)], ch.words...)
			if ch.present {
				out = append(out, "set "+strings.Join(p, " "))
			}
			out = ch.lines(p, out)
			if ch.inactive {
				out = append(out, "deactivate "+strings.Join(p, " "))
			}
		}
	}
	return out
}

func sameMergeTree(a, b *mergeNode) bool {
	if a.present != b.present || a.inactive != b.inactive {
		return false
	}
	return sameStrings(a.lines(nil, nil), b.lines(nil, nil))
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func stringSet(items []string) map[string]bool {
	out := make(map[string]bool, len(items))
	for _, item := range items {
		out[item] = true
	}
	return out
}

// restrict returns the items of seq that every set holds.
func restrict(seq []string, sets ...map[string]bool) []string {
	var out []string
next:
	for _, item := range seq {
		for _, set := range sets {
			if !set[item] {
				continue next
			}
		}
		out = append(out, item)
	}
	return out
}

type merger struct {
	preferMine bool
	// mineFirst puts the entries added here before those another commit
	// added at the same position instead of after them.
	mineFirst bool
	conflicts []MergeConflict
	// gaps holds the levels where both sides added entries at one position.
	gaps map[string]string
	// orders holds, per level, the sequences its children have to follow.
	orders map[string][][]string
	paths  map[string]string
}

func (mg *merger) conflict(path []string, reason string) {
	mg.conflicts = append(mg.conflicts, MergeConflict{Path: strings.Join(path, " "), Reason: reason})
}

// changedEntry narrows the entry at path, which one side changed and the
// other side deleted, to the innermost named entry that holds the whole
// change.
func changedEntry(b, c *mergeNode, path []string) []string {
	best := path
	for {
		var differs *mergeNode
		levels := 0
		only := b.present == c.present && b.inactive == c.inactive
		seen := map[string]bool{}
		for _, side := range []*mergeNode{b, c} {
			for _, ch := range side.children {
				if seen[ch.key] {
					continue
				}
				seen[ch.key] = true
				bc, cc := b.index[ch.key], c.index[ch.key]
				if bc != nil && cc != nil && sameMergeTree(bc, cc) {
					continue
				}
				if ch.leaf || bc == nil || cc == nil {
					only = false
					continue
				}
				levels++
				differs = ch
			}
		}
		if !only || levels != 1 {
			return best
		}
		path = append(path[:len(path):len(path)], differs.words...)
		b, c = b.index[differs.key], c.index[differs.key]
		if c.named {
			best = path
		}
	}
}

func pickChanged(base, mine, theirs bool) bool {
	if mine != base {
		return mine
	}
	return theirs
}

func childID(id, key string) string {
	if id == "" {
		return key
	}
	return id + "\x00" + key
}

func (mg *merger) merge(b, m, t *mergeNode, path []string, id string) *mergeNode {
	out := &mergeNode{key: m.key, words: m.words, named: m.named}
	out.present = pickChanged(b.present, m.present, t.present)
	out.inactive = pickChanged(b.inactive, m.inactive, t.inactive)
	kept := map[string]*mergeNode{}
	slots := map[string][3]map[string]*mergeNode{}
	var slotOrder []string
	seen := map[string]bool{}
	for side, n := range []*mergeNode{b, m, t} {
		for _, ch := range n.children {
			if ch.leaf {
				group, ok := slots[ch.slot]
				if !ok {
					slotOrder = append(slotOrder, ch.slot)
				}
				if group[side] == nil {
					group[side] = map[string]*mergeNode{}
				}
				group[side][ch.key] = ch
				slots[ch.slot] = group
				continue
			}
			if seen[ch.key] {
				continue
			}
			seen[ch.key] = true
			bc, mc, tc := b.index[ch.key], m.index[ch.key], t.index[ch.key]
			p := append(path[:len(path):len(path)], ch.words...)
			cid := childID(id, ch.key)
			blank := &mergeNode{key: ch.key, words: ch.words, named: ch.named}
			var res *mergeNode
			switch {
			case mc != nil && tc != nil:
				if bc == nil {
					bc = blank
				}
				res = mg.merge(bc, mc, tc, p, cid)
			case bc == nil && mc != nil:
				res = mc
			case bc == nil:
				res = tc
			case mc != nil:
				switch {
				case sameMergeTree(bc, mc):
				case mc.named:
					mg.conflict(changedEntry(bc, mc, p), mergeTheirsDeleted)
					res = mc
				default:
					res = mg.merge(bc, mc, blank, p, cid)
				}
			case tc != nil:
				switch {
				case sameMergeTree(bc, tc):
				case tc.named:
					mg.conflict(changedEntry(bc, tc, p), mergeMineDeleted)
				default:
					res = mg.merge(bc, blank, tc, p, cid)
				}
			}
			if res != nil && !res.empty() {
				kept[ch.key] = res
			}
		}
	}
	for _, slot := range slotOrder {
		group := slots[slot]
		bk, mk, tk := group[0], group[1], group[2]
		take := mk
		switch {
		case sameKeys(mk, bk):
			take = tk
		case sameKeys(tk, bk), sameKeys(mk, tk):
		case holdsKeys(mk, bk) && holdsKeys(tk, bk):
			take = map[string]*mergeNode{}
			for k, n := range tk {
				take[k] = n
			}
			for k, n := range mk {
				take[k] = n
			}
		default:
			mg.conflict(append(path[:len(path):len(path)], slot[2:]), mergeBothChanged)
		}
		for k, n := range take {
			kept[k] = n
		}
	}
	for _, key := range mg.order(path, id, b.keys(), m.keys(), t.keys(), kept) {
		out.add(kept[key])
	}
	return out
}

func sameKeys(a, b map[string]*mergeNode) bool {
	return len(a) == len(b) && holdsKeys(a, b)
}

// holdsKeys reports whether a has every key of b.
func holdsKeys(a, b map[string]*mergeNode) bool {
	for k := range b {
		if _, ok := a[k]; !ok {
			return false
		}
	}
	return true
}

// order arranges the kept children of one level. The side that moved entries
// gives the order; what the other side added goes after every entry that
// precedes it there and before every entry that follows it.
func (mg *merger) order(path []string, id string, seqB, seqM, seqT []string, kept map[string]*mergeNode) []string {
	keep := make(map[string]bool, len(kept))
	for k := range kept {
		keep[k] = true
	}
	inB, inM, inT := stringSet(seqB), stringSet(seqM), stringSet(seqT)
	skeleton, other, otherIsMine := seqT, seqM, true
	follow := [][]string{restrict(seqT, keep), restrict(seqM, keep)}
	if !sameStrings(restrict(seqM, keep, inT), restrict(seqT, keep, inM)) {
		mineMoved := !sameStrings(restrict(seqM, keep, inB, inT), restrict(seqB, keep, inM, inT))
		theirsMoved := !sameStrings(restrict(seqT, keep, inB, inM), restrict(seqB, keep, inM, inT))
		if mineMoved == theirsMoved {
			mg.conflict(path, mergeBothReordered)
		}
		if mineMoved || !theirsMoved {
			skeleton, other, otherIsMine = seqM, seqT, false
		}
		follow = [][]string{restrict(skeleton, keep)}
	}
	res := restrict(skeleton, keep)
	placed := stringSet(res)
	for i, key := range other {
		if !keep[key] || placed[key] {
			continue
		}
		pos := make(map[string]int, len(res))
		for j, k := range res {
			pos[k] = j
		}
		lo, hi := 0, len(res)
		for _, k := range other[:i] {
			if j, ok := pos[k]; ok && j+1 > lo {
				lo = j + 1
			}
		}
		for _, k := range other[i+1:] {
			if j, ok := pos[k]; ok && j < hi {
				hi = j
			}
		}
		at := lo
		switch {
		case lo > hi:
			mg.conflict(path, mergeReorderedAdded)
		case lo < hi:
			mg.gaps[id] = strings.Join(path, " ")
			if otherIsMine != mg.mineFirst {
				at = hi
			}
		}
		res = append(res, "")
		copy(res[at+1:], res[at:])
		res[at] = key
		placed[key] = true
	}
	mg.orders[id] = follow
	mg.paths[id] = strings.Join(path, " ")
	return res
}

func loadMergeLines(lines []string) (Config, error) {
	c := NewDefault()
	for _, line := range lines {
		if err := c.ApplyConfigLine(line); err != nil {
			return c, fmt.Errorf("%s: %w", line, err)
		}
	}
	c.EnsureDefaults()
	c.Normalize()
	return c, nil
}

// mergeInput returns the statements of c after checking that they are all of
// c: what is merged is rebuilt from statements, so a setting the statements
// do not carry, or an order they do not keep, would be lost without notice.
func mergeInput(c Config, what string) (*mergeNode, error) {
	tree := buildMergeTree(c.RenderSet())
	back, err := loadMergeLines(tree.lines(nil, nil))
	if err != nil {
		return nil, fmt.Errorf("%s cannot be merged statement by statement: %w", what, err)
	}
	if at := mergeLoss(c, back); at != "" {
		return nil, fmt.Errorf("%s cannot be merged statement by statement: %s is not kept", what, at)
	}
	return tree, nil
}

// mergeLoss names the first setting of c that back does not hold, or returns
// an empty string. The zone list and the policies of different zone pairs
// have no order of their own, and neither have NAT rules that no packet can
// match together.
func mergeLoss(c, back Config) string {
	c.NATRules = natRulesOrderedLike(c.NATRules, back.NATRules)
	decode := func(c Config) (any, error) {
		data, err := c.withoutStoredOrder().Marshal()
		if err != nil {
			return nil, err
		}
		var v any
		return v, json.Unmarshal(data, &v)
	}
	a, errA := decode(c)
	b, errB := decode(back)
	if errA != nil || errB != nil {
		return "the configuration"
	}
	return jsonLoss(a, b, "")
}

func jsonEmpty(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case bool:
		return !x
	case float64:
		return x == 0
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	return false
}

// jsonLoss returns the path of the first value of a that b lacks. Lists of
// plain values are compared as sets, lists of objects in order.
func jsonLoss(a, b any, path string) string {
	if path == "" {
		path = "the configuration"
	}
	switch x := a.(type) {
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok {
			if jsonEmpty(a) && jsonEmpty(b) {
				return ""
			}
			return path
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			sub := k
			if path != "the configuration" {
				sub = path + "." + k
			}
			other, ok := y[k]
			if !ok {
				if jsonEmpty(x[k]) {
					continue
				}
				return sub
			}
			if at := jsonLoss(x[k], other, sub); at != "" {
				return at
			}
		}
		return ""
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			if jsonEmpty(a) && jsonEmpty(b) {
				return ""
			}
			return path
		}
		plain := true
		for _, item := range x {
			switch item.(type) {
			case map[string]any, []any:
				plain = false
			}
		}
		if plain {
			text := func(items []any) []string {
				out := make([]string, len(items))
				for i, item := range items {
					out[i] = fmt.Sprint(item)
				}
				sort.Strings(out)
				return out
			}
			if !sameStrings(text(x), text(y)) {
				return path
			}
			return ""
		}
		for i := range x {
			if at := jsonLoss(x[i], y[i], fmt.Sprintf("%s[%d]", path, i)); at != "" {
				return at
			}
		}
		return ""
	}
	if a != b && !(jsonEmpty(a) && jsonEmpty(b)) {
		return path
	}
	return ""
}

func merge3(base, mine, theirs Config, preferMine bool) (Config, []MergeConflict, error) {
	bj, errB := base.Marshal()
	mj, errM := mine.Marshal()
	tj, errT := theirs.Marshal()
	for _, err := range []error{errB, errM, errT} {
		if err != nil {
			return Config{}, nil, err
		}
	}
	switch {
	case string(mj) == string(bj):
		return theirs.Clone(), nil, nil
	case string(tj) == string(bj), string(mj) == string(tj):
		return mine.Clone(), nil, nil
	}
	bt := buildMergeTree(base.RenderSet())
	mt, err := mergeInput(mine, "the candidate configuration")
	if err != nil {
		return Config{}, nil, err
	}
	tt, err := mergeInput(theirs, "the committed configuration")
	if err != nil {
		return Config{}, nil, err
	}
	run := func(mineFirst bool) (*merger, []string) {
		mg := &merger{preferMine: preferMine, mineFirst: mineFirst, gaps: map[string]string{}, orders: map[string][][]string{}, paths: map[string]string{}}
		return mg, mg.merge(bt, mt, tt, nil, "").lines(nil, nil)
	}
	mg, lines := run(false)
	if len(mg.conflicts) > 0 && !preferMine {
		return Config{}, sortConflicts(mg.conflicts), nil
	}
	notes := mg.conflicts
	var found []MergeConflict
	linePath := func(line string) string {
		fields := strings.Fields(line)
		if len(fields) > 1 && (fields[0] == "set" || fields[0] == "deactivate") {
			fields = fields[1:]
		}
		return strings.Join(fields, " ")
	}
	merged, err := loadMergeLines(lines)
	if err != nil {
		return Config{}, nil, fmt.Errorf("the changes cannot be combined: %w", err)
	}
	// The statements of a logical system are read back the way they were
	// written: without those that only the root system sets.
	merged.lsysLocal = mine.lsysLocal
	got := buildMergeTree(merged.RenderSet())
	have := stringSet(got.lines(nil, nil))
	want := stringSet(lines)
	mineLines := stringSet(mt.lines(nil, nil))
	dropped := false
	for _, line := range lines {
		if have[line] {
			continue
		}
		dropped = true
		if preferMine && !mineLines[line] {
			notes = append(notes, MergeConflict{Path: linePath(line), Reason: mergeSingleValue})
			continue
		}
		found = append(found, MergeConflict{Path: linePath(line), Reason: mergeSingleValue})
	}
	for _, line := range got.lines(nil, nil) {
		if !want[line] {
			found = append(found, MergeConflict{Path: linePath(line), Reason: mergeSideEffect})
		}
	}
	for id, seqs := range mg.orders {
		n := got.find(id)
		if n == nil {
			continue
		}
		keys := n.keys()
		inKeys := stringSet(keys)
		for _, seq := range seqs {
			if !sameStrings(restrict(keys, stringSet(seq)), restrict(seq, inKeys)) {
				found = append(found, MergeConflict{Path: mg.paths[id], Reason: mergeOrderLost})
				break
			}
		}
	}
	if len(mg.gaps) > 0 {
		_, swapped := run(true)
		other, err := loadMergeLines(swapped)
		other.lsysLocal = mine.lsysLocal
		if err == nil {
			other.NATRules = natRulesOrderedLike(other.NATRules, merged.NATRules)
		}
		if err != nil || other.RenderSet() != merged.RenderSet() {
			var tree *mergeNode
			if err == nil {
				tree = buildMergeTree(other.RenderSet())
			}
			var at []MergeConflict
			for id, path := range mg.gaps {
				a := got.find(id)
				var b *mergeNode
				if tree != nil {
					b = tree.find(id)
				}
				if a == nil || b == nil || !sameStrings(restrict(a.keys(), stringSet(b.keys())), restrict(b.keys(), stringSet(a.keys()))) {
					at = append(at, MergeConflict{Path: path, Reason: mergeSamePosition})
				}
			}
			if len(at) == 0 && !dropped {
				for _, path := range mg.gaps {
					at = append(at, MergeConflict{Path: path, Reason: mergeSamePosition})
				}
			}
			if preferMine {
				notes = append(notes, at...)
			} else {
				found = append(found, at...)
			}
		}
	}
	if len(found) > 0 {
		if preferMine {
			found = sortConflicts(found)
			return Config{}, nil, fmt.Errorf("the changes cannot be combined: %s", found[0])
		}
		return Config{}, sortConflicts(found), nil
	}
	return merged, sortConflicts(notes), nil
}

func sortConflicts(in []MergeConflict) []MergeConflict {
	seen := map[MergeConflict]bool{}
	var out []MergeConflict
	for _, c := range in {
		if c.Path == "" {
			c.Path = "configuration"
		}
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}
