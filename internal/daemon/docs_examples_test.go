package daemon

import (
	"io"
	"log"
	"os"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func extractSetBlocks(markdown string) []string {
	var blocks []string
	lines := strings.Split(markdown, "\n")
	inFence := false
	var cur []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			if inFence {
				if len(cur) > 0 && strings.HasPrefix(strings.TrimSpace(cur[0]), "set ") {
					blocks = append(blocks, strings.Join(cur, "\n"))
				}
				cur = nil
				inFence = false
			} else {
				inFence = true
				cur = nil
			}
			continue
		}
		if inFence {
			cur = append(cur, line)
		}
	}
	return blocks
}

func TestDeploymentExampleConfigsPassCommitCheck(t *testing.T) {
	for _, path := range []string{"../../docs/deployment-examples.md", "../../docs/deployment-examples.ja.md"} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("missing %s: %v", path, err)
		}
		blocks := extractSetBlocks(string(data))
		if len(blocks) == 0 {
			t.Fatalf("%s has no set-command blocks", path)
		}
		for i, block := range blocks {
			dp := &fakeDP{}
			e, _ := newTestEngine(t, dp)
			e.Logger = log.New(io.Discard, "", 0)
			if _, err := e.LoadFor("", "load set", block); err != nil {
				t.Fatalf("%s example #%d load set failed: %v\n%s", path, i+1, err, block)
			}
			if out, err := e.Execute("commit check", "configure"); err != nil {
				t.Fatalf("%s example #%d commit check failed: %v (%s)\n%s", path, i+1, err, out, block)
			}
		}
	}
}

// A private commit merges statement by statement. The documented example
// configurations have to be ones it can merge with another commit.
func TestDeploymentExampleConfigsMergeWithAnotherCommit(t *testing.T) {
	for _, path := range []string{"../../docs/deployment-examples.md", "../../docs/deployment-examples.ja.md"} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("missing %s: %v", path, err)
		}
		for i, block := range extractSetBlocks(string(data)) {
			base := config.NewDefault()
			mine := base.Clone()
			if err := mine.ApplyConfigContent(block); err != nil {
				t.Fatalf("%s example #%d: %v", path, i+1, err)
			}
			mine.EnsureDefaults()
			mine.Normalize()
			theirs := base.Clone()
			if err := theirs.ApplyConfigLine("set security zones security-zone added-by-another-commit"); err != nil {
				t.Fatal(err)
			}
			merged, conflicts, err := config.Merge3(base, mine, theirs)
			if err != nil || len(conflicts) != 0 {
				t.Fatalf("%s example #%d does not merge: %v %v", path, i+1, err, conflicts)
			}
			have := map[string]bool{}
			for _, line := range strings.Split(merged.RenderSet(), "\n") {
				have[line] = true
			}
			for _, line := range strings.Split(mine.RenderSet(), "\n") {
				if !have[line] {
					t.Fatalf("%s example #%d: the merge lost %q", path, i+1, line)
				}
			}
			if !have["set security zones security-zone added-by-another-commit"] {
				t.Fatalf("%s example #%d: the merge lost the other commit", path, i+1)
			}
		}
	}
}
