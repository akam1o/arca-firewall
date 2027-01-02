package daemon

import (
	"io"
	"log"
	"os"
	"strings"
	"testing"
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
