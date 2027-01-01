package daemon

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var mdLinkRe = regexp.MustCompile(`\]\(([^)#]+\.md)\)`)

func TestDocsV0491IndexCoversAllGuidesAndValidLinks(t *testing.T) {
	docsDir := "../../docs"
	entries, err := os.ReadDir(docsDir)
	if err != nil {
		t.Fatalf("read docs dir: %v", err)
	}

	readDoc := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(docsDir, name))
		if err != nil {
			t.Fatalf("missing %s: %v", name, err)
		}
		return string(b)
	}

	indexEN := readDoc("README.md")
	indexJA := readDoc("README.ja.md")

	for _, want := range []string{"Installation", "Configuration", "Operations", "Automation", "Reference", "feature-matrix.md", "cli-comparison.md", "deployment-examples.md"} {
		if !strings.Contains(indexEN, want) {
			t.Errorf("docs/README.md missing %q", want)
		}
	}
	for _, want := range []string{"導入", "設定", "運用", "自動化", "リファレンス", "feature-matrix.ja.md", "cli-comparison.ja.md", "deployment-examples.ja.md"} {
		if !strings.Contains(indexJA, want) {
			t.Errorf("docs/README.ja.md missing %q", want)
		}
	}

	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".md") || name == "README.md" || name == "README.ja.md" {
			continue
		}
		if strings.HasSuffix(name, ".ja.md") {
			if !strings.Contains(indexJA, "("+name+")") {
				t.Errorf("docs/README.ja.md does not index %s", name)
			}
		} else {
			if !strings.Contains(indexEN, "("+name+")") {
				t.Errorf("docs/README.md does not index %s", name)
			}
		}
	}

	// Verify all relative markdown links in the new v0.49.1 guides resolve.
	for _, doc := range []string{
		"README.md", "README.ja.md",
		"feature-matrix.md", "feature-matrix.ja.md",
		"cli-comparison.md", "cli-comparison.ja.md",
		"deployment-examples.md", "deployment-examples.ja.md",
	} {
		text := readDoc(doc)
		for _, m := range mdLinkRe.FindAllStringSubmatch(text, -1) {
			target := m[1]
			if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
				continue
			}
			full := filepath.Join(docsDir, target)
			if _, err := os.Stat(full); err != nil {
				t.Errorf("%s has broken link %q: %v", doc, target, err)
			}
		}
	}
}

func TestDocsV0491FeatureMatrixAndCLIComparison(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("missing %s: %v", path, err)
		}
		return string(b)
	}

	commonMatrix := []string{
		"v0.49.1", "L0", "L1", "L2", "L3", "L4", "L5", "L6",
		"Experimental", "NOT_RUN", "SKIP", "Debian 12", "Debian 13", "VPP 26.10",
		"GoVPP", "IPS", "HA", "NAT64", "QoS", "DHCP", "WireGuard", "168",
	}
	for path, extra := range map[string][]string{
		"../../docs/feature-matrix.md":    {"Historical lab measurements", "Support levels", "Limitations"},
		"../../docs/feature-matrix.ja.md": {"過去のラボ測定記録", "サポート区分", "制約"},
	} {
		text := read(path)
		for _, want := range append(append([]string(nil), commonMatrix...), extra...) {
			if !strings.Contains(text, want) {
				t.Errorf("%s missing %q", path, want)
			}
		}
		if strings.Count(text, "\n|") < 25 {
			t.Errorf("%s expected comprehensive feature matrix tables", path)
		}
	}

	commonCLI := []string{
		"v0.49.1", "arcafwctl", "Junos SRX", "arca-router",
		"rollback load", "commit confirmed", "load override", "commit check detail",
		"rollback rescue", "security nat source rule-set",
	}
	for path, extra := range map[string][]string{
		"../../docs/cli-comparison.md":    {"Canonical syntax", "Legacy shorthand"},
		"../../docs/cli-comparison.ja.md": {"標準構文", "旧短縮構文"},
	} {
		text := read(path)
		for _, want := range append(append([]string(nil), commonCLI...), extra...) {
			if !strings.Contains(text, want) {
				t.Errorf("%s missing %q", path, want)
			}
		}
	}
}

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

func TestDocsV0491DeploymentExamplesValidateInEngine(t *testing.T) {
	for _, path := range []string{"../../docs/deployment-examples.md", "../../docs/deployment-examples.ja.md"} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("missing %s: %v", path, err)
		}
		blocks := extractSetBlocks(string(data))
		if len(blocks) < 6 {
			t.Fatalf("%s expected at least 6 set-command blocks, got %d", path, len(blocks))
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
