package daemon

import (
	"os"
	"strings"
	"testing"
)

func TestFeatureReviewDocumentCoversTraceGapsAndEvidence(t *testing.T) {
	common := []string{
		"v0.48.26", "L0", "L1", "L2", "L3", "L4", "NOT_RUN", "Experimental",
		"IPS", "Binary API", "go.mod", "GoVPP", "vpp-binary-api-validation",
		"vpp-ips-live-validation", "168", "v0.49.1",
	}
	docs := map[string][]string{
		"../../docs/feature-review.md":    append(append([]string(nil), common...), "Remaining work", "diagnostics", "stubs"),
		"../../docs/feature-review.ja.md": append(append([]string(nil), common...), "残課題", "診断", "空実装"),
	}
	for path, wants := range docs {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("missing %s: %v", path, err)
		}
		text := string(data)
		for _, want := range wants {
			if !strings.Contains(text, want) {
				t.Errorf("%s missing review item %q", path, want)
			}
		}
		if strings.Count(text, "| --- |") < 1 || strings.Count(text, "\n|") < 10 {
			t.Errorf("%s missing feature trace matrix table", path)
		}
	}
}
