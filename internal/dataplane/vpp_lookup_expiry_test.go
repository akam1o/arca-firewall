package dataplane

import (
	"os"
	"strings"
	"testing"
)

func TestVPPRuleIndexAndIncrementalSessionExpiryHooks(t *testing.T) {
	data, err := os.ReadFile("../../vpp-plugin/arca_fw.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, want := range []string{
		"pair_rule_head[ARCA_MAX_ZONES + 1][ARCA_MAX_ZONES + 1]",
		"rule_index_build", "rule_next[ARCA_MAX_RULES]",
		"pair_rule_head[from_zone][to_zone]",
		"ARCA_CLEANUP_BATCH 32", "cleanup_cursor",
		"fw_sessions_cleanup_step", "last_cleanup",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("vpp plugin missing lookup/expiry hook %q", want)
		}
	}
}
