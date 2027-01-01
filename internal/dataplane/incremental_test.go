package dataplane

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestApplyUsesIncrementalUpdateAfterInitialLoad(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "vpp.conf")
	var calls []string
	d := &VPPDataPlane{
		VppctlPath:           "vppctl",
		NftPath:              "nft",
		ConntrackPath:        "conntrack",
		ConfigPath:           cfgPath,
		FailClosedConfigPath: filepath.Join(dir, "failclosed.conf"),
		Runner: func(name string, args ...string) ([]byte, error) {
			call := name + " " + strings.Join(args, " ")
			calls = append(calls, call)
			if strings.HasPrefix(call, "vppctl arca-fw load ") || strings.HasPrefix(call, "vppctl arca-fw update ") {
				return []byte("OK\n"), nil
			}
			return []byte(""), nil
		},
	}
	c := sampleConfig(t)
	if err := d.Apply(c, config.NewDefault()); err != nil {
		t.Fatal(err)
	}
	foundLoad := false
	for _, call := range calls {
		if strings.HasPrefix(call, "vppctl arca-fw load "+cfgPath) {
			foundLoad = true
		}
		if strings.HasPrefix(call, "vppctl arca-fw update ") {
			t.Fatalf("first apply should use load, got %v", calls)
		}
	}
	if !foundLoad {
		t.Fatalf("first apply did not load plugin config: %v", calls)
	}
	calls = nil
	c2 := c.Clone()
	c2.Hostname = "changed"
	if err := c2.ApplyConfigLine("set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 80"); err != nil {
		t.Fatal(err)
	}
	if err := c2.ApplyConfigLine("set security policies from-zone trust to-zone untrust policy allow-web then permit"); err != nil {
		t.Fatal(err)
	}
	c2.Normalize()
	if err := c2.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := d.Apply(c2, c); err != nil {
		t.Fatal(err)
	}
	foundUpdate := false
	for _, call := range calls {
		if strings.Contains(call, "vppctl arca-fw load ") {
			t.Fatalf("subsequent apply should use incremental update, got %v", calls)
		}
		if strings.HasPrefix(call, "vppctl arca-fw update "+cfgPath) {
			foundUpdate = true
		}
	}
	if !foundUpdate {
		t.Fatalf("subsequent apply missing incremental update: %v", calls)
	}
}

func TestPluginIncrementalReloadAndLowContentionHooks(t *testing.T) {
	data, err := os.ReadFile("../../vpp-plugin/arca_fw.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, want := range []string{
		"load_config_file (const char *path, char *err, int err_len, int incremental)",
		`unformat (input, "update %s", &path)`,
		"rule_cfg_equal",
		"nat_cfg_equal",
		"rule-changed",
		"nat-changed",
		"nat_cfg_equal (&old_nat[i], &next->nat[r->index])",
		"clib_spinlock_lock (&shd->lock);",
		"clib_mem_free (tmp);",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("vpp-plugin/arca_fw.c missing %q", want)
		}
	}
	// Statistics collection must not take all shard locks at once.
	section := func(startMarker, endMarker string) string {
		start := strings.Index(src, startMarker)
		if start < 0 {
			t.Fatalf("%s not found", startMarker)
		}
		rest := src[start+len(startMarker):]
		end := strings.Index(rest, endMarker)
		if end < 0 {
			t.Fatalf("%s not found after %s", endMarker, startMarker)
		}
		return rest[:end]
	}
	if strings.Contains(section("show_rules (vlib_main_t *vm)", "show_sessions (vlib_main_t *vm)"), "lock_all_shards") {
		t.Fatal("show_rules must snapshot per shard instead of locking all shards")
	}
	if strings.Contains(section("show_sessions (vlib_main_t *vm)", "export_sessions (vlib_main_t *vm)"), "lock_all_shards") {
		t.Fatal("show_sessions must snapshot per shard instead of locking all shards")
	}
	if strings.Contains(section("export_sessions (vlib_main_t *vm)", "reset_sessions_silent"), "lock_all_shards") {
		t.Fatal("export_sessions must snapshot per shard instead of locking all shards")
	}
}
