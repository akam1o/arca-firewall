package dataplane

import (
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
