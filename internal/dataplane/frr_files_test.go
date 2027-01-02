package dataplane

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestFRRReloadCommandMustNotBeReplaceableByOthers(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "frr-reload")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(script, 0755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "frr-reload-link")
	if err := os.Symlink(script, link); err != nil {
		t.Fatal(err)
	}
	d := NewVPPDataPlane()
	d.Runner = func(name string, args ...string) ([]byte, error) {
		return []byte("zebra"), nil
	}
	cfg := config.Config{Routing: &config.RoutingConfig{FRR: config.FRRConfig{Enabled: true, ReloadCommand: script}}}
	if row := d.frrCapability(cfg); !row.Required || !row.Available {
		t.Fatalf("private reload command: %+v", row)
	}
	reject := func(command, want string) {
		t.Helper()
		cfg.Routing.FRR.ReloadCommand = command
		row := d.frrCapability(cfg)
		if row.Available || !strings.Contains(row.Reason, "routing frr reload-command "+command+" "+want) {
			t.Fatalf("%s: %+v", command, row)
		}
	}
	reject(link, "is a symbolic link")
	reject("frr-reload", "must be an absolute path")
	reject(filepath.Join(dir, "missing"), "does not exist")
	if err := os.Chmod(script, 0777); err != nil {
		t.Fatal(err)
	}
	reject(script, "is writable by group or others")
	if err := os.Chmod(script, 0644); err != nil {
		t.Fatal(err)
	}
	reject(script, "is not executable")
}

func TestFRRConfigIsWrittenThroughAPrivateTemporaryFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "frr.conf")
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	// The name the configuration used to be staged under.
	if err := os.Symlink(victim, target+".tmp"); err != nil {
		t.Fatal(err)
	}
	var calls []string
	d := NewVPPDataPlane()
	d.Runner = func(name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil, nil
	}
	cfg := config.NewDefault()
	cfg.Hostname = "fw1"
	cfg.Routing = &config.RoutingConfig{FRR: config.FRRConfig{Enabled: true, ConfigFile: target, ReloadCommand: "/usr/lib/frr/frr-reload.py"}}
	if err := d.applyRouting(cfg, config.NewDefault()); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(victim); err != nil || string(got) != "untouched" {
		t.Fatalf("file behind the planted link was written: %q %v", got, err)
	}
	info, err := os.Lstat(target)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatalf("frr config: %v %v", info, err)
	}
	if got, err := os.ReadFile(target); err != nil || !strings.Contains(string(got), "hostname fw1") {
		t.Fatalf("frr config content: %q %v", got, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != "frr.conf" && e.Name() != "frr.conf.tmp" {
			t.Errorf("left behind %s", e.Name())
		}
	}
	if len(calls) != 1 || calls[0] != "/usr/lib/frr/frr-reload.py --reload "+target {
		t.Fatalf("reload calls: %q", calls)
	}
}
