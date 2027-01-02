package dataplane

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestDriftUnknownAndIndependentTargets(t *testing.T) {
	cfg := config.NewDefault()
	path := filepath.Join(t.TempDir(), "frr.conf")
	// /bin/sh is a symbolic link on most Linux systems and not a valid reload command.
	reload, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Routing = &config.RoutingConfig{FRR: config.FRRConfig{Enabled: true, ConfigFile: path, ReloadCommand: reload}}
	if err := os.WriteFile(path, []byte(renderFRRForApply(cfg)), 0600); err != nil {
		t.Fatal(err)
	}
	d := NewVPPDataPlane()
	defer d.Close()
	diff := "unexpected error"
	d.Runner = func(name string, args ...string) ([]byte, error) {
		switch name {
		case d.VppctlPath:
			return []byte("unknown input"), nil
		case d.NftPath:
			return nil, os.ErrPermission
		case "unshare":
			return []byte("table inet " + LocalManagementTable + " {\n}\n"), nil
		case d.VtyshPath:
			return []byte("zebra"), nil
		case config.DefaultFRRReloadCommand:
			if args[0] != "--test" {
				t.Fatal(args)
			}
			return []byte(diff), nil
		default:
			t.Fatalf("unexpected command %s", name)
			return nil, nil
		}
	}
	rows := d.ConfigurationDrift(cfg)
	if len(rows) != 4 || rows[0].Error == "" || rows[1].Error == "" || rows[2].Actual != rows[2].Expected || rows[3].Error == "" {
		t.Fatal(rows)
	}
	diff = "Lines To Add\nsecret"
	live := d.frrDrift(cfg)[1]
	if live.Error != "" || live.Actual == live.Expected || strings.Contains(live.Actual, "secret") {
		t.Fatal(live)
	}
}
