package dataplane

import (
	"os"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestFRRCapabilities(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	d := NewVPPDataPlane()
	daemons := "zebra"
	d.Runner = func(name string, args ...string) ([]byte, error) {
		if name != "vtysh" || strings.Join(args, " ") != "-c show daemons" {
			t.Fatalf("unexpected command %s %v", name, args)
		}
		return []byte(daemons), nil
	}
	cfg := config.Config{Routing: &config.RoutingConfig{FRR: config.FRRConfig{Enabled: true, ReloadCommand: path}, BGP: &config.BGPConfig{LocalAS: 64512}, OSPF: &config.OSPFConfig{RouterID: "192.0.2.1"}, BFD: &config.BFDConfig{Enabled: true}}}
	row := d.frrCapability(cfg)
	if !row.Required || row.Available || row.Reason != "bgpd not running, ospfd not running, bfdd not running" {
		t.Fatal(row)
	}
	daemons += " bgpd ospfd bfdd"
	if row = d.frrCapability(cfg); !row.Available {
		t.Fatal(row)
	}
	cfg.Routing.FRR.ReloadCommand = t.TempDir()
	if row = d.frrCapability(cfg); row.Available || !strings.Contains(row.Reason, "reload-command") {
		t.Fatal(row)
	}
}
