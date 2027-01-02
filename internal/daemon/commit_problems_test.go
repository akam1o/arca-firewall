package daemon

import (
	"bytes"
	"io"
	"log"
	"os"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func executeAll(t *testing.T, e *Engine, cmds ...string) {
	t.Helper()
	for _, cmd := range cmds {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
}

func TestCommitRejectsUnenforcedScreenOptionByName(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	executeAll(t, e,
		"set security zones security-zone untrust",
		"set interfaces eth2 zone untrust",
		"set security screen ids-option edge tcp land",
		"set security screen ids-option edge icmp ping-of-death",
		"set security zones security-zone untrust screen edge",
	)
	applied := dp.applyCalls
	for _, cmd := range []string{"commit check", "commit", "commit confirmed 1"} {
		_, err := e.Execute(cmd, "configure")
		if err == nil || !strings.Contains(err.Error(), "security screen ids-option edge icmp ping-of-death is not enforced by the data plane") {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	if dp.applyCalls != applied {
		t.Fatalf("rejected commit reached the data plane (%d -> %d applies)", applied, dp.applyCalls)
	}
	out, err := e.Execute("show security screen", "configure")
	if err != nil || !strings.Contains(out, "icmp ping-of-death (not enforced)") || strings.Contains(out, "tcp land (not enforced)") {
		t.Fatalf("candidate screen listing: %q %v", out, err)
	}
	executeAll(t, e, "delete security screen ids-option edge icmp ping-of-death", "commit")
	if p := dp.applied.ScreenProfiles["edge"]; p == nil || !p.TCPLand || p.ICMPPingOfDeath {
		t.Fatalf("applied profile: %+v", p)
	}
}

func TestStoredConfigurationWithUnenforcedSettingsLoadsAndWarns(t *testing.T) {
	e, _ := newTestEngine(t, &fakeDP{})
	stored := config.NewDefault()
	for _, line := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set interfaces host-eth1 unit 0 zone trust",
		"set interfaces host-eth2 unit 0 zone untrust",
		"set security screen ids-option edge tcp syn-flood attack-threshold 100 timeout 60",
		"set security screen ids-option edge icmp ping-of-death",
		"set security screen ids-option edge ip spoofing",
		"set security zones security-zone untrust screen edge",
	} {
		if err := stored.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	data, err := stored.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.ConfigPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(e.StatePath); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}

	var logged bytes.Buffer
	dp := &fakeDP{}
	restarted, err := NewEngine(e.ConfigPath, e.StatePath, e.HookDir, dp, log.New(&logged, "", 0))
	if err != nil {
		t.Fatalf("daemon start with a stored configuration: %v", err)
	}
	if p := dp.applied.ScreenProfiles["edge"]; p == nil || !p.ICMPPingOfDeath || !p.IPSpoofing || dp.applied.ZoneScreens["untrust"] != "edge" {
		t.Fatalf("stored configuration was not applied: %+v", dp.applied.ScreenProfiles)
	}
	for _, want := range []string{
		"warning: stored configuration: security screen ids-option edge tcp syn-flood timeout is not enforced",
		"warning: stored configuration: security screen ids-option edge icmp ping-of-death is not enforced",
		"warning: stored configuration: security screen ids-option edge ip spoofing is not enforced",
	} {
		if !strings.Contains(logged.String(), want) {
			t.Errorf("startup log misses %q:\n%s", want, logged.String())
		}
	}
	out, err := restarted.Execute("show security screen", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"tcp syn-flood attack-threshold 100 (timeout not enforced)", "icmp ping-of-death (not enforced)", "ip spoofing (not enforced)"} {
		if !strings.Contains(out, want) {
			t.Errorf("show security screen misses %q:\n%s", want, out)
		}
	}

	// The configuration stays editable, but the next commit has to clean up.
	restarted.Logger = log.New(io.Discard, "", 0)
	executeAll(t, restarted, "set system hostname fw-upgraded")
	if _, err := restarted.Execute("commit", "configure"); err == nil || !strings.Contains(err.Error(), "icmp ping-of-death is not enforced") {
		t.Fatalf("commit on top of the stored configuration: %v", err)
	}
	executeAll(t, restarted,
		"delete security screen ids-option edge icmp ping-of-death",
		"delete security screen ids-option edge ip spoofing",
		"delete security screen ids-option edge tcp syn-flood",
		"set security screen ids-option edge tcp syn-flood attack-threshold 100",
		"commit",
	)
}
