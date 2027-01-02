package daemon

import (
	"bytes"
	"io"
	"log"
	"os"
	"path/filepath"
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

func TestCommitRejectsIPsecSettingsVPPCannotExpress(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	executeAll(t, e,
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set interfaces host-eth1 unit 0 zone trust",
		"set interfaces host-eth2 unit 0 zone untrust",
		"set interfaces st0 tunnel source 192.0.2.1 destination 198.51.100.2",
		"set interfaces st0 unit 0 zone untrust",
		"set security ike proposal ike_prop encryption-algorithm aes-256-cbc hash-algorithm sha-384 dh-group group15",
		"set security ike policy ike_pol proposals ike_prop pre-shared-key test-psk-12345",
		"set security ike gateway site_b_gw ike-policy ike_pol local-interface host-eth2 local-address 192.0.2.1 remote-address 198.51.100.2 initiator",
		"set security ipsec proposal esp_prop protocol esp encryption-algorithm aes-gcm-256 authentication-algorithm none lifetime-seconds 1800",
		"set security ipsec policy ipsec_pol proposals esp_prop",
		"set security ipsec vpn site_b bind-interface st0.0 ike gateway site_b_gw ike ipsec-policy ipsec_pol traffic-selector local 192.0.2.0/24 remote 198.51.100.0/24 initiate",
		"commit",
	)
	for _, tc := range []struct {
		set, undo, want string
	}{
		{"set security ipsec policy ipsec_pol perfect-forward-secrecy keys group14",
			"delete security ipsec policy ipsec_pol perfect-forward-secrecy",
			"security ipsec policy ipsec_pol perfect-forward-secrecy keys group14 cannot be applied"},
		{"set security ike proposal ike_prop lifetime-seconds 3600",
			"delete security ike proposal ike_prop lifetime-seconds",
			"security ike proposal ike_prop lifetime-seconds 3600 cannot be applied"},
	} {
		executeAll(t, e, tc.set)
		if _, err := e.Execute("commit check", "configure"); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: %v", tc.set, err)
		}
		executeAll(t, e, tc.undo, "commit check")
	}
	executeAll(t, e,
		"set security ike proposal ike_alt encryption-algorithm aes-128-cbc hash-algorithm sha-256 dh-group group14",
		"set security ike policy ike_pol proposals ike_alt",
	)
	if _, err := e.Execute("commit", "configure"); err == nil || !strings.Contains(err.Error(), "security ike policy ike_pol has 2 proposals") {
		t.Fatalf("second IKE proposal: %v", err)
	}
	if got := dp.applied.EffectiveIPsecProfiles(); len(got) != 1 || got[0].ESPLifetimeSeconds != 1800 {
		t.Fatalf("data plane profile: %+v", got)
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
		"set interfaces st0 tunnel source 192.0.2.1 destination 198.51.100.2",
		"set interfaces st0 unit 0 zone untrust",
		"set security screen ids-option edge tcp syn-flood attack-threshold 100 timeout 60",
		"set security screen ids-option edge icmp ping-of-death",
		"set security screen ids-option edge ip spoofing",
		"set security zones security-zone untrust screen edge",
		"set security ike proposal ike_prop encryption-algorithm aes-256-cbc hash-algorithm sha-384 dh-group group15 lifetime-seconds 7200",
		"set security ike policy ike_pol proposals ike_prop pre-shared-key test-psk-12345",
		"set security ike gateway site_b_gw ike-policy ike_pol local-interface host-eth2 local-address 192.0.2.1 remote-address 198.51.100.2",
		"set security ipsec proposal esp_prop protocol esp encryption-algorithm aes-gcm-256 authentication-algorithm none",
		"set security ipsec policy ipsec_pol proposals esp_prop perfect-forward-secrecy keys group15",
		"set security ipsec vpn site_b bind-interface st0.0 ike gateway site_b_gw ike ipsec-policy ipsec_pol traffic-selector local 192.0.2.0/24 remote 198.51.100.0/24",
		"set security flow traceoptions file /tmp/flow.log",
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
		"warning: stored configuration: security ike proposal ike_prop lifetime-seconds 7200 cannot be applied",
		"warning: stored configuration: security ipsec policy ipsec_pol perfect-forward-secrecy keys group15 cannot be applied",
		"warning: stored configuration: security flow traceoptions file /tmp/flow.log must be a file directly in /var/log/arca-firewall",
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
		"delete security ike proposal ike_prop lifetime-seconds",
		"delete security ipsec policy ipsec_pol perfect-forward-secrecy",
		"delete security flow traceoptions",
		"commit",
	)
}

func TestCommitRejectsVerdictCommandThatOthersCanReplace(t *testing.T) {
	e, _, dir := newInlineTestEngine(t)
	script := writeVerdictScript(t, dir, "echo allow")
	cmds := inlineTestConfig(dir, "drop", "100")
	for i, cmd := range cmds {
		if strings.HasPrefix(cmd, "set suricata verdict-command ") {
			cmds[i] = "set suricata verdict-command " + script
		}
	}
	executeAll(t, e, cmds...)
	executeAll(t, e, "commit check")

	link := filepath.Join(dir, "verdict-link")
	if err := os.Symlink(script, link); err != nil {
		t.Fatal(err)
	}
	executeAll(t, e, "set suricata verdict-command "+link)
	if _, err := e.Execute("commit check", "configure"); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("symlinked verdict-command: %v", err)
	}

	executeAll(t, e, "set suricata verdict-command "+script)
	if err := os.Chmod(script, 0777); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Fatalf("world-writable verdict-command: %v", err)
	}
	if err := os.Chmod(script, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute("commit", "configure"); err == nil || !strings.Contains(err.Error(), filepath.Base(dir)+" is writable by group or others") {
		t.Fatalf("verdict-command in a world-writable directory: %v", err)
	}
}
