package dataplane

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func ipsecRecorder(calls *[]string) func(string, ...string) ([]byte, error) {
	return func(name string, args ...string) ([]byte, error) {
		call := name + " " + strings.Join(args, " ")
		*calls = append(*calls, call)
		if strings.HasPrefix(call, "vppctl show interface") {
			return []byte("host-eth1 1 up\nhost-eth2 2 up\nst0 3 up\nipsec-legacy 4 up\n"), nil
		}
		return nil, nil
	}
}

func TestIPsecProposalLifetimeIsAppliedAsChildSALifetime(t *testing.T) {
	c := ikeVPNDataplaneConfig(t)
	if err := c.ApplyConfigLine("set security ipsec proposal esp_prop lifetime-seconds 1800"); err != nil {
		t.Fatal(err)
	}
	c.Normalize()
	var calls []string
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: ipsecRecorder(&calls)}
	if err := d.reconcileIPsec(c, config.NewDefault()); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	// ikev2 profile set <id> sa-lifetime <seconds> <jitter> <handover> <max bytes>
	want := "vppctl ikev2 profile set site_b sa-lifetime 1800 10 30 0"
	if strings.Count(joined, want+"\n") != 1 {
		t.Fatalf("want exactly one %q:\n%s", want, joined)
	}
	if strings.Index(joined, want) > strings.Index(joined, "vppctl ikev2 initiate sa-init site_b") {
		t.Fatalf("lifetime must be set before the SA is initiated:\n%s", joined)
	}
}

func TestIPsecLifetimeChangeReconfiguresTheProfile(t *testing.T) {
	prev := ikeVPNDataplaneConfig(t)
	next := prev.Clone()
	if err := next.ApplyConfigLine("set security ipsec proposal esp_prop lifetime-seconds 7200"); err != nil {
		t.Fatal(err)
	}
	next.Normalize()
	var calls []string
	runner := ipsecRecorder(&calls)
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: func(name string, args ...string) ([]byte, error) {
		if name == "vppctl" && strings.Join(args, " ") == "show ikev2 profile" {
			return []byte("profile site_b\n"), nil
		}
		return runner(name, args...)
	}}
	if err := d.reconcileIPsec(next, prev); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	if !strings.Contains(joined, "vppctl ikev2 profile set site_b sa-lifetime 7200 10 30 0") {
		t.Fatalf("changed lifetime not applied:\n%s", joined)
	}
}

func TestLegacyIPsecProfileWithoutLifetimeKeepsVPPDefault(t *testing.T) {
	c := sampleConfig(t)
	c.IPsecProfiles = []config.IPsecProfile{{
		Name: "legacy", Zone: "untrust", Interface: "host-eth2",
		LocalAddress: "192.0.2.1", RemoteAddress: "198.51.100.2",
		LocalTrafficSelector: "10.0.0.0/24", RemoteTrafficSelector: "10.1.0.0/24",
		PreSharedKey: "legacy-psk-12345",
	}}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	var calls []string
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: ipsecRecorder(&calls)}
	if err := d.reconcileIPsec(c, config.NewDefault()); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	if !strings.Contains(joined, "vppctl ikev2 profile add legacy") {
		t.Fatalf("legacy profile not configured:\n%s", joined)
	}
	if strings.Contains(joined, "sa-lifetime") {
		t.Fatalf("a profile without a configured lifetime must not set one:\n%s", joined)
	}
}
