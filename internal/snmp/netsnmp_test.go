package snmp

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestSNMPv3NetSNMPManagerInterop queries the agent with the net-snmp snmpget
// command when it is installed. An authentication protocol that the installed
// net-snmp does not know is skipped.
func TestSNMPv3NetSNMPManagerInterop(t *testing.T) {
	snmpget, err := exec.LookPath("snmpget")
	if err != nil {
		t.Skip("net-snmp snmpget is not installed")
	}
	agent, _ := startTestAgent(t, testSNMPConfig())
	dir := t.TempDir()
	run := func(t *testing.T, args ...string) (string, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		full := append([]string{"-v3", "-On", "-r", "0", "-t", "3"}, args...)
		full = append(full, "udp:"+agent.Addr(), ".1.3.6.1.4.1.32473.1.1.0", ".1.3.6.1.4.1.32473.2.2.0")
		cmd := exec.CommandContext(ctx, snmpget, full...)
		cmd.Env = append(os.Environ(), "SNMPCONFPATH="+dir, "SNMP_PERSISTENT_DIR="+dir, "HOME="+dir, "MIBS=", "MIBDIRS="+dir)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	cases := []struct {
		name string
		args []string
	}{
		{"SHA authNoPriv", []string{"-u", "sha-auth", "-l", "authNoPriv", "-a", "SHA", "-A", "authpass123"}},
		{"SHA authPriv AES", []string{"-u", "sha-priv", "-l", "authPriv", "-a", "SHA", "-A", "authpass123", "-x", "AES", "-X", "privpass123"}},
		{"SHA-256 authNoPriv", []string{"-u", "sha256-auth", "-l", "authNoPriv", "-a", "SHA-256", "-A", "authpass123"}},
		{"SHA-256 authPriv AES", []string{"-u", "sha256-priv", "-l", "authPriv", "-a", "SHA-256", "-A", "authpass123", "-x", "AES", "-X", "privpass123"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := run(t, tc.args...)
			if strings.Contains(out, "Invalid authentication protocol") {
				t.Skip("the installed snmpget does not support this authentication protocol")
			}
			if err != nil {
				t.Fatalf("snmpget: %v\n%s", err, out)
			}
			if !strings.Contains(out, `.1.3.6.1.4.1.32473.1.1.0 = STRING: "arca-firewall"`) || !strings.Contains(out, ".1.3.6.1.4.1.32473.2.2.0 = Counter32: 42") {
				t.Fatalf("unexpected snmpget output:\n%s", out)
			}
		})
	}
	t.Run("wrong authentication password", func(t *testing.T) {
		before := agent.stats.wrongDigests.Load()
		out, err := run(t, "-u", "sha-auth", "-l", "authNoPriv", "-a", "SHA", "-A", "not-the-password")
		if err == nil || strings.Contains(out, "arca-firewall") {
			t.Fatalf("snmpget succeeded with a wrong password:\n%s", out)
		}
		if agent.stats.wrongDigests.Load() == before {
			t.Fatalf("usmStatsWrongDigests did not increase:\n%s", out)
		}
	})
	t.Run("wrong privacy password", func(t *testing.T) {
		out, err := run(t, "-u", "sha-priv", "-l", "authPriv", "-a", "SHA", "-A", "authpass123", "-x", "AES", "-X", "not-the-password")
		if err == nil || strings.Contains(out, "arca-firewall") {
			t.Fatalf("snmpget succeeded with a wrong privacy password:\n%s", out)
		}
	})
}
