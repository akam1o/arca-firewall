package snmp

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// netSNMPGet returns a function that queries a test agent with the net-snmp
// snmpget command, or skips the test when the command is not installed.
func netSNMPGet(t *testing.T) (*Agent, func(t *testing.T, args ...string) (string, error)) {
	t.Helper()
	snmpget, err := exec.LookPath("snmpget")
	if err != nil {
		t.Skip("net-snmp snmpget is not installed")
	}
	agent, _ := startTestAgent(t, testSNMPConfig())
	dir := t.TempDir()
	return agent, func(t *testing.T, args ...string) (string, error) {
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
}

func checkNetSNMPValues(t *testing.T, out string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("snmpget: %v\n%s", err, out)
	}
	if !strings.Contains(out, `.1.3.6.1.4.1.32473.1.1.0 = STRING: "arca-firewall"`) || !strings.Contains(out, ".1.3.6.1.4.1.32473.2.2.0 = Counter32: 42") {
		t.Fatalf("unexpected snmpget output:\n%s", out)
	}
}

func TestSNMPv3NetSNMPManagerInterop(t *testing.T) {
	agent, run := netSNMPGet(t)
	t.Run("SHA authNoPriv", func(t *testing.T) {
		out, err := run(t, "-u", "sha-auth", "-l", "authNoPriv", "-a", "SHA", "-A", "authpass123")
		checkNetSNMPValues(t, out, err)
	})
	t.Run("SHA authPriv AES", func(t *testing.T) {
		out, err := run(t, "-u", "sha-priv", "-l", "authPriv", "-a", "SHA", "-A", "authpass123", "-x", "AES", "-X", "privpass123")
		checkNetSNMPValues(t, out, err)
	})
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

// TestSNMPv3NetSNMPManagerInteropSHA256 needs net-snmp 5.8 or later, the
// first release that knows HMAC-SHA-256.
func TestSNMPv3NetSNMPManagerInteropSHA256(t *testing.T) {
	_, run := netSNMPGet(t)
	noPriv := []string{"-u", "sha256-auth", "-l", "authNoPriv", "-a", "SHA-256", "-A", "authpass123"}
	out, err := run(t, noPriv...)
	if strings.Contains(out, "Invalid authentication protocol") {
		t.Skip("the installed snmpget does not support SHA-256")
	}
	checkNetSNMPValues(t, out, err)
	out, err = run(t, "-u", "sha256-priv", "-l", "authPriv", "-a", "SHA-256", "-A", "authpass123", "-x", "AES", "-X", "privpass123")
	checkNetSNMPValues(t, out, err)
}
