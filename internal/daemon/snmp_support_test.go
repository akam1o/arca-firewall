package daemon

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/dataplane"
)

func testPCAPBytes(packets int) []byte {
	out := make([]byte, 24)
	order := binary.LittleEndian
	order.PutUint32(out[0:4], 0xa1b2c3d4)
	order.PutUint16(out[4:6], 2)
	order.PutUint16(out[6:8], 4)
	order.PutUint32(out[16:20], 65535)
	order.PutUint32(out[20:24], 1)
	for i := 0; i < packets; i++ {
		hdr := make([]byte, 16)
		order.PutUint32(hdr[8:12], 16)
		order.PutUint32(hdr[12:16], 16)
		out = append(out, hdr...)
		out = append(out, make([]byte, 16)...)
	}
	return out
}

func TestCaptureCommandWritesLimitedPCAP(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.CaptureDir = t.TempDir()
	e.CaptureRunner = func(ctx context.Context, name string, args ...string) error {
		path := ""
		for i := range args {
			if args[i] == "-w" && i+1 < len(args) {
				path = args[i+1]
			}
		}
		return os.WriteFile(path, testPCAPBytes(5), 0600)
	}
	for _, line := range []string{
		"set system rbac enabled true",
		"set system rbac user admin role admin",
	} {
		if _, err := e.ExecuteForAuthorContext("", "admin", line, "configure", nil); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	if _, err := e.ExecuteForAuthorContext("", "admin", "commit", "configure", nil); err != nil {
		t.Fatal(err)
	}
	out, err := e.ExecuteForAuthorContext("", "admin", "capture interface host-eth1 protocol tcp port 443 max-packets 2 file test", "operational", nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(e.CaptureDir, "test.pcap")
	if !strings.Contains(out, path) || !strings.Contains(out, "packets=2") || !strings.Contains(out, "truncated=true") {
		t.Fatalf("unexpected capture output: %q", out)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 24+2*(16+16) {
		t.Fatalf("unexpected pcap size %d", len(data))
	}
}

func readTarGz(t *testing.T, data []byte) map[string]string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	out := map[string]string{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		out[hdr.Name] = string(b)
	}
	return out
}

func TestSupportBundleExcludesSecretsAndCapturesByDefault(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.CaptureDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(e.CaptureDir, "old.pcap"), testPCAPBytes(1), 0600); err != nil {
		t.Fatal(err)
	}
	lines := []string{
		"set system rbac enabled true",
		"set system rbac default-role read-only",
		"set system rbac user admin role admin",
		"set system hostname fw-bundle",
		"set system auth api-token ci token super-secret-token-123 role admin",
		"set system snmp enabled false",
	}
	// remove intentional typo line, add valid snmp line
	lines[len(lines)-1] = "set system snmp v3 user monitor auth-protocol SHA auth-password snmp-auth-secret priv-protocol AES priv-password snmp-priv-secret security-level authPriv"
	for _, line := range lines {
		if _, err := e.ExecuteForAuthorContext("", "admin", line, "configure", nil); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	if _, err := e.ExecuteForAuthorContext("", "admin", "commit", "configure", nil); err != nil {
		t.Fatal(err)
	}
	bundle, err := e.SupportBundle("admin", SupportBundleOptions{})
	if err != nil {
		t.Fatal(err)
	}
	files := readTarGz(t, bundle)
	for _, name := range []string{"manifest.json", "config.set", "config.render", "status.txt", "audit.json"} {
		if _, ok := files[name]; !ok {
			t.Fatalf("bundle missing %s", name)
		}
	}
	for name, content := range files {
		if strings.HasPrefix(name, "captures/") {
			t.Fatalf("default bundle included capture %s", name)
		}
		for _, secret := range []string{"super-secret-token-123", "snmp-auth-secret", "snmp-priv-secret"} {
			if strings.Contains(content, secret) {
				t.Fatalf("default bundle %s leaked secret %q", name, secret)
			}
		}
	}
	if !strings.Contains(files["config.render"], "fw-bundle") {
		t.Fatalf("bundle config missing hostname: %s", files["config.render"])
	}
	// Explicit include flags include captures and secrets for admin.
	bundle, err = e.SupportBundle("admin", SupportBundleOptions{IncludeSecrets: true, IncludeCaptures: true})
	if err != nil {
		t.Fatal(err)
	}
	files = readTarGz(t, bundle)
	if _, ok := files["captures/old.pcap"]; !ok {
		t.Fatal("include-captures bundle missing capture")
	}
	if !strings.Contains(files["config.set"], "super-secret-token-123") {
		t.Fatal("include-secrets bundle missing token")
	}
}

func TestSNMPDataMatchesCLIAndMetrics(t *testing.T) {
	dp := &fakeDP{counters: map[string]uint64{dataplane.DefaultDropComment: 7}}
	e, _ := newTestEngine(t, dp)
	e.Version = "0.32.0"
	ln, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	snmpAddr := ln.LocalAddr().String()
	_ = ln.Close()
	for _, line := range []string{
		"set system rbac enabled true",
		"set system rbac user admin role admin",
		"set system hostname fw-snmp",
		"set zone trust",
		"set zone untrust",
		"set policy trust untrust allow-web match protocol tcp destination-port 443 then permit",
		"set system snmp enabled true",
		"set system snmp listen " + snmpAddr,
		"set system snmp v3 user monitor auth-protocol SHA auth-password authpass123 priv-protocol AES priv-password privpass123 security-level authPriv",
	} {
		if _, err := e.ExecuteForAuthorContext("", "admin", line, "configure", nil); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	if _, err := e.ExecuteForAuthorContext("", "admin", "commit", "configure", nil); err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	status, err := e.Execute("show system status", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(status, "Hostname: fw-snmp") {
		t.Fatalf("status missing hostname: %s", status)
	}
	data := e.SNMPData()
	prefix := "1.3.6.1.4.1.32473"
	if data[prefix+".1.2.0"].Str != "fw-snmp" || data[prefix+".1.3.0"].Str != "0.32.0" {
		t.Fatalf("unexpected SNMP identity: %+v", data)
	}
	if !strings.Contains(status, "Version: "+data[prefix+".1.3.0"].Str) {
		t.Fatalf("SNMP version %q not in status: %s", data[prefix+".1.3.0"].Str, status)
	}
	metrics, err := e.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	for oid, metric := range map[string]string{
		".2.1.0": "arca_firewall_sessions_active",
		".2.2.0": "arca_firewall_sessions_limit",
		".2.3.0": "arca_firewall_default_drops_total",
		".2.4.0": "arca_firewall_session_limit_drops_total",
		".2.5.0": "arca_firewall_nat_translation_failures_total",
	} {
		want := fmt.Sprintf("\n%s %d\n", metric, data[prefix+oid].Uint)
		if !strings.Contains(metrics, want) {
			t.Errorf("SNMP %s = %d does not match metric %s:\n%s", oid, data[prefix+oid].Uint, metric, metrics)
		}
	}
	if data[prefix+".2.1.0"].Uint != 1 || data[prefix+".2.2.0"].Uint != 100 || data[prefix+".2.3.0"].Uint != 7 {
		t.Fatalf("SNMP session stats do not match the data plane: %+v", data)
	}
	if data[prefix+".2.6.0"].Uint != 1 || data[prefix+".2.7.0"].Uint != 2 {
		t.Fatalf("SNMP policy/zone counts wrong: %+v", data)
	}
	if addr := e.snmpAgent.Addr(); addr == "" {
		t.Fatal("SNMP agent did not start on commit")
	}
	// Ensure support-bundle base64 command works through the daemon execute path.
	out, err := e.ExecuteForAuthorContext("", "admin", "support-bundle", "operational", nil)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out))
	if err != nil {
		t.Fatalf("support-bundle command output is not base64: %v", err)
	}
	if files := readTarGz(t, bundle); !strings.Contains(files["config.set"], "set system host-name fw-snmp") {
		t.Fatalf("support-bundle command archive lacks the configuration: %v", files["config.set"])
	}
}
