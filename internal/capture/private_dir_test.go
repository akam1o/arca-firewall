package capture

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCaptureWritesInsidePrivateDirectory(t *testing.T) {
	var target string
	var dirMode os.FileMode
	var existed bool
	runner := func(ctx context.Context, name string, args ...string) error {
		for i := range args {
			if args[i] == "-w" && i+1 < len(args) {
				target = args[i+1]
			}
		}
		info, err := os.Stat(filepath.Dir(target))
		if err != nil {
			return err
		}
		dirMode = info.Mode()
		_, err = os.Lstat(target)
		existed = err == nil
		return os.WriteFile(target, syntheticPCAP(2, 20), 0600)
	}
	scope := Scope{Interface: "host-eth1", MaxPackets: 10, MaxBytes: 1 << 20, Duration: 5 * time.Second}
	if _, stats, err := Capture(scope, runner); err != nil || stats.Packets != 2 {
		t.Fatalf("capture: stats=%+v err=%v", stats, err)
	}
	if !dirMode.IsDir() || dirMode.Perm() != 0700 {
		t.Errorf("capture directory mode = %v, want a directory with 0700", dirMode)
	}
	if filepath.Dir(target) == filepath.Clean(os.TempDir()) {
		t.Errorf("capture file %s is created directly in the shared temporary directory", target)
	}
	if existed {
		t.Errorf("capture file %s existed before tcpdump ran", target)
	}
	if _, err := os.Stat(filepath.Dir(target)); !os.IsNotExist(err) {
		t.Errorf("capture directory %s left behind: %v", filepath.Dir(target), err)
	}
}

// fakeTcpdump installs a program that records its arguments and writes the
// given bytes to standard output.
func fakeTcpdump(t *testing.T, output []byte, exit string) (argsPath string) {
	t.Helper()
	dir := t.TempDir()
	fixture := filepath.Join(dir, "fixture.pcap")
	argsPath = filepath.Join(dir, "args")
	if err := os.WriteFile(fixture, output, 0600); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + argsPath + "'\ncat '" + fixture + "'\n" + exit + "\n"
	bin := filepath.Join(dir, "tcpdump")
	if err := os.WriteFile(bin, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	old := tcpdumpPath
	tcpdumpPath = bin
	t.Cleanup(func() { tcpdumpPath = old })
	return argsPath
}

func TestCaptureReadsTcpdumpStandardOutput(t *testing.T) {
	argsPath := fakeTcpdump(t, syntheticPCAP(4, 20), "exit 0")
	before, _ := filepath.Glob(filepath.Join(os.TempDir(), "arca-capture-*"))
	scope := Scope{Interface: "host-eth1", Protocol: "udp", Port: 53, MaxPackets: 3, MaxBytes: 1 << 20, Duration: 5 * time.Second}
	data, stats, err := Capture(scope, nil)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Packets != 3 || !stats.Truncated || len(data) != 24+3*(16+20) {
		t.Fatalf("stats=%+v len=%d", stats, len(data))
	}
	raw, err := os.ReadFile(argsPath)
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Split(strings.TrimSpace(string(raw)), "\n")
	want := []string{"-i", "host-eth1", "-n", "-s", "128", "-c", "3", "-w", "-", "udp and port 53"}
	if strings.Join(args, "|") != strings.Join(want, "|") {
		t.Fatalf("tcpdump arguments = %q, want %q", args, want)
	}
	after, _ := filepath.Glob(filepath.Join(os.TempDir(), "arca-capture-*"))
	if len(after) > len(before) {
		t.Errorf("capture directory left behind: %q", after)
	}
}

func TestCaptureReportsTcpdumpFailure(t *testing.T) {
	fakeTcpdump(t, nil, "echo 'tcpdump: host-eth1: No such device exists' >&2\nexit 1")
	scope := Scope{Interface: "host-eth1", MaxPackets: 3, MaxBytes: 1 << 20, Duration: 5 * time.Second}
	_, _, err := Capture(scope, nil)
	if err == nil || !strings.Contains(err.Error(), "No such device exists") {
		t.Fatalf("err = %v, want the tcpdump message", err)
	}
}

func TestCaptureKeepsOutputWrittenBeforeTimeout(t *testing.T) {
	fakeTcpdump(t, syntheticPCAP(2, 20), "exec sleep 30")
	scope := Scope{Interface: "host-eth1", MaxPackets: 10, MaxBytes: 1 << 20, Duration: time.Second}
	_, stats, err := Capture(scope, nil)
	if err != nil || stats.Packets != 2 {
		t.Fatalf("stats=%+v err=%v, want the packets written before the duration ended", stats, err)
	}

	fakeTcpdump(t, nil, "exec sleep 30")
	if _, _, err := Capture(scope, nil); err == nil || !strings.Contains(err.Error(), "capture timed out without output") {
		t.Fatalf("err = %v, want a timeout without output", err)
	}
}
