package dataplane

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	fw "github.com/akam1o/arca-firewall/internal/binapi/arca_fw"
)

func TestLeaseReply(t *testing.T) {
	for _, tc := range []struct {
		seconds   int32
		active    uint8
		remaining uint32
		retval    int32
		ok        bool
	}{
		{-1, 0, 0, 0, true}, {0, 1, 0, 0, true}, {30, 1, 30, 0, true},
		{0, 0, 0, 0, false}, {30, 1, 29, 0, false}, {-1, 0, 0, -1, false},
	} {
		err := checkLeaseReply(tc.seconds, fw.ArcaFwSetLeaseReply{Active: tc.active, Remaining: tc.remaining, Retval: tc.retval})
		if (err == nil) != tc.ok {
			t.Fatalf("%+v: %v", tc, err)
		}
	}
}

func TestLeaseMissingSocket(t *testing.T) {
	dp := NewVPPDataPlane()
	defer dp.Close()
	dp.lease.path = filepath.Join(t.TempDir(), "missing.sock")
	for seconds, want := range map[int]string{-7: "off", 0: "0", 30: "30"} {
		calls := 0
		dp.Runner = func(name string, args ...string) ([]byte, error) {
			calls++
			if name != "vppctl" || fmt.Sprint(args) != "[arca-fw lease "+want+"]" {
				t.Fatalf("%s %v", name, args)
			}
			return []byte("OK\n"), nil
		}
		if err := dp.SetLease(seconds); err != nil || calls != 1 {
			t.Fatalf("calls=%d: %v", calls, err)
		}
	}
}

func isolatedSockets(t *testing.T, env string) (string, string) {
	t.Helper()
	dir := os.Getenv(env)
	if dir == "" {
		t.Skip(env + " unset")
	}
	apiPath := filepath.Join(dir, "api.sock")
	cliPath := filepath.Join(dir, "cli.sock")
	if dir == "/run/vpp" || dir == "/var/run/vpp" {
		t.Fatal("refusing default runtime")
	}
	for _, name := range []string{"api.sock", "cli.sock"} {
		file, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if prod, err := os.Stat(filepath.Join("/run/vpp", name)); err == nil && os.SameFile(file, prod) {
			t.Fatal("refusing default socket")
		}
	}
	return apiPath, cliPath
}

// This changes HA fencing. Never target a shared or production VPP instance.
func TestVPPLeaseLive(t *testing.T) {
	apiPath, cliPath := isolatedSockets(t, "ARCA_TEST_ISOLATED_LEASE_DIR")
	dp := NewVPPDataPlane()
	dp.lease.path = apiPath
	defer dp.Close()
	defer func() {
		if out, err := exec.Command("vppctl", "-s", cliPath, "arca-fw", "lease", "off").CombinedOutput(); err != nil || string(out) != "OK\n" && string(out) != "OK\r\n" {
			t.Errorf("lease cleanup: %s %v", out, err)
		}
	}()
	dp.Runner = func(string, ...string) ([]byte, error) { t.Fatal("unexpected CLI fallback"); return nil, nil }
	for _, seconds := range []int{-1, 0, 300, 5, -1} {
		if err := dp.SetLease(seconds); err != nil {
			t.Fatalf("lease %d: %v", seconds, err)
		}
	}
	cli := &VPPDataPlane{Runner: func(_ string, args ...string) ([]byte, error) {
		return exec.Command("vppctl", append([]string{"-s", cliPath}, args...)...).CombinedOutput()
	}}
	for _, tc := range []struct {
		name   string
		target *VPPDataPlane
	}{{"CLI", cli}, {"API", dp}} {
		start := time.Now()
		for i := 0; i < 100; i++ {
			if err := tc.target.SetLease(5); err != nil {
				t.Fatalf("%s renewal %d: %v", tc.name, i, err)
			}
		}
		t.Logf("%s 100 renewals: %s", tc.name, time.Since(start))
	}
}
