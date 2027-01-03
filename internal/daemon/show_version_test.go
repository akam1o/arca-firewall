package daemon

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/buildinfo"
	"github.com/akam1o/arca-firewall/internal/dataplane"
)

// versionDP is a data plane that reports versions as VPP would.
type versionDP struct {
	fakeDP
	versions dataplane.Versions
	err      error
	calls    int
}

func (d *versionDP) Versions() (dataplane.Versions, error) {
	d.calls++
	return d.versions, d.err
}

func versionLines(t *testing.T, out string) map[string]string {
	t.Helper()
	lines := map[string]string{}
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		key, val, ok := strings.Cut(line, ": ")
		if !ok {
			t.Fatalf("line %q is not \"name: value\":\n%s", line, out)
		}
		if _, dup := lines[key]; dup {
			t.Fatalf("%q is printed twice:\n%s", key, out)
		}
		lines[key] = val
	}
	return lines
}

func TestShowVersionReportsTheDaemonAndVPP(t *testing.T) {
	dp := &versionDP{versions: dataplane.Versions{VPP: "26.10-release", Plugin: "26.10-release"}}
	e, err := NewEngine(filepath.Join(t.TempDir(), "config.json"), filepath.Join(t.TempDir(), "state.json"), dp, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.Version = "9.8.7"
	e.BuildCommit = "0123456789ab"
	executeAll(t, e, "set system host-name fw1", "commit")

	for _, mode := range []string{"operational", "configure"} {
		out, err := e.Execute("show version", mode)
		if err != nil {
			t.Fatal(err)
		}
		got := versionLines(t, out)
		for key, want := range map[string]string{
			"Hostname":               "fw1",
			"Product":                "arca-firewall",
			"arca-firewalld version": "9.8.7",
			"Git commit":             "0123456789ab",
			"Build":                  buildinfo.Toolchain(),
			"VPP version":            "26.10-release",
			"VPP plugin version":     "26.10-release",
		} {
			if got[key] != want {
				t.Errorf("%s: %s = %q, want %q\n%s", mode, key, got[key], want, out)
			}
		}
		if _, ok := got["arcafwctl version"]; ok {
			t.Errorf("%s: a request without a client report must not print a client version:\n%s", mode, out)
		}
	}

	// The version is what the engine was given, not a constant.
	e.Version = "9.8.8"
	out, err := e.Execute("show ver", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if got := versionLines(t, out)["arca-firewalld version"]; got != "9.8.8" {
		t.Fatalf("arca-firewalld version = %q after the engine version changed", got)
	}
}

func TestShowVersionWithoutVPP(t *testing.T) {
	dp := &versionDP{err: errors.New("exit status 1")}
	e, err := NewEngine(filepath.Join(t.TempDir(), "config.json"), filepath.Join(t.TempDir(), "state.json"), dp, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.Version = "9.8.7"
	out, err := e.Execute("show version", "operational")
	if err != nil {
		t.Fatalf("show version must answer while VPP does not: %v", err)
	}
	got := versionLines(t, out)
	if got["Hostname"] != "(unset)" || got["arca-firewalld version"] != "9.8.7" || got["Git commit"] != "unknown" {
		t.Errorf("unexpected daemon lines:\n%s", out)
	}
	for _, key := range []string{"VPP version", "VPP plugin version"} {
		if !strings.HasPrefix(got[key], "unavailable") {
			t.Errorf("%s = %q, want unavailable:\n%s", key, got[key], out)
		}
	}

	// VPP answers and the firewall plugin is not in its list.
	dp.err = nil
	dp.versions = dataplane.Versions{VPP: "26.10-release"}
	out, err = e.Execute("show version", "operational")
	if err != nil {
		t.Fatal(err)
	}
	got = versionLines(t, out)
	if got["VPP version"] != "26.10-release" || got["VPP plugin version"] != "not loaded" {
		t.Errorf("unexpected VPP lines:\n%s", out)
	}
}

func TestShowVersionWithABackendThatHasNoVersions(t *testing.T) {
	e, _ := newTestEngine(t, &fakeDP{})
	out, err := e.Execute("show version", "operational")
	if err != nil {
		t.Fatal(err)
	}
	got := versionLines(t, out)
	if got["arca-firewalld version"] != "unknown" {
		t.Errorf("an engine without a version must say unknown:\n%s", out)
	}
	for _, key := range []string{"VPP version", "VPP plugin version"} {
		if !strings.HasPrefix(got[key], "unavailable") {
			t.Errorf("%s = %q, want unavailable:\n%s", key, got[key], out)
		}
	}
}

func TestShowVersionTakesNoArgumentAndCanBeFiltered(t *testing.T) {
	dp := &versionDP{versions: dataplane.Versions{VPP: "26.10-release", Plugin: "26.10-release"}}
	e, err := NewEngine(filepath.Join(t.TempDir(), "config.json"), filepath.Join(t.TempDir(), "state.json"), dp, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.Version = "9.8.7"
	if _, err := e.Execute("show version detail", "operational"); err == nil || !strings.Contains(err.Error(), "usage: show version") {
		t.Fatalf("show version detail: %v", err)
	}
	if dp.calls != 0 {
		t.Fatal("a rejected command asked VPP for its version")
	}
	out, err := e.Execute("show version | match VPP", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out) != "VPP version: 26.10-release\nVPP plugin version: 26.10-release" {
		t.Fatalf("unexpected filtered output:\n%s", out)
	}
	if out, err = e.Execute("run show version", "configure"); err != nil || !strings.Contains(out, "arca-firewalld version: 9.8.7") {
		t.Fatalf("run show version: %v\n%s", err, out)
	}
}

func TestShowVersionNamesTheClientOfTheConnection(t *testing.T) {
	dp := &versionDP{versions: dataplane.Versions{VPP: "26.10-release", Plugin: "26.10-release"}}
	e, err := NewEngine(filepath.Join(t.TempDir(), "config.json"), filepath.Join(t.TempDir(), "state.json"), dp, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.Version = "9.8.7"
	e.BuildCommit = "0123456789ab"
	dir, err := os.MkdirTemp("/tmp", "arca-sock-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	addr := filepath.Join(dir, "test.sock")
	ln, err := Serve(addr, e)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	same, err := net.Dial("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer same.Close()
	resp := sendRequest(t, same, Request{Line: "show version", ClientVersion: "9.8.7", ClientCommit: "0123456789ab"})
	if !resp.OK {
		t.Fatalf("%+v", resp)
	}
	got := versionLines(t, resp.Output)
	if got["arcafwctl version"] != "9.8.7" || got["arca-firewalld version"] != "9.8.7" {
		t.Errorf("client of the same build:\n%s", resp.Output)
	}

	// A client of another build is told apart from the daemon.
	older, err := net.Dial("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	resp = sendRequest(t, older, Request{Line: "show version", ClientVersion: "9.8.6", ClientCommit: "ba9876543210"})
	if !resp.OK {
		t.Fatalf("%+v", resp)
	}
	got = versionLines(t, resp.Output)
	if got["arcafwctl version"] != "9.8.6 (commit ba9876543210)" || got["arca-firewalld version"] != "9.8.7" || got["Git commit"] != "0123456789ab" {
		t.Errorf("client of another build:\n%s", resp.Output)
	}

	// A connection that reports nothing does not get the report of another.
	silent, err := net.Dial("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	resp = sendRequest(t, silent, Request{Line: "show version"})
	if !resp.OK || strings.Contains(resp.Output, "arcafwctl") {
		t.Errorf("connection without a client report:\n%+v", resp)
	}

	// The report is dropped with the connection.
	_ = older.Close()
	for i := 0; i < 100; i++ {
		e.mu.Lock()
		n := len(e.clients)
		e.mu.Unlock()
		if n == 1 {
			break
		}
		sendRequest(t, silent, Request{Line: "help"})
	}
	e.mu.Lock()
	n := len(e.clients)
	e.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d client reports are kept after one of two reporting connections closed", n)
	}
}
