package suricata

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// waitForTimeout only bounds how long a broken implementation can stall a
// test; passing tests never wait this long.
const waitForTimeout = 30 * time.Second

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(waitForTimeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not reached")
}

func TestVerdictRequestParseFormat(t *testing.T) {
	req := VerdictRequest{Family: 4, Proto: "tcp", Src: "192.0.2.10", SrcPort: 12345, Dst: "198.51.100.10", DstPort: 443, FromZone: "trust", ToZone: "untrust", Rule: "trust|untrust|allow-web"}
	line := FormatVerdictRequest(req)
	got, err := ParseVerdictRequest(line)
	if err != nil {
		t.Fatal(err)
	}
	if got != req {
		t.Fatalf("round-trip mismatch:\nwant %+v\ngot  %+v", req, got)
	}
	for _, bad := range []string{
		"",
		"CHECK 4 tcp 192.0.2.10 12345 198.51.100.10 443 trust untrust",
		"CHECK 5 tcp 192.0.2.10 12345 198.51.100.10 443 trust untrust rule",
		"CHECK 4 bogus 192.0.2.10 12345 198.51.100.10 443 trust untrust rule",
		"CHECK 4 tcp 192.0.2.10 99999 198.51.100.10 443 trust untrust rule",
		"CHECK 4 tcp not-an-ip 12345 198.51.100.10 443 trust untrust rule",
	} {
		if _, err := ParseVerdictRequest(bad); err == nil {
			t.Errorf("expected parse error for %q", bad)
		}
	}
}

func TestVerdictServerAllowDropAndMalformed(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "arca-v-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "v.sock")
	srv := NewVerdictServer(sock, time.Second, func(ctx context.Context, req VerdictRequest) Verdict {
		if req.Rule == "drop" {
			return VerdictDrop
		}
		return VerdictAllow
	}, log.New(io.Discard, "", 0))
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	req := VerdictRequest{Family: 4, Proto: "tcp", Src: "192.0.2.10", SrcPort: 12345, Dst: "198.51.100.10", DstPort: 443, FromZone: "trust", ToZone: "untrust", Rule: "allow"}
	for _, tc := range []struct {
		req  VerdictRequest
		want string
	}{
		{req, "ALLOW\n"},
		{VerdictRequest{Family: 4, Proto: "udp", Src: "192.0.2.11", SrcPort: 5000, Dst: "198.51.100.11", DstPort: 53, FromZone: "trust", ToZone: "untrust", Rule: "drop"}, "DROP\n"},
	} {
		conn, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = conn.Write([]byte(FormatVerdictRequest(tc.req)))
		buf := make([]byte, 32)
		n, err := conn.Read(buf)
		_ = conn.Close()
		if err != nil {
			t.Fatal(err)
		}
		if string(buf[:n]) != tc.want {
			t.Fatalf("verdict response: got %q want %q", string(buf[:n]), tc.want)
		}
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte("BOGUS\n"))
	buf := make([]byte, 16)
	n, _ := conn.Read(buf)
	_ = conn.Close()
	if string(buf[:n]) != "DROP\n" {
		t.Fatalf("malformed request should drop, got %q", string(buf[:n]))
	}
}

func TestCommandEvaluatorVerdictsAndErrors(t *testing.T) {
	dir := t.TempDir()
	script := func(name, body string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\ncat >/dev/null\n"+body+"\n"), 0755); err != nil {
			t.Fatal(err)
		}
		return path
	}
	req := VerdictRequest{Family: 4, Proto: "tcp", Src: "192.0.2.10", SrcPort: 12345, Dst: "198.51.100.10", DstPort: 443, FromZone: "trust", ToZone: "untrust", Rule: "trust|untrust|allow-web"}
	ctx := context.Background()
	for _, tc := range []struct {
		name, body string
		want       Verdict
	}{
		{"allow", "echo allow", VerdictAllow},
		{"pass", "echo PASS", VerdictAllow},
		{"drop", "echo drop", VerdictDrop},
		{"deny", "echo ' Deny reason'", VerdictDrop},
	} {
		if v, err := (CommandEvaluator{Path: script(tc.name, tc.body)}).Evaluate(ctx, req); err != nil || v != tc.want {
			t.Errorf("%s: got %q %v, want %q", tc.name, v, err, tc.want)
		}
	}
	for _, tc := range []struct {
		name, body, wantErr string
	}{
		{"fail", "echo allow\nexit 1", "verdict command: exit status 1"},
		{"silent", "exit 0", "returned no verdict"},
		{"unknown", "echo maybe", `unknown verdict "maybe"`},
	} {
		if v, err := (CommandEvaluator{Path: script(tc.name, tc.body)}).Evaluate(ctx, req); err == nil || v != "" || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: got %q %v, want error containing %q", tc.name, v, err, tc.wantErr)
		}
	}
	if _, err := (CommandEvaluator{}).Evaluate(ctx, req); err == nil {
		t.Error("evaluator without a command returned no error")
	}
	// The helper receives the request as one JSON line on stdin.
	stdin := filepath.Join(dir, "stdin.json")
	echo := filepath.Join(dir, "echo")
	if err := os.WriteFile(echo, []byte("#!/bin/sh\ncat >"+stdin+"\necho allow\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := (CommandEvaluator{Path: echo}).Evaluate(ctx, req); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(stdin)
	if err != nil {
		t.Fatal(err)
	}
	var got VerdictRequest
	if err := json.Unmarshal(raw, &got); err != nil || got != req || !strings.HasSuffix(string(raw), "\n") {
		t.Fatalf("helper stdin %q decoded to %+v (%v), want %+v", raw, got, err, req)
	}
}

const (
	verdictHelperEnv     = "ARCA_TEST_VERDICT_HELPER"
	verdictHelperPIDFile = "ARCA_TEST_VERDICT_HELPER_PIDFILE"
)

// TestMain turns the test binary into a verdict helper when verdictHelperEnv
// is set, so the tests can run helpers that shell scripts cannot express.
func TestMain(m *testing.M) {
	if mode := os.Getenv(verdictHelperEnv); mode != "" {
		runVerdictHelper(mode)
		return
	}
	os.Exit(m.Run())
}

// runVerdictHelper ignores termination signals. In every mode but "hold" it
// starts a "hold" child that inherits the output pipe, in the same process
// group or ("escape", "detach") in a session of its own, and records both
// PIDs. "detach" then prints a verdict and exits; the others never answer.
func runVerdictHelper(mode string) {
	signal.Ignore(syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	if mode == "hold" {
		time.Sleep(time.Hour)
		return
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
	child := exec.Command(os.Args[0])
	child.Env = append(os.Environ(), verdictHelperEnv+"=hold")
	child.Stdout = os.Stdout
	if mode != "group" {
		child.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	}
	if err := child.Start(); err != nil {
		os.Exit(3)
	}
	pidFile := os.Getenv(verdictHelperPIDFile)
	pids := fmt.Sprintf("%d %d", os.Getpid(), child.Process.Pid)
	if os.WriteFile(pidFile+".tmp", []byte(pids), 0600) != nil || os.Rename(pidFile+".tmp", pidFile) != nil {
		os.Exit(3)
	}
	if mode == "detach" {
		fmt.Println("drop")
		return
	}
	time.Sleep(time.Hour)
}

// startVerdictHelper runs Evaluate against the test binary in the given
// helper mode and waits until the helper and its child are running.
func startVerdictHelper(t *testing.T, ctx context.Context, mode string) (helper, child int, result <-chan error, verdict *Verdict) {
	t.Helper()
	pidFile := filepath.Join(t.TempDir(), "pids")
	t.Setenv(verdictHelperEnv, mode)
	t.Setenv(verdictHelperPIDFile, pidFile)
	done := make(chan error, 1)
	verdict = new(Verdict)
	go func() {
		v, err := (CommandEvaluator{Path: os.Args[0]}).Evaluate(ctx, VerdictRequest{Family: 4, Proto: "tcp", Src: "192.0.2.10", SrcPort: 1, Dst: "198.51.100.10", DstPort: 443, FromZone: "trust", ToZone: "untrust", Rule: "r"})
		*verdict = v
		done <- err
	}()
	waitFor(t, func() bool {
		raw, err := os.ReadFile(pidFile)
		if err != nil {
			return false
		}
		_, err = fmt.Sscanf(string(raw), "%d %d", &helper, &child)
		return err == nil
	})
	t.Cleanup(func() {
		_ = syscall.Kill(helper, syscall.SIGKILL)
		_ = syscall.Kill(child, syscall.SIGKILL)
	})
	return helper, child, done, verdict
}

func awaitEvaluate(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(waitForTimeout):
		t.Fatal("Evaluate is still waiting for the output pipe held by the helper's child")
		return nil
	}
}

func processGone(pid int) bool {
	return syscall.Kill(pid, 0) == syscall.ESRCH
}

// manualDeadline is a context whose deadline passes when the test says so,
// which lets a test wait for the helper to be running before it expires.
type manualDeadline struct {
	context.Context
	done chan struct{}
	once *sync.Once
}

func newManualDeadline() manualDeadline {
	return manualDeadline{Context: context.Background(), done: make(chan struct{}), once: new(sync.Once)}
}

func (c manualDeadline) expire() { c.once.Do(func() { close(c.done) }) }

func (c manualDeadline) Done() <-chan struct{} { return c.done }

func (c manualDeadline) Err() error {
	select {
	case <-c.done:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

func TestCommandEvaluatorDeadlineKillsHelperProcessGroup(t *testing.T) {
	ctx := newManualDeadline()
	defer ctx.expire()
	helper, child, result, _ := startVerdictHelper(t, ctx, "group")
	ctx.expire()
	if err := awaitEvaluate(t, result); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Evaluate returned %v, want %v", err, context.DeadlineExceeded)
	}
	waitFor(t, func() bool { return processGone(helper) && processGone(child) })
}

func TestCommandEvaluatorDeadlineDoesNotWaitForDetachedChild(t *testing.T) {
	ctx := newManualDeadline()
	defer ctx.expire()
	helper, child, result, _ := startVerdictHelper(t, ctx, "escape")
	ctx.expire()
	if err := awaitEvaluate(t, result); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Evaluate returned %v, want %v", err, context.DeadlineExceeded)
	}
	waitFor(t, func() bool { return processGone(helper) })
	if processGone(child) {
		t.Fatal("detached child exited by itself, so nothing held the output pipe")
	}
}

func TestCommandEvaluatorAcceptsVerdictWhileDetachedChildHoldsPipe(t *testing.T) {
	_, child, result, verdict := startVerdictHelper(t, context.Background(), "detach")
	if err := awaitEvaluate(t, result); err != nil || *verdict != VerdictDrop {
		t.Fatalf("Evaluate returned %q %v, want %q", *verdict, err, VerdictDrop)
	}
	if processGone(child) {
		t.Fatal("detached child exited by itself, so nothing held the output pipe")
	}
}
