package suricata

import (
	"context"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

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

func TestCommandEvaluatorAndTimeout(t *testing.T) {
	dir := t.TempDir()
	allow := filepath.Join(dir, "allow.sh")
	if err := os.WriteFile(allow, []byte("#!/bin/sh\ncat >/dev/null\necho allow\n"), 0755); err != nil {
		t.Fatal(err)
	}
	drop := filepath.Join(dir, "drop.sh")
	if err := os.WriteFile(drop, []byte("#!/bin/sh\ncat >/dev/null\necho drop\n"), 0755); err != nil {
		t.Fatal(err)
	}
	slow := filepath.Join(dir, "slow.sh")
	if err := os.WriteFile(slow, []byte("#!/bin/sh\nsleep 2\necho allow\n"), 0755); err != nil {
		t.Fatal(err)
	}
	fail := filepath.Join(dir, "fail.sh")
	if err := os.WriteFile(fail, []byte("#!/bin/sh\nexit 1\n"), 0755); err != nil {
		t.Fatal(err)
	}
	req := VerdictRequest{Family: 4, Proto: "tcp", Src: "192.0.2.10", SrcPort: 12345, Dst: "198.51.100.10", DstPort: 443, FromZone: "trust", ToZone: "untrust", Rule: "trust|untrust|allow-web"}
	ctx := context.Background()
	if v, err := (CommandEvaluator{Path: allow}).Evaluate(ctx, req); err != nil || v != VerdictAllow {
		t.Fatalf("allow evaluator: %v %v", v, err)
	}
	if v, err := (CommandEvaluator{Path: drop}).Evaluate(ctx, req); err != nil || v != VerdictDrop {
		t.Fatalf("drop evaluator: %v %v", v, err)
	}
	if _, err := (CommandEvaluator{Path: fail}).Evaluate(ctx, req); err == nil {
		t.Fatal("failing command should return error")
	}
	tctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if _, err := (CommandEvaluator{Path: slow}).Evaluate(tctx, req); err == nil || !strings.Contains(err.Error(), "deadline") && tctx.Err() == nil {
		t.Fatalf("slow command should time out: %v", err)
	}
}
