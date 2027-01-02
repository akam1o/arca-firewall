package suricata

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Verdict is a synchronous inline inspection decision.
type Verdict string

const (
	VerdictAllow Verdict = "allow"
	VerdictDrop  Verdict = "drop"
)

// VerdictRequest is the flow metadata sent by the VPP plugin to the daemon.
type VerdictRequest struct {
	Family   int    `json:"family"`
	Proto    string `json:"proto"`
	Src      string `json:"src"`
	SrcPort  int    `json:"src_port"`
	Dst      string `json:"dst"`
	DstPort  int    `json:"dst_port"`
	FromZone string `json:"from_zone"`
	ToZone   string `json:"to_zone"`
	Rule     string `json:"rule"`
}

// VerdictEvaluator returns a synchronous verdict for one new flow.
type VerdictEvaluator interface {
	Evaluate(ctx context.Context, req VerdictRequest) (Verdict, error)
}

// VerdictHandler handles one parsed request and returns a verdict.
type VerdictHandler func(ctx context.Context, req VerdictRequest) Verdict

// ParseVerdictRequest parses a plugin CHECK request line:
//
//	CHECK <family> <proto> <src> <sport> <dst> <dport> <from-zone> <to-zone> <rule-key>
func ParseVerdictRequest(line string) (VerdictRequest, error) {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) != 10 || fields[0] != "CHECK" {
		return VerdictRequest{}, fmt.Errorf("invalid verdict request")
	}
	family, err := strconv.Atoi(fields[1])
	if err != nil || (family != 4 && family != 6) {
		return VerdictRequest{}, fmt.Errorf("invalid verdict family")
	}
	proto := strings.ToLower(fields[2])
	switch proto {
	case "tcp", "udp", "icmp", "icmpv6", "any":
	default:
		return VerdictRequest{}, fmt.Errorf("invalid verdict protocol %q", fields[2])
	}
	sport, err := strconv.Atoi(fields[4])
	if err != nil || sport < 0 || sport > 65535 {
		return VerdictRequest{}, fmt.Errorf("invalid source port")
	}
	dport, err := strconv.Atoi(fields[6])
	if err != nil || dport < 0 || dport > 65535 {
		return VerdictRequest{}, fmt.Errorf("invalid destination port")
	}
	if net.ParseIP(fields[3]) == nil || net.ParseIP(fields[5]) == nil {
		return VerdictRequest{}, fmt.Errorf("invalid verdict address")
	}
	return VerdictRequest{
		Family: family, Proto: proto,
		Src: fields[3], SrcPort: sport,
		Dst: fields[5], DstPort: dport,
		FromZone: fields[7], ToZone: fields[8], Rule: fields[9],
	}, nil
}

// FormatVerdictRequest renders a plugin CHECK request line.
func FormatVerdictRequest(req VerdictRequest) string {
	return fmt.Sprintf("CHECK %d %s %s %d %s %d %s %s %s\n",
		req.Family, req.Proto, req.Src, req.SrcPort, req.Dst, req.DstPort,
		req.FromZone, req.ToZone, req.Rule)
}

// verdictCommandWaitDelay is how long Evaluate waits for the output pipe after
// the helper has exited or has been killed.
const verdictCommandWaitDelay = 100 * time.Millisecond

// CommandEvaluator runs an external synchronous verdict helper. The helper
// receives the request as JSON on stdin and prints allow/pass or drop/deny.
type CommandEvaluator struct {
	Path string
}

// Evaluate implements VerdictEvaluator.
func (c CommandEvaluator) Evaluate(ctx context.Context, req VerdictRequest) (Verdict, error) {
	if c.Path == "" {
		return "", fmt.Errorf("verdict command is not configured")
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, c.Path)
	cmd.Stdin = strings.NewReader(string(payload) + "\n")
	// The helper runs in its own process group so that the deadline kills
	// its children too; a surviving child would keep the output pipe open
	// and hold Output past the deadline. WaitDelay bounds the wait for a
	// descendant that left the group.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err == nil {
			return nil
		}
		return cmd.Process.Kill()
	}
	cmd.WaitDelay = verdictCommandWaitDelay
	out, err := cmd.Output()
	if errors.Is(err, exec.ErrWaitDelay) {
		// The helper exited successfully; only a descendant still held the pipe.
		err = nil
	}
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("verdict command: %w", err)
	}
	fields := strings.Fields(strings.ToLower(string(out)))
	if len(fields) == 0 {
		return "", fmt.Errorf("verdict command returned no verdict")
	}
	switch fields[0] {
	case "allow", "pass", "ok":
		return VerdictAllow, nil
	case "drop", "deny", "block":
		return VerdictDrop, nil
	default:
		return "", fmt.Errorf("verdict command returned unknown verdict %q", fields[0])
	}
}

// VerdictServer listens on a Unix socket for synchronous verdict requests.
type VerdictServer struct {
	path    string
	timeout time.Duration
	handler VerdictHandler
	logger  *log.Logger

	mu     sync.Mutex
	ln     net.Listener
	closed bool
	conns  map[net.Conn]struct{}
}

// NewVerdictServer creates a verdict server. Start begins listening.
func NewVerdictServer(path string, timeout time.Duration, handler VerdictHandler, logger *log.Logger) *VerdictServer {
	if logger == nil {
		logger = log.New(os.Stderr, "arca-verdict: ", log.LstdFlags)
	}
	if timeout <= 0 {
		timeout = time.Second
	}
	return &VerdictServer{path: path, timeout: timeout, handler: handler, logger: logger, conns: map[net.Conn]struct{}{}}
}

// Start binds the Unix socket and begins accepting requests.
func (s *VerdictServer) Start() error {
	if s.path == "" {
		return fmt.Errorf("verdict socket path is empty")
	}
	if dir := filepath.Dir(s.path); dir != "." {
		_ = os.MkdirAll(dir, 0755)
	}
	_ = os.Remove(s.path)
	ln, err := net.Listen("unix", s.path)
	if err != nil {
		return err
	}
	_ = os.Chmod(s.path, 0660)
	s.mu.Lock()
	s.ln = ln
	s.closed = false
	s.mu.Unlock()
	go s.acceptLoop(ln)
	return nil
}

func (s *VerdictServer) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		go s.handleConn(conn)
	}
}

func (s *VerdictServer) handleConn(conn net.Conn) {
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		_ = conn.Close()
	}()
	_ = conn.SetReadDeadline(time.Now().Add(s.timeout))
	line, err := bufio.NewReader(io.LimitReader(conn, 4096)).ReadString('\n')
	if err != nil && line == "" {
		return
	}
	req, err := ParseVerdictRequest(line)
	if err != nil {
		_, _ = io.WriteString(conn, "DROP\n")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	verdict := VerdictDrop
	if s.handler != nil {
		verdict = s.handler(ctx, req)
	}
	if verdict != VerdictAllow {
		verdict = VerdictDrop
	}
	_ = conn.SetWriteDeadline(time.Now().Add(s.timeout))
	_, _ = io.WriteString(conn, strings.ToUpper(string(verdict))+"\n")
}

// Close stops listening and removes the socket file.
func (s *VerdictServer) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ln := s.ln
	s.ln = nil
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.conns = map[net.Conn]struct{}{}
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	_ = os.Remove(s.path)
	return nil
}
