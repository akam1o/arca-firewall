// Package capture produces scoped, size-limited PCAP files using tcpdump and
// re-writes/truncates the PCAP at packet boundaries to enforce limits.
package capture

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Scope describes what to capture and the resource limits.
type Scope struct {
	Interface   string
	Zone        string
	Protocol    string
	Source      string
	Destination string
	Port        int
	MaxPackets  int
	MaxBytes    int
	SnapLen     int
	Duration    time.Duration
}

// Stats summarizes a capture.
type Stats struct {
	Packets   int
	Bytes     int
	Truncated bool
}

// Runner runs an external command (tcpdump in production; fake in tests).
type Runner func(ctx context.Context, name string, args ...string) error

var ifaceRe = regexp.MustCompile(`^[A-Za-z0-9_.:-]+$`)

// Normalize applies defaults and validates the scope.
func (s *Scope) Normalize() error {
	if strings.TrimSpace(s.Interface) == "" {
		return fmt.Errorf("capture requires interface <iface> or zone <zone>")
	}
	if !ifaceRe.MatchString(s.Interface) {
		return fmt.Errorf("invalid capture interface %q", s.Interface)
	}
	s.Protocol = strings.ToLower(strings.TrimSpace(s.Protocol))
	if s.Protocol == "" {
		s.Protocol = "any"
	}
	switch s.Protocol {
	case "any", "tcp", "udp", "icmp", "icmpv6", "esp":
	default:
		return fmt.Errorf("unsupported capture protocol %q (want any, tcp, udp, icmp, icmpv6, esp)", s.Protocol)
	}
	for label, val := range map[string]string{"source": s.Source, "destination": s.Destination} {
		if strings.TrimSpace(val) == "" {
			continue
		}
		if _, _, err := net.ParseCIDR(val); err != nil {
			return fmt.Errorf("invalid capture %s CIDR %q", label, val)
		}
	}
	if s.Port < 0 || s.Port > 65535 {
		return fmt.Errorf("capture port must be 1..65535")
	}
	if s.Port > 0 && s.Protocol != "any" && s.Protocol != "tcp" && s.Protocol != "udp" {
		return fmt.Errorf("capture port requires protocol any, tcp or udp")
	}
	if s.MaxPackets == 0 {
		s.MaxPackets = 1000
	}
	if s.MaxPackets < 1 || s.MaxPackets > 100000 {
		return fmt.Errorf("capture max-packets must be 1..100000")
	}
	if s.MaxBytes == 0 {
		s.MaxBytes = 1 << 20
	}
	if s.MaxBytes < 64 || s.MaxBytes > 100<<20 {
		return fmt.Errorf("capture max-bytes must be 64..104857600")
	}
	if s.SnapLen == 0 {
		s.SnapLen = 128
	}
	if s.SnapLen < 64 || s.SnapLen > 65535 {
		return fmt.Errorf("capture snaplen must be 64..65535")
	}
	if s.Duration == 0 {
		s.Duration = 10 * time.Second
	}
	if s.Duration < time.Second || s.Duration > 5*time.Minute {
		return fmt.Errorf("capture duration must be 1..300 seconds")
	}
	return nil
}

// Filter builds the tcpdump BPF filter expression.
func (s Scope) Filter() string {
	var parts []string
	switch s.Protocol {
	case "tcp", "udp", "icmp", "esp":
		parts = append(parts, s.Protocol)
	case "icmpv6":
		parts = append(parts, "icmp6")
	}
	if s.Source != "" {
		parts = append(parts, "src net "+s.Source)
	}
	if s.Destination != "" {
		parts = append(parts, "dst net "+s.Destination)
	}
	if s.Port > 0 {
		parts = append(parts, fmt.Sprintf("port %d", s.Port))
	}
	return strings.Join(parts, " and ")
}

// tcpdumpPath is replaceable in tests.
var tcpdumpPath = "tcpdump"

// runTcpdump writes the capture to the already opened output through standard
// output ("-w -"), so tcpdump never opens a path of its own.
func runTcpdump(ctx context.Context, out *os.File, args ...string) error {
	cmd := exec.CommandContext(ctx, tcpdumpPath, args...)
	var stderr bytes.Buffer
	cmd.Stdout = out
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %v: %s", tcpdumpPath, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// Capture runs tcpdump with the scope, then enforces packet/byte limits by
// rewriting the PCAP. Output is returned as bytes. The capture is written
// inside a private directory that is removed afterwards.
func Capture(scope Scope, runner Runner) ([]byte, Stats, error) {
	if err := scope.Normalize(); err != nil {
		return nil, Stats{}, err
	}
	dir, err := os.MkdirTemp("", "arca-capture-")
	if err != nil {
		return nil, Stats{}, err
	}
	defer os.RemoveAll(dir)
	tmpPath := filepath.Join(dir, "capture.pcap")
	target := tmpPath
	if runner == nil {
		target = "-"
	}
	args := []string{"-i", scope.Interface, "-n", "-s", fmt.Sprintf("%d", scope.SnapLen), "-c", fmt.Sprintf("%d", scope.MaxPackets), "-w", target}
	if filter := scope.Filter(); filter != "" {
		args = append(args, filter)
	}
	ctx, cancel := context.WithTimeout(context.Background(), scope.Duration)
	defer cancel()
	if runner == nil {
		out, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return nil, Stats{}, err
		}
		err = runTcpdump(ctx, out, args...)
		if closeErr := out.Close(); err == nil {
			err = closeErr
		}
		if err != nil && ctx.Err() != context.DeadlineExceeded {
			return nil, Stats{}, err
		}
		if err != nil {
			// Timeout is expected for duration-bounded captures; use whatever
			// tcpdump flushed before termination.
			if info, statErr := os.Stat(tmpPath); statErr != nil || info.Size() == 0 {
				return nil, Stats{}, fmt.Errorf("capture timed out without output: %w", err)
			}
		}
	} else if err := runner(ctx, "tcpdump", args...); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			if _, statErr := os.Stat(tmpPath); statErr != nil {
				return nil, Stats{}, fmt.Errorf("capture timed out without output: %w", err)
			}
		} else {
			return nil, Stats{}, err
		}
	}
	raw, err := os.ReadFile(tmpPath)
	if err != nil {
		return nil, Stats{}, fmt.Errorf("read capture output: %w", err)
	}
	return LimitPCAP(raw, scope.MaxPackets, scope.MaxBytes)
}

// LimitPCAP validates a classic PCAP file and rewrites it with at most
// maxPackets and maxBytes. Truncation happens only at packet boundaries.
func LimitPCAP(data []byte, maxPackets, maxBytes int) ([]byte, Stats, error) {
	if len(data) < 24 {
		return nil, Stats{}, fmt.Errorf("invalid PCAP: too short")
	}
	magic := binary.LittleEndian.Uint32(data[0:4])
	var order binary.ByteOrder = binary.LittleEndian
	switch magic {
	case 0xa1b2c3d4, 0xa1b23c4d:
		order = binary.LittleEndian
	case 0xd4c3b2a1, 0x4d3cb2a1:
		order = binary.BigEndian
	default:
		return nil, Stats{}, fmt.Errorf("invalid PCAP magic 0x%x", magic)
	}
	if maxPackets <= 0 {
		maxPackets = 100000
	}
	if maxBytes <= 0 {
		maxBytes = 1 << 20
	}
	out := make([]byte, 0, len(data))
	out = append(out, data[:24]...)
	pos := 24
	packets := 0
	truncated := false
	for pos+16 <= len(data) {
		incl := int(order.Uint32(data[pos+8 : pos+12]))
		if incl < 0 || pos+16+incl > len(data) {
			truncated = true
			break
		}
		if packets >= maxPackets || len(out)+16+incl > maxBytes {
			truncated = true
			break
		}
		out = append(out, data[pos:pos+16+incl]...)
		pos += 16 + incl
		packets++
	}
	if pos < len(data) && !truncated {
		truncated = true
	}
	return out, Stats{Packets: packets, Bytes: len(out), Truncated: truncated}, nil
}
