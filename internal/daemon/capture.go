package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/akam1o/arca-firewall/internal/capture"
	"github.com/akam1o/arca-firewall/internal/config"
)

var captureFileRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

func parseCaptureArgs(args []string) (capture.Scope, string, error) {
	scope := capture.Scope{}
	filename := ""
	for i := 0; i < len(args); {
		key := strings.ToLower(args[i])
		if i+1 >= len(args) {
			return scope, "", fmt.Errorf("missing value for capture %s", key)
		}
		val := args[i+1]
		i += 2
		switch key {
		case "interface", "iface":
			scope.Interface = val
		case "zone":
			scope.Zone = val
		case "protocol", "proto":
			scope.Protocol = val
		case "source", "src":
			scope.Source = val
		case "destination", "dst":
			scope.Destination = val
		case "port":
			n, err := parseIntRangeDaemon(val, 1, 65535, "port")
			if err != nil {
				return scope, "", err
			}
			scope.Port = n
		case "max-packets":
			n, err := parseIntRangeDaemon(val, 1, 100000, "max-packets")
			if err != nil {
				return scope, "", err
			}
			scope.MaxPackets = n
		case "max-bytes":
			n, err := parseIntRangeDaemon(val, 64, 100<<20, "max-bytes")
			if err != nil {
				return scope, "", err
			}
			scope.MaxBytes = n
		case "snaplen":
			n, err := parseIntRangeDaemon(val, 64, 65535, "snaplen")
			if err != nil {
				return scope, "", err
			}
			scope.SnapLen = n
		case "duration":
			n, err := parseIntRangeDaemon(val, 1, 300, "duration")
			if err != nil {
				return scope, "", err
			}
			scope.Duration = time.Duration(n) * time.Second
		case "file":
			filename = val
		default:
			return scope, "", fmt.Errorf("unknown capture keyword %q", key)
		}
	}
	if filename != "" {
		if !captureFileRe.MatchString(filename) || strings.Contains(filename, "..") {
			return scope, "", fmt.Errorf("capture file must be a simple filename (letters, digits, _, ., -)")
		}
		if !strings.HasSuffix(filename, ".pcap") {
			filename += ".pcap"
		}
	}
	return scope, filename, nil
}

func parseIntRangeDaemon(s string, min, max int, name string) (int, error) {
	n := 0
	if s == "" {
		return 0, fmt.Errorf("%s must be an integer", name)
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("%s must be an integer", name)
		}
		n = n*10 + int(c-'0')
		if n > max {
			break
		}
	}
	if n < min || n > max {
		return 0, fmt.Errorf("%s must be %d..%d", name, min, max)
	}
	return n, nil
}

func (e *Engine) resolveCaptureZone(cfg config.Config, zone string) (string, error) {
	var vppIfaces []string
	for iface, z := range cfg.Interfaces {
		if z == zone {
			vppIfaces = append(vppIfaces, iface)
		}
	}
	if len(vppIfaces) == 0 {
		return "", fmt.Errorf("zone %q has no interfaces", zone)
	}
	if len(vppIfaces) == 1 {
		// If an ifaces conf maps the VPP interface to a Linux interface use it.
		if linux := e.linuxInterfaceForVPP(vppIfaces[0]); linux != "" {
			return linux, nil
		}
		return vppIfaces[0], nil
	}
	return "", fmt.Errorf("zone %q has multiple interfaces; specify interface <iface>", zone)
}

func (e *Engine) linuxInterfaceForVPP(vppIf string) string {
	path := e.IfacesConfPath
	if path == "" {
		path = "/etc/arca-firewall/vpp-ifaces.conf"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] != "bond" && fields[1] == vppIf {
			return fields[0]
		}
	}
	return ""
}

func (e *Engine) captureLocked(args []string) (string, error) {
	scope, filename, err := parseCaptureArgs(args)
	if err != nil {
		return "", err
	}
	cfg := e.activeConfigLocked()
	if scope.Interface == "" && scope.Zone != "" {
		linux, err := e.resolveCaptureZone(cfg, scope.Zone)
		if err != nil {
			return "", err
		}
		scope.Interface = linux
	}
	if err := scope.Normalize(); err != nil {
		return "", err
	}
	data, stats, err := capture.Capture(scope, e.CaptureRunner)
	if err != nil {
		return "", err
	}
	dir := e.CaptureDir
	if dir == "" {
		dir = "/var/lib/arca-firewall/captures"
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", fmt.Errorf("create capture directory: %w", err)
	}
	if filename == "" {
		filename = fmt.Sprintf("capture-%d.pcap", e.now().Unix())
	}
	path := filepath.Join(dir, filename)
	if err := os.WriteFile(path, data, 0600); err != nil {
		return "", fmt.Errorf("write capture: %w", err)
	}
	trunc := ""
	if stats.Truncated {
		trunc = " truncated=true"
	}
	return fmt.Sprintf("capture written to %s (packets=%d bytes=%d%s)\n", path, stats.Packets, stats.Bytes, trunc), nil
}
