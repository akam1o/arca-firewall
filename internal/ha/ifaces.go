// Package ha implements active/standby coordination, witness leasing and
// session/config synchronization for arca-firewall.
package ha

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// InterfaceSpec describes one VPP host interface and its addresses.
type InterfaceSpec struct {
	LinuxIf  string
	VPPIf    string
	MAC      string
	RxQueues int
	Addrs    []string
}

// InterfaceController promotes/demotes the VPP data interfaces.
type InterfaceController interface {
	Promote() error
	Demote() error
}

// ParseIfacesConf parses /etc/arca-firewall/vpp-ifaces.conf.
// Format: <linux-if> <vpp-if> [mac <mac>] <addr/prefix>...
func ParseIfacesConf(path string) ([]InterfaceSpec, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var specs []InterfaceSpec
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return nil, fmt.Errorf("invalid vpp-ifaces line: %q", line)
		}
		spec := InterfaceSpec{LinuxIf: fields[0], VPPIf: fields[1]}
		for i := 2; i < len(fields); i++ {
			if fields[i] == "mac" && i+1 < len(fields) {
				spec.MAC = fields[i+1]
				i++
				continue
			}
			if fields[i] == "rx-queues" && i+1 < len(fields) {
				spec.RxQueues, _ = strconv.Atoi(fields[i+1])
				i++
				continue
			}
			spec.Addrs = append(spec.Addrs, fields[i])
		}
		specs = append(specs, spec)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return specs, nil
}

// VPPInterfaceController promotes/demotes interfaces with ip/vppctl.
type VPPInterfaceController struct {
	VppctlPath string
	ConfPath   string
	Runner     func(name string, args ...string) ([]byte, error)
}

func (c *VPPInterfaceController) run(name string, args ...string) ([]byte, error) {
	if c.Runner != nil {
		return c.Runner(name, args...)
	}
	cmd := exec.Command(name, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return out, fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

func (c *VPPInterfaceController) vppctlPath() string {
	if c.VppctlPath == "" {
		return "vppctl"
	}
	return c.VppctlPath
}

// Promote creates/sets up the VPP interfaces and assigns addresses.
func (c *VPPInterfaceController) Promote() error {
	if _, err := c.run(c.vppctlPath(), "show", "version"); err != nil {
		return fmt.Errorf("vppctl unavailable: %w", err)
	}
	specs, err := ParseIfacesConf(c.ConfPath)
	if err != nil {
		return err
	}
	for _, s := range specs {
		_, _ = c.run("ip", "link", "set", s.LinuxIf, "up")
		createArgs := []string{"create", "host-interface", "name", s.LinuxIf}
		if s.RxQueues > 0 {
			createArgs = append(createArgs, "num-rx-queues", strconv.Itoa(s.RxQueues))
		}
		_, _ = c.run(c.vppctlPath(), createArgs...)
		if s.MAC != "" {
			_, _ = c.run(c.vppctlPath(), "set", "interface", "mac", "address", s.VPPIf, s.MAC)
		}
		if _, err := c.run(c.vppctlPath(), "set", "interface", "state", s.VPPIf, "up"); err != nil {
			return fmt.Errorf("promote %s: %w", s.VPPIf, err)
		}
		for _, addr := range s.Addrs {
			_, _ = c.run(c.vppctlPath(), "set", "interface", "ip", "address", s.VPPIf, addr)
		}
	}
	return nil
}

// Demote sets the VPP data interfaces down so the standby cannot forward.
func (c *VPPInterfaceController) Demote() error {
	specs, err := ParseIfacesConf(c.ConfPath)
	if err != nil {
		return err
	}
	for _, s := range specs {
		_, _ = c.run(c.vppctlPath(), "set", "interface", "state", s.VPPIf, "down")
	}
	return nil
}
