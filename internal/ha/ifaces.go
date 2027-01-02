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

	"github.com/akam1o/arca-firewall/internal/dataplane"
)

// InterfaceSpec describes one VPP host interface and its addresses.
type InterfaceSpec struct {
	LinuxIf    string
	VPPIf      string
	MAC        string
	VirtualMAC string
	RxQueues   int
	VLAN       int
	Bond       string
	IsBond     bool
	Mode       string
	Addrs      []string
}

// InterfaceController promotes/demotes the VPP data interfaces.
type InterfaceController interface {
	Promote() error
	Demote() error
}

// ParseIfacesConf parses /etc/arca-firewall/vpp-ifaces.conf.
// Format:
//
//	<linux-if> <vpp-if> [mac <mac>] [rx-queues <n>] [vlan <id>] [bond <bond-if>] <addr/prefix>...
//	bond <bond-if> [mode <active|passive>] [mac <mac>] [virtual-mac <mac>] <addr/prefix>...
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
		spec := InterfaceSpec{}
		start := 2
		if fields[0] == "bond" {
			spec.IsBond = true
			spec.VPPIf = fields[1]
			spec.Mode = "active"
		} else {
			spec.LinuxIf = fields[0]
			spec.VPPIf = fields[1]
		}
		for i := start; i < len(fields); i++ {
			switch fields[i] {
			case "mac":
				if i+1 < len(fields) {
					spec.MAC = fields[i+1]
					i++
				}
			case "virtual-mac":
				if i+1 < len(fields) {
					spec.VirtualMAC = fields[i+1]
					i++
				}
			case "rx-queues":
				if i+1 < len(fields) {
					spec.RxQueues, _ = strconv.Atoi(fields[i+1])
					i++
				}
			case "vlan":
				if i+1 < len(fields) {
					spec.VLAN, _ = strconv.Atoi(fields[i+1])
					i++
				}
			case "bond":
				if i+1 < len(fields) {
					spec.Bond = fields[i+1]
					i++
				}
			case "mode":
				if i+1 < len(fields) {
					spec.Mode = fields[i+1]
					i++
				}
			default:
				spec.Addrs = append(spec.Addrs, fields[i])
			}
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
	VirtualMAC string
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

func (c *VPPInterfaceController) effectiveMAC(s InterfaceSpec) string {
	if s.VirtualMAC != "" {
		return s.VirtualMAC
	}
	if c.VirtualMAC != "" {
		return c.VirtualMAC
	}
	if v := strings.TrimSpace(os.Getenv("ARCA_HA_VIRTUAL_MAC")); v != "" {
		return v
	}
	return s.MAC
}

// bondID is the number that ends a bond name, or 0.
func bondID(name string) string {
	i := len(name)
	for i > 0 && name[i-1] >= '0' && name[i-1] <= '9' {
		i--
	}
	if n, err := strconv.Atoi(name[i:]); err == nil && i > 0 {
		return strconv.Itoa(n)
	}
	return "0"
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
	// First create host interfaces and bonds, as arca-firewall-vpp-ifaces
	// does at boot. They normally exist already, so failures are ignored.
	passive := map[string]bool{}
	for _, s := range specs {
		if s.IsBond {
			// A bond is an LACP bond whose VPP id is the number that ends its
			// name; active or passive is an option of each member.
			passive[s.VPPIf] = s.Mode == "passive"
			id := bondID(s.VPPIf)
			_, _ = c.run(c.vppctlPath(), "create", "bond", "mode", "lacp", "id", id)
			if actual := "BondEthernet" + id; actual != s.VPPIf {
				_, _ = c.run(c.vppctlPath(), "set", "interface", "name", actual, s.VPPIf)
			}
			continue
		}
		_, _ = c.run("ip", "link", "set", s.LinuxIf, "up")
		createArgs := dataplane.HostInterfaceArgs(s.LinuxIf)
		if s.RxQueues > 0 {
			createArgs = append(createArgs, "num-rx-queues", strconv.Itoa(s.RxQueues))
		}
		_, _ = c.run(c.vppctlPath(), createArgs...)
		if actual := "host-" + s.LinuxIf; actual != s.VPPIf {
			_, _ = c.run(c.vppctlPath(), "set", "interface", "name", actual, s.VPPIf)
		}
		if s.VLAN > 0 {
			_, _ = c.run(c.vppctlPath(), "create", "sub-interfaces", s.VPPIf, strconv.Itoa(s.VLAN))
		}
	}
	// Then wire bonds/members, addresses and states.
	for _, s := range specs {
		if s.IsBond {
			if mac := c.effectiveMAC(s); mac != "" {
				_, _ = c.run(c.vppctlPath(), "set", "interface", "mac", "address", s.VPPIf, mac)
			}
			if _, err := c.run(c.vppctlPath(), "set", "interface", "state", s.VPPIf, "up"); err != nil {
				return fmt.Errorf("promote %s: %w", s.VPPIf, err)
			}
			for _, addr := range s.Addrs {
				_, _ = c.run(c.vppctlPath(), "set", "interface", "ip", "address", s.VPPIf, addr)
			}
			continue
		}
		target := s.VPPIf
		if s.VLAN > 0 {
			target = s.VPPIf + "." + strconv.Itoa(s.VLAN)
		}
		if mac := c.effectiveMAC(s); mac != "" {
			_, _ = c.run(c.vppctlPath(), "set", "interface", "mac", "address", target, mac)
		}
		if s.Bond != "" {
			add := []string{"bond", "add", s.Bond, s.VPPIf}
			if passive[s.Bond] {
				add = append(add, "passive")
			}
			_, _ = c.run(c.vppctlPath(), add...)
			_, _ = c.run(c.vppctlPath(), "set", "interface", "state", s.VPPIf, "up")
		} else if _, err := c.run(c.vppctlPath(), "set", "interface", "state", target, "up"); err != nil {
			return fmt.Errorf("promote %s: %w", target, err)
		}
		for _, addr := range s.Addrs {
			_, _ = c.run(c.vppctlPath(), "set", "interface", "ip", "address", target, addr)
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
		if s.IsBond {
			_, _ = c.run(c.vppctlPath(), "set", "interface", "state", s.VPPIf, "down")
			continue
		}
		if s.VLAN > 0 {
			_, _ = c.run(c.vppctlPath(), "set", "interface", "state", s.VPPIf+"."+strconv.Itoa(s.VLAN), "down")
		}
		_, _ = c.run(c.vppctlPath(), "set", "interface", "state", s.VPPIf, "down")
	}
	return nil
}
