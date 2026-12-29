package dataplane

import (
	"fmt"
	"strings"
)

// SetBlockedSources replaces the dynamic source blocklist in the VPP plugin.
func (d *VPPDataPlane) SetBlockedSources(sources []string) error {
	out, err := d.run(d.VppctlPath, "arca-fw", "clear", "blocks")
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(out)) != "OK" {
		return fmt.Errorf("vpp arca-fw clear blocks failed: %s", strings.TrimSpace(string(out)))
	}
	for _, src := range sources {
		out, err := d.run(d.VppctlPath, "arca-fw", "block", src)
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(out)) != "OK" {
			return fmt.Errorf("vpp arca-fw block %s failed: %s", src, strings.TrimSpace(string(out)))
		}
	}
	return nil
}
