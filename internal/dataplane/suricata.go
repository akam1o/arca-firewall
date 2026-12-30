package dataplane

import (
	"fmt"
	"strconv"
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

// SetFlowBlocks replaces the dynamic 5-tuple blocklist in the VPP plugin.
func (d *VPPDataPlane) SetFlowBlocks(blocks []FlowBlock) error {
	out, err := d.run(d.VppctlPath, "arca-fw", "clear", "flow-blocks")
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(out)) != "OK" {
		return fmt.Errorf("vpp arca-fw clear flow-blocks failed: %s", strings.TrimSpace(string(out)))
	}
	for _, b := range blocks {
		proto := b.Proto
		if proto == "" {
			proto = "any"
		}
		out, err := d.run(d.VppctlPath, "arca-fw", "block-flow", proto, b.Src, strconv.Itoa(b.SrcPort), b.Dst, strconv.Itoa(b.DstPort))
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(out)) != "OK" {
			return fmt.Errorf("vpp arca-fw block-flow %s %s %d %s %d failed: %s", proto, b.Src, b.SrcPort, b.Dst, b.DstPort, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// SetInspectionPolicy controls whether transit forwarding is dropped because
// inline inspection is unavailable and the failure policy is drop.
func (d *VPPDataPlane) SetInspectionPolicy(drop bool) error {
	action := "pass"
	if drop {
		action = "drop"
	}
	out, err := d.run(d.VppctlPath, "arca-fw", "inspection", action)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(out)) != "OK" {
		return fmt.Errorf("vpp arca-fw inspection %s failed: %s", action, strings.TrimSpace(string(out)))
	}
	return nil
}
