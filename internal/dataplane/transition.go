package dataplane

import (
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/akam1o/arca-firewall/internal/config"
)

func (d *VPPDataPlane) nat64Delete(n *config.NAT64Config) {
	if n == nil {
		return
	}
	for _, bib := range n.StaticBIB {
		_, _ = d.vppctl("nat64", "add", "static", "bib", bib.IPv6, fmt.Sprintf("%d", bib.IPv6Port), bib.IPv4, fmt.Sprintf("%d", bib.IPv4Port), bib.Protocol, "del")
	}
	for _, pool := range n.Pools {
		if pool.End != "" && pool.End != pool.Start {
			_, _ = d.vppctl("nat64", "add", "pool", "address", pool.Start, "-", pool.End, "del")
		} else {
			_, _ = d.vppctl("nat64", "add", "pool", "address", pool.Start, "del")
		}
	}
	if n.Prefix != "" {
		_, _ = d.vppctl("nat64", "add", "prefix", n.Prefix, "del")
	}
	if n.InsideInterface != "" && n.OutsideInterface != "" {
		_, _ = d.vppctl("set", "interface", "nat64", "in", n.InsideInterface, "out", n.OutsideInterface, "del")
	}
}

func (d *VPPDataPlane) reconcileNAT64(cfg, previous config.Config) error {
	if d.nat64Applied && reflect.DeepEqual(cfg.NAT64, previous.NAT64) {
		return nil
	}
	d.nat64Delete(previous.NAT64)
	if cfg.NAT64 == nil {
		d.nat64Applied = false
		return nil
	}
	n := cfg.NAT64
	steps := [][]string{{"nat64", "add", "prefix", n.Prefix}}
	for _, pool := range n.Pools {
		if pool.End != "" && pool.End != pool.Start {
			steps = append(steps, []string{"nat64", "add", "pool", "address", pool.Start, "-", pool.End})
		} else {
			steps = append(steps, []string{"nat64", "add", "pool", "address", pool.Start})
		}
	}
	for _, bib := range n.StaticBIB {
		steps = append(steps, []string{"nat64", "add", "static", "bib", bib.IPv6, fmt.Sprintf("%d", bib.IPv6Port), bib.IPv4, fmt.Sprintf("%d", bib.IPv4Port), bib.Protocol})
	}
	steps = append(steps, []string{"set", "interface", "nat64", "in", n.InsideInterface, "out", n.OutsideInterface})
	for _, step := range steps {
		out, err := d.vppctl(step...)
		if err := commandError(out, err); err != nil {
			return fmt.Errorf("nat64 %s: %w", strings.Join(step, " "), err)
		}
	}
	d.nat64Applied = true
	return nil
}

func (d *VPPDataPlane) nptv6Delete(b config.NPTv6Binding) {
	if b.Interface == "" {
		return
	}
	_, _ = d.vppctl("set", "npt66", "binding", "interface", b.Interface, "internal", b.Internal, "external", b.External, "del")
}

func (d *VPPDataPlane) reconcileNPTv6(cfg, previous config.Config) error {
	if d.npt66Applied && reflect.DeepEqual(cfg.NPTv6Bindings, previous.NPTv6Bindings) {
		return nil
	}
	oldNames := make([]string, 0, len(previous.NPTv6Bindings))
	for name := range previous.NPTv6Bindings {
		oldNames = append(oldNames, name)
	}
	sort.Strings(oldNames)
	for _, name := range oldNames {
		if b := previous.NPTv6Bindings[name]; b != nil {
			d.nptv6Delete(*b)
		}
	}
	names := make([]string, 0, len(cfg.NPTv6Bindings))
	for name := range cfg.NPTv6Bindings {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		b := cfg.NPTv6Bindings[name]
		if b == nil {
			continue
		}
		out, err := d.vppctl("set", "npt66", "binding", "interface", b.Interface, "internal", b.Internal, "external", b.External)
		if err := commandError(out, err); err != nil {
			return fmt.Errorf("nptv6 binding %s: %w", name, err)
		}
	}
	d.npt66Applied = true
	return nil
}
