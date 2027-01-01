package dataplane

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	fw "github.com/akam1o/arca-firewall/internal/binapi/arca_fw"
	"go.fd.io/govpp/api"
)

func sourceBlocks(sources []string) ([]fw.ArcaFwBlock, error) {
	seen := make(map[netip.Prefix]bool)
	var blocks []fw.ArcaFwBlock
	for _, src := range sources {
		var p netip.Prefix
		if strings.Contains(src, "/") {
			p, _ = netip.ParsePrefix(src)
		} else if a, err := netip.ParseAddr(src); err == nil && a.Zone() == "" {
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if !p.IsValid() {
			return nil, fmt.Errorf("invalid blocked source %q", src)
		}
		p = p.Masked()
		if seen[p] {
			continue
		}
		if len(blocks) >= 4096 {
			return nil, fmt.Errorf("VPP block table exceeds 4096 distinct prefixes")
		}
		seen[p] = true
		b := fw.ArcaFwBlock{Family: 6, Prefix: uint8(p.Bits()), Addr: make([]byte, 16)}
		if p.Addr().Is4() {
			b.Family = 4
		}
		copy(b.Addr, p.Addr().AsSlice())
		blocks = append(blocks, b)
	}
	sort.Slice(blocks, func(i, j int) bool {
		a, b := blocks[i], blocks[j]
		if a.Family != b.Family {
			return a.Family < b.Family
		}
		if a.Prefix != b.Prefix {
			return a.Prefix < b.Prefix
		}
		return bytes.Compare(a.Addr, b.Addr) < 0
	})
	return blocks, nil
}

// SetBlockedSources replaces the dynamic source blocklist in the VPP plugin.
func (d *VPPDataPlane) SetBlockedSources(sources []string) error {
	blocks, err := sourceBlocks(sources)
	if err != nil {
		return err
	}
	if d.blocks != nil {
		req := &fw.ArcaFwReplaceBlocks{Blocks: blocks, Count: uint32(len(blocks))}
		var reply fw.ArcaFwReplaceBlocksReply
		if sent, err := d.blocks.invoke(req, &reply); sent {
			if err != nil {
				return err
			}
			if err := api.RetvalToVPPApiError(reply.Retval); err != nil {
				return err
			}
			if reply.Applied != req.Count {
				return fmt.Errorf("VPP applied %d of %d blocks", reply.Applied, req.Count)
			}
			return nil
		}
	}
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

func flowEntries(blocks []FlowBlock) ([]fw.ArcaFwFlowBlock, error) {
	protos := map[string]byte{"": 0, "any": 0, "icmp": 1, "tcp": 6, "udp": 17, "esp": 50, "icmpv6": 58}
	seen := make(map[[38]byte]bool)
	var keys [][38]byte
	for _, b := range blocks {
		s, err := netip.ParseAddr(b.Src)
		d, dstErr := netip.ParseAddr(b.Dst)
		proto, ok := protos[b.Proto]
		if !ok || err != nil || dstErr != nil || s.Zone() != "" || d.Zone() != "" || s.BitLen() != d.BitLen() ||
			b.SrcPort < 0 || b.SrcPort > 65535 || b.DstPort < 0 || b.DstPort > 65535 {
			return nil, fmt.Errorf("invalid VPP flow block: %+v", b)
		}
		k := [38]byte{6, proto}
		if s.Is4() {
			k[0] = 4
		}
		binary.BigEndian.PutUint16(k[2:], uint16(b.SrcPort))
		binary.BigEndian.PutUint16(k[4:], uint16(b.DstPort))
		copy(k[6:22], s.AsSlice())
		copy(k[22:], d.AsSlice())
		if !seen[k] {
			if len(keys) == 1024 {
				return nil, fmt.Errorf("VPP flow block table exceeds 1024 entries")
			}
			seen[k] = true
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool { return bytes.Compare(keys[i][:], keys[j][:]) < 0 })
	out := make([]fw.ArcaFwFlowBlock, len(keys))
	for i := range keys {
		k := keys[i][:]
		out[i] = fw.ArcaFwFlowBlock{Family: k[0], Proto: k[1], Sport: binary.BigEndian.Uint16(k[2:]), Dport: binary.BigEndian.Uint16(k[4:]), Src: k[6:22], Dst: k[22:]}
	}
	return out, nil
}

// SetFlowBlocks replaces the dynamic 5-tuple blocklist in the VPP plugin.
func (d *VPPDataPlane) SetFlowBlocks(blocks []FlowBlock) error {
	entries, err := flowEntries(blocks)
	if err != nil {
		return err
	}
	if l := d.flows; l != nil {
		req := &fw.ArcaFwReplaceFlows{Count: uint32(len(entries)), Flows: entries}
		var reply fw.ArcaFwReplaceFlowsReply
		l.mu.Lock()
		sent, err := l.invokeLocked(req, &reply, false)
		// Only a connected peer missing this RPC may use clear-and-add.
		legacy := l.file != nil && l.conn == nil
		l.mu.Unlock()
		if err != nil {
			return err
		}
		if sent {
			if err := api.RetvalToVPPApiError(reply.Retval); err != nil {
				return err
			}
			if reply.Applied != req.Count {
				return fmt.Errorf("VPP applied %d of %d flow blocks", reply.Applied, req.Count)
			}
			return nil
		}
		if !legacy {
			return fmt.Errorf("VPP flow block API unavailable")
		}
	}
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
