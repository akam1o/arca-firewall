package dataplane

import (
	"fmt"
	"reflect"
	"strings"

	"github.com/akam1o/arca-firewall/internal/config"
)

func wireGuardInterfaceEqual(a, b config.WireGuardInterface) bool {
	if a.Name != b.Name || a.ListenPort != b.ListenPort || a.PrivateKey != b.PrivateKey ||
		a.SourceAddress != b.SourceAddress || a.Address != b.Address || a.Zone != b.Zone ||
		a.MTU != b.MTU || a.Disabled != b.Disabled {
		return false
	}
	ap, bp := a.ActivePeers(), b.ActivePeers()
	if len(ap) != len(bp) {
		return false
	}
	for i := range ap {
		if !reflect.DeepEqual(ap[i], bp[i]) {
			return false
		}
	}
	return true
}

func wireGuardActiveMap(cfg config.Config) map[string]config.WireGuardInterface {
	out := map[string]config.WireGuardInterface{}
	for _, wg := range cfg.ActiveWireGuardInterfaces() {
		out[wg.Name] = wg
	}
	return out
}

func (d *VPPDataPlane) removeWireGuardRoutes(wg config.WireGuardInterface) {
	for _, peer := range wg.ActivePeers() {
		for _, cidr := range peer.AllowedIPs {
			_, _ = d.vppctl("ip", "route", "del", cidr, "via", wg.Name)
		}
	}
}

func (d *VPPDataPlane) removeWireGuardInterface(wg config.WireGuardInterface) {
	d.removeWireGuardRoutes(wg)
	if _, ok := d.interfaceIndexByName(wg.Name); ok {
		_, _ = d.vppctl("wireguard", "delete", wg.Name)
	}
}

func (d *VPPDataPlane) addWireGuardRoute(cidr, iface string) error {
	if _, _, _, err := cidrRange(cidr); err != nil {
		return err
	}
	_, _ = d.vppctl("ip", "route", "del", cidr, "via", iface)
	out, err := d.vppctl("ip", "route", "add", cidr, "via", iface)
	if err := commandError(out, err); err != nil {
		return fmt.Errorf("add wireguard route %s via %s: %w", cidr, iface, err)
	}
	return nil
}

func (d *VPPDataPlane) createWireGuardInterface(wg config.WireGuardInterface) error {
	out, err := d.vppctlLine(newCommandLine("wireguard", "create", "listen-port", fmt.Sprintf("%d", wg.ListenPort),
		"private-key").addSecret(wg.PrivateKey).add("src", wg.SourceAddress))
	if err := commandError(out, err); err != nil {
		return fmt.Errorf("create wireguard interface %s: %w", wg.Name, err)
	}
	fields := strings.Fields(out)
	if len(fields) == 0 {
		return fmt.Errorf("create wireguard interface %s: no interface name returned", wg.Name)
	}
	created := fields[0]
	if created != wg.Name {
		out, err = d.vppctl("set", "interface", "name", created, wg.Name)
		if err := commandError(out, err); err != nil {
			return fmt.Errorf("rename wireguard interface %s to %s: %w", created, wg.Name, err)
		}
	}
	if wg.MTU > 0 {
		out, err = d.vppctl("set", "interface", "mtu", "packet", fmt.Sprintf("%d", wg.MTU), wg.Name)
		if err := commandError(out, err); err != nil {
			return fmt.Errorf("set wireguard mtu %s: %w", wg.Name, err)
		}
	}
	out, err = d.vppctl("set", "interface", "ip", "address", wg.Name, wg.Address)
	if err := commandError(out, err); err != nil && !strings.Contains(strings.ToLower(out), "conflicts with") {
		return fmt.Errorf("set wireguard address %s %s: %w", wg.Name, wg.Address, err)
	}
	out, err = d.vppctl("set", "interface", "state", wg.Name, "up")
	if err := commandError(out, err); err != nil {
		return fmt.Errorf("set wireguard state %s up: %w", wg.Name, err)
	}
	for _, peer := range wg.ActivePeers() {
		line := newCommandLine("wireguard", "peer", "add", wg.Name)
		if peer.PreSharedKey != "" {
			line = line.add("preshared-key").addSecret(peer.PreSharedKey)
		}
		line = line.add("public-key", peer.PublicKey, "endpoint", peer.Endpoint)
		for _, cidr := range peer.AllowedIPs {
			line = line.add("allowed-ip", cidr)
		}
		line = line.add("dst-port", fmt.Sprintf("%d", peer.EndpointPort))
		if peer.Keepalive > 0 {
			line = line.add("persistent-keepalive", fmt.Sprintf("%d", peer.Keepalive))
		}
		out, err = d.vppctlLine(line)
		if err := commandError(out, err); err != nil {
			return fmt.Errorf("add wireguard peer %s/%s: %w", wg.Name, peer.Name, err)
		}
		for _, cidr := range peer.AllowedIPs {
			if err := d.addWireGuardRoute(cidr, wg.Name); err != nil {
				return err
			}
		}
	}
	return nil
}

// reconcileWireGuard creates/updates WireGuard interfaces and peers. Peers that
// are revoked or disabled are omitted from the active configuration; a change
// to a peer set recreates the interface, which removes revoked peers and their
// routes immediately. Unchanged existing interfaces are left untouched.
func (d *VPPDataPlane) reconcileWireGuard(cfg, previous config.Config) error {
	desired := wireGuardActiveMap(cfg)
	old := wireGuardActiveMap(previous)
	for name, prevWG := range old {
		if _, ok := desired[name]; ok {
			continue
		}
		d.removeWireGuardInterface(prevWG)
	}
	for name, wg := range desired {
		prevWG, hadPrev := old[name]
		exists := false
		if _, ok := d.interfaceIndexByName(name); ok {
			exists = true
		}
		if hadPrev && wireGuardInterfaceEqual(prevWG, wg) && exists {
			continue
		}
		if exists {
			removeCfg := wg
			if hadPrev {
				removeCfg = prevWG
			}
			d.removeWireGuardInterface(removeCfg)
		} else if hadPrev {
			d.removeWireGuardRoutes(prevWG)
		}
		if err := d.createWireGuardInterface(wg); err != nil {
			return err
		}
	}
	return nil
}
