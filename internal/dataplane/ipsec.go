package dataplane

import (
	"bufio"
	"fmt"
	"hash/fnv"
	"net"
	"strconv"
	"strings"

	"github.com/akam1o/arca-firewall/internal/config"
)

const (
	ipsecIKEEncryption = "aes-cbc"
	ipsecIKEKeySize    = "256"
	ipsecIKEIntegrity  = "hmac-sha2-256-128"
	ipsecIKEDHGroup    = "modp-2048"
	ipsecESPEncryption = "aes-cbc"
	ipsecESPKeySize    = "256"
	ipsecESPIntegrity  = "hmac-sha2-256-128"
)

func ipsecProfilesEqual(a, b []config.IPsecProfile) bool {
	if len(a) != len(b) {
		return false
	}
	am := make(map[string]config.IPsecProfile, len(a))
	for _, p := range a {
		am[p.Name] = p
	}
	for _, p := range b {
		q, ok := am[p.Name]
		if !ok || q != p {
			return false
		}
	}
	return true
}

func cidrRangeIPv4(cidr string) (string, string, error) {
	ip, network, err := net.ParseCIDR(cidr)
	if err != nil || ip.To4() == nil {
		return "", "", fmt.Errorf("invalid IPv4 CIDR %q", cidr)
	}
	start := network.IP.To4()
	if start == nil {
		return "", "", fmt.Errorf("invalid IPv4 CIDR %q", cidr)
	}
	last := make(net.IP, 4)
	for i := 0; i < 4; i++ {
		last[i] = start[i] | ^network.Mask[i]
	}
	return start.String(), last.String(), nil
}

func ipsecIDType(data string) string {
	if ip := net.ParseIP(data); ip != nil && ip.To4() != nil {
		return "ip4-addr"
	}
	return "fqdn"
}

func ipsecProtocolNumber(name string) uint8 {
	n, _ := config.IPsecProtocolNumber(name)
	return n
}

func (d *VPPDataPlane) vppctl(args ...string) (string, error) {
	out, err := d.run(d.VppctlPath, args...)
	return strings.TrimSpace(string(out)), err
}

func commandError(out string, err error) error {
	if err != nil {
		return err
	}
	trimmed := strings.TrimSpace(out)
	if trimmed == "" {
		return nil
	}
	lower := strings.ToLower(trimmed)
	for _, bad := range []string{"parse error", "unknown", "error", "failed", "not found", "already exists", "does not exist"} {
		if strings.Contains(lower, bad) {
			return fmt.Errorf("%s", trimmed)
		}
	}
	return nil
}

func (d *VPPDataPlane) runIPsec(args ...string) error {
	out, err := d.vppctl(append([]string{"ikev2"}, args...)...)
	return commandError(out, err)
}

func (d *VPPDataPlane) listIPsecProfiles() (map[string]bool, error) {
	out, err := d.vppctl("show", "ikev2", "profile")
	if err != nil {
		return nil, err
	}
	result := map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 2 && fields[0] == "profile" {
			result[fields[1]] = true
		}
	}
	return result, sc.Err()
}

func (d *VPPDataPlane) interfaceIndexByName(name string) (int, bool) {
	out, err := d.vppctl("show", "interface")
	if err != nil {
		return 0, false
	}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 3 && fields[0] == name && (fields[2] == "up" || fields[2] == "down") {
			idx, err := strconv.Atoi(fields[1])
			if err == nil {
				return idx, true
			}
		}
	}
	return 0, false
}

func (d *VPPDataPlane) interfaceNameByIndex(idx int) (string, bool) {
	out, err := d.vppctl("show", "interface")
	if err != nil {
		return "", false
	}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 3 && (fields[2] == "up" || fields[2] == "down") {
			n, err := strconv.Atoi(fields[1])
			if err == nil && n == idx {
				return fields[0], true
			}
		}
	}
	return "", false
}

func (d *VPPDataPlane) findIPIPTunnel(local, remote string) (int, bool) {
	out, err := d.vppctl("show", "ipip", "tunnel")
	if err != nil {
		return 0, false
	}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		src, dst, idx := "", "", -1
		for i := 0; i+1 < len(fields); i++ {
			switch fields[i] {
			case "src":
				src = fields[i+1]
			case "dst":
				dst = fields[i+1]
			case "sw-if-idx":
				n, err := strconv.Atoi(fields[i+1])
				if err == nil {
					idx = n
				}
			}
		}
		if src == local && dst == remote && idx >= 0 {
			return idx, true
		}
	}
	return 0, false
}

func ipsecTunnelAddress(p config.IPsecProfile) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(p.Name))
	v := h.Sum32()
	third := 1 + (v % 254)
	fourth := 1 + ((v >> 8) % 254)
	return fmt.Sprintf("169.254.%d.%d/32", third, fourth)
}

// ensureTunnelAddress assigns a deterministic link-local /32 to the tunnel
// interface. VPP requires IPv4 to be enabled on an interface before decrypted
// inner packets are routed through it.
func (d *VPPDataPlane) ensureTunnelAddress(p config.IPsecProfile) error {
	addr := ipsecTunnelAddress(p)
	out, err := d.vppctl("set", "interface", "ip", "address", p.TunnelInterface(), addr)
	if err != nil {
		return fmt.Errorf("set ipsec tunnel address %s %s: %w", p.TunnelInterface(), addr, err)
	}
	if strings.Contains(out, "conflicts with") {
		return nil
	}
	if err := commandError(out, err); err != nil {
		return fmt.Errorf("set ipsec tunnel address %s %s: %w", p.TunnelInterface(), addr, err)
	}
	return nil
}

func (d *VPPDataPlane) ensureIPsecTunnel(p config.IPsecProfile) error {
	tun := p.TunnelInterface()
	if _, ok := d.interfaceIndexByName(tun); ok {
		return d.ensureTunnelAddress(p)
	}
	if idx, ok := d.findIPIPTunnel(p.LocalAddress, p.RemoteAddress); ok {
		if cur, ok := d.interfaceNameByIndex(idx); ok {
			out, err := d.vppctl("set", "interface", "name", cur, tun)
			if err := commandError(out, err); err != nil {
				return fmt.Errorf("rename ipsec tunnel %s: %w", tun, err)
			}
			return nil
		}
	}
	out, err := d.vppctl("create", "ipip", "tunnel", "src", p.LocalAddress, "dst", p.RemoteAddress)
	if err := commandError(out, err); err != nil {
		// Another concurrent/previous tunnel with the same endpoints may exist;
		// fall through to lookup and rename if it does.
		if idx, ok := d.findIPIPTunnel(p.LocalAddress, p.RemoteAddress); ok {
			if cur, ok := d.interfaceNameByIndex(idx); ok {
				out2, err2 := d.vppctl("set", "interface", "name", cur, tun)
				if err2b := commandError(out2, err2); err2b != nil {
					return fmt.Errorf("create/rename ipsec tunnel %s: %v; %w", tun, err, err2b)
				}
				return d.ensureTunnelAddress(p)
			}
		}
		return fmt.Errorf("create ipsec tunnel %s: %w", tun, err)
	}
	idx, ok := d.findIPIPTunnel(p.LocalAddress, p.RemoteAddress)
	if !ok {
		return fmt.Errorf("create ipsec tunnel %s: tunnel not found after create", tun)
	}
	cur, ok := d.interfaceNameByIndex(idx)
	if !ok {
		return fmt.Errorf("create ipsec tunnel %s: interface name for index %d not found", tun, idx)
	}
	if cur != tun {
		out, err := d.vppctl("set", "interface", "name", cur, tun)
		if err := commandError(out, err); err != nil {
			return fmt.Errorf("rename ipsec tunnel %s: %w", tun, err)
		}
	}
	return d.ensureTunnelAddress(p)
}

func (d *VPPDataPlane) removeIPsecRoute(cidr, iface string) {
	if cidr == "" || iface == "" {
		return
	}
	_, _ = d.vppctl("ip", "route", "del", cidr, "via", iface)
}

func (d *VPPDataPlane) addIPsecRoute(cidr, iface string) error {
	if _, _, err := cidrRangeIPv4(cidr); err != nil {
		return err
	}
	_, _ = d.vppctl("ip", "route", "del", cidr, "via", iface)
	out, err := d.vppctl("ip", "route", "add", cidr, "via", iface)
	if err := commandError(out, err); err != nil {
		return fmt.Errorf("add ipsec route %s via %s: %w", cidr, iface, err)
	}
	return nil
}

func (d *VPPDataPlane) removeIPsecProfile(p config.IPsecProfile) {
	if p.Name != "" {
		_, _ = d.vppctl("ikev2", "profile", "del", p.Name)
	}
	if p.RemoteTrafficSelector != "" {
		d.removeIPsecRoute(p.RemoteTrafficSelector, p.TunnelInterface())
	}
	if idx, ok := d.interfaceIndexByName(p.TunnelInterface()); ok {
		_, _ = d.vppctl("delete", "ipip", "tunnel", "sw_if_index", strconv.Itoa(idx))
	}
}

func (d *VPPDataPlane) configureIPsecProfile(p config.IPsecProfile) error {
	localStart, localEnd, err := cidrRangeIPv4(p.LocalTrafficSelector)
	if err != nil {
		return err
	}
	remoteStart, remoteEnd, err := cidrRangeIPv4(p.RemoteTrafficSelector)
	if err != nil {
		return err
	}
	portStart, portEnd := p.PortRangeStart, p.PortRangeEnd
	if portStart == 0 && portEnd == 0 {
		portEnd = 65535
	}
	proto := ipsecProtocolNumber(p.Protocol)
	localID := p.LocalID
	if localID == "" {
		localID = p.LocalAddress
	}
	remoteID := p.RemoteID
	if remoteID == "" {
		remoteID = p.RemoteAddress
	}
	steps := [][]string{
		{"profile", "add", p.Name},
		{"profile", "set", p.Name, "auth", "shared-key-mic", "string", p.PreSharedKey},
		{"profile", "set", p.Name, "id", "local", ipsecIDType(localID), localID},
		{"profile", "set", p.Name, "id", "remote", ipsecIDType(remoteID), remoteID},
		{"profile", "set", p.Name, "traffic-selector", "local", "ip-range", localStart, "-", localEnd,
			"port-range", strconv.Itoa(portStart), "-", strconv.Itoa(portEnd), "protocol", strconv.Itoa(int(proto))},
		{"profile", "set", p.Name, "traffic-selector", "remote", "ip-range", remoteStart, "-", remoteEnd,
			"port-range", strconv.Itoa(portStart), "-", strconv.Itoa(portEnd), "protocol", strconv.Itoa(int(proto))},
		{"profile", "set", p.Name, "responder", p.Interface, p.RemoteAddress},
		{"profile", "set", p.Name, "tunnel", p.TunnelInterface()},
		{"profile", "set", p.Name, "ike-crypto-alg", ipsecIKEEncryption, ipsecIKEKeySize,
			"ike-integ-alg", ipsecIKEIntegrity, "ike-dh", ipsecIKEDHGroup},
		{"profile", "set", p.Name, "esp-crypto-alg", ipsecESPEncryption, ipsecESPKeySize,
			"esp-integ-alg", ipsecESPIntegrity},
	}
	for _, step := range steps {
		if err := d.runIPsec(step...); err != nil {
			return fmt.Errorf("ipsec profile %s: %w", p.Name, err)
		}
	}
	if p.Initiator {
		out, err := d.vppctl("ikev2", "initiate", "sa-init", p.Name)
		// Successful initiation prints "ispi ... sent to ..."; accept it.
		if err != nil || (strings.TrimSpace(out) != "" && !strings.Contains(out, "ispi")) {
			return fmt.Errorf("ipsec profile %s: initiate: %v %s", p.Name, err, strings.TrimSpace(out))
		}
	}
	return nil
}

// reconcileIPsec applies IPsec profile/tunnel/route differences before the
// VPP plugin configuration is loaded (the plugin config may reference the
// deterministic ipsec-<profile> tunnel interfaces).
func (d *VPPDataPlane) reconcileIPsec(cfg, previous config.Config) error {
	existing, err := d.listIPsecProfiles()
	if err != nil {
		return fmt.Errorf("list ipsec profiles: %w", err)
	}
	prevByName := map[string]config.IPsecProfile{}
	for _, p := range previous.IPsecProfiles {
		prevByName[p.Name] = p
	}
	cfgByName := map[string]config.IPsecProfile{}
	for _, p := range cfg.IPsecProfiles {
		cfgByName[p.Name] = p
	}
	forceAll := d.ipsecDirty || !ipsecProfilesEqual(cfg.IPsecProfiles, previous.IPsecProfiles)

	// Remove profiles that are no longer configured.
	for name := range existing {
		if _, ok := cfgByName[name]; ok {
			continue
		}
		old, ok := prevByName[name]
		if !ok {
			old = config.IPsecProfile{Name: name}
		}
		d.removeIPsecProfile(old)
	}

	for _, p := range cfg.IPsecProfiles {
		old, hadOld := prevByName[p.Name]
		changed := forceAll || !hadOld || old != p || !existing[p.Name]
		if !changed {
			continue
		}
		if existing[p.Name] {
			if hadOld {
				d.removeIPsecProfile(old)
			} else {
				_, _ = d.vppctl("ikev2", "profile", "del", p.Name)
			}
		} else if hadOld && old != p {
			// Profile may be gone but an old tunnel/route can remain.
			d.removeIPsecProfile(old)
		}
		if err := d.ensureIPsecTunnel(p); err != nil {
			return err
		}
		if err := d.configureIPsecProfile(p); err != nil {
			return err
		}
		if err := d.addIPsecRoute(p.RemoteTrafficSelector, p.TunnelInterface()); err != nil {
			return err
		}
	}
	return nil
}

// IPsecStatus returns IKEv2 SA status from the VPP IKEv2 plugin. The VPP
// 26.10 "show ikev2 sa details" formatter can crash on partial SAs, so only
// the stable summary form is queried.
func (d *VPPDataPlane) IPsecStatus(details bool) (string, error) {
	_ = details
	out, err := d.run(d.VppctlPath, "show", "ikev2", "sa")
	if err != nil {
		return "", err
	}
	text := strings.TrimSpace(string(out))
	if text == "" {
		return "No active IPsec SAs.\n", nil
	}
	return text + "\n", nil
}
