package dataplane

import (
	"bufio"
	"fmt"
	"hash/fnv"
	"net"
	"reflect"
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

	// "ikev2 profile set <id> sa-lifetime <seconds> <jitter> <handover> <max bytes>":
	// up to jitter seconds are added to the child SA lifetime, and a rekey
	// that got no answer is repeated every handover seconds.
	ipsecLifetimeJitter = "10"
	ipsecRekeyHandover  = "30"
)

func ipsecVPPEncryption(canonical, defAlg, defKey string) (string, string) {
	switch canonical {
	case "aes-256-cbc":
		return "aes-cbc", "256"
	case "aes-192-cbc":
		return "aes-cbc", "192"
	case "aes-128-cbc":
		return "aes-cbc", "128"
	case "aes-256-gcm":
		return "aes-gcm", "256"
	case "aes-128-gcm":
		return "aes-gcm", "128"
	default:
		return defAlg, defKey
	}
}

func ipsecVPPIntegrity(canonical, def string) string {
	switch canonical {
	case "hmac-sha2-256-128":
		return "hmac-sha2-256-128"
	case "hmac-sha2-384-192":
		return "hmac-sha2-384-192"
	case "hmac-sha2-512-256":
		return "hmac-sha2-512-256"
	case "hmac-sha1-96":
		return "hmac-sha1-96"
	case "none":
		return "none"
	default:
		return def
	}
}

func ipsecVPPDHGroup(canonical, def string) string {
	switch canonical {
	case "group14":
		return "modp-2048"
	case "group15":
		return "modp-3072"
	case "group16":
		return "modp-4096"
	case "group19":
		return "ecp-256"
	case "group20":
		return "ecp-384"
	case "group21":
		return "ecp-521"
	case "group2":
		return "modp-1024"
	case "group5":
		return "modp-1536"
	default:
		return def
	}
}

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
		if !ok || !reflect.DeepEqual(q, p) {
			return false
		}
	}
	return true
}

func cidrRange(cidr string) (string, string, int, error) {
	ip, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return "", "", 0, fmt.Errorf("invalid CIDR %q", cidr)
	}
	if ip.To4() != nil {
		start := network.IP.To4()
		if start == nil {
			return "", "", 0, fmt.Errorf("invalid IPv4 CIDR %q", cidr)
		}
		last := make(net.IP, 4)
		for i := 0; i < 4; i++ {
			last[i] = start[i] | ^network.Mask[i]
		}
		return start.String(), last.String(), 4, nil
	}
	start := network.IP.To16()
	if start == nil || len(network.Mask) != 16 {
		return "", "", 0, fmt.Errorf("invalid IPv6 CIDR %q", cidr)
	}
	last := make(net.IP, 16)
	for i := 0; i < 16; i++ {
		last[i] = start[i] | ^network.Mask[i]
	}
	return start.String(), last.String(), 6, nil
}

func cidrRangeIPv4(cidr string) (string, string, error) {
	start, end, family, err := cidrRange(cidr)
	if err != nil || family != 4 {
		return "", "", fmt.Errorf("invalid IPv4 CIDR %q", cidr)
	}
	return start, end, nil
}

// coveringCIDR returns the smallest CIDR covering all entries. A single entry
// is returned unchanged.
func coveringCIDR(cidrs []string) (string, error) {
	if len(cidrs) == 0 {
		return "", fmt.Errorf("no traffic selectors")
	}
	if len(cidrs) == 1 {
		return cidrs[0], nil
	}
	var nets []*net.IPNet
	var ips []net.IP
	family := 0
	for _, c := range cidrs {
		ip, network, err := net.ParseCIDR(c)
		if err != nil {
			return "", fmt.Errorf("invalid CIDR %q", c)
		}
		f := 4
		if ip.To4() == nil {
			f = 6
		}
		if family == 0 {
			family = f
		} else if family != f {
			return "", fmt.Errorf("mixed address families in traffic selectors")
		}
		nets = append(nets, network)
		if f == 4 {
			ips = append(ips, network.IP.To4())
		} else {
			ips = append(ips, network.IP.To16())
		}
	}
	bits := 32
	if family == 6 {
		bits = 128
	}
	prefix := bits
	for b := 0; b < bits; b++ {
		var bit byte
		for i, ip := range ips {
			v := (ip[b/8] >> uint(7-b%8)) & 1
			if i == 0 {
				bit = v
			} else if v != bit {
				prefix = b
				goto done
			}
		}
	}
done:
	// Preserve a wider configured prefix if it is already broader than the
	// common-prefix computation (for example 10.0.0.0/8 and 10.1.0.0/24).
	for _, n := range nets {
		if ones, _ := n.Mask.Size(); ones < prefix {
			prefix = ones
		}
	}
	base := make(net.IP, len(ips[0]))
	copy(base, ips[0])
	mask := net.CIDRMask(prefix, bits)
	network := &net.IPNet{IP: base.Mask(mask), Mask: mask}
	return network.String(), nil
}

func ipsecIDType(data string) string {
	if ip := net.ParseIP(data); ip != nil {
		if ip.To4() != nil {
			return "ip4-addr"
		}
		return "ip6-addr"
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
	if p.LocalTrafficSelector != "" {
		if ip, _, err := net.ParseCIDR(p.LocalTrafficSelector); err == nil && ip.To4() == nil {
			return fmt.Sprintf("fd00:%x:%x::%x/128", (v>>16)&0xffff, v&0xffff, 1+((v>>8)%0xfffe))
		}
	}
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
	if _, _, _, err := cidrRange(cidr); err != nil {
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
	for _, sel := range p.Selectors() {
		if sel.Remote != "" {
			d.removeIPsecRoute(sel.Remote, p.TunnelInterface())
		}
	}
	// Legacy profiles own their deterministic ipsec-<name> tunnel. Profiles
	// bound to an interfaces-managed tunnel (for example st0) leave that
	// interface in place so removing a VPN does not delete a configured st0.
	if p.TunnelInterfaceName == "" {
		if idx, ok := d.interfaceIndexByName(p.TunnelInterface()); ok {
			_, _ = d.vppctl("delete", "ipip", "tunnel", "sw_if_index", strconv.Itoa(idx))
		}
	}
}

func (d *VPPDataPlane) configureIPsecProfile(p config.IPsecProfile) error {
	selectors := p.Selectors()
	if len(selectors) == 0 {
		return fmt.Errorf("ipsec profile %s: no traffic selectors", p.Name)
	}
	var localCIDRs, remoteCIDRs []string
	for _, sel := range selectors {
		localCIDRs = append(localCIDRs, sel.Local)
		remoteCIDRs = append(remoteCIDRs, sel.Remote)
	}
	localTS, err := coveringCIDR(localCIDRs)
	if err != nil {
		return fmt.Errorf("ipsec profile %s: local selector: %w", p.Name, err)
	}
	remoteTS, err := coveringCIDR(remoteCIDRs)
	if err != nil {
		return fmt.Errorf("ipsec profile %s: remote selector: %w", p.Name, err)
	}
	localStart, localEnd, _, err := cidrRange(localTS)
	if err != nil {
		return err
	}
	remoteStart, remoteEnd, _, err := cidrRange(remoteTS)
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
	var authStep []string
	if p.EffectiveAuthMethod() == "rsa-sig" {
		authStep = []string{"profile", "set", p.Name, "auth", "rsa-sig", "cert-file", p.CertificateFile}
	} else {
		authStep = []string{"profile", "set", p.Name, "auth", "shared-key-mic", "string", p.PreSharedKey}
	}
	ikeEnc, ikeKey := ipsecVPPEncryption(p.IKEEncryption, ipsecIKEEncryption, ipsecIKEKeySize)
	ikeInteg := ipsecVPPIntegrity(p.IKEIntegrity, ipsecIKEIntegrity)
	ikeDH := ipsecVPPDHGroup(p.IKEDHGroup, ipsecIKEDHGroup)
	espEnc, espKey := ipsecVPPEncryption(p.ESPEncryption, ipsecESPEncryption, ipsecESPKeySize)
	espInteg := ipsecVPPIntegrity(p.ESPIntegrity, ipsecESPIntegrity)
	steps := [][]string{
		{"profile", "add", p.Name},
		authStep,
		{"profile", "set", p.Name, "id", "local", ipsecIDType(localID), localID},
		{"profile", "set", p.Name, "id", "remote", ipsecIDType(remoteID), remoteID},
		{"profile", "set", p.Name, "traffic-selector", "local", "ip-range", localStart, "-", localEnd,
			"port-range", strconv.Itoa(portStart), "-", strconv.Itoa(portEnd), "protocol", strconv.Itoa(int(proto))},
		{"profile", "set", p.Name, "traffic-selector", "remote", "ip-range", remoteStart, "-", remoteEnd,
			"port-range", strconv.Itoa(portStart), "-", strconv.Itoa(portEnd), "protocol", strconv.Itoa(int(proto))},
		{"profile", "set", p.Name, "responder", p.Interface, p.RemoteAddress},
		{"profile", "set", p.Name, "tunnel", p.TunnelInterface()},
		{"profile", "set", p.Name, "ike-crypto-alg", ikeEnc, ikeKey,
			"ike-integ-alg", ikeInteg, "ike-dh", ikeDH},
		{"profile", "set", p.Name, "esp-crypto-alg", espEnc, espKey,
			"esp-integ-alg", espInteg},
	}
	if p.ESPLifetimeSeconds > 0 {
		steps = append(steps, []string{"profile", "set", p.Name, "sa-lifetime", strconv.Itoa(p.ESPLifetimeSeconds),
			ipsecLifetimeJitter, ipsecRekeyHandover, "0"})
	}
	if p.DisableNATTraversal {
		steps = append(steps, []string{"profile", "set", p.Name, "disable", "natt"})
	}
	if p.UDPEncapsulation {
		steps = append(steps, []string{"profile", "set", p.Name, "udp-encap"})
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

// ReconnectVPN reapplies IPsec profile configuration after certificate renewal
// so profiles using updated certificates are re-established.
func (d *VPPDataPlane) ReconnectVPN(cfg config.Config) error {
	d.ipsecDirty = true
	return d.reconcileIPsec(cfg, config.NewDefault())
}

// reconcileIPsec applies IPsec profile/tunnel/route differences before the
// VPP plugin configuration is loaded (the plugin config may reference the
// deterministic ipsec-<profile> tunnel interfaces).
func (d *VPPDataPlane) reconcileIPsec(cfg, previous config.Config) error {
	existing, err := d.listIPsecProfiles()
	if err != nil {
		return fmt.Errorf("list ipsec profiles: %w", err)
	}
	cfgProfiles := cfg.EffectiveIPsecProfiles()
	prevProfiles := previous.EffectiveIPsecProfiles()
	prevByName := map[string]config.IPsecProfile{}
	for _, p := range prevProfiles {
		prevByName[p.Name] = p
	}
	cfgByName := map[string]config.IPsecProfile{}
	for _, p := range cfgProfiles {
		cfgByName[p.Name] = p
	}
	forceAll := d.ipsecDirty || !ipsecProfilesEqual(cfgProfiles, prevProfiles)
	if cfg.IPsecLocalKey != "" {
		out, err := d.vppctl("set", "ikev2", "local", "key", cfg.IPsecLocalKey)
		if err := commandError(out, err); err != nil {
			return fmt.Errorf("set ipsec local key: %w", err)
		}
	}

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

	for _, p := range cfgProfiles {
		old, hadOld := prevByName[p.Name]
		changed := forceAll || !hadOld || !reflect.DeepEqual(old, p) || !existing[p.Name]
		if !changed {
			continue
		}
		if existing[p.Name] {
			if hadOld {
				d.removeIPsecProfile(old)
			} else {
				_, _ = d.vppctl("ikev2", "profile", "del", p.Name)
			}
		} else if hadOld && !reflect.DeepEqual(old, p) {
			// Profile may be gone but an old tunnel/route can remain.
			d.removeIPsecProfile(old)
		}
		if err := d.ensureIPsecTunnel(p); err != nil {
			return err
		}
		if err := d.configureIPsecProfile(p); err != nil {
			return err
		}
		for _, sel := range p.Selectors() {
			if err := d.addIPsecRoute(sel.Remote, p.TunnelInterface()); err != nil {
				return err
			}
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
