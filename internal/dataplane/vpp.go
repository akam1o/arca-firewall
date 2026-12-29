package dataplane

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/akam1o/arca-firewall/internal/config"
)

// VPPDataPlane applies transit policies through the VPP arca-fw plugin and
// management (to-zone local) policies through the Linux nftables plane.
type VPPDataPlane struct {
	VppctlPath           string
	NftPath              string
	ConntrackPath        string
	ConfigPath           string
	FailClosedConfigPath string
	Runner               func(name string, args ...string) ([]byte, error)
}

func NewVPPDataPlane() *VPPDataPlane {
	return &VPPDataPlane{
		VppctlPath:           "vppctl",
		NftPath:              "nft",
		ConntrackPath:        "conntrack",
		ConfigPath:           "/run/arca-firewall/vpp.conf",
		FailClosedConfigPath: "/run/arca-firewall/vpp-failclosed.conf",
	}
}

func (d *VPPDataPlane) run(name string, args ...string) ([]byte, error) {
	if d.Runner != nil {
		return d.Runner(name, args...)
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

func (d *VPPDataPlane) loadVPPConfig(path, text string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(text), 0644); err != nil {
		return err
	}
	out, err := d.run(d.VppctlPath, "arca-fw", "load", path)
	if err != nil {
		return err
	}
	if trimmed := strings.TrimSpace(string(out)); trimmed != "OK" {
		return fmt.Errorf("vpp arca-fw load failed: %s", trimmed)
	}
	return nil
}

func (d *VPPDataPlane) applyLocal(cfg, previous config.Config) error {
	ruleset := RenderLocalRuleset(cfg)
	tmp, err := os.CreateTemp("", "arca-fw-local-*.nft")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.WriteString(ruleset); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if _, err := d.run(d.NftPath, "-f", name); err != nil {
		return err
	}
	oldMarks := localPermitMarks(previous)
	newMarks := localPermitMarks(cfg)
	for mark := range oldMarks {
		if _, ok := newMarks[mark]; !ok {
			_, _ = d.run(d.ConntrackPath, "-D", "-f", "ipv4", "-m", fmt.Sprintf("%d", mark))
		}
	}
	return nil
}

func (d *VPPDataPlane) Apply(cfg, previous config.Config) error {
	if err := d.loadVPPConfig(d.ConfigPath, RenderVPPConfig(cfg)); err != nil {
		return err
	}
	return d.applyLocal(cfg, previous)
}

func (d *VPPDataPlane) InstallFailClosed() error {
	text := fmt.Sprintf("FLOW %d %d %d %d %d\n",
		config.DefaultSessionLimit, config.DefaultTCPEstablished, config.DefaultTCPUnreplied,
		config.DefaultUDPTimeout, config.DefaultICMPTimeout)
	return d.loadVPPConfig(d.FailClosedConfigPath, text)
}

func (d *VPPDataPlane) ClearFailClosed() error { return nil }

func localPermitMarks(cfg config.Config) map[uint32]config.Policy {
	out := map[uint32]config.Policy{}
	for _, p := range cfg.Policies {
		if p.ToZone == config.LocalZone && p.Action == "permit" {
			out[p.Mark()] = p
		}
	}
	return out
}

func vppZones(cfg config.Config) map[string]bool {
	zones := map[string]bool{}
	for _, p := range cfg.Policies {
		if p.ToZone != config.LocalZone {
			zones[p.FromZone] = true
			zones[p.ToZone] = true
		}
	}
	return zones
}

// RenderVPPConfig renders the configuration consumed by the VPP arca-fw plugin.
func RenderVPPConfig(cfg config.Config) string {
	var b strings.Builder
	fmt.Fprintf(&b, "FLOW %d %d %d %d %d\n",
		cfg.Flow.SessionLimit, cfg.Flow.TCPEstablished, cfg.Flow.TCPUnreplied,
		cfg.Flow.UDPTimeout, cfg.Flow.ICMPTimeout)

	zones := vppZones(cfg)
	ifaces := make([]string, 0, len(cfg.Interfaces))
	for name := range cfg.Interfaces {
		ifaces = append(ifaces, name)
	}
	sort.Strings(ifaces)
	for _, iface := range ifaces {
		zone := cfg.Interfaces[iface]
		if !zones[zone] {
			continue
		}
		fmt.Fprintf(&b, "IFACE %s %s\n", iface, zone)
	}
	for _, p := range cfg.Policies {
		if p.ToZone == config.LocalZone {
			continue
		}
		src := p.SourceAddress
		if src == "" {
			src = "any"
		}
		dst := p.DestinationAddress
		if dst == "" {
			dst = "any"
		}
		fmt.Fprintf(&b, "RULE %s %s %s %s %s %d %s %s\n",
			p.FromZone, p.ToZone, p.CommentKey(), p.Action, p.Protocol, p.DestinationPort, src, dst)
	}
	return b.String()
}

type vppStats struct {
	DefaultDrops      uint64
	SessionLimitDrops uint64
	NATFailures       uint64
	ActiveSessions    int
	SessionLimit      int
}

func parseVPPShowRules(output string) (map[string]uint64, vppStats, bool) {
	result := map[string]uint64{}
	var st vppStats
	haveStats := false
	sc := bufio.NewScanner(strings.NewReader(output))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "RULE":
			if len(fields) != 3 {
				continue
			}
			hits, err := strconv.ParseUint(fields[2], 10, 64)
			if err != nil {
				continue
			}
			key := fields[1]
			result[RuleCommentPrefix+key] = hits
			result[DenyCommentPrefix+key] = hits
		case "NAT":
			if len(fields) != 3 {
				continue
			}
			attempts, err := strconv.ParseUint(fields[2], 10, 64)
			if err != nil {
				continue
			}
			result[NATCommentPrefix+fields[1]] = attempts
		case "STATS":
			if len(fields) != 6 {
				continue
			}
			def, _ := strconv.ParseUint(fields[1], 10, 64)
			lim, _ := strconv.ParseUint(fields[2], 10, 64)
			natf, _ := strconv.ParseUint(fields[3], 10, 64)
			active, _ := strconv.Atoi(fields[4])
			limit, _ := strconv.Atoi(fields[5])
			st = vppStats{DefaultDrops: def, SessionLimitDrops: lim, NATFailures: natf, ActiveSessions: active, SessionLimit: limit}
			haveStats = true
			result[DefaultDropComment] = def
		}
	}
	return result, st, haveStats
}

func (d *VPPDataPlane) Counters() (map[string]uint64, error) {
	out, err := d.run(d.VppctlPath, "arca-fw", "show", "rules")
	if err != nil {
		return nil, err
	}
	result, _, _ := parseVPPShowRules(string(out))
	if nftOut, err := d.run(d.NftPath, "-j", "list", "table", "inet", LocalManagementTable); err == nil {
		if local, err := ParseCounters(nftOut); err == nil {
			for k, v := range local {
				result[k] = v
			}
		}
	}
	return result, nil
}

func (d *VPPDataPlane) ConntrackStats() (ConntrackStats, error) {
	out, err := d.run(d.VppctlPath, "arca-fw", "show", "rules")
	if err != nil {
		return ConntrackStats{}, err
	}
	_, st, ok := parseVPPShowRules(string(out))
	if !ok {
		return ConntrackStats{}, fmt.Errorf("missing STATS line from vpp arca-fw show rules")
	}
	return ConntrackStats{
		Count:        st.ActiveSessions,
		Max:          st.SessionLimit,
		InsertFailed: st.NATFailures,
		Drop:         st.SessionLimitDrops + st.NATFailures,
		EarlyDrop:    0,
	}, nil
}

func (d *VPPDataPlane) Sessions(cfg config.Config) ([]Session, error) {
	out, err := d.run(d.VppctlPath, "arca-fw", "show", "sessions")
	if err != nil {
		return nil, err
	}
	sessions := parseVPPSessions(string(out))
	if ctOut, err := d.run(d.ConntrackPath, "-L"); err == nil {
		sessions = append(sessions, parseLocalConntrack(string(ctOut), localPermitMarks(cfg))...)
	}
	sort.Slice(sessions, func(i, j int) bool {
		if sessions[i].Rule != sessions[j].Rule {
			return sessions[i].Rule < sessions[j].Rule
		}
		if sessions[i].Src != sessions[j].Src {
			return sessions[i].Src < sessions[j].Src
		}
		return sessions[i].SrcPort < sessions[j].SrcPort
	})
	return sessions, nil
}

func splitEndpoint(ep string) (string, string) {
	if idx := strings.LastIndex(ep, ":"); idx > 0 {
		return ep[:idx], ep[idx+1:]
	}
	return ep, ""
}

func parseVPPSessions(output string) []Session {
	var sessions []Session
	sc := bufio.NewScanner(strings.NewReader(output))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 || fields[0] != "SESSION" || len(fields) != 8 {
			continue
		}
		proto := fields[1]
		expires, err := strconv.Atoi(fields[7])
		if err != nil {
			continue
		}
		src, srcPort := splitEndpoint(fields[2])
		dst, dstPort := splitEndpoint(fields[3])
		transSrc, transSrcPort := splitEndpoint(fields[4])
		transDst, transDstPort := splitEndpoint(fields[5])
		if proto != "tcp" && proto != "udp" {
			srcPort, dstPort, transSrcPort, transDstPort = "", "", "", ""
		}
		sessions = append(sessions, Session{
			Protocol: proto, Src: src, SrcPort: srcPort, Dst: dst, DstPort: dstPort,
			TransSrc: transSrc, TransSrcPort: transSrcPort,
			TransDst: transDst, TransDstPort: transDstPort,
			Rule: strings.ReplaceAll(fields[6], "|", "/"), Expires: expires,
		})
	}
	return sessions
}

func parseLocalConntrack(output string, permit map[uint32]config.Policy) []Session {
	var sessions []Session
	sc := bufio.NewScanner(strings.NewReader(output))
	for sc.Scan() {
		fields := strings.Fields(strings.TrimSpace(sc.Text()))
		if len(fields) < 5 {
			continue
		}
		proto := fields[0]
		expires, err := strconv.Atoi(fields[2])
		if err != nil {
			continue
		}
		var src, dst, sport, dport string
		var mark uint32
		haveMark := false
		for _, f := range fields[3:] {
			switch {
			case strings.HasPrefix(f, "src=") && src == "":
				src = strings.TrimPrefix(f, "src=")
			case strings.HasPrefix(f, "dst=") && dst == "":
				dst = strings.TrimPrefix(f, "dst=")
			case strings.HasPrefix(f, "sport=") && sport == "":
				sport = strings.TrimPrefix(f, "sport=")
			case strings.HasPrefix(f, "dport=") && dport == "":
				dport = strings.TrimPrefix(f, "dport=")
			case strings.HasPrefix(f, "mark="):
				v, err := strconv.ParseUint(strings.TrimPrefix(f, "mark="), 10, 32)
				if err == nil {
					mark = uint32(v)
					haveMark = true
				}
			}
		}
		if !haveMark {
			continue
		}
		p, ok := permit[mark]
		if !ok {
			continue
		}
		sessions = append(sessions, Session{
			Protocol: proto, Src: src, SrcPort: sport, Dst: dst, DstPort: dport,
			TransSrc: src, TransSrcPort: sport, TransDst: dst, TransDstPort: dport,
			Mark: mark, Rule: p.Key(), Expires: expires,
		})
	}
	return sessions
}
