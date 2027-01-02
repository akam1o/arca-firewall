package config

import (
	"errors"
	"fmt"
	"strings"
)

// DefaultIKELifetimeSeconds is the only IKE proposal lifetime a commit
// accepts: VPP ikev2 has no IKE SA lifetime to apply another value to.
const DefaultIKELifetimeSeconds = 28800

// CommitProblems lists settings that Validate accepts but that must not be
// committed. They are kept out of Validate so that a stored configuration
// which already contains them still loads and can be edited.
func (c Config) CommitProblems() []string {
	var out []string
	out = append(out, c.unenforcedScreenProblems()...)
	out = append(out, c.unsupportedIPsecProblems()...)
	out = append(out, c.unsafeOutputFileProblems()...)
	if c.Flow.SessionLimit > MaxSessionLimit {
		out = append(out, fmt.Sprintf("security flow session-limit %d exceeds the %d sessions the data plane table holds; set %d or less", c.Flow.SessionLimit, MaxSessionLimit, MaxSessionLimit))
	}
	return out
}

// ValidateCommit rejects a configuration that has commit problems.
func (c Config) ValidateCommit() error {
	if problems := c.CommitProblems(); len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// UnenforcedOptions lists the options of the profile that are stored and
// rendered but that the data plane does not act on, each with the reason.
func (p ScreenProfile) UnenforcedOptions() []string {
	var out []string
	if p.TCPSynFlood {
		if p.TCPSynFloodAttack == 0 {
			out = append(out, "tcp syn-flood without attack-threshold (no rate to enforce)")
		}
		if p.TCPSynFloodSource > 0 {
			out = append(out, "tcp syn-flood source-threshold")
		}
		if p.TCPSynFloodDestination > 0 {
			out = append(out, "tcp syn-flood destination-threshold")
		}
		if p.TCPSynFloodTimeout > 0 {
			out = append(out, "tcp syn-flood timeout")
		}
	}
	for _, o := range []struct {
		set  bool
		name string
	}{
		{p.TCPWinNuke, "tcp winnuke"},
		{p.TCPSync, "tcp tcp-sync"},
		{p.ICMPPingOfDeath, "icmp ping-of-death"},
		{p.ICMPIPSweep && p.ICMPIPSweepThreshold == 0, "icmp ip-sweep without threshold (no rate to enforce)"},
		{p.ICMPFragment, "icmp fragment"},
		{p.ICMPLarge, "icmp large"},
		{p.UDPFlood && p.UDPFloodThreshold == 0, "udp flood without threshold (no rate to enforce)"},
		{p.IPSourceRouteOption, "ip source-route-option"},
		{p.IPTearDrop, "ip tear-drop"},
		{p.IPUnknownProtocol, "ip unknown-protocol"},
		{p.IPSpoofing, "ip spoofing"},
	} {
		if o.set {
			out = append(out, o.name)
		}
	}
	return out
}

// MarkUnenforcedOptions annotates the option labels of a screen listing so
// that an operator can tell a stored option from an enforced one.
func (p ScreenProfile) MarkUnenforcedOptions(opts []string) []string {
	out := make([]string, len(opts))
	for i, opt := range opts {
		out[i] = opt
		switch {
		case strings.HasPrefix(opt, "tcp syn-flood"):
			var extra []string
			if p.TCPSynFloodSource > 0 {
				extra = append(extra, "source-threshold")
			}
			if p.TCPSynFloodDestination > 0 {
				extra = append(extra, "destination-threshold")
			}
			if p.TCPSynFloodTimeout > 0 {
				extra = append(extra, "timeout")
			}
			switch {
			case p.TCPSynFloodAttack == 0:
				out[i] += " (not enforced: no attack-threshold)"
			case len(extra) > 0:
				out[i] += " (" + strings.Join(extra, ", ") + " not enforced)"
			}
		case strings.HasPrefix(opt, "icmp ip-sweep"):
			if p.ICMPIPSweepThreshold == 0 {
				out[i] += " (not enforced: no threshold)"
			}
		case strings.HasPrefix(opt, "udp flood"):
			if p.UDPFloodThreshold == 0 {
				out[i] += " (not enforced: no threshold)"
			}
		case opt != "tcp land":
			out[i] += " (not enforced)"
		}
	}
	return out
}

func (c Config) unenforcedScreenProblems() []string {
	var out []string
	for _, name := range sortedKeys(c.ScreenProfiles) {
		p := c.ScreenProfiles[name]
		if p == nil {
			continue
		}
		for _, opt := range p.UnenforcedOptions() {
			out = append(out, fmt.Sprintf("security screen ids-option %s %s is not enforced by the data plane; delete it", name, opt))
		}
	}
	return out
}

// unsupportedIPsecProblems covers what a VPP ikev2 profile cannot hold: it has
// one IKE and one ESP transform set, no DH group for child SAs and no IKE SA
// lifetime.
func (c Config) unsupportedIPsecProblems() []string {
	var out []string
	for _, name := range sortedKeys(c.IKEProposals) {
		if p := c.IKEProposals[name]; p != nil && p.LifetimeSeconds != 0 && p.LifetimeSeconds != DefaultIKELifetimeSeconds {
			out = append(out, fmt.Sprintf("security ike proposal %s lifetime-seconds %d cannot be applied: VPP ikev2 has no IKE SA lifetime; delete lifetime-seconds", name, p.LifetimeSeconds))
		}
	}
	for _, name := range sortedKeys(c.IKEPolicies) {
		if p := c.IKEPolicies[name]; p != nil && len(p.Proposals) > 1 {
			out = append(out, fmt.Sprintf("security ike policy %s has %d proposals: VPP ikev2 offers one IKE transform set per profile; keep one proposal", name, len(p.Proposals)))
		}
	}
	for _, name := range sortedKeys(c.IPsecPolicies) {
		p := c.IPsecPolicies[name]
		if p == nil {
			continue
		}
		if len(p.Proposals) > 1 {
			out = append(out, fmt.Sprintf("security ipsec policy %s has %d proposals: VPP ikev2 offers one ESP transform set per profile; keep one proposal", name, len(p.Proposals)))
		}
		if p.PerfectForwardSecrecy != "" {
			out = append(out, fmt.Sprintf("security ipsec policy %s perfect-forward-secrecy keys %s cannot be applied: VPP ikev2 has no DH group for child SAs; delete perfect-forward-secrecy", name, p.PerfectForwardSecrecy))
		}
	}
	return out
}

func (c Config) unsafeOutputFileProblems() []string {
	var out []string
	if r := c.Routing; r != nil && r.FRR.Enabled && r.FRR.ConfigFile != "" {
		if err := CheckOutputFile(r.FRR.ConfigFile, FRRConfigDirs); err != nil {
			out = append(out, fmt.Sprintf("routing frr config-file %s %v", r.FRR.ConfigFile, err))
		}
	}
	if t := c.Flow.TraceOptions; t != nil && t.File != "" {
		if err := CheckOutputFile(t.File, TraceFileDirs); err != nil {
			out = append(out, fmt.Sprintf("security flow traceoptions file %s %v", t.File, err))
		}
	}
	return out
}
