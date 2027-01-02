package config

import (
	"errors"
	"fmt"
	"strings"
)

// CommitProblems lists settings that Validate accepts but that must not be
// committed. They are kept out of Validate so that a stored configuration
// which already contains them still loads and can be edited.
func (c Config) CommitProblems() []string {
	var out []string
	out = append(out, c.unenforcedScreenProblems()...)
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
