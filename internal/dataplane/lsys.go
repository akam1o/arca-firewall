package dataplane

import (
	"strings"

	"github.com/akam1o/arca-firewall/internal/config"
)

// SessionLogicalSystem returns the logical system whose policy made session
// s, and "" for a session of the root system.
func SessionLogicalSystem(cfg config.Config, s Session) string {
	return cfg.LogicalSystemOf(s.Rule)
}

// lsysLocalKey returns a policy key with its zones as their logical system
// spells them. sep separates the zones and the policy name.
func lsysLocalKey(cfg config.Config, key, sep string) string {
	parts := strings.SplitN(key, sep, 3)
	for i := 0; i < len(parts) && i < 2; i++ {
		parts[i] = cfg.LogicalSystemLocalName(parts[i])
	}
	return strings.Join(parts, sep)
}

// ScopeSessions returns the sessions of one system, which "" names the root
// system for, with the policy of each as that system spells it. cfg is the
// whole configuration the sessions were read with.
func ScopeSessions(cfg config.Config, lsys string, sessions []Session) []Session {
	if len(cfg.LogicalSystems) == 0 {
		return sessions
	}
	var out []Session
	for _, s := range sessions {
		if SessionLogicalSystem(cfg, s) != lsys {
			continue
		}
		s.Rule = lsysLocalKey(cfg, s.Rule, "/")
		out = append(out, s)
	}
	return out
}

// ScopeCounters returns the counters of one system, which "" names the root
// system for, under the names that system uses. A counter of the firewall
// as a whole belongs to the root system.
func ScopeCounters(cfg config.Config, lsys string, counters map[string]uint64) map[string]uint64 {
	if len(cfg.LogicalSystems) == 0 {
		return counters
	}
	out := make(map[string]uint64, len(counters))
	for key, value := range counters {
		owner, local := "", key
		switch {
		case strings.HasPrefix(key, RuleCommentPrefix), strings.HasPrefix(key, DenyCommentPrefix):
			i := strings.IndexByte(key, ':') + 1
			owner = cfg.LogicalSystemOf(key[i:])
			local = key[:i] + lsysLocalKey(cfg, key[i:], "|")
		case strings.HasPrefix(key, NATCommentPrefix):
			name := key[len(NATCommentPrefix):]
			owner = cfg.LogicalSystemOf(name)
			local = NATCommentPrefix + cfg.LogicalSystemLocalName(name)
		case strings.HasPrefix(key, "zone:"):
			zone, reason, _ := strings.Cut(key[len("zone:"):], ":")
			owner = cfg.LogicalSystemOf(zone)
			local = ZoneCounterKey(cfg.LogicalSystemLocalName(zone), reason)
		case strings.HasPrefix(key, "lsys:"):
			name, _, _ := strings.Cut(key[len("lsys:"):], ":")
			if name != RootLogicalSystem {
				owner = name
			}
		}
		if owner == lsys {
			out[local] = value
		}
	}
	return out
}
