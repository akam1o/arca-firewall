package config

import (
	"fmt"
	"strings"
)

// resolveKeyword resolves an exact keyword or an unambiguous prefix. Exact
// matches take precedence so legacy aliases remain usable when they share a
// prefix with canonical keywords (for example interface vs interfaces).
func resolveKeyword(val string, candidates ...string) (string, error) {
	for _, c := range candidates {
		if val == c {
			return c, nil
		}
	}
	var matches []string
	for _, c := range candidates {
		if strings.HasPrefix(c, val) {
			matches = append(matches, c)
		}
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) == 0 {
		return "", fmt.Errorf("unknown keyword %q (want %s)", val, strings.Join(candidates, ", "))
	}
	return "", fmt.Errorf("ambiguous abbreviation %q (matches %s)", val, strings.Join(matches, ", "))
}

func resolveProtocol(val string) (string, error) {
	return resolveKeyword(val, "tcp", "udp", "icmp", "icmpv6", "esp", "any")
}

// resolveSystemKeyword resolves the statement after system. host-name is the
// name that is shown; hostname, the spelling before it, and a prefix of
// either remain accepted and set the same item.
func resolveSystemKeyword(val string) (string, error) {
	if val != "" && (strings.HasPrefix("hostname", val) || strings.HasPrefix("host-name", val)) {
		return "host-name", nil
	}
	return resolveKeyword(val, "host-name", "rbac", "auth", "snmp", "services", "security-profile", "login")
}
