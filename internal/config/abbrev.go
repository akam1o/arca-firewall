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
