package cli

import (
	"fmt"
	"strings"

	"github.com/akam1o/arca-firewall/internal/schema"
)

// Resolve returns an exact match or a unique prefix match.
func Resolve(val string, candidates ...string) (string, error) {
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
		return "", fmt.Errorf("unknown keyword %q", val)
	}
	return "", fmt.Errorf("ambiguous abbreviation %q (matches %s)", val, strings.Join(matches, ", "))
}

// ParentContext returns the parent hierarchy after removing one logical level,
// including the name for keyword/value statements such as security-zone trust,
// policy allow-web, from-zone trust and to-zone untrust.
func ParentContext(ctx []string) []string {
	return schema.ParentPath(ctx)
}

// NormalizeContext resolves keywords in an edit path and returns the canonical
// hierarchy path. Unknown or ambiguous abbreviations are rejected.
func NormalizeContext(tokens []string) ([]string, error) {
	return schema.NormalizePath(tokens)
}
