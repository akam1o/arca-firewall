package cli

import (
	"fmt"
	"strings"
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
	if len(ctx) == 0 {
		return nil
	}
	n := len(ctx)
	if n >= 2 {
		switch ctx[n-2] {
		case "security-zone", "policy", "interface", "interfaces",
			"from-zone", "to-zone", "address-book", "application",
			"application-set", "term":
			n -= 2
		default:
			n--
		}
	} else {
		n--
	}
	return append([]string(nil), ctx[:n]...)
}

// NormalizeContext resolves keywords in an edit path and returns the canonical
// hierarchy path. Unknown or ambiguous abbreviations are rejected.
func NormalizeContext(tokens []string) ([]string, error) {
	if len(tokens) == 0 {
		return nil, nil
	}
	root, err := Resolve(tokens[0], "security", "applications")
	if err != nil {
		return nil, err
	}
	out := []string{root}
	if root == "applications" {
		if len(tokens) == 1 {
			return out, nil
		}
		sub, err := Resolve(tokens[1], "application", "application-set")
		if err != nil {
			return nil, err
		}
		out = append(out, sub)
		if len(tokens) == 2 {
			return out, nil
		}
		out = append(out, tokens[2])
		if len(tokens) == 3 {
			return out, nil
		}
		if sub == "application" {
			i := 3
			if tokens[i] == "term" {
				if i+1 >= len(tokens) {
					return nil, fmt.Errorf("missing term name")
				}
				out = append(out, "term", tokens[i+1])
				i += 2
			}
			if i < len(tokens) {
				kw, err := Resolve(tokens[i], "protocol", "destination-port", "port")
				if err != nil {
					return nil, err
				}
				out = append(out, kw)
				i++
				if i < len(tokens) {
					out = append(out, tokens[i:]...)
				}
			}
			return out, nil
		}
		kw, err := Resolve(tokens[3], "application")
		if err != nil {
			return nil, err
		}
		out = append(out, kw)
		if len(tokens) > 4 {
			out = append(out, tokens[4:]...)
		}
		return out, nil
	}
	if len(tokens) == 1 {
		return out, nil
	}
	sub, err := Resolve(tokens[1], "zones", "policies", "address-book", "schedules", "nat", "ipsec", "flow")
	if err != nil {
		return nil, err
	}
	out = append(out, sub)
	switch sub {
	case "zones":
		if len(tokens) == 2 {
			return out, nil
		}
		kw, err := Resolve(tokens[2], "security-zone")
		if err != nil {
			return nil, err
		}
		out = append(out, kw)
		if len(tokens) == 3 {
			return out, nil
		}
		out = append(out, tokens[3])
		if len(tokens) == 4 {
			return out, nil
		}
		if tokens[4] == "protection" {
			out = append(out, "protection")
			if len(tokens) > 5 {
				out = append(out, tokens[5:]...)
			}
			return out, nil
		}
		if len(tokens) != 6 {
			return nil, fmt.Errorf("usage: edit security zones security-zone <name> [interfaces <iface> | protection ...]")
		}
		ikw, err := Resolve(tokens[4], "interfaces", "interface")
		if err != nil {
			return nil, err
		}
		out = append(out, ikw, tokens[5])
		return out, nil
	case "policies":
		if len(tokens) == 2 {
			return out, nil
		}
		if len(tokens) < 6 {
			return nil, fmt.Errorf("usage: edit security policies from-zone <src> to-zone <dst> [policy <name>]")
		}
		fromKw, err := Resolve(tokens[2], "from-zone")
		if err != nil {
			return nil, err
		}
		toKw, err := Resolve(tokens[4], "to-zone")
		if err != nil {
			return nil, err
		}
		out = append(out, fromKw, tokens[3], toKw, tokens[5])
		if len(tokens) == 6 {
			return out, nil
		}
		if len(tokens) < 8 {
			return nil, fmt.Errorf("usage: edit security policies from-zone <src> to-zone <dst> policy <name>")
		}
		polKw, err := Resolve(tokens[6], "policy")
		if err != nil {
			return nil, err
		}
		out = append(out, polKw, tokens[7])
		if len(tokens) == 8 {
			return out, nil
		}
		tail, err := Resolve(tokens[8], "match", "then", "description", "scheduler-name")
		if err != nil {
			return nil, err
		}
		out = append(out, tail)
		if len(tokens) > 9 {
			out = append(out, tokens[9:]...)
		}
		return out, nil
	case "address-book":
		if len(tokens) == 2 {
			return out, nil
		}
		out = append(out, tokens[2])
		if len(tokens) == 3 {
			return out, nil
		}
		kw, err := Resolve(tokens[3], "address", "address-set")
		if err != nil {
			return nil, err
		}
		out = append(out, kw)
		if len(tokens) > 4 {
			out = append(out, tokens[4:]...)
		}
		return out, nil
	default:
		if len(tokens) > 2 {
			out = append(out, tokens[2:]...)
		}
		return out, nil
	}
}
