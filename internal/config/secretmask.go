package config

import (
	"regexp"
	"strings"
)

// secretKeywords are the words whose following value is a secret, wherever
// they appear in a statement, a command line or a "key=value" pair.
const secretKeywords = `pre-shared-key|preshared-key|private-key|psk|password|passwd|token|secret|community`

// secretAbbreviations are the shortened spellings of the secret-bearing
// configuration keywords that are masked when typed as a word of their own.
// Shorter spellings are ordinary words elsewhere in the grammar.
var secretAbbreviations = func() string {
	var out []string
	for _, k := range []struct {
		word string
		min  int
	}{
		{"pre-shared-key", 3}, {"preshared-key", 4}, {"private-key", 4}, {"priv-password", 5},
		{"auth-password", 7}, {"client-secret", 8}, {"password", 5}, {"secret", 4}, {"token", 3}, {"psk", 2},
	} {
		for n := len(k.word) - 1; n >= k.min; n-- {
			out = append(out, regexp.QuoteMeta(k.word[:n]))
		}
	}
	return strings.Join(out, "|")
}()

var (
	// An authentication method name is a value, not a keyword: the first
	// alternative leaves "auth-method psk" alone so the mask lands on the key
	// that follows. Otherwise a keyword masks its value, and when that value
	// is itself a keyword the word after it too.
	secretRedactRe = regexp.MustCompile(`(?i)((?:^|\s)(?:auth-method|authentication|auth)\s+(?:psk|pre-shared-key|shared-key-mic|rsa-sig)(?:\s|$))|` +
		`(` + secretKeywords + `)(\s*[=:]?\s*|\s+)((?:ascii-text\s+|text\s+)?)((?:(?:` + secretKeywords + `)[ \t]+)*)([^\s]+)`)
	// The VPP command that sets an IKEv2 pre-shared key.
	sharedKeyRedactRe = regexp.MustCompile(`(?i)(shared-key-mic\s+(?:string|hex)\s+)[^\s]+`)
	secretAbbrevRe    = regexp.MustCompile(`(?i)(^|\s)(` + secretAbbreviations + `)([ \t]+)((?:(?:` + secretAbbreviations + `|` + secretKeywords + `)[ \t]+)*)([^\s]+)`)
	secretWordRe      = regexp.MustCompile(`[^\s]+`)
)

// RedactSecrets masks secret values in configuration statements, command
// lines and messages before they are displayed or recorded.
func RedactSecrets(s string) string {
	s = sharedKeyRedactRe.ReplaceAllString(s, "${1}"+MaskedSecret)
	s = secretRedactRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := secretRedactRe.FindStringSubmatch(m)
		if sub == nil || sub[1] != "" {
			return m
		}
		return sub[2] + sub[3] + sub[4] + secretWordRe.ReplaceAllString(sub[5], MaskedSecret) + MaskedSecret
	})
	return secretAbbrevRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := secretAbbrevRe.FindStringSubmatch(m)
		if sub == nil {
			return m
		}
		return sub[1] + sub[2] + sub[3] + secretWordRe.ReplaceAllString(sub[4], MaskedSecret) + MaskedSecret
	})
}

// maskSetText masks the secret values in set-format configuration text, one
// statement at a time. A PKI statement names certificate and key files, which
// are paths rather than secrets, and is left as written.
func maskSetText(text string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "set security pki ") {
			continue
		}
		lines[i] = RedactSecrets(line)
	}
	return strings.Join(lines, "\n")
}
