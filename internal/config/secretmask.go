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

// SecretRestorer gives back the secret value of a statement that is read in
// its masked form. A display masks secret values, so the text of a display
// cannot carry them; a statement that is otherwise unchanged keeps the value
// that a known configuration has for it.
type SecretRestorer struct {
	sources []map[string]string
}

// ambiguousSecret marks a masked statement that stands for more than one
// statement of a configuration, such as the items of a list of secrets.
const ambiguousSecret = "\x00"

func statementKey(text string) string {
	return strings.Join(strings.Fields(text), " ")
}

// NewSecretRestorer returns a restorer that looks a statement up in cfgs, in
// that order.
func NewSecretRestorer(cfgs ...Config) *SecretRestorer {
	r := &SecretRestorer{}
	for _, cfg := range cfgs {
		r.sources = append(r.sources, secretSource(cfg.RenderSet()))
	}
	return r
}

// secretSource maps the masked form of each statement of setText that holds
// a secret to the statement.
func secretSource(setText string) map[string]string {
	src := map[string]string{}
	for _, line := range strings.Split(setText, "\n") {
		masked := maskSetText(line)
		if masked == line {
			continue
		}
		key := statementKey(masked)
		if prev, ok := src[key]; ok && prev != line {
			src[key] = ambiguousSecret
			continue
		}
		src[key] = line
	}
	return src
}

// Restore returns the statement with the secret values of the first
// configuration that has the same statement. ok is false when no
// configuration has it, or when the masked statement stands for more than
// one statement there.
func (r *SecretRestorer) Restore(stmt string) (string, bool) {
	key := statementKey(stmt)
	for _, src := range r.sources {
		if line, ok := src[key]; ok {
			if line == ambiguousSecret {
				return "", false
			}
			return line, true
		}
	}
	return "", false
}

// HoldsMaskedSecret reports whether a configuration statement has the mask in
// the place of a secret value. The mask in any other place, such as a
// description, is text like any other.
func HoldsMaskedSecret(stmt string) bool {
	if !strings.Contains(stmt, MaskedSecret) {
		return false
	}
	fields := strings.Fields(stmt)
	probe := make([]string, len(fields))
	for i, f := range fields {
		probe[i] = f
		if f == MaskedSecret {
			probe[i] = "x"
		}
	}
	masked := strings.Fields(maskSetText(strings.Join(probe, " ")))
	if len(masked) != len(fields) {
		return true
	}
	for i, f := range fields {
		if f == MaskedSecret && masked[i] != probe[i] {
			return true
		}
	}
	return false
}
