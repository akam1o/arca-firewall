package netconf

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/akam1o/arca-firewall/internal/webui"
)

// DefaultUser is the only user name that the shared password and an
// authorized key without a principals option may log in as.
const DefaultUser = "netconf"

// userNameRe matches the user names accepted by "system rbac user". It
// excludes ":" so that an SSH user can never be taken for an API token.
var userNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

type authorizedKey struct {
	line  int
	key   ssh.PublicKey
	users []string
}

// keyUsers returns the user names an authorized key is bound to by its
// principals option, or DefaultUser when it has none. Options that restrict a
// key in ways this server cannot enforce are rejected.
func keyUsers(options []string) ([]string, error) {
	var users []string
	bound := false
	for _, opt := range options {
		name, value, _ := strings.Cut(opt, "=")
		switch strings.ToLower(name) {
		case "principals":
			bound = true
			value = strings.TrimSuffix(strings.TrimPrefix(value, `"`), `"`)
			for _, user := range strings.Split(value, ",") {
				user = strings.TrimSpace(user)
				if !userNameRe.MatchString(user) {
					return nil, fmt.Errorf("invalid user name %q in principals", user)
				}
				if !slices.Contains(users, user) {
					users = append(users, user)
				}
			}
		case "restrict", "no-pty", "no-port-forwarding", "no-agent-forwarding", "no-x11-forwarding", "no-user-rc",
			"pty", "port-forwarding", "agent-forwarding", "x11-forwarding", "user-rc":
		default:
			return nil, fmt.Errorf("option %q is not supported", name)
		}
	}
	if !bound {
		return []string{DefaultUser}, nil
	}
	return users, nil
}

// parseAuthorizedKeys reads an OpenSSH authorized_keys file. Lines that
// cannot be used are skipped and described in problems.
func parseAuthorizedKeys(data []byte) (keys []authorizedKey, problems []string) {
	for i, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		pub, _, options, _, err := ssh.ParseAuthorizedKey(line)
		if err != nil {
			problems = append(problems, fmt.Sprintf("line %d ignored: %v", i+1, err))
			continue
		}
		users, err := keyUsers(options)
		if err != nil {
			problems = append(problems, fmt.Sprintf("line %d ignored: %v", i+1, err))
			continue
		}
		keys = append(keys, authorizedKey{line: i + 1, key: pub, users: users})
	}
	return keys, problems
}

func (s *Server) loadAuthorizedKeys() ([]authorizedKey, []string, error) {
	if s.cfg.AuthorizedKeysPath == "" {
		return nil, nil, nil
	}
	data, err := os.ReadFile(s.cfg.AuthorizedKeysPath)
	if err != nil {
		return nil, nil, err
	}
	keys, problems := parseAuthorizedKeys(data)
	return keys, problems, nil
}

// warnAuthorizedKeys reports unusable lines and keys that are not bound to a
// user name.
func (s *Server) warnAuthorizedKeys() {
	keys, problems, err := s.loadAuthorizedKeys()
	if err != nil {
		if !os.IsNotExist(err) {
			s.logger.Printf("netconf authorized keys: %v", err)
		}
		return
	}
	for _, problem := range problems {
		s.logger.Printf("netconf authorized keys %s: %s", s.cfg.AuthorizedKeysPath, problem)
	}
	for _, k := range keys {
		if len(k.users) == 1 && k.users[0] == DefaultUser {
			s.logger.Printf("netconf authorized keys %s: line %d has no principals option; the key can log in only as %q", s.cfg.AuthorizedKeysPath, k.line, DefaultUser)
		}
	}
}

// authenticateKey accepts key only for the user names it is bound to.
func (s *Server) authenticateKey(user string, key ssh.PublicKey) error {
	if !userNameRe.MatchString(user) {
		return fmt.Errorf("invalid user name %q", webui.AuditUser(user))
	}
	keys, _, err := s.loadAuthorizedKeys()
	if err != nil {
		return fmt.Errorf("unauthorized key")
	}
	wire := key.Marshal()
	known := false
	for _, k := range keys {
		if !bytes.Equal(k.key.Marshal(), wire) {
			continue
		}
		if slices.Contains(k.users, user) {
			return nil
		}
		known = true
	}
	if known {
		return fmt.Errorf("key %s is not bound to user %q", ssh.FingerprintSHA256(key), user)
	}
	return fmt.Errorf("unauthorized key")
}

// authenticatePassword accepts the shared password for DefaultUser only and
// throttles sources that keep guessing.
func (s *Server) authenticatePassword(remote, user string, pass []byte) error {
	if wait := s.guard.Blocked(remote); wait > 0 {
		return fmt.Errorf("password logins are locked out for %s", wait)
	}
	want := sha256.Sum256([]byte(s.cfg.Password))
	got := sha256.Sum256(pass)
	ok := subtle.ConstantTimeCompare(got[:], want[:])
	ok &= subtle.ConstantTimeCompare([]byte(user), []byte(DefaultUser))
	if ok == 1 {
		return nil
	}
	if res := s.guard.Failed(remote); res.Lockout != "" {
		s.logger.Printf("netconf password login throttled: %s", res.Lockout)
		s.engine.RecordAudit(webui.AuditUser(user), "netconf-login", res.Lockout, fmt.Errorf("too many failed logins"))
	}
	if user != DefaultUser {
		return fmt.Errorf("password login is only available to user %q", DefaultUser)
	}
	return fmt.Errorf("unauthorized password")
}
