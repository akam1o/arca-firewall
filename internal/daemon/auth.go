package daemon

import (
	"strings"
	"time"

	"github.com/akam1o/arca-firewall/internal/auth"
	"github.com/akam1o/arca-firewall/internal/config"
)

// tokenAuthorPrefix marks the author of a verified API token. Only the
// authentication service produces it; no interface accepts it as a user name.
const tokenAuthorPrefix = "token:"

// externalIdentityTTL bounds how long a role resolved by an external provider
// is honoured. Every API request re-authenticates and renews it.
const externalIdentityTTL = 5 * time.Minute

type externalIdentity struct {
	Role    string
	Scopes  []string
	Expires time.Time
}

// AuthService returns the shared external/API authentication service.
func (e *Engine) AuthService() *auth.Service {
	return e.authSvc
}

// SetExternalIdentity records the role and token scopes resolved by an
// external authentication provider for the given author name. The entry
// expires after externalIdentityTTL.
func (e *Engine) SetExternalIdentity(author, role string, scopes []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.externalIdentities == nil {
		e.externalIdentities = map[string]externalIdentity{}
	}
	now := e.now()
	for name, id := range e.externalIdentities {
		if !now.Before(id.Expires) {
			delete(e.externalIdentities, name)
		}
	}
	e.externalIdentities[author] = externalIdentity{Role: role, Scopes: append([]string(nil), scopes...), Expires: now.Add(externalIdentityTTL)}
}

func (e *Engine) resolveAuthorLocked(author string) (role string, scopes []string, rbacEnabled bool, err error) {
	cfg := e.activeConfigLocked()
	id, external := e.externalIdentities[author]
	if external && !e.now().Before(id.Expires) {
		delete(e.externalIdentities, author)
		external = false
	}
	if strings.HasPrefix(author, tokenAuthorPrefix) {
		if external {
			// An external account must not take over an API token's role by
			// using its author name.
			return "", nil, true, &authError{msg: "permission denied: user name is reserved for API tokens"}
		}
		name := strings.TrimPrefix(author, tokenAuthorPrefix)
		if cfg.Auth == nil || cfg.Auth.APITokens == nil {
			return "", nil, true, nil
		}
		t := cfg.Auth.APITokens[name]
		if t == nil {
			return "", nil, true, nil
		}
		if t.Revoked {
			return "", nil, true, &authError{msg: "permission denied: api token revoked"}
		}
		if t.ExpiresAt != "" {
			exp, perr := config.ParseAuthExpiry(t.ExpiresAt)
			if perr != nil || (!exp.IsZero() && e.now().After(exp)) {
				return "", nil, true, &authError{msg: "permission denied: api token expired"}
			}
		}
		return t.Role, t.Scopes, true, nil
	}
	if external {
		return id.Role, id.Scopes, true, nil
	}
	if cfg.RBAC == nil || !cfg.RBAC.Enabled {
		return "read-only", nil, false, nil
	}
	role = cfg.RBAC.DefaultRole
	if role == "" {
		role = "read-only"
	}
	if r, ok := cfg.RBAC.Users[author]; ok && r != "" {
		role = r
	}
	return role, nil, true, nil
}

type authError struct{ msg string }

func (e *authError) Error() string { return e.msg }
