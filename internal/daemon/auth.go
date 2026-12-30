package daemon

import (
	"strings"

	"github.com/akam1o/arca-firewall/internal/auth"
	"github.com/akam1o/arca-firewall/internal/config"
)

type externalIdentity struct {
	Role   string
	Scopes []string
}

// AuthService returns the shared external/API authentication service.
func (e *Engine) AuthService() *auth.Service {
	return e.authSvc
}

// SetExternalIdentity records the role and token scopes resolved by an
// external authentication provider for the given author name.
func (e *Engine) SetExternalIdentity(author, role string, scopes []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.externalIdentities == nil {
		e.externalIdentities = map[string]externalIdentity{}
	}
	e.externalIdentities[author] = externalIdentity{Role: role, Scopes: append([]string(nil), scopes...)}
}

func (e *Engine) resolveAuthorLocked(author string) (role string, scopes []string, rbacEnabled bool, err error) {
	cfg := e.activeConfigLocked()
	if strings.HasPrefix(author, "token:") {
		name := strings.TrimPrefix(author, "token:")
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
	if id, ok := e.externalIdentities[author]; ok {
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
