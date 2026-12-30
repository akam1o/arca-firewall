package config

import (
	"fmt"
	"sort"
	"strings"
)

// RBACConfig configures role-based access control for management interfaces.
type RBACConfig struct {
	Enabled     bool              `json:"enabled,omitempty"`
	DefaultRole string            `json:"default_role,omitempty"`
	Users       map[string]string `json:"users,omitempty"`
}

var rbacRoles = []string{"read-only", "operator", "admin"}

// RoleRank returns the privilege rank for a role (higher is more privileged).
func RoleRank(role string) int {
	switch role {
	case "read-only":
		return 1
	case "operator":
		return 2
	case "admin":
		return 3
	}
	return 0
}

func (c Config) validateRBAC() error {
	if c.RBAC == nil {
		return nil
	}
	if c.RBAC.DefaultRole != "" {
		valid := false
		for _, r := range rbacRoles {
			if c.RBAC.DefaultRole == r {
				valid = true
			}
		}
		if !valid {
			return fmt.Errorf("rbac: invalid default-role %q (want read-only, operator or admin)", c.RBAC.DefaultRole)
		}
	}
	for user, role := range c.RBAC.Users {
		if !identRe.MatchString(user) {
			return fmt.Errorf("rbac: invalid user name %q", user)
		}
		valid := false
		for _, r := range rbacRoles {
			if role == r {
				valid = true
			}
		}
		if !valid {
			return fmt.Errorf("rbac: user %q has invalid role %q (want read-only, operator or admin)", user, role)
		}
	}
	return nil
}

func (c *Config) NormalizeRBAC() {
	if c.RBAC == nil {
		return
	}
	c.RBAC.DefaultRole = strings.ToLower(strings.TrimSpace(c.RBAC.DefaultRole))
	if c.RBAC.DefaultRole == "" {
		c.RBAC.DefaultRole = "read-only"
	}
	if c.RBAC.Users == nil {
		c.RBAC.Users = map[string]string{}
	}
	for user, role := range c.RBAC.Users {
		c.RBAC.Users[user] = strings.ToLower(strings.TrimSpace(role))
	}
}

// RenderRBACSet renders RBAC set commands.
func (c Config) RenderRBACSet() string {
	if c.RBAC == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "set system rbac enabled %v\n", c.RBAC.Enabled)
	role := c.RBAC.DefaultRole
	if role == "" {
		role = "read-only"
	}
	fmt.Fprintf(&b, "set system rbac default-role %s\n", role)
	users := make([]string, 0, len(c.RBAC.Users))
	for u := range c.RBAC.Users {
		users = append(users, u)
	}
	sort.Strings(users)
	for _, u := range users {
		fmt.Fprintf(&b, "set system rbac user %s role %s\n", u, c.RBAC.Users[u])
	}
	return b.String()
}

func (c *Config) setSystemRBAC(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: set system rbac enabled <on|off> | default-role <role> | user <name> role <role>")
	}
	if c.RBAC == nil {
		c.RBAC = &RBACConfig{DefaultRole: "read-only", Users: map[string]string{}}
	}
	if c.RBAC.Users == nil {
		c.RBAC.Users = map[string]string{}
	}
	kw, err := resolveKeyword(args[0], "enabled", "default-role", "user")
	if err != nil {
		return err
	}
	switch kw {
	case "enabled":
		if len(args) != 2 {
			return fmt.Errorf("usage: set system rbac enabled <on|off>")
		}
		v, err := parseOnOff(args[1])
		if err != nil {
			return err
		}
		c.RBAC.Enabled = v
	case "default-role":
		if len(args) != 2 {
			return fmt.Errorf("usage: set system rbac default-role <read-only|operator|admin>")
		}
		role, err := resolveKeyword(args[1], rbacRoles...)
		if err != nil {
			return err
		}
		c.RBAC.DefaultRole = role
	case "user":
		if len(args) != 4 {
			return fmt.Errorf("usage: set system rbac user <name> role <read-only|operator|admin>")
		}
		rk, err := resolveKeyword(args[2], "role")
		if err != nil || rk != "role" {
			return fmt.Errorf("usage: set system rbac user <name> role <read-only|operator|admin>")
		}
		role, err := resolveKeyword(args[3], rbacRoles...)
		if err != nil {
			return err
		}
		c.RBAC.Users[args[1]] = role
	}
	return nil
}

func (c *Config) deleteSystemRBAC(args []string) error {
	if c.RBAC == nil {
		return nil
	}
	if len(args) == 0 {
		c.RBAC = nil
		return nil
	}
	kw, err := resolveKeyword(args[0], "user", "default-role")
	if err != nil {
		return err
	}
	switch kw {
	case "user":
		if len(args) != 2 {
			return fmt.Errorf("usage: delete system rbac user <name>")
		}
		delete(c.RBAC.Users, args[1])
	case "default-role":
		if len(args) != 1 {
			return fmt.Errorf("usage: delete system rbac default-role")
		}
		c.RBAC.DefaultRole = "read-only"
	}
	if !c.RBAC.Enabled && len(c.RBAC.Users) == 0 {
		c.RBAC = nil
	}
	return nil
}
