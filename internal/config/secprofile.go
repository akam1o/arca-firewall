package config

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// ResourceLimit bounds one resource of the systems a security profile is
// bound to. Maximum 0 means no limit of its own; Reserved is the amount the
// other systems cannot take.
type ResourceLimit struct {
	Maximum  int `json:"maximum,omitempty"`
	Reserved int `json:"reserved,omitempty"`
}

// SecurityProfile limits the resources of the logical systems it is bound
// to, and of the root system when Root is set. Each system gets the limits
// for itself; they are not shared between the systems of a profile.
type SecurityProfile struct {
	Limits         map[string]ResourceLimit `json:"limits,omitempty"`
	LogicalSystems []string                 `json:"logical_systems,omitempty"`
	Root           bool                     `json:"root_logical_system,omitempty"`
}

// LoginClass binds the users of the class to a logical system.
type LoginClass struct {
	LogicalSystem string `json:"logical_system,omitempty"`
}

// LoginConfig holds login classes and the class of each user.
type LoginConfig struct {
	Classes map[string]*LoginClass `json:"classes,omitempty"`
	Users   map[string]string      `json:"users,omitempty"`
}

// The resources a security profile limits.
const (
	ResourceZone       = "zone"
	ResourcePolicy     = "policy"
	ResourceSession    = "flow-session"
	ResourceNATSource  = "nat-source-rule"
	ResourceNATDest    = "nat-destination-rule"
	ResourceNATStatic  = "nat-static-rule"
	securityProfileUse = "usage: set system security-profile <name> <zone|policy|flow-session|nat-source-rule|nat-destination-rule|nat-static-rule> maximum <n> [reserved <n>] | logical-system <name> | root-logical-system"
	loginUse           = "usage: set system login class <name> [logical-system <name>] | user <name> class <class>"
)

// SecurityProfileResources lists the resources in the order they are shown.
var SecurityProfileResources = []string{
	ResourceZone, ResourcePolicy, ResourceSession, ResourceNATSource, ResourceNATDest, ResourceNATStatic,
}

// UserLogicalSystem returns the logical system user is bound to by a login
// class, and "" for a user of the root system.
func (c Config) UserLogicalSystem(user string) string {
	if c.Login == nil {
		return ""
	}
	if class := c.Login.Classes[c.Login.Users[user]]; class != nil {
		return class.LogicalSystem
	}
	return ""
}

// SystemSecurityProfile returns the name of the security profile bound to
// logical system lsys, or to the root system when lsys is "", and the
// profile. The profile is nil when none is bound.
func (c Config) SystemSecurityProfile(lsys string) (string, *SecurityProfile) {
	for _, name := range sortedKeys(c.SecurityProfiles) {
		p := c.SecurityProfiles[name]
		if p == nil {
			continue
		}
		if lsys == "" {
			if p.Root {
				return name, p
			}
			continue
		}
		for _, bound := range p.LogicalSystems {
			if bound == lsys {
				return name, p
			}
		}
	}
	return "", nil
}

// SystemResourceLimit returns the limit a security profile sets on resource
// for logical system lsys, or for the root system when lsys is "".
func (c Config) SystemResourceLimit(lsys, resource string) ResourceLimit {
	if _, p := c.SystemSecurityProfile(lsys); p != nil {
		return p.Limits[resource]
	}
	return ResourceLimit{}
}

// SystemResourceUse returns how much of a configured resource logical system
// lsys uses, or the root system when lsys is "". Sessions are counted by the
// data plane and are always 0 here.
func (c Config) SystemResourceUse(lsys, resource string) int {
	n := 0
	switch resource {
	case ResourceZone:
		for _, z := range c.Zones {
			if c.LogicalSystemOf(z) == lsys {
				n++
			}
		}
	case ResourcePolicy:
		for _, p := range c.Policies {
			if c.LogicalSystemOf(p.FromZone) == lsys {
				n++
			}
		}
	case ResourceNATSource, ResourceNATDest, ResourceNATStatic:
		for _, r := range c.NATRules {
			if c.LogicalSystemOf(r.Name) != lsys {
				continue
			}
			switch r.Kind {
			case "snat":
				if resource == ResourceNATSource {
					n++
				}
			case "dnat":
				if resource == ResourceNATDest {
					n++
				}
			case "static":
				if resource == ResourceNATStatic {
					n++
				}
			default: // twice and hairpin translate both addresses
				if resource != ResourceNATStatic {
					n++
				}
			}
		}
	}
	return n
}

func (c Config) validateSystemScopes(err error) error {
	if err != nil {
		return err
	}
	bound := map[string]string{}
	for _, name := range sortedKeys(c.SecurityProfiles) {
		p := c.SecurityProfiles[name]
		where := fmt.Sprintf("security-profile %q: ", name)
		if p == nil {
			return fmt.Errorf("%sis empty", where)
		}
		if !identRe.MatchString(name) {
			return fmt.Errorf("%sinvalid name", where)
		}
		for _, resource := range sortedKeys(p.Limits) {
			limit := p.Limits[resource]
			if !containsString(SecurityProfileResources, resource) {
				return fmt.Errorf(where+"unknown resource %q", resource)
			}
			if limit.Maximum < 0 || limit.Reserved < 0 || (limit.Maximum == 0 && limit.Reserved == 0) {
				return fmt.Errorf(where+"%s needs a maximum or a reserved amount above 0", resource)
			}
			if limit.Maximum > 0 && limit.Reserved > limit.Maximum {
				return fmt.Errorf(where+"%s reserves %d, more than its maximum %d", resource, limit.Reserved, limit.Maximum)
			}
		}
		systems := append([]string(nil), p.LogicalSystems...)
		if p.Root {
			systems = append(systems, "")
		}
		for _, lsys := range systems {
			label := "the root system"
			if lsys != "" {
				if _, ok := c.LogicalSystems[lsys]; !ok {
					return fmt.Errorf(where+"logical system %q is not defined", lsys)
				}
				label = fmt.Sprintf("logical system %q", lsys)
			}
			if other, ok := bound[lsys]; ok {
				return fmt.Errorf(where+"%s already has security-profile %q", label, other)
			}
			bound[lsys] = name
			for _, resource := range SecurityProfileResources {
				limit := p.Limits[resource]
				if used := c.SystemResourceUse(lsys, resource); limit.Maximum > 0 && used > limit.Maximum {
					return fmt.Errorf("%s has %d %s entries, more than the maximum %d of security-profile %q", label, used, resource, limit.Maximum, name)
				}
			}
		}
	}
	systems := append([]string{""}, c.LogicalSystemNames()...)
	capacity := func(what string, limit int, resources ...string) error {
		total, reserved := 0, false
		for _, lsys := range systems {
			for _, resource := range resources {
				need := c.SystemResourceUse(lsys, resource)
				if r := c.SystemResourceLimit(lsys, resource).Reserved; r > 0 {
					reserved = true
					if r > need {
						need = r
					}
				}
				total += need
			}
		}
		if reserved && total > limit {
			return fmt.Errorf("security-profile: %d %s are in use or reserved, more than the %d the firewall holds", total, what, limit)
		}
		return nil
	}
	if err := capacity("zones", lsysMaxZones, ResourceZone); err != nil {
		return err
	}
	if err := capacity("policies", lsysMaxPolicies, ResourcePolicy); err != nil {
		return err
	}
	if err := capacity("NAT rules", lsysMaxNATRules, ResourceNATSource, ResourceNATDest, ResourceNATStatic); err != nil {
		return err
	}
	if err := capacity("sessions", c.Flow.SessionLimit, ResourceSession); err != nil {
		return err
	}
	if c.Login != nil {
		for _, name := range sortedKeys(c.Login.Classes) {
			class := c.Login.Classes[name]
			if !identRe.MatchString(name) || class == nil {
				return fmt.Errorf("login class %q: invalid", name)
			}
			if class.LogicalSystem != "" {
				if _, ok := c.LogicalSystems[class.LogicalSystem]; !ok {
					return fmt.Errorf("login class %q: logical system %q is not defined", name, class.LogicalSystem)
				}
			}
		}
		for _, user := range sortedKeys(c.Login.Users) {
			if user == "" {
				return fmt.Errorf("login user: empty name")
			}
			if _, ok := c.Login.Classes[c.Login.Users[user]]; !ok {
				return fmt.Errorf("login user %q: class %q is not defined", user, c.Login.Users[user])
			}
		}
	}
	return nil
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// RenderSecurityProfileSet returns the set commands of the security profiles.
func (c Config) RenderSecurityProfileSet() string {
	var b strings.Builder
	for _, name := range sortedKeys(c.SecurityProfiles) {
		p := c.SecurityProfiles[name]
		if p == nil {
			continue
		}
		lines := 0
		for _, resource := range SecurityProfileResources {
			limit, ok := p.Limits[resource]
			if !ok {
				continue
			}
			if limit.Maximum > 0 {
				fmt.Fprintf(&b, "set system security-profile %s %s maximum %d\n", name, resource, limit.Maximum)
				lines++
			}
			if limit.Reserved > 0 {
				fmt.Fprintf(&b, "set system security-profile %s %s reserved %d\n", name, resource, limit.Reserved)
				lines++
			}
		}
		for _, lsys := range p.LogicalSystems {
			fmt.Fprintf(&b, "set system security-profile %s logical-system %s\n", name, lsys)
			lines++
		}
		if p.Root {
			fmt.Fprintf(&b, "set system security-profile %s root-logical-system\n", name)
			lines++
		}
		if lines == 0 {
			fmt.Fprintf(&b, "set system security-profile %s\n", name)
		}
	}
	return b.String()
}

// RenderLoginSet returns the set commands of the login classes and users.
func (c Config) RenderLoginSet() string {
	if c.Login == nil {
		return ""
	}
	var b strings.Builder
	for _, name := range sortedKeys(c.Login.Classes) {
		if class := c.Login.Classes[name]; class != nil && class.LogicalSystem != "" {
			fmt.Fprintf(&b, "set system login class %s logical-system %s\n", name, class.LogicalSystem)
		} else {
			fmt.Fprintf(&b, "set system login class %s\n", name)
		}
	}
	for _, user := range sortedKeys(c.Login.Users) {
		fmt.Fprintf(&b, "set system login user %s class %s\n", user, c.Login.Users[user])
	}
	return b.String()
}

func (c *Config) setSystemSecurityProfile(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%s", securityProfileUse)
	}
	name := args[0]
	if !identRe.MatchString(name) {
		return fmt.Errorf("invalid security-profile name %q", name)
	}
	p := &SecurityProfile{}
	if old := c.SecurityProfiles[name]; old != nil {
		p = old.clone()
	}
	store := func() error {
		profiles := make(map[string]*SecurityProfile, len(c.SecurityProfiles)+1)
		for k, v := range c.SecurityProfiles {
			profiles[k] = v
		}
		profiles[name] = p
		c.SecurityProfiles = profiles
		return nil
	}
	if len(args) == 1 {
		return store()
	}
	kw, err := resolveKeyword(args[1], append([]string{"logical-system", "root-logical-system"}, SecurityProfileResources...)...)
	if err != nil {
		return fmt.Errorf("set system security-profile: %v", err)
	}
	switch kw {
	case "logical-system":
		if len(args) != 3 {
			return fmt.Errorf("usage: set system security-profile %s logical-system <name>", name)
		}
		if err := validLogicalSystemName(args[2]); err != nil {
			return err
		}
		if !containsString(p.LogicalSystems, args[2]) {
			p.LogicalSystems = append(p.LogicalSystems, args[2])
			sort.Strings(p.LogicalSystems)
		}
		return store()
	case "root-logical-system":
		if len(args) != 2 {
			return fmt.Errorf("usage: set system security-profile %s root-logical-system", name)
		}
		p.Root = true
		return store()
	}
	usage := fmt.Errorf("usage: set system security-profile %s %s maximum <n> [reserved <n>]", name, kw)
	rest := args[2:]
	if len(rest) == 0 || len(rest)%2 != 0 {
		return usage
	}
	limit := p.Limits[kw]
	for i := 0; i < len(rest); i += 2 {
		field, err := resolveKeyword(rest[i], "maximum", "reserved")
		if err != nil {
			return usage
		}
		n, err := strconv.Atoi(rest[i+1])
		if err != nil || n < 1 {
			return fmt.Errorf("security-profile %s %s %s: want a number above 0", name, kw, field)
		}
		if field == "maximum" {
			limit.Maximum = n
		} else {
			limit.Reserved = n
		}
	}
	if p.Limits == nil {
		p.Limits = map[string]ResourceLimit{}
	}
	p.Limits[kw] = limit
	return store()
}

func (p *SecurityProfile) clone() *SecurityProfile {
	if p == nil {
		return nil
	}
	out := &SecurityProfile{Root: p.Root, LogicalSystems: append([]string(nil), p.LogicalSystems...)}
	if p.Limits != nil {
		out.Limits = make(map[string]ResourceLimit, len(p.Limits))
		for k, v := range p.Limits {
			out.Limits[k] = v
		}
	}
	return out
}

func (c *Config) deleteSystemSecurityProfile(args []string) error {
	if len(args) == 0 {
		c.SecurityProfiles = nil
		return nil
	}
	name := args[0]
	old := c.SecurityProfiles[name]
	if old == nil {
		return fmt.Errorf("security-profile %q is not defined", name)
	}
	profiles := make(map[string]*SecurityProfile, len(c.SecurityProfiles))
	for k, v := range c.SecurityProfiles {
		profiles[k] = v
	}
	if len(args) == 1 {
		delete(profiles, name)
		if len(profiles) == 0 {
			profiles = nil
		}
		c.SecurityProfiles = profiles
		return nil
	}
	p := old.clone()
	profiles[name] = p
	kw, err := resolveKeyword(args[1], append([]string{"logical-system", "root-logical-system"}, SecurityProfileResources...)...)
	if err != nil {
		return fmt.Errorf("delete system security-profile: %v", err)
	}
	switch kw {
	case "logical-system":
		switch len(args) {
		case 2:
			p.LogicalSystems = nil
		case 3:
			if !containsString(p.LogicalSystems, args[2]) {
				return fmt.Errorf("security-profile %q is not bound to logical system %q", name, args[2])
			}
			var left []string
			for _, lsys := range p.LogicalSystems {
				if lsys != args[2] {
					left = append(left, lsys)
				}
			}
			p.LogicalSystems = left
		default:
			return fmt.Errorf("usage: delete system security-profile %s logical-system [<name>]", name)
		}
	case "root-logical-system":
		if len(args) != 2 {
			return fmt.Errorf("usage: delete system security-profile %s root-logical-system", name)
		}
		p.Root = false
	default:
		limit, ok := p.Limits[kw]
		if !ok {
			return fmt.Errorf("security-profile %q has no %s limit", name, kw)
		}
		switch {
		case len(args) == 2:
			delete(p.Limits, kw)
		case len(args) <= 4:
			field, err := resolveKeyword(args[2], "maximum", "reserved")
			if err != nil {
				return fmt.Errorf("usage: delete system security-profile %s %s [maximum|reserved]", name, kw)
			}
			if field == "maximum" {
				limit.Maximum = 0
			} else {
				limit.Reserved = 0
			}
			if limit == (ResourceLimit{}) {
				delete(p.Limits, kw)
			} else {
				p.Limits[kw] = limit
			}
		default:
			return fmt.Errorf("usage: delete system security-profile %s %s [maximum|reserved]", name, kw)
		}
		if len(p.Limits) == 0 {
			p.Limits = nil
		}
	}
	c.SecurityProfiles = profiles
	return nil
}

func (l *LoginConfig) clone() *LoginConfig {
	out := &LoginConfig{Classes: map[string]*LoginClass{}, Users: map[string]string{}}
	if l == nil {
		return out
	}
	for k, v := range l.Classes {
		if v != nil {
			class := *v
			out.Classes[k] = &class
		}
	}
	for k, v := range l.Users {
		out.Users[k] = v
	}
	return out
}

func (l *LoginConfig) orNil() *LoginConfig {
	if l == nil || (len(l.Classes) == 0 && len(l.Users) == 0) {
		return nil
	}
	return l
}

func (c *Config) setSystemLogin(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("%s", loginUse)
	}
	kw, err := resolveKeyword(args[0], "class", "user")
	if err != nil {
		return fmt.Errorf("set system login: %v", err)
	}
	name := args[1]
	if !identRe.MatchString(name) {
		return fmt.Errorf("invalid login %s name %q", kw, name)
	}
	login := c.Login.clone()
	if kw == "user" {
		if len(args) != 4 {
			return fmt.Errorf("usage: set system login user <name> class <class>")
		}
		if field, err := resolveKeyword(args[2], "class"); err != nil || field != "class" {
			return fmt.Errorf("usage: set system login user <name> class <class> (passwords and keys of a user are those of the operating system account)")
		}
		login.Users[name] = args[3]
		c.Login = login
		return nil
	}
	class := login.Classes[name]
	if class == nil {
		class = &LoginClass{}
		login.Classes[name] = class
	}
	switch {
	case len(args) == 2:
	case len(args) == 4 && strings.HasPrefix("logical-system", args[2]) && len(args[2]) > 0:
		if err := validLogicalSystemName(args[3]); err != nil {
			return err
		}
		class.LogicalSystem = args[3]
	case strings.HasPrefix("permissions", args[2]) && len(args[2]) > 0:
		return fmt.Errorf("login class %s: permissions are not set per class; give the user a role with \"set system rbac user <name> role <read-only|operator|admin>\"", name)
	default:
		return fmt.Errorf("%s", loginUse)
	}
	c.Login = login
	return nil
}

func (c *Config) deleteSystemLogin(args []string) error {
	if len(args) == 0 {
		c.Login = nil
		return nil
	}
	kw, err := resolveKeyword(args[0], "class", "user")
	if err != nil {
		return fmt.Errorf("delete system login: %v", err)
	}
	login := c.Login.clone()
	if len(args) == 1 {
		if kw == "class" {
			login.Classes = map[string]*LoginClass{}
		} else {
			login.Users = map[string]string{}
		}
		c.Login = login.orNil()
		return nil
	}
	name := args[1]
	if kw == "user" {
		if _, ok := login.Users[name]; !ok {
			return fmt.Errorf("login user %q is not defined", name)
		}
		if len(args) > 3 {
			return fmt.Errorf("usage: delete system login user <name>")
		}
		delete(login.Users, name)
		c.Login = login.orNil()
		return nil
	}
	class := login.Classes[name]
	if class == nil {
		return fmt.Errorf("login class %q is not defined", name)
	}
	switch {
	case len(args) == 2:
		delete(login.Classes, name)
	case len(args) <= 4 && strings.HasPrefix("logical-system", args[2]) && len(args[2]) > 0:
		class.LogicalSystem = ""
	default:
		return fmt.Errorf("usage: delete system login class <name> [logical-system]")
	}
	c.Login = login.orNil()
	return nil
}
