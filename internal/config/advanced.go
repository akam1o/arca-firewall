package config

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
	"time"
)

// NamedAddress is a named address-book entry containing static addresses
// and/or DNS names.
type NamedAddress struct {
	Addresses []string `json:"addresses,omitempty"`
	DNSNames  []string `json:"dns_names,omitempty"`
}

// AddressSet groups named addresses or other address sets.
type AddressSet struct {
	Members []string `json:"members,omitempty"`
}

// Schedule defines a daily time window with optional weekdays.
type Schedule struct {
	StartTime string   `json:"start_time,omitempty"`
	EndTime   string   `json:"end_time,omitempty"`
	Days      []string `json:"days,omitempty"`
}

var builtinApplications = map[string]Application{
	"arca-https": {Protocol: "tcp", DestinationPort: 443},
	"arca-http":  {Protocol: "tcp", DestinationPort: 80},
	"arca-ssh":   {Protocol: "tcp", DestinationPort: 22},
	"arca-dns":   {Protocol: "udp", DestinationPort: 53},
	"arca-icmp":  {Protocol: "icmp"},
}

// BuiltinApplications returns the built-in application names in sorted order.
func BuiltinApplications() []string {
	out := make([]string, 0, len(builtinApplications))
	for name := range builtinApplications {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// IsBuiltinApplication reports whether name is a built-in application.
func IsBuiltinApplication(name string) bool {
	_, ok := builtinApplications[name]
	return ok
}

// LookupApplication returns a user-defined application or a built-in one.
func (c Config) LookupApplication(name string) (Application, bool) {
	if app, ok := c.Applications[name]; ok {
		return app, true
	}
	app, ok := builtinApplications[name]
	return app, ok
}

// AnyApplication is the application that matches every protocol and port, as
// in "match application any". It is not an application object: a policy or
// NAT rule that names it matches what one without an application, protocol
// and destination-port matches.
const AnyApplication = "any"

// IsAnyApplication reports whether name refers to the built-in any. A
// configuration that defines its own application or application-set named any
// keeps referring to that definition.
func (c Config) IsAnyApplication(name string) bool {
	if name != AnyApplication {
		return false
	}
	if _, ok := c.Applications[name]; ok {
		return false
	}
	_, ok := c.ApplicationSets[name]
	return !ok
}

// checkAnyApplicationStays rejects deleting a definition named any while a
// policy or NAT rule refers to it: the reference would silently become the
// built-in any and match every protocol and port.
func (c Config) checkAnyApplicationStays(name string) error {
	if name != AnyApplication {
		return nil
	}
	for _, p := range c.Policies {
		if p.Application == name {
			return fmt.Errorf("application %s is used by policy %s; change the policy first, because without this definition %s matches every protocol and port", name, p.Key(), name)
		}
	}
	for _, n := range c.NATRules {
		if n.Application == name {
			return fmt.Errorf("application %s is used by nat rule %s; change the rule first, because without this definition %s matches every protocol and port", name, n.Name, name)
		}
	}
	return nil
}

// matchValueCheck enforces what one match command may say about the
// application: the keywords that take one value get one, and neither
// application any nor dynamic-application is given together with protocol or
// destination-port.
type matchValueCheck struct {
	any     bool
	direct  bool
	dynamic bool
}

func (m *matchValueCheck) see(c *Config, key string, values []string) error {
	switch key {
	case "source-address", "source", "destination-address", "destination":
		return nil
	case "dynamic-application":
		m.dynamic = len(values) != 1 || values[0] != DynamicApplicationNone
		if m.dynamic && m.direct {
			return fmt.Errorf("match dynamic-application cannot be combined with protocol or destination-port; use match application")
		}
		return nil
	}
	if len(values) != 1 {
		if key == "application" || key == "application-set" {
			return fmt.Errorf("match %s takes one name; define an application-set for several applications", key)
		}
		return fmt.Errorf("match %s takes one value", key)
	}
	switch key {
	case "application", "application-set":
		if c.IsAnyApplication(values[0]) {
			if key == "application-set" {
				return fmt.Errorf("any is an application, not an application-set; use match application any")
			}
			m.any = true
		}
	case "protocol", "destination-port", "port":
		m.direct = true
	}
	if m.any && m.direct {
		return fmt.Errorf("match application any cannot be combined with protocol or destination-port")
	}
	if m.dynamic && m.direct {
		return fmt.Errorf("match dynamic-application cannot be combined with protocol or destination-port; use match application")
	}
	return nil
}

// DNSNames returns the sorted unique DNS names configured in named addresses.
func (c Config) DNSNames() []string {
	seen := map[string]bool{}
	var out []string
	for _, addr := range c.NamedAddresses {
		for _, dns := range addr.DNSNames {
			name := strings.ToLower(strings.TrimSpace(dns))
			if name == "" || seen[name] {
				continue
			}
			seen[name] = true
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func (c Config) resolveAddressName(name string, seen map[string]bool, out *[]string) {
	if seen[name] {
		return
	}
	seen[name] = true
	if addr, ok := c.NamedAddresses[name]; ok {
		for _, entry := range addr.Addresses {
			*out = append(*out, entry)
		}
		for _, dns := range addr.DNSNames {
			key := strings.ToLower(strings.TrimSpace(dns))
			for _, ip := range c.DNSResolved[key] {
				*out = append(*out, ip)
			}
		}
		return
	}
	if set, ok := c.AddressSets[name]; ok {
		for _, member := range set.Members {
			c.resolveAddressName(member, seen, out)
		}
		return
	}
	if entries, ok := c.AddressBooks[name]; ok {
		*out = append(*out, entries...)
	}
}

// ResolveAddressRefs resolves named addresses, address sets and legacy address
// books into normalized CIDR strings.
func (c Config) ResolveAddressRefs(refs []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, ref := range refs {
		c.resolveAddressName(ref, seen, &out)
	}
	return normalizeAndDedupeCIDRs(out)
}

func normalizeAndDedupeCIDRs(entries []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		norm := normalizeCIDR(entry)
		if validateCIDR(norm) != nil {
			norm = entry
		}
		if norm == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, norm)
	}
	sort.Strings(out)
	return out
}

// PolicySourceCIDRs returns the effective source address constraint for p and
// whether the policy is source-constrained (false means any).
func (c Config) PolicySourceCIDRs(p Policy) ([]string, bool) {
	if p.SourceAddress != "" {
		return []string{p.SourceAddress}, true
	}
	if p.SourceAddressBook != "" {
		return c.ResolveAddressRefs([]string{p.SourceAddressBook}), true
	}
	if len(p.SourceAddressRefs) > 0 {
		return c.ResolveAddressRefs(p.SourceAddressRefs), true
	}
	return nil, false
}

// PolicyDestinationCIDRs returns the effective destination address constraint
// for p and whether the policy is destination-constrained.
func (c Config) PolicyDestinationCIDRs(p Policy) ([]string, bool) {
	if p.DestinationAddress != "" {
		return []string{p.DestinationAddress}, true
	}
	if p.DestinationAddressBook != "" {
		return c.ResolveAddressRefs([]string{p.DestinationAddressBook}), true
	}
	if len(p.DestinationAddressRefs) > 0 {
		return c.ResolveAddressRefs(p.DestinationAddressRefs), true
	}
	return nil, false
}

// ParseClock parses HH:MM into minutes since midnight.
func ParseClock(s string) (int, error) {
	parts := strings.Split(s, ":")
	if len(parts) != 2 || len(parts[0]) == 0 || len(parts[1]) != 2 {
		return 0, fmt.Errorf("invalid time %q (want HH:MM)", s)
	}
	hour, err1 := parseTwoDigits(parts[0])
	minute, err2 := parseTwoDigits(parts[1])
	if err1 != nil || err2 != nil || hour > 23 || minute > 59 {
		return 0, fmt.Errorf("invalid time %q (want HH:MM)", s)
	}
	return hour*60 + minute, nil
}

func parseTwoDigits(s string) (int, error) {
	if len(s) < 1 || len(s) > 2 {
		return 0, fmt.Errorf("invalid number")
	}
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("invalid number")
		}
		n = n*10 + int(r-'0')
	}
	return n, nil
}

var weekdayNames = map[string]time.Weekday{
	"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday,
	"wed": time.Wednesday, "thu": time.Thursday, "fri": time.Friday,
	"sat": time.Saturday,
}

func parseDay(s string) (string, error) {
	val := strings.ToLower(strings.TrimSpace(s))
	if val == "weekdays" {
		return val, nil
	}
	if val == "weekend" || val == "weekends" {
		return "weekend", nil
	}
	day, err := resolveKeyword(val, "sun", "mon", "tue", "wed", "thu", "fri", "sat")
	if err != nil {
		return "", err
	}
	return day, nil
}

func expandDays(days []string) map[time.Weekday]bool {
	out := map[time.Weekday]bool{}
	for _, d := range days {
		switch d {
		case "weekdays":
			for _, w := range []time.Weekday{time.Monday, time.Tuesday, time.Wednesday, time.Thursday, time.Friday} {
				out[w] = true
			}
		case "weekend":
			out[time.Saturday] = true
			out[time.Sunday] = true
		default:
			if w, ok := weekdayNames[d]; ok {
				out[w] = true
			}
		}
	}
	return out
}

// ActiveAt reports whether the schedule is active at t.
func (s Schedule) ActiveAt(t time.Time) bool {
	start, err1 := ParseClock(s.StartTime)
	end, err2 := ParseClock(s.EndTime)
	if err1 != nil || err2 != nil {
		return false
	}
	if len(s.Days) > 0 {
		allowed := expandDays(s.Days)
		if !allowed[t.Weekday()] {
			return false
		}
	}
	m := t.Hour()*60 + t.Minute()
	if end <= start {
		return m >= start || m < end
	}
	return m >= start && m < end
}

// PolicyScheduledActive reports whether the policy's schedule is active at t.
func (c Config) PolicyScheduledActive(p Policy, t time.Time) bool {
	if p.SchedulerName == "" {
		return true
	}
	s, ok := c.Schedules[p.SchedulerName]
	if !ok {
		return false
	}
	return s.ActiveAt(t)
}

// PolicyActiveAt reports whether the policy is configured active and its
// schedule is active at t.
func (c Config) PolicyActiveAt(p Policy, t time.Time) bool {
	return !p.Inactive && c.PolicyScheduledActive(p, t)
}

// PolicyDiagnostic describes reachability/use of a policy.
type PolicyDiagnostic struct {
	Key        string
	FromZone   string
	ToZone     string
	Status     string // active, inactive, shadowed, unused, used
	ShadowedBy string
	Reason     string
	Hits       uint64
	HasHits    bool
}

func appCovers(earlier, later AppMatch) bool {
	if !dynamicApplicationCovers(earlier.DynamicApplication, later.DynamicApplication) {
		return false
	}
	if earlier.Protocol == "any" {
		return true
	}
	if later.Protocol == "any" {
		return false
	}
	if earlier.Protocol != later.Protocol {
		return false
	}
	if earlier.DestinationPort == 0 {
		return true
	}
	return earlier.DestinationPort == later.DestinationPort
}

// dynamicApplicationCovers reports whether every flow the later match takes
// for its application is taken by the earlier one.
func dynamicApplicationCovers(earlier, later string) bool {
	if earlier == "" || earlier == DynamicApplicationAny {
		return true
	}
	if later == "" || later == DynamicApplicationAny {
		return false
	}
	for _, name := range strings.Split(later, ",") {
		if !dynamicApplicationInCSV(earlier, name) {
			return false
		}
	}
	return true
}

func appsCover(earlier, later []AppMatch) bool {
	if len(later) == 0 {
		return true
	}
	for _, l := range later {
		covered := false
		for _, e := range earlier {
			if appCovers(e, l) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

func cidrSubset(child, parent string) bool {
	childIP, childNet, err1 := parseNetwork(child)
	parentIP, parentNet, err2 := parseNetwork(parent)
	if err1 != nil || err2 != nil {
		return false
	}
	if (childIP.To4() == nil) != (parentIP.To4() == nil) {
		return false
	}
	if !parentNet.Contains(childIP) {
		return false
	}
	childOnes, _ := childNet.Mask.Size()
	parentOnes, _ := parentNet.Mask.Size()
	return childOnes >= parentOnes
}

func parseNetwork(s string) (net.IP, *net.IPNet, error) {
	if ip := net.ParseIP(s); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4, &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}, nil
		}
		return ip, &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}, nil
	}
	ip, network, err := net.ParseCIDR(s)
	if err != nil {
		return nil, nil, err
	}
	return ip, network, nil
}

func addressConstraintCovers(earlier []string, earlierConstrained bool, later []string, laterConstrained bool) bool {
	if !earlierConstrained {
		return true
	}
	if !laterConstrained {
		return false
	}
	if len(later) == 0 {
		return true
	}
	if len(earlier) == 0 {
		return false
	}
	for _, l := range later {
		covered := false
		for _, e := range earlier {
			if cidrSubset(l, e) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

func (c Config) policyCovers(earlier, later Policy) (bool, string) {
	if earlier.Inactive || earlier.FromZone != later.FromZone || earlier.ToZone != later.ToZone {
		return false, ""
	}
	if earlier.SchedulerName != "" && earlier.SchedulerName != later.SchedulerName {
		return false, ""
	}
	if !appsCover(c.UniquePolicyAppMatches(earlier), c.UniquePolicyAppMatches(later)) {
		return false, ""
	}
	es, eCons := c.PolicySourceCIDRs(earlier)
	ls, lCons := c.PolicySourceCIDRs(later)
	if !addressConstraintCovers(es, eCons, ls, lCons) {
		return false, ""
	}
	ed, dCons := c.PolicyDestinationCIDRs(earlier)
	ld, lCons := c.PolicyDestinationCIDRs(later)
	if !addressConstraintCovers(ed, dCons, ld, lCons) {
		return false, ""
	}
	return true, "criteria covered by earlier policy " + earlier.Key()
}

// PolicyDiagnostics classifies policies as active/inactive/shadowed/unused/used.
// hitsByKey is optional (keyed by Policy.Key); when nil, unused cannot be
// determined.
func (c Config) PolicyDiagnostics(hitsByKey map[string]uint64, now time.Time) []PolicyDiagnostic {
	out := make([]PolicyDiagnostic, 0, len(c.Policies))
	for i, p := range c.Policies {
		d := PolicyDiagnostic{Key: p.Key(), FromZone: p.FromZone, ToZone: p.ToZone}
		if hitsByKey != nil {
			if hits, ok := hitsByKey[p.Key()]; ok {
				d.Hits = hits
				d.HasHits = true
			}
		}
		if p.Inactive {
			d.Status = "inactive"
			d.Reason = "policy is deactivated"
		} else {
			shadowed := false
			for j := 0; j < i; j++ {
				if covered, reason := c.policyCovers(c.Policies[j], p); covered {
					d.Status = "shadowed"
					d.ShadowedBy = c.Policies[j].Key()
					d.Reason = reason
					shadowed = true
					break
				}
			}
			if !shadowed {
				if hitsByKey != nil && d.Hits == 0 {
					d.Status = "unused"
					d.Reason = "no traffic hits recorded"
				} else if hitsByKey != nil {
					d.Status = "used"
					d.Reason = fmt.Sprintf("%d hit(s)", d.Hits)
				} else {
					d.Status = "active"
					d.Reason = "not shadowed"
				}
			}
		}
		if d.Status != "inactive" && !c.PolicyScheduledActive(p, now) {
			d.Reason += "; schedule " + p.SchedulerName + " currently inactive"
		}
		out = append(out, d)
	}
	return out
}

// validateAdvanced validates address-book global, schedules and policy fields.
func (c Config) validateAdvanced() error {
	for name, addr := range c.NamedAddresses {
		if !identRe.MatchString(name) {
			return fmt.Errorf("invalid address name %q", name)
		}
		if _, conflict := c.AddressBooks[name]; conflict {
			return fmt.Errorf("address name %q conflicts with legacy address-book name", name)
		}
		if _, conflict := c.AddressSets[name]; conflict {
			return fmt.Errorf("name %q is defined as both address and address-set", name)
		}
		if len(addr.Addresses) == 0 && len(addr.DNSNames) == 0 {
			return fmt.Errorf("address %q must define an address or dns-name", name)
		}
		for _, entry := range addr.Addresses {
			if err := validateCIDR(entry); err != nil {
				return fmt.Errorf("address %q: %v", name, err)
			}
		}
		for _, dns := range addr.DNSNames {
			if !validDNSName(dns) {
				return fmt.Errorf("address %q: invalid dns-name %q", name, dns)
			}
		}
	}
	for name, set := range c.AddressSets {
		if !identRe.MatchString(name) {
			return fmt.Errorf("invalid address-set name %q", name)
		}
		if _, conflict := c.NamedAddresses[name]; conflict {
			return fmt.Errorf("name %q is defined as both address and address-set", name)
		}
		if _, conflict := c.AddressBooks[name]; conflict {
			return fmt.Errorf("address-set name %q conflicts with legacy address-book name", name)
		}
		for _, member := range set.Members {
			if !identRe.MatchString(member) {
				return fmt.Errorf("address-set %q: invalid member %q", name, member)
			}
			_, isAddr := c.NamedAddresses[member]
			_, isSet := c.AddressSets[member]
			_, isBook := c.AddressBooks[member]
			if !isAddr && !isSet && !isBook {
				return fmt.Errorf("address-set %q references undefined member %q", name, member)
			}
		}
		if err := c.checkAddressSetCycle(name, map[string]bool{}, map[string]bool{}); err != nil {
			return err
		}
	}
	for name, s := range c.Schedules {
		if !identRe.MatchString(name) {
			return fmt.Errorf("invalid schedule name %q", name)
		}
		if s.StartTime == "" || s.EndTime == "" {
			return fmt.Errorf("schedule %q: start-time and end-time are required", name)
		}
		start, err := ParseClock(s.StartTime)
		if err != nil {
			return fmt.Errorf("schedule %q: %v", name, err)
		}
		end, err := ParseClock(s.EndTime)
		if err != nil {
			return fmt.Errorf("schedule %q: %v", name, err)
		}
		if start == end {
			return fmt.Errorf("schedule %q: start-time and end-time must differ", name)
		}
		for _, d := range s.Days {
			if d == "weekdays" || d == "weekend" {
				continue
			}
			if _, ok := weekdayNames[d]; !ok {
				return fmt.Errorf("schedule %q: invalid day %q", name, d)
			}
		}
	}
	for i, p := range c.Policies {
		where := fmt.Sprintf("policy %q (index %d)", p.Key(), i)
		if len(p.SourceAddressRefs) > 0 {
			if p.SourceAddress != "" || p.SourceAddressBook != "" {
				return fmt.Errorf("%s: specify only one source address form", where)
			}
			for _, ref := range p.SourceAddressRefs {
				if !c.addressRefExists(ref) {
					return fmt.Errorf("%s: references undefined source address %q", where, ref)
				}
			}
		}
		if len(p.DestinationAddressRefs) > 0 {
			if p.DestinationAddress != "" || p.DestinationAddressBook != "" {
				return fmt.Errorf("%s: specify only one destination address form", where)
			}
			for _, ref := range p.DestinationAddressRefs {
				if !c.addressRefExists(ref) {
					return fmt.Errorf("%s: references undefined destination address %q", where, ref)
				}
			}
		}
		if p.SchedulerName != "" {
			if _, ok := c.Schedules[p.SchedulerName]; !ok {
				return fmt.Errorf("%s: references undefined schedule %q", where, p.SchedulerName)
			}
		}
	}
	return nil
}

func (c Config) addressRefExists(name string) bool {
	if _, ok := c.NamedAddresses[name]; ok {
		return true
	}
	if _, ok := c.AddressSets[name]; ok {
		return true
	}
	if _, ok := c.AddressBooks[name]; ok {
		return true
	}
	return false
}

func (c Config) checkAddressSetCycle(name string, visiting, done map[string]bool) error {
	if done[name] {
		return nil
	}
	if visiting[name] {
		return fmt.Errorf("address-set %q has a recursive member reference", name)
	}
	visiting[name] = true
	if set, ok := c.AddressSets[name]; ok {
		for _, member := range set.Members {
			if _, isSet := c.AddressSets[member]; isSet {
				if err := c.checkAddressSetCycle(member, visiting, done); err != nil {
					return err
				}
			}
		}
	}
	delete(visiting, name)
	done[name] = true
	return nil
}

var dnsNameRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)

func validDNSName(name string) bool {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if name == "" || len(name) > 253 {
		return false
	}
	return dnsNameRe.MatchString(name)
}
