package config

import (
	"fmt"
	"sort"
	"strings"

	"github.com/akam1o/arca-firewall/internal/schema"
)

// JunosDefaultsApplication is the application that stands for the default
// protocols and ports of the dynamic applications a policy names, as in
// "match application junos-defaults".
const JunosDefaultsApplication = schema.JunosDefaultsApplication

// The two values of match dynamic-application that are not applications.
const (
	DynamicApplicationAny  = "any"
	DynamicApplicationNone = "none"
)

// UnknownDynamicApplication is what a flow is identified as when no signature
// matches it.
const UnknownDynamicApplication = "junos:UNKNOWN"

// PreIDDefaultPolicy is the policy a session is shown under until its
// application is identified.
const PreIDDefaultPolicy = "pre-id-default-policy"

// DynamicApplication is an application the dataplane identifies from the
// first bytes of a flow. ID is its number in the dataplane and the Binary API.
type DynamicApplication struct {
	ID       int
	Name     string
	Defaults []Application
}

// The order and the numbers are those of the plugin's application table.
var dynamicApplications = []DynamicApplication{
	{ID: 1, Name: UnknownDynamicApplication},
	{ID: 2, Name: "junos:HTTP", Defaults: []Application{
		{Protocol: "tcp", DestinationPort: 80}, {Protocol: "tcp", DestinationPort: 3128},
		{Protocol: "tcp", DestinationPort: 8000}, {Protocol: "tcp", DestinationPort: 8080},
	}},
	{ID: 3, Name: "junos:SSL", Defaults: []Application{{Protocol: "tcp", DestinationPort: 443}}},
	{ID: 4, Name: "junos:SSH", Defaults: []Application{{Protocol: "tcp", DestinationPort: 22}}},
	{ID: 5, Name: "junos:DNS", Defaults: []Application{
		{Protocol: "udp", DestinationPort: 53}, {Protocol: "tcp", DestinationPort: 53},
	}},
	{ID: 6, Name: "junos:QUIC", Defaults: []Application{{Protocol: "udp", DestinationPort: 443}}},
	{ID: 7, Name: "junos:NTP", Defaults: []Application{{Protocol: "udp", DestinationPort: 123}}},
}

// DynamicApplicationPendingID is the number the Binary API reports for a
// session whose application is still being identified.
const DynamicApplicationPendingID = 255

// DynamicApplications returns the applications the dataplane identifies, in
// the order of their numbers.
func DynamicApplications() []DynamicApplication {
	return append([]DynamicApplication(nil), dynamicApplications...)
}

// DynamicApplicationNames returns the names in sorted order.
func DynamicApplicationNames() []string {
	out := make([]string, 0, len(dynamicApplications))
	for _, a := range dynamicApplications {
		out = append(out, a.Name)
	}
	sort.Strings(out)
	return out
}

// LookupDynamicApplication returns the application with that name.
func LookupDynamicApplication(name string) (DynamicApplication, bool) {
	for _, a := range dynamicApplications {
		if a.Name == name {
			return a, true
		}
	}
	return DynamicApplication{}, false
}

// DynamicApplicationName returns the name for a number of the dataplane, or
// "" when the number names none.
func DynamicApplicationName(id int) string {
	for _, a := range dynamicApplications {
		if a.ID == id {
			return a.Name
		}
	}
	return ""
}

// UsesDynamicApplication reports whether the policy depends on the identified
// application. dynamic-application none says it does not.
func (p Policy) UsesDynamicApplication() bool {
	if len(p.DynamicApplications) == 0 {
		return false
	}
	return len(p.DynamicApplications) != 1 || p.DynamicApplications[0] != DynamicApplicationNone
}

// MatchesAnyDynamicApplication reports whether the policy says
// dynamic-application any.
func (p Policy) MatchesAnyDynamicApplication() bool {
	return len(p.DynamicApplications) == 1 && p.DynamicApplications[0] == DynamicApplicationAny
}

// MatchesDynamicApplication reports whether a flow identified as name
// satisfies the policy's dynamic-application. A policy that names none is
// satisfied by every flow.
func (p Policy) MatchesDynamicApplication(name string) bool {
	if !p.UsesDynamicApplication() || p.MatchesAnyDynamicApplication() {
		return true
	}
	for _, a := range p.DynamicApplications {
		if a == name {
			return true
		}
	}
	return false
}

// EffectiveApplication returns the application the policy matches on. A
// policy that names dynamic applications and no application gets the one
// Junos adds at commit: any for dynamic-application any, junos-defaults
// otherwise.
func (p Policy) EffectiveApplication() string {
	if p.Application != "" || !p.UsesDynamicApplication() {
		return p.Application
	}
	if (p.Protocol != "" && p.Protocol != "any") || p.DestinationPort != 0 {
		return ""
	}
	if p.MatchesAnyDynamicApplication() {
		return AnyApplication
	}
	return JunosDefaultsApplication
}

// dynamicApplicationCSV is how a RULE line names the applications.
func (p Policy) dynamicApplicationCSV() string {
	if !p.UsesDynamicApplication() {
		return ""
	}
	return strings.Join(p.DynamicApplications, ",")
}

// junosDefaultMatches expands junos-defaults for a policy: one match per
// default protocol and port, each for the application it belongs to.
func (p Policy) junosDefaultMatches() []AppMatch {
	var out []AppMatch
	for _, a := range dynamicApplications {
		if !p.MatchesDynamicApplication(a.Name) {
			continue
		}
		for _, d := range a.Defaults {
			out = append(out, AppMatch{
				Protocol:           d.Protocol,
				DestinationPort:    d.DestinationPort,
				Application:        JunosDefaultsApplication,
				DynamicApplication: a.Name,
			})
		}
	}
	return out
}

// dynamicApplicationPossible reports whether a flow of that protocol can be
// identified as one of the applications the match names. TCP and UDP carry
// the applications with a default port on that protocol; every protocol can
// be junos:UNKNOWN.
func dynamicApplicationPossible(csv, protocol string) bool {
	if csv == "" || csv == DynamicApplicationAny {
		return true
	}
	for _, name := range strings.Split(csv, ",") {
		if name == UnknownDynamicApplication {
			return true
		}
		a, ok := LookupDynamicApplication(name)
		if !ok {
			continue
		}
		for _, d := range a.Defaults {
			if d.Protocol == protocol {
				return true
			}
		}
	}
	return false
}

func dynamicApplicationInCSV(csv, name string) bool {
	if csv == "" || csv == DynamicApplicationAny {
		return true
	}
	for _, a := range strings.Split(csv, ",") {
		if a == name {
			return true
		}
	}
	return false
}

// validateDynamicApplications checks one policy's dynamic-application and
// what it is combined with.
func (c Config) validateDynamicApplications(where string, p Policy) error {
	if p.Application == JunosDefaultsApplication && !p.UsesDynamicApplication() {
		return fmt.Errorf("%s: application %s requires dynamic-application", where, JunosDefaultsApplication)
	}
	if len(p.DynamicApplications) == 0 {
		return nil
	}
	seen := map[string]bool{}
	for _, name := range p.DynamicApplications {
		if name == DynamicApplicationAny || name == DynamicApplicationNone {
			if len(p.DynamicApplications) != 1 {
				return fmt.Errorf("%s: dynamic-application %s cannot be combined with another application", where, name)
			}
			continue
		}
		if _, ok := LookupDynamicApplication(name); !ok {
			return fmt.Errorf("%s: unsupported dynamic-application %q (want any, none or one of %s; application groups and custom signatures are not supported)",
				where, name, strings.Join(DynamicApplicationNames(), ", "))
		}
		if seen[name] {
			return fmt.Errorf("%s: dynamic-application %s is listed twice", where, name)
		}
		seen[name] = true
	}
	if !p.UsesDynamicApplication() {
		return nil
	}
	if (p.Protocol != "" && p.Protocol != "any") || p.DestinationPort != 0 {
		return fmt.Errorf("%s: dynamic-application cannot be combined with protocol/destination-port; use match application", where)
	}
	if p.ToZone == LocalZone {
		return fmt.Errorf("%s: dynamic-application is not supported towards %s: traffic to the firewall itself is not identified", where, LocalZone)
	}
	if p.Inspect {
		return fmt.Errorf("%s: dynamic-application cannot be combined with then permit inspect: the application is known only after the first packets have been forwarded", where)
	}
	if p.EffectiveApplication() == JunosDefaultsApplication && len(p.junosDefaultMatches()) == 0 {
		return fmt.Errorf("%s: %s has no default ports, so application %s matches nothing; add match application any", where, UnknownDynamicApplication, JunosDefaultsApplication)
	}
	return nil
}

// validateDynamicApplicationOrder rejects an inspecting policy behind a
// policy that names dynamic applications in the same zone pair. A session
// reaches the later policy only once its application is known, and by then
// its first packets have passed without inspection.
func (c Config) validateDynamicApplicationOrder() error {
	first := map[string]string{}
	for _, p := range c.Policies {
		if p.Inactive {
			continue
		}
		pair := p.FromZone + "\x00" + p.ToZone
		if earlier, ok := first[pair]; ok && p.Inspect {
			return fmt.Errorf("policy %q: then permit inspect cannot follow policy %q, which matches on dynamic-application; move the inspecting policy before it", p.Key(), earlier)
		}
		if _, ok := first[pair]; !ok && p.UsesDynamicApplication() {
			first[pair] = p.Key()
		}
	}
	return nil
}

// bracketList renders a list value the way a match statement takes it.
func bracketList(values []string) string {
	if len(values) == 1 {
		return values[0]
	}
	return "[" + strings.Join(values, " ") + "]"
}
