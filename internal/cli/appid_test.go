package cli

import (
	"strings"
	"testing"
)

var dynamicApplicationNames = []string{"junos:UNKNOWN", "junos:HTTP", "junos:SSL", "junos:SSH", "junos:DNS", "junos:QUIC", "junos:NTP"}

func TestDynamicApplicationCompletion(t *testing.T) {
	dyn := testDynamic()
	policy := []string{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-web"}
	const flow = "show security match-policies from-zone trust to-zone untrust source-ip 192.0.2.1 destination-ip 198.51.100.1 protocol tcp "
	for _, tc := range []struct {
		line, mode string
		ctx        []string
		want       []string
		unwanted   []string
	}{
		// The statement and its values, from the top and inside the hierarchy.
		{"set security policies from-zone trust to-zone untrust policy allow-web match ", "configure", nil, []string{"dynamic-application", "application"}, nil},
		{"set security policies from-zone trust to-zone untrust policy allow-web match dynamic-application ", "configure", nil, append([]string{"any", "none"}, dynamicApplicationNames...), []string{"https", "junos-defaults"}},
		{"set match ", "configure", policy, []string{"dynamic-application"}, nil},
		{"set match dynamic-application ", "configure", policy, append([]string{"any", "none"}, dynamicApplicationNames...), nil},
		{"set dynamic-application ", "configure", append(append([]string(nil), policy...), "match"), append([]string{"any", "none"}, dynamicApplicationNames...), nil},
		{"set match dynamic-application junos:S", "configure", policy, []string{"junos:SSL", "junos:SSH"}, []string{"junos:HTTP", "any"}},
		{"delete match ", "configure", policy, []string{"dynamic-application"}, nil},
		// application takes junos-defaults next to the defined applications.
		{"set match application ", "configure", policy, []string{"any", "junos-defaults", "http", "https"}, []string{"junos:HTTP"}},
		// A lookup and a session filter name one application.
		{flow, "operational", nil, []string{"dynamic-application"}, nil},
		{flow + "dynamic-application ", "operational", nil, dynamicApplicationNames, []string{"any", "none"}},
		{"show security policy-match from-zone trust to-zone untrust protocol tcp source 192.0.2.1 destination 198.51.100.1 dynamic-application ", "operational", nil, dynamicApplicationNames, []string{"any", "none"}},
		{"show security flow session ", "operational", nil, []string{"dynamic-application", "protocol"}, nil},
		{"show security flow session dynamic-application ", "operational", nil, dynamicApplicationNames, []string{"any", "none"}},
		{"show security flow session protocol tcp dynamic-application ", "operational", nil, dynamicApplicationNames, nil},
		{"set security regression-test t1 from-zone trust to-zone untrust protocol tcp source 192.0.2.1 destination 198.51.100.1 destination-port 80 dynamic-application ", "configure", nil, dynamicApplicationNames, []string{"any", "none"}},
		// show services.
		{"show ", "operational", nil, []string{"services", "security"}, nil},
		{"show services ", "operational", nil, []string{"application-identification"}, nil},
		{"show services application-identification ", "operational", nil, []string{"statistics", "counter"}, nil},
		{"show services application-identification statistics ", "operational", nil, []string{"applications"}, nil},
		{"show services application-identification counter | ", "operational", nil, []string{"match", "except", "count"}, nil},
	} {
		_, cands := Complete(tc.line, tc.ctx, tc.mode, dyn)
		for _, want := range tc.want {
			if !hasCandidate(cands, want) {
				t.Errorf("Complete(%q, ctx=%v) lacks %q; got %v", tc.line, tc.ctx, want, texts(cands))
			}
		}
		for _, u := range tc.unwanted {
			if hasCandidate(cands, u) {
				t.Errorf("Complete(%q, ctx=%v) offers %q; got %v", tc.line, tc.ctx, u, texts(cands))
			}
		}
	}
	// Nothing follows a complete command.
	for _, line := range []string{
		"show services application-identification statistics applications ",
		"show services application-identification counter ",
	} {
		if _, cands := Complete(line, nil, "operational", dyn); len(cands) != 0 && strings.Join(texts(cands), " ") != "|" {
			t.Errorf("Complete(%q) offers %v", line, texts(cands))
		}
	}
}
