package cli

import (
	"strings"
	"testing"
)

func testDynamic() Dynamic {
	return Dynamic{
		Zones:           []string{"trust", "untrust"},
		Interfaces:      []string{"eth1", "eth2"},
		AddressBooks:    []string{"corp"},
		Applications:    []string{"https", "http"},
		ApplicationSets: []string{"web"},
		Policies:        map[string][]string{"trust/untrust": {"allow-web"}},
	}
}

func texts(cands []Candidate) []string {
	out := make([]string, len(cands))
	for i, c := range cands {
		out[i] = c.Text
	}
	return out
}

func hasCandidate(cands []Candidate, want string) bool {
	for _, c := range cands {
		if c.Text == want {
			return true
		}
	}
	return false
}

func TestCompletionContexts(t *testing.T) {
	dyn := testDynamic()
	cases := []struct {
		line string
		ctx  []string
		want []string
	}{
		{"set security pol", nil, []string{"policies"}},
		{"set security zones security-zone ", nil, []string{"trust", "untrust"}},
		{"set security zones security-zone trust interface ", nil, []string{"eth1", "eth2"}},
		{"set security policies from-zone trust to-zone ", nil, []string{"trust", "untrust"}},
		{"set security policies from-zone trust to-zone untrust policy ", nil, []string{"allow-web"}},
		{"set security policies from-zone trust to-zone untrust policy allow-web ", nil, []string{"match", "then"}},
		{"set security policies from-zone trust to-zone untrust policy allow-web then ", nil, []string{"deny", "permit"}},
		{"set security address-book ", nil, []string{"corp"}},
		{"set applications application ", nil, []string{"http", "https"}},
		{"set applications application-set web application ", nil, []string{"http", "https"}},
		{"set match ", []string{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-web"}, []string{"application", "application-set", "destination-address", "destination-address-book", "destination-port", "protocol", "source-address", "source-address-book"}},
		{"edit security zones security-zone ", nil, []string{"trust", "untrust"}},
		{"show security ", nil, []string{"address-book", "applications", "flow", "ipsec", "nat", "policies", "policy-match", "suricata"}},
		{"show configuration | display ", nil, []string{"set"}},
	}
	for _, tc := range cases {
		_, cands := Complete(tc.line, tc.ctx, "configure", dyn)
		for _, want := range tc.want {
			if !hasCandidate(cands, want) {
				t.Errorf("Complete(%q, ctx=%v) missing %q; got %v", tc.line, tc.ctx, want, texts(cands))
			}
		}
	}
}

func TestApplyContextAndValidContext(t *testing.T) {
	ctx := []string{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-web"}
	got := ApplyContext("set match protocol tcp destination-port 443", ctx)
	want := "set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443"
	if got != want {
		t.Fatalf("ApplyContext = %q, want %q", got, want)
	}
	// Already absolute input is unchanged.
	if got := ApplyContext(want, ctx); got != want {
		t.Fatalf("absolute ApplyContext changed line: %q", got)
	}
	zctx := []string{"security", "zones", "security-zone", "trust"}
	if got := ApplyContext("set interface eth3", zctx); got != "set security zones security-zone trust interface eth3" {
		t.Fatalf("zone context = %q", got)
	}
	for _, path := range [][]string{
		{"security"},
		{"security", "zones"},
		{"security", "zones", "security-zone", "trust"},
		{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "p"},
		{"security", "address-book", "corp"},
		{"applications", "application", "https"},
	} {
		if !ValidContext(path) {
			t.Errorf("ValidContext(%v) = false", path)
		}
	}
	if ValidContext([]string{"security", "bogus"}) {
		t.Error("invalid context accepted")
	}
}

func TestParseDynamicFromRenderSet(t *testing.T) {
	text := strings.Join([]string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone trust interface eth1",
		"set security address-book corp address 192.0.2.0/24",
		"set applications application https protocol tcp destination-port 443",
		"set applications application-set web application https",
		"set security policies from-zone trust to-zone untrust policy allow-web match application-set web",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit",
	}, "\n")
	dyn := ParseDynamic(text)
	if len(dyn.Zones) != 2 || len(dyn.Interfaces) != 1 || len(dyn.AddressBooks) != 1 || len(dyn.Applications) != 1 || len(dyn.ApplicationSets) != 1 {
		t.Fatalf("unexpected dynamic: %+v", dyn)
	}
	if len(dyn.Policies["trust/untrust"]) != 1 || dyn.Policies["trust/untrust"][0] != "allow-web" {
		t.Fatalf("unexpected policies: %+v", dyn.Policies)
	}
}

func TestParentContextLogicalLevels(t *testing.T) {
	cases := []struct {
		in   []string
		want []string
	}{
		{[]string{"security", "zones", "security-zone", "trust"}, []string{"security", "zones"}},
		{[]string{"security", "zones", "security-zone", "trust", "interfaces", "eth1"}, []string{"security", "zones", "security-zone", "trust"}},
		{[]string{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "allow-web"}, []string{"security", "policies", "from-zone", "trust", "to-zone", "untrust"}},
		{[]string{"security", "policies", "from-zone", "trust", "to-zone", "untrust"}, []string{"security", "policies", "from-zone", "trust"}},
		{[]string{"applications", "application", "https"}, []string{"applications"}},
	}
	for _, tc := range cases {
		got := ParentContext(tc.in)
		if strings.Join(got, " ") != strings.Join(tc.want, " ") {
			t.Errorf("ParentContext(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestNormalizeContextAbbreviationsAndInterfaces(t *testing.T) {
	got, err := NormalizeContext([]string{"sec", "zon", "security-z", "trust"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, " ") != "security zones security-zone trust" {
		t.Fatalf("unexpected normalized context: %v", got)
	}
	got, err = NormalizeContext([]string{"security", "zones", "security-zone", "trust", "interface", "eth1"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, " ") != "security zones security-zone trust interface eth1" {
		t.Fatalf("legacy interface alias not normalized: %v", got)
	}
	if _, err := NormalizeContext([]string{"security", "zones", "security-zone", "trust", "int", "eth1"}); err == nil {
		t.Fatal("ambiguous interface abbreviation should be rejected")
	}
	if _, err := NormalizeContext([]string{"security", "zones", "security-zone", "trust", "interf", "eth1"}); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("ambiguous interface abbreviation should be rejected, got %v", err)
	}
	got, err = NormalizeContext([]string{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "p"})
	if err != nil || strings.Join(got, " ") != "security policies from-zone trust to-zone untrust policy p" {
		t.Fatalf("policy context normalize: %v %v", got, err)
	}
}
