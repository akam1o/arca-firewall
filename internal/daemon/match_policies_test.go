package daemon

import (
	"strings"
	"testing"
)

func matchPoliciesEngine(t *testing.T) *Engine {
	t.Helper()
	e, _ := newTestEngine(t, &fakeDP{})
	executeAll(t, e,
		"set security zones security-zone trust interfaces eth1",
		"set security zones security-zone untrust interfaces eth2",
		"set security policies from-zone trust to-zone untrust policy deny-http match protocol tcp destination-port 80",
		"set security policies from-zone trust to-zone untrust policy deny-http then deny",
		"set security policies from-zone trust to-zone untrust policy allow-web match source-address 192.0.2.0/24 destination-address 198.51.100.0/24 protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit",
		"set security policies from-zone trust to-zone untrust policy allow-tcp match protocol tcp destination-port 443",
		"set security policies from-zone trust to-zone untrust policy allow-tcp then permit",
		"set security policies from-zone trust to-zone untrust policy allow-dns match protocol udp destination-port 53",
		"set security policies from-zone trust to-zone untrust policy allow-dns then permit",
		"set security policies from-zone trust to-zone untrust policy allow-ping match protocol icmp",
		"set security policies from-zone trust to-zone untrust policy allow-ping then permit",
		"set security policies from-zone trust to-zone untrust policy allow-ping6 match protocol icmpv6",
		"set security policies from-zone trust to-zone untrust policy allow-ping6 then permit",
		"commit",
	)
	return e
}

func TestMatchPoliciesGivesTheResultOfPolicyMatch(t *testing.T) {
	e := matchPoliciesEngine(t)
	for _, tc := range []struct {
		name, junos, native string
		want                []string
	}{
		{
			name:   "first matching policy is applied and later ones are listed",
			junos:  "from-zone trust to-zone untrust source-ip 192.0.2.10 destination-ip 198.51.100.10 source-port 40000 destination-port 443 protocol tcp",
			native: "from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443",
			want:   []string{"Action: permit", "Applied rule: trust/untrust/allow-web", "2 rules matched"},
		},
		{
			name:   "deny policy ahead of the permit",
			junos:  "from-zone trust to-zone untrust source-ip 192.0.2.10 destination-ip 198.51.100.10 source-port 40000 destination-port 80 protocol tcp",
			native: "from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 80",
			want:   []string{"Action: deny", "Applied rule: trust/untrust/deny-http"},
		},
		{
			name:   "protocol by number and no source port",
			junos:  "from-zone trust to-zone untrust source-ip 192.0.2.10 destination-ip 198.51.100.10 destination-port 53 protocol 17",
			native: "from-zone trust to-zone untrust protocol udp source 192.0.2.10 destination 198.51.100.10 destination-port 53",
			want:   []string{"Action: permit", "Applied rule: trust/untrust/allow-dns"},
		},
		{
			name:   "no policy matches",
			junos:  "from-zone trust to-zone untrust source-ip 192.0.2.10 destination-ip 198.51.100.10 source-port 40000 destination-port 22 protocol 6",
			native: "from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 22",
			want:   []string{"Action: deny"},
		},
		{
			name:   "no policy between the zones",
			junos:  "from-zone untrust to-zone trust source-ip 198.51.100.10 destination-ip 192.0.2.10 source-port 40000 destination-port 443 protocol tcp",
			native: "from-zone untrust to-zone trust protocol tcp source 198.51.100.10 destination 192.0.2.10 destination-port 443",
			want:   []string{"Action: deny"},
		},
		{
			name:   "IPv6 TCP",
			junos:  "from-zone trust to-zone untrust source-ip 2001:db8:1::10 destination-ip 2001:db8:2::10 source-port 40000 destination-port 443 protocol tcp",
			native: "from-zone trust to-zone untrust protocol tcp source 2001:db8:1::10 destination 2001:db8:2::10 destination-port 443",
			want:   []string{"Action: permit", "Applied rule: trust/untrust/allow-tcp"},
		},
		{
			name:   "ICMP",
			junos:  "from-zone trust to-zone untrust source-ip 192.0.2.10 destination-ip 198.51.100.10 protocol icmp",
			native: "from-zone trust to-zone untrust protocol icmp source 192.0.2.10 destination 198.51.100.10",
			want:   []string{"Action: permit", "Applied rule: trust/untrust/allow-ping"},
		},
		{
			name:   "ICMP by number ignores the ports",
			junos:  "from-zone trust to-zone untrust source-ip 192.0.2.10 destination-ip 198.51.100.10 source-port 1 destination-port 1 protocol 1",
			native: "from-zone trust to-zone untrust protocol icmp source 192.0.2.10 destination 198.51.100.10",
			want:   []string{"Action: permit", "Applied rule: trust/untrust/allow-ping"},
		},
		{
			name:   "ICMPv6",
			junos:  "from-zone trust to-zone untrust source-ip 2001:db8:1::10 destination-ip 2001:db8:2::10 protocol icmp6",
			native: "from-zone trust to-zone untrust protocol icmpv6 source 2001:db8:1::10 destination 2001:db8:2::10",
			want:   []string{"Action: permit", "Applied rule: trust/untrust/allow-ping6"},
		},
		{
			name:   "ICMPv6 by number",
			junos:  "from-zone trust to-zone untrust source-ip 2001:db8:1::10 destination-ip 2001:db8:2::10 protocol 58",
			native: "from-zone trust to-zone untrust protocol icmpv6 source 2001:db8:1::10 destination 2001:db8:2::10",
			want:   []string{"Action: permit", "Applied rule: trust/untrust/allow-ping6"},
		},
		{
			name:   "keywords in another order and abbreviated",
			junos:  "protocol tcp destination-p 443 source-p 40000 destination-i 198.51.100.10 source-i 192.0.2.10 to-z untrust from-z trust",
			native: "from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443",
			want:   []string{"Action: permit", "Applied rule: trust/untrust/allow-web"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := e.Execute("show security match-policies "+tc.junos, "operational")
			if err != nil {
				t.Fatal(err)
			}
			native, err := e.Execute("show security policy-match "+tc.native, "operational")
			if err != nil {
				t.Fatal(err)
			}
			if got != native {
				t.Errorf("match-policies and policy-match differ\nmatch-policies:\n%s\npolicy-match:\n%s", got, native)
			}
			for _, want := range tc.want {
				if !strings.Contains(got, want) {
					t.Errorf("missing %q:\n%s", want, got)
				}
			}
		})
	}
}

func TestMatchPoliciesSkipsInactivePolicy(t *testing.T) {
	e := matchPoliciesEngine(t)
	const query = "show security match-policies from-zone trust to-zone untrust source-ip 192.0.2.10 destination-ip 198.51.100.10 source-port 40000 destination-port 80 protocol tcp"
	executeAll(t, e, "deactivate security policies from-zone trust to-zone untrust policy deny-http")

	out, err := e.Execute(query, "operational")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Applied rule: trust/untrust/deny-http") {
		t.Fatalf("operational mode must evaluate the committed configuration:\n%s", out)
	}
	out, err = e.Execute(query, "configure")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "Applied rule: trust/untrust/deny-http") || !strings.Contains(out, "Action: deny") {
		t.Fatalf("configuration mode must evaluate the candidate, where deny-http is inactive:\n%s", out)
	}

	executeAll(t, e, "commit")
	out, err = e.Execute(query, "operational")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "Applied rule: trust/untrust/deny-http") {
		t.Fatalf("inactive policy applied after commit:\n%s", out)
	}
}

func TestMatchPoliciesFollowsThePolicyOrder(t *testing.T) {
	e := matchPoliciesEngine(t)
	const query = "show security match-policies from-zone trust to-zone untrust source-ip 192.0.2.10 destination-ip 198.51.100.10 source-port 40000 destination-port 443 protocol tcp"
	executeAll(t, e,
		"insert security policies from-zone trust to-zone untrust policy allow-tcp before policy allow-web",
		"commit",
	)
	out, err := e.Execute(query, "operational")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Applied rule: trust/untrust/allow-tcp") {
		t.Fatalf("the policy moved ahead must be applied:\n%s", out)
	}
}

func TestMatchPoliciesWithPipe(t *testing.T) {
	e := matchPoliciesEngine(t)
	out, err := e.Execute("show security match-policies from-zone trust to-zone untrust source-ip 192.0.2.10 destination-ip 198.51.100.10 source-port 40000 destination-port 443 protocol tcp | match Applied", "operational")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out) != "Applied rule: trust/untrust/allow-web" {
		t.Fatalf("unexpected output:\n%s", out)
	}
}

func TestMatchPoliciesRejectsWhatItCannotEvaluate(t *testing.T) {
	e := matchPoliciesEngine(t)
	const base = "from-zone trust to-zone untrust source-ip 192.0.2.10 destination-ip 198.51.100.10 source-port 40000 destination-port 443 protocol tcp"
	for _, tc := range []struct {
		name, args, want string
	}{
		{"no arguments", "", "from-zone is required"},
		{"no to-zone", "from-zone trust source-ip 192.0.2.10 destination-ip 198.51.100.10 destination-port 443 protocol tcp", "to-zone is required"},
		{"no source-ip", "from-zone trust to-zone untrust destination-ip 198.51.100.10 destination-port 443 protocol tcp", "source-ip is required"},
		{"no destination-ip", "from-zone trust to-zone untrust source-ip 192.0.2.10 destination-port 443 protocol tcp", "destination-ip is required"},
		{"no protocol", "from-zone trust to-zone untrust source-ip 192.0.2.10 destination-ip 198.51.100.10 destination-port 443", "protocol is required"},
		{"no destination-port for TCP", "from-zone trust to-zone untrust source-ip 192.0.2.10 destination-ip 198.51.100.10 source-port 40000 protocol tcp", "destination-port is required for protocol tcp"},
		{"no destination-port for UDP by number", "from-zone trust to-zone untrust source-ip 192.0.2.10 destination-ip 198.51.100.10 protocol 17", "destination-port is required for protocol 17"},
		{"value missing", "from-zone trust to-zone untrust source-ip 192.0.2.10 destination-ip 198.51.100.10 destination-port 443 protocol", "missing value for protocol"},
		{"keyword twice", base + " protocol udp", "protocol is given twice"},
		{"unknown keyword", base + " application http", "match-policies"},
		{"prefix as source", "from-zone trust to-zone untrust source-ip 192.0.2.0/24 destination-ip 198.51.100.10 destination-port 443 protocol tcp", "invalid source-ip"},
		{"name as destination", "from-zone trust to-zone untrust source-ip 192.0.2.10 destination-ip server destination-port 443 protocol tcp", "invalid destination-ip"},
		{"source port out of range", "from-zone trust to-zone untrust source-ip 192.0.2.10 destination-ip 198.51.100.10 source-port 70000 destination-port 443 protocol tcp", "source-port must be 1..65535"},
		{"destination port zero", "from-zone trust to-zone untrust source-ip 192.0.2.10 destination-ip 198.51.100.10 destination-port 0 protocol tcp", "destination-port must be 1..65535"},
		{"destination port not a number", "from-zone trust to-zone untrust source-ip 192.0.2.10 destination-ip 198.51.100.10 destination-port https protocol tcp", "destination-port must be 1..65535"},
		{"protocol not evaluated", "from-zone trust to-zone untrust source-ip 192.0.2.10 destination-ip 198.51.100.10 destination-port 443 protocol sctp", "unsupported protocol"},
		{"protocol number not evaluated", "from-zone trust to-zone untrust source-ip 192.0.2.10 destination-ip 198.51.100.10 destination-port 443 protocol 132", "unsupported protocol"},
		{"address families differ", "from-zone trust to-zone untrust source-ip 192.0.2.10 destination-ip 2001:db8:2::10 destination-port 443 protocol tcp", "not of the same address family"},
		{"ICMP with IPv6 addresses", "from-zone trust to-zone untrust source-ip 2001:db8:1::10 destination-ip 2001:db8:2::10 protocol icmp", "IPv4 only"},
		{"ICMPv6 with IPv4 addresses", "from-zone trust to-zone untrust source-ip 192.0.2.10 destination-ip 198.51.100.10 protocol icmp6", "IPv6 only"},
		{"global policies", "global source-ip 192.0.2.10 destination-ip 198.51.100.10 destination-port 443 protocol tcp", "does not support global"},
		{"result-count", base + " result-count 5", "does not support result-count"},
		{"source-identity", base + " source-identity alice", "does not support source-identity"},
		{"unknown zone", "from-zone nowhere to-zone untrust source-ip 192.0.2.10 destination-ip 198.51.100.10 destination-port 443 protocol tcp", "nowhere"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := e.Execute(strings.TrimSpace("show security match-policies "+tc.args), "operational")
			if err == nil {
				t.Fatalf("expected an error containing %q, got output:\n%s", tc.want, out)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err, tc.want)
			}
		})
	}
}

func TestPolicyMatchKeepsItsOwnArguments(t *testing.T) {
	e := matchPoliciesEngine(t)
	if _, err := e.Execute("show security policy-match from trust to untrust proto tcp source 192.0.2.10 destination 198.51.100.10 port 443", "operational"); err != nil {
		t.Fatalf("policy-match no longer reads its short keywords: %v", err)
	}
	if _, err := e.Execute("show security policy-match from-zone trust to-zone untrust source-ip 192.0.2.10 destination-ip 198.51.100.10 destination-port 443 protocol tcp", "operational"); err == nil {
		t.Fatal("policy-match must not start reading the arguments of match-policies")
	}
}
