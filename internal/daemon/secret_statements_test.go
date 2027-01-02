package daemon

import (
	"strings"
	"testing"
)

// secretStatements lists every configuration statement that carries a secret,
// in the form "show | display set" prints it and in the forms the CLI accepts.
// Each secret value is unique so a leak names its statement.
var secretStatements = []struct {
	name    string
	line    string
	secrets []string
	keep    []string
}{
	{"ike policy", "set security ike policy ike_pol proposals ike_prop auth-method psk pre-shared-key ikepolicy-value-0001",
		[]string{"ikepolicy-value-0001"}, []string{"policy ike_pol proposals ike_prop auth-method psk pre-shared-key ********"}},
	{"ike policy ascii-text", "set security ike policy ike_pol2 proposals ike_prop pre-shared-key ascii-text ikepolicy-value-0002",
		[]string{"ikepolicy-value-0002"}, []string{"policy ike_pol2 proposals ike_prop"}},
	{"ike policy psk alias", "set security ike policy ike_pol3 proposals ike_prop psk ikepolicy-value-0003",
		[]string{"ikepolicy-value-0003"}, []string{"policy ike_pol3 proposals ike_prop"}},
	{"ike policy abbreviated method keyword", "set security ike policy ike_pol4 proposals ike_prop auth-m psk pre-shared-key ikepolicy-value-0004",
		[]string{"ikepolicy-value-0004"}, []string{"policy ike_pol4 proposals ike_prop"}},
	{"ipsec profile", "set security ipsec profile site_b zone untrust interface host-eth2 local-address 192.0.2.1 remote-address 198.51.100.2 local-subnet 10.0.0.0/24 remote-subnet 10.1.0.0/24 pre-shared-key ipsecprofile-value-0005 initiator",
		[]string{"ipsecprofile-value-0005"}, []string{"remote-subnet 10.1.0.0/24 pre-shared-key ******** initiator"}},
	{"ipsec profile psk alias", "set ipsec profile site_c zone untrust interface host-eth2 local-address 192.0.2.1 remote-address 198.51.100.3 local-subnet 10.0.0.0/24 remote-subnet 10.2.0.0/24 psk ipsecprofile-value-0006",
		[]string{"ipsecprofile-value-0006"}, []string{"remote-subnet 10.2.0.0/24"}},
	{"ike remote-access", "set security ike remote-access client1 gateway ra_gw ipsec-policy esp_pol remote-address 192.0.2.50 client-id client1.example.com client-address 10.9.0.2/32 local-subnet 10.10.0.0/24 zone vpn pre-shared-key remoteaccess-value-0007",
		[]string{"remoteaccess-value-0007"}, []string{"zone vpn pre-shared-key ********"}},
	{"wireguard interface", "set security wireguard interface wg0 listen-port 51820 private-key WGPRIVATEKEY0008AAAAAAAAAAAAAAAAAAAAAAAAAAA= source-address 198.51.100.1 address 10.8.0.1/24 zone vpn",
		[]string{"WGPRIVATEKEY0008AAAAAAAAAAAAAAAAAAAAAAAAAAA="}, []string{"listen-port 51820 private-key ******** source-address 198.51.100.1"}},
	{"wireguard peer", "set security wireguard peer wg0 client1 public-key AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI= endpoint 192.0.2.10 port 51820 preshared-key WGPEERSHAREDKEY0009AAAAAAAAAAAAAAAAAAAAAAAA= allowed-ip 10.8.0.2/32",
		[]string{"WGPEERSHAREDKEY0009AAAAAAAAAAAAAAAAAAAAAAAA="}, []string{"public-key AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI= endpoint 192.0.2.10 port 51820 preshared-key ******** allowed-ip 10.8.0.2/32"}},
	{"bgp neighbor", "set routing bgp neighbor 203.0.113.2 remote-as 65002 password bgpneighbor-value-0010",
		[]string{"bgpneighbor-value-0010"}, []string{"neighbor 203.0.113.2 remote-as 65002 password ********"}},
	{"radius server", "set system auth radius server 192.0.2.10 port 1812 secret radius-value-0011 timeout 3",
		[]string{"radius-value-0011"}, []string{"radius server 192.0.2.10 port 1812 secret ******** timeout 3"}},
	{"tacacs server", "set system auth tacacs server 192.0.2.11 port 49 secret tacacs-value-0012 timeout 2",
		[]string{"tacacs-value-0012"}, []string{"tacacs server 192.0.2.11 port 49 secret ******** timeout 2"}},
	{"oidc provider", "set system auth oidc provider corp issuer https://idp.example.com client-id arca-fw client-secret oidcclient-value-0013 jwks-url https://idp.example.com/jwks",
		[]string{"oidcclient-value-0013"}, []string{"client-id arca-fw client-secret ******** jwks-url https://idp.example.com/jwks"}},
	{"api token", "set system auth api-token ci token apikey-value-0014 role admin",
		[]string{"apikey-value-0014"}, []string{"role admin"}},
	{"snmp v3 user", "set system snmp v3 user monitor auth-protocol SHA auth-password snmp-auth-0015 priv-protocol AES priv-password snmp-priv-0016 security-level authPriv",
		[]string{"snmp-auth-0015", "snmp-priv-0016"}, []string{"auth-protocol SHA auth-password ******** priv-protocol AES priv-password ******** security-level authPriv"}},
}

func TestRedactSecretsCoversEverySecretStatement(t *testing.T) {
	for _, tc := range secretStatements {
		got := redactSecrets(tc.line)
		for _, secret := range tc.secrets {
			if strings.Contains(got, secret) {
				t.Errorf("%s: secret %q left in %q", tc.name, secret, got)
			}
		}
		for _, keep := range tc.keep {
			if !strings.Contains(got, keep) {
				t.Errorf("%s: %q lost from %q", tc.name, keep, got)
			}
		}
	}
	// The statements stay separate when they are printed one per line.
	var lines []string
	for _, tc := range secretStatements {
		lines = append(lines, tc.line)
	}
	got := redactSecrets(strings.Join(lines, "\n"))
	if n := strings.Count(got, "\n"); n != len(lines)-1 {
		t.Fatalf("line count changed: %d -> %d", len(lines)-1, n)
	}
	for i, line := range strings.Split(got, "\n") {
		if !strings.HasPrefix(line, "set ") {
			t.Errorf("line %d lost its statement start: %q", i, line)
		}
		for _, secret := range secretStatements[i].secrets {
			if strings.Contains(line, secret) {
				t.Errorf("%s: secret %q left in multi-line text", secretStatements[i].name, secret)
			}
		}
	}
}

func TestRedactSecretsAbbreviatedKeywordsAndCommandText(t *testing.T) {
	for _, tc := range []struct {
		line   string
		secret string
		want   string
	}{
		{"set security ike policy p proposals x pre-sh abbreviated-01", "abbreviated-01", "pre-sh ********"},
		{"set security ike policy p proposals x pre abbreviated-02", "abbreviated-02", "pre ********"},
		{"set security ike policy p proposals x ps abbreviated-03", "abbreviated-03", "ps ********"},
		{"set security ike policy p proposals x auth psk ps abbreviated-04", "abbreviated-04", ""},
		{"set security wireguard interface wg0 listen-port 51820 priv ABBREVIATEDKEY05= source-address 198.51.100.1", "ABBREVIATEDKEY05=", "priv ******** source-address 198.51.100.1"},
		{"set security wireguard peer wg0 c1 pres ABBREVIATEDKEY06= public-key PUB=", "ABBREVIATEDKEY06=", "pres ******** public-key PUB="},
		{"set routing bgp neighbor 203.0.113.2 remote-as 65002 passw abbreviated-07", "abbreviated-07", "passw ********"},
		{"set system auth radius server 192.0.2.10 secr abbreviated-08 timeout 3", "abbreviated-08", "secr ******** timeout 3"},
		{"set system auth oidc provider corp client-s abbreviated-09 client-id fw", "abbreviated-09", "client-s ******** client-id fw"},
		{"set system auth api-token ci tok abbreviated-10 role admin", "abbreviated-10", "tok ******** role admin"},
		{"set system snmp v3 user monitor auth-pa abbreviated-11 priv-pa abbreviated-12", "abbreviated-11", "auth-pa ********"},
		{"set system snmp v3 user monitor auth-pa abbreviated-11 priv-pa abbreviated-12", "abbreviated-12", "priv-pa ********"},
		// Data-plane command text, as it appeared in errors.
		{"vppctl ikev2 profile set site_b auth shared-key-mic string command-value-13: exit status 1", "command-value-13", "auth shared-key-mic string ******** exit status 1"},
		{"vppctl ikev2 profile set site_b auth shared-key-mic hex 636f6d6d616e642d70736b", "636f6d6d616e642d70736b", "auth shared-key-mic hex ********"},
		{"vppctl wireguard peer add wg0 preshared-key COMMANDKEY14= public-key PUB=", "COMMANDKEY14=", "preshared-key ******** public-key PUB="},
		// A secret that is itself a keyword does not shift the mask onto the next word.
		{"set routing bgp neighbor 203.0.113.2 password secret description uplink", "secret", "password ******** ********"},
		{"set security ike policy p proposals x psk pre-shared-key keyword-value-15", "keyword-value-15", "psk ******** ********"},
	} {
		got := redactSecrets(tc.line)
		if strings.Contains(got, tc.secret) {
			t.Errorf("secret %q left in %q", tc.secret, got)
		}
		if tc.want != "" && !strings.Contains(got, tc.want) {
			t.Errorf("%q lost from %q", tc.want, got)
		}
	}
	// Words that only resemble abbreviations are left alone.
	for _, line := range []string{
		"set security zones security-zone trust",
		"set security suricata failure-policy pass",
		"set routing-options static route 203.0.113.0/24 next-hop 192.0.2.2 preference 20",
		"set interfaces eth1 unit 0 family inet address 192.0.2.1/24 primary",
		"set security policies from-zone trust to-zone untrust policy p then permit",
	} {
		if got := redactSecrets(line); got != line {
			t.Errorf("non-secret statement changed: %q -> %q", line, got)
		}
	}
}

func TestSecretStatementsAreMaskedInAuditAndDisplaySet(t *testing.T) {
	e, _ := newTestEngine(t, &fakeDP{})
	for _, cmd := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security zones security-zone vpn",
		"set interfaces host-eth1 unit 0 zone trust",
		"set interfaces host-eth2 unit 0 zone untrust",
		"set security ike proposal ike_prop encryption-algorithm aes-256-cbc hash-algorithm sha-256 dh-group group14",
		"set routing bgp local-as 65001",
	} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	for _, tc := range secretStatements {
		if _, err := e.Execute(tc.line, "configure"); err != nil {
			t.Fatalf("%s: %s: %v", tc.name, tc.line, err)
		}
	}
	var audit strings.Builder
	for _, entry := range e.AuditLog {
		audit.WriteString(entry.Detail + "\n")
	}
	auditOut, err := e.Execute("show system audit", "operational")
	if err != nil {
		t.Fatal(err)
	}
	set, err := e.Execute("show | display set", "configure")
	if err != nil {
		t.Fatal(err)
	}
	curly, err := e.Execute("show", "configure")
	if err != nil {
		t.Fatal(err)
	}
	compare, err := e.Execute("show | compare", "configure")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range secretStatements {
		for _, secret := range tc.secrets {
			for what, text := range map[string]string{
				"audit log": audit.String(), "show system audit": auditOut,
				"show | display set": set, "show": curly, "show | compare": compare,
			} {
				if strings.Contains(text, secret) {
					t.Errorf("%s: secret %q appears in %s", tc.name, secret, what)
				}
			}
		}
	}
	// The statements were recorded and rendered, not dropped.
	for _, want := range []string{"ike_pol4", "site_c", "client1", "wg0", "203.0.113.2", "192.0.2.11", "corp", "monitor"} {
		if !strings.Contains(audit.String(), want) {
			t.Errorf("audit log has no entry mentioning %q", want)
		}
		if !strings.Contains(set, want) {
			t.Errorf("display set has no statement mentioning %q", want)
		}
	}
}
