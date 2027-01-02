package config

import (
	"strings"
	"testing"
)

func screenConfig(t *testing.T, lines ...string) Config {
	t.Helper()
	c := NewDefault()
	applyLines(t, &c, "set security zones security-zone untrust", "set interfaces eth1 zone untrust")
	applyLines(t, &c, lines...)
	applyLines(t, &c, "set security zones security-zone untrust screen edge")
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("stored configuration must stay loadable and editable: %v", err)
	}
	return c
}

func TestCommitAcceptsScreenOptionsTheDataPlaneEnforces(t *testing.T) {
	c := screenConfig(t,
		"set security screen ids-option edge tcp land",
		"set security screen ids-option edge tcp syn-flood attack-threshold 200",
		"set security screen ids-option edge udp flood threshold 300",
		"set security screen ids-option edge icmp ip-sweep threshold 50",
	)
	if problems := c.CommitProblems(); len(problems) != 0 {
		t.Fatalf("enforced options reported: %v", problems)
	}
	if err := c.ValidateCommit(); err != nil {
		t.Fatal(err)
	}
}

func TestCommitRejectsEachUnenforcedScreenOptionByName(t *testing.T) {
	for _, tc := range []struct{ line, want string }{
		{"tcp winnuke", "ids-option edge tcp winnuke is not enforced"},
		{"tcp tcp-sync", "ids-option edge tcp tcp-sync is not enforced"},
		{"icmp ping-of-death", "ids-option edge icmp ping-of-death is not enforced"},
		{"icmp fragment", "ids-option edge icmp fragment is not enforced"},
		{"icmp large", "ids-option edge icmp large is not enforced"},
		{"ip source-route-option", "ids-option edge ip source-route-option is not enforced"},
		{"ip tear-drop", "ids-option edge ip tear-drop is not enforced"},
		{"ip unknown-protocol", "ids-option edge ip unknown-protocol is not enforced"},
		{"ip spoofing", "ids-option edge ip spoofing is not enforced"},
		{"tcp syn-flood attack-threshold 100 source-threshold 10", "ids-option edge tcp syn-flood source-threshold is not enforced"},
		{"tcp syn-flood attack-threshold 100 destination-threshold 10", "ids-option edge tcp syn-flood destination-threshold is not enforced"},
		{"tcp syn-flood attack-threshold 100 timeout 60", "ids-option edge tcp syn-flood timeout is not enforced"},
		{"tcp syn-flood", "ids-option edge tcp syn-flood without attack-threshold"},
		{"udp flood", "ids-option edge udp flood without threshold"},
		{"icmp ip-sweep", "ids-option edge icmp ip-sweep without threshold"},
	} {
		t.Run(tc.line, func(t *testing.T) {
			c := screenConfig(t, "set security screen ids-option edge "+tc.line)
			problems := c.CommitProblems()
			if len(problems) != 1 || !strings.Contains(problems[0], tc.want) {
				t.Fatalf("problems = %q, want one naming %q", problems, tc.want)
			}
			if err := c.ValidateCommit(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ValidateCommit = %v", err)
			}
		})
	}
}

func TestCommitReportsEveryUnenforcedScreenOptionOfEveryProfile(t *testing.T) {
	c := screenConfig(t,
		"set security screen ids-option edge tcp land",
		"set security screen ids-option edge icmp ping-of-death",
		"set security screen ids-option edge ip spoofing",
		"set security screen ids-option spare tcp winnuke",
	)
	got := strings.Join(c.CommitProblems(), "\n")
	for _, want := range []string{"edge icmp ping-of-death", "edge ip spoofing", "spare tcp winnuke"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "tcp land") {
		t.Errorf("enforced option reported:\n%s", got)
	}
}

func TestScreenListingMarksUnenforcedOptions(t *testing.T) {
	p := ScreenProfile{
		TCPSynFlood: true, TCPSynFloodAttack: 100, TCPSynFloodTimeout: 60, TCPSynFloodSource: 5,
		TCPLand: true, ICMPPingOfDeath: true, ICMPIPSweep: true, UDPFlood: true, UDPFloodThreshold: 300,
	}
	got := p.MarkUnenforcedOptions([]string{
		"tcp syn-flood attack-threshold 100", "tcp land", "icmp ping-of-death", "icmp ip-sweep", "udp flood threshold 300",
	})
	want := []string{
		"tcp syn-flood attack-threshold 100 (source-threshold, timeout not enforced)",
		"tcp land",
		"icmp ping-of-death (not enforced)",
		"icmp ip-sweep (not enforced: no threshold)",
		"udp flood threshold 300",
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	if got := (ScreenProfile{TCPSynFlood: true}).MarkUnenforcedOptions([]string{"tcp syn-flood"}); got[0] != "tcp syn-flood (not enforced: no attack-threshold)" {
		t.Fatalf("syn-flood without a rate: %q", got)
	}
}

func deleteLine(t *testing.T, c *Config, line string) {
	t.Helper()
	if err := c.Delete(strings.Fields(line)); err != nil {
		t.Fatalf("delete %s: %v", line, err)
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestCommitRejectsIPsecSettingsVPPCannotExpress(t *testing.T) {
	c := ikeVPNTestConfig(t)
	err := c.ValidateCommit()
	if err == nil || !strings.Contains(err.Error(), "security ipsec policy ipsec_pol perfect-forward-secrecy keys group15 cannot be applied") {
		t.Fatalf("perfect-forward-secrecy: %v", err)
	}
	deleteLine(t, &c, "security ipsec policy ipsec_pol perfect-forward-secrecy")
	if err := c.ValidateCommit(); err != nil {
		t.Fatalf("one proposal each, default IKE lifetime, no PFS: %v", err)
	}

	two := c.Clone()
	applyLines(t, &two,
		"set security ike proposal ike_alt encryption-algorithm aes-128-cbc hash-algorithm sha-256 dh-group group14",
		"set security ike policy ike_pol proposals ike_alt",
	)
	two.Normalize()
	if err := two.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := two.ValidateCommit(); err == nil || !strings.Contains(err.Error(), "security ike policy ike_pol has 2 proposals") {
		t.Fatalf("two IKE proposals: %v", err)
	}

	two = c.Clone()
	applyLines(t, &two,
		"set security ipsec proposal esp_alt protocol esp encryption-algorithm aes-128-cbc authentication-algorithm hmac-sha2-256-128",
		"set security ipsec policy ipsec_pol proposals esp_alt",
	)
	two.Normalize()
	if err := two.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := two.ValidateCommit(); err == nil || !strings.Contains(err.Error(), "security ipsec policy ipsec_pol has 2 proposals") {
		t.Fatalf("two IPsec proposals: %v", err)
	}

	life := c.Clone()
	applyLines(t, &life, "set security ike proposal ike_prop lifetime-seconds 3600")
	life.Normalize()
	if err := life.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := life.ValidateCommit(); err == nil || !strings.Contains(err.Error(), "security ike proposal ike_prop lifetime-seconds 3600 cannot be applied") {
		t.Fatalf("IKE lifetime: %v", err)
	}

	esp := c.Clone()
	applyLines(t, &esp, "set security ipsec proposal esp_prop lifetime-seconds 1800")
	esp.Normalize()
	if err := esp.ValidateCommit(); err != nil {
		t.Fatalf("IPsec proposal lifetime is applied and must be accepted: %v", err)
	}
}

func TestEffectiveIPsecProfilesCarryTheProposalLifetime(t *testing.T) {
	c := ikeVPNTestConfig(t)
	applyLines(t, &c, "set security ipsec proposal esp_prop lifetime-seconds 1800")
	c.Normalize()
	for _, p := range c.EffectiveIPsecProfiles() {
		if p.ESPLifetimeSeconds != 1800 {
			t.Errorf("vpn %s lifetime = %d, want 1800", p.Name, p.ESPLifetimeSeconds)
		}
	}
	ra := vpnTestConfig(t)
	seen := 0
	for _, p := range ra.EffectiveIPsecProfiles() {
		if strings.HasPrefix(p.Name, "ra_") {
			seen++
			if p.ESPLifetimeSeconds != 3600 {
				t.Errorf("remote access %s lifetime = %d, want 3600", p.Name, p.ESPLifetimeSeconds)
			}
		}
	}
	if seen == 0 {
		t.Fatal("no remote-access profile derived")
	}
}

func TestProposalFieldsFallBackToDefaultsWhenOmittedOrDeleted(t *testing.T) {
	c := NewDefault()
	if err := c.Set(strings.Fields("security ike proposal ike_prop dh-group group15")); err != nil {
		t.Fatal(err)
	}
	if err := c.Set(strings.Fields("security ipsec proposal esp_prop encryption-algorithm aes-gcm-256 authentication-algorithm none")); err != nil {
		t.Fatal(err)
	}
	if p := c.IKEProposals["ike_prop"]; p.LifetimeSeconds != DefaultIKELifetimeSeconds || p.EncryptionAlgorithm == "" || p.HashAlgorithm == "" {
		t.Fatalf("ike proposal without the optional fields: %+v", p)
	}
	if p := c.IPsecProposals["esp_prop"]; p.LifetimeSeconds != 3600 || p.Protocol != "esp" {
		t.Fatalf("ipsec proposal without the optional fields: %+v", p)
	}
	for _, line := range []string{
		"security ike proposal ike_prop lifetime-seconds 3600",
		"security ipsec proposal esp_prop lifetime-seconds 1800",
	} {
		if err := c.Set(strings.Fields(line)); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	for _, line := range []string{
		"security ike proposal ike_prop lifetime-seconds",
		"security ipsec proposal esp_prop lifetime-seconds",
	} {
		if err := c.Delete(strings.Fields(line)); err != nil {
			t.Fatalf("delete %s: %v", line, err)
		}
	}
	if got := c.IKEProposals["ike_prop"].LifetimeSeconds; got != DefaultIKELifetimeSeconds {
		t.Errorf("ike lifetime after delete = %d", got)
	}
	if got := c.IPsecProposals["esp_prop"].LifetimeSeconds; got != 3600 {
		t.Errorf("ipsec lifetime after delete = %d", got)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("configuration without a normalize pass: %v", err)
	}
	if err := c.ValidateCommit(); err != nil {
		t.Fatal(err)
	}
}

func TestCommitRejectsASessionLimitAboveTheSessionTable(t *testing.T) {
	c := NewDefault()
	applyLines(t, &c, "set security flow session-limit 100000")
	if err := c.ValidateCommit(); err != nil {
		t.Fatalf("session-limit at the table size: %v", err)
	}
	applyLines(t, &c, "set security flow session-limit 100001")
	if err := c.Validate(); err != nil {
		t.Fatalf("a stored session-limit above the table size must still load: %v", err)
	}
	if err := c.ValidateCommit(); err == nil || !strings.Contains(err.Error(), "security flow session-limit 100001 exceeds the 100000 sessions") {
		t.Fatalf("session-limit above the table size: %v", err)
	}
}

func TestCommitChecksFilesTheDaemonWrites(t *testing.T) {
	fakePaths(t, map[string]PathStat{}, nil)
	c := NewDefault()
	applyLines(t, &c,
		"set routing frr enabled true",
		"set security flow traceoptions file /var/log/arca-firewall/flow.log",
	)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := c.ValidateCommit(); err != nil {
		t.Fatalf("default FRR file and a trace file in the log directory: %v", err)
	}

	bad := c.Clone()
	applyLines(t, &bad, "set routing frr config-file /etc/cron.d/frr")
	if err := bad.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := bad.ValidateCommit(); err == nil || !strings.Contains(err.Error(), "routing frr config-file /etc/cron.d/frr must be a file directly in /etc/frr") {
		t.Fatalf("FRR file outside /etc/frr: %v", err)
	}
	applyLines(t, &bad, "set routing frr enabled false")
	if err := bad.ValidateCommit(); err != nil {
		t.Fatalf("FRR file is not written while routing is disabled: %v", err)
	}

	for _, tc := range []struct{ file, want string }{
		{"/etc/passwd", "must be a file directly in /var/log/arca-firewall"},
		{"/var/log/arca-firewall/../../../etc/passwd", `".."`},
		{"/var/log/arca-firewall/sub/flow.log", "must be a file directly in /var/log/arca-firewall"},
		{"flow.log", "absolute path"},
	} {
		bad := c.Clone()
		applyLines(t, &bad, "set security flow traceoptions file "+tc.file)
		if err := bad.Validate(); err != nil {
			t.Fatalf("%s: %v", tc.file, err)
		}
		err := bad.ValidateCommit()
		if err == nil || !strings.Contains(err.Error(), "security flow traceoptions file "+tc.file) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("trace file %s: %v", tc.file, err)
		}
	}
}

func TestStatementUnderSecurityZoneCreatesTheZone(t *testing.T) {
	for _, line := range []string{
		"set security zones security-zone dmz interfaces eth9",
		"set security zones security-zone dmz protection max-sessions 100",
		"set security zones security-zone dmz host-inbound-traffic system-services ssh",
	} {
		c := NewDefault()
		applyLines(t, &c, line)
		if len(c.Zones) != 1 || c.Zones[0] != "dmz" {
			t.Fatalf("%s: zones = %v", line, c.Zones)
		}
		if err := c.Validate(); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		applyLines(t, &c, line)
		if len(c.Zones) != 1 {
			t.Fatalf("%s twice: zones = %v", line, c.Zones)
		}
	}
	c := NewDefault()
	if err := c.ApplyConfigLine("set security zones security-zone dmz bogus eth9"); err == nil || len(c.Zones) != 0 {
		t.Fatalf("refused statement: err = %v, zones = %v", err, c.Zones)
	}
}
