package netconf

import (
	"encoding/xml"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestConfigXMLDynamicApplicationRoundTrip(t *testing.T) {
	c := config.NewDefault()
	const policy = "set security policies from-zone trust to-zone untrust policy "
	for _, line := range []string{
		"set security zones security-zone trust interfaces eth1",
		"set security zones security-zone untrust interfaces eth2",
		policy + "web match dynamic-application [ junos:HTTP junos:SSL ]",
		policy + "web then permit",
		policy + "nossh match dynamic-application junos:SSH application any",
		policy + "nossh then deny",
		policy + "all match dynamic-application any",
		policy + "all then permit",
		policy + "legacy match protocol tcp destination-port 25",
		policy + "legacy then deny",
		"set security regression-test ssl-ok from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443 dynamic-application junos:SSL expect permit",
		"set security regression-test ssh-denied from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 2222 dynamic-application junos:SSH expect deny",
		"set security regression-test smtp-denied from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 25 expect deny",
	} {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	raw, err := xml.Marshal(ConfigToXML(c))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{
		"<dynamic-application>junos:HTTP</dynamic-application><dynamic-application>junos:SSL</dynamic-application>",
		"<dynamic-application>junos:SSH</dynamic-application>",
		"<dynamic-application>any</dynamic-application>",
		`dynamic-application="junos:SSL"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("XML lacks %s:\n%s", want, text)
		}
	}
	// A policy and a test without the application keep the XML they had.
	if n := strings.Count(text, "dynamic-application"); n != 4*2+2 {
		t.Errorf("dynamic-application appears %d times:\n%s", n, text)
	}
	var x XMLConfig
	if err := xml.Unmarshal(raw, &x); err != nil {
		t.Fatal(err)
	}
	back := ConfigFromXML(x)
	if err := back.Validate(); err != nil {
		t.Fatalf("the configuration read back is refused: %v", err)
	}
	if a, b := back.RenderSet(), c.RenderSet(); a != b {
		t.Fatalf("read back:\n%s\nwant:\n%s", a, b)
	}
	for i, p := range c.Policies {
		if got := back.Policies[i]; got.Key() != p.Key() || strings.Join(got.DynamicApplications, ",") != strings.Join(p.DynamicApplications, ",") {
			t.Errorf("policy %d read back as %+v", i, got)
		}
	}
	if got := back.PolicyTests["ssh-denied"]; got.DynamicApplication != "junos:SSH" || got.Expect != "deny" {
		t.Errorf("regression test read back as %+v", got)
	}
	if got := back.PolicyTests["smtp-denied"]; got.DynamicApplication != "" {
		t.Errorf("regression test without an application read back as %+v", got)
	}
}
