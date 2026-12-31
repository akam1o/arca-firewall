package netconf

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestConfigXMLPKIRoundTrip(t *testing.T) {
	c := config.NewDefault()
	for _, cmd := range []string{
		"set security pki ca root certificate /etc/arca/root-ca.pem crl /etc/arca/root.crl warn-days 30",
		"set security pki local web certificate /etc/arca/web.pem private-key /etc/arca/web.key ca root warn-days 14 service web service rest",
	} {
		if err := c.Set(strings.Fields(cmd)[1:]); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	x := ConfigToXML(c)
	if x.PKI == nil || len(x.PKI.CAs) != 1 || len(x.PKI.Certificates) != 1 {
		t.Fatalf("PKI XML: %+v", x.PKI)
	}
	back := ConfigFromXML(x)
	back.Normalize()
	if err := back.Validate(); err != nil {
		t.Fatal(err)
	}
	cert := back.PKI.Certificates["web"]
	if cert == nil || cert.CA != "root" || cert.WarnDays != 14 || strings.Join(cert.Services, ",") != "rest,web" {
		t.Fatalf("round-tripped PKI: %+v", back.PKI)
	}
}
