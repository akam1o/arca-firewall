package netconf

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestAuthConfigXMLRoundTrip(t *testing.T) {
	c := config.NewDefault()
	for _, line := range []string{
		"set system rbac enabled true",
		"set system rbac default-role read-only",
		"set system rbac user alice role admin",
		"set system auth radius server 192.0.2.10 port 1812 secret radsecret timeout 3",
		"set system auth radius group-role netops role operator",
		"set system auth tacacs server 192.0.2.11 port 49 secret tacsecret",
		"set system auth tacacs user-role bob role operator",
		"set system auth oidc provider corp issuer https://idp.example.com client-id arca-fw jwks-url https://idp.example.com/jwks",
		"set system auth oidc provider corp group-role netops role operator",
		"set system auth mtls ca /etc/arca/client-ca.pem crl /etc/arca/client-ca.crl",
		"set system auth mtls group-role netops role operator",
		"set system auth api-token ci token ci-token-secret-123 role operator scope read scope configure expires-at 2030-01-01T00:00:00Z",
	} {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	back := ConfigFromXML(ConfigToXML(c))
	back.Normalize()
	if err := back.Validate(); err != nil {
		t.Fatalf("round-trip validate: %v", err)
	}
	if back.RenderSet() != c.RenderSet() {
		t.Fatalf("XML round-trip changed config:\nwant:\n%s\ngot:\n%s", c.RenderSet(), back.RenderSet())
	}
	if !strings.Contains(back.RenderSet(), "set system auth api-token ci token ci-token-secret-123 role operator") {
		t.Fatalf("missing api token in round-trip:\n%s", back.RenderSet())
	}
}
