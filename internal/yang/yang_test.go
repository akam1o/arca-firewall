package yang

import (
	"strings"
	"testing"
)

func TestEmbeddedYANGModel(t *testing.T) {
	if !strings.Contains(Source, "module arca-firewall") || !strings.Contains(Source, `namespace "urn:arca-firewall:config:1.0"`) {
		t.Fatalf("unexpected YANG header:\n%s", Source)
	}
	for _, want := range []string{"revision 2026-12-31", "list zone", "list policy", "leaf from-zone", "leaf to-zone", "leaf action", "leaf inspect"} {
		if !strings.Contains(Source, want) {
			t.Errorf("YANG source missing %q", want)
		}
	}
	if Capability() != "urn:arca-firewall:config:1.0?module=arca-firewall&revision=2026-12-31" {
		t.Fatalf("unexpected capability %q", Capability())
	}
}
