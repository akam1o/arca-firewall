package daemon

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/dataplane"
)

func TestSystemCapabilities(t *testing.T) {
	e := setupWebRBACEngine(t, &fakeDP{})
	defer e.Close()
	plugins := "1. arca_fw_plugin.so 26.10\n2. af_packet_plugin.so 26.10"
	dp := dataplane.NewVPPDataPlane()
	dp.Runner = func(_ string, args ...string) ([]byte, error) {
		if strings.Join(args, " ") == "show plugins" {
			return []byte(plugins), nil
		}
		return nil, nil
	}
	e.DP = dp
	for cmd, want := range map[string]string{"show system cap": "nat64_plugin.so not loaded", "show system capabilities | display json": `"available": true`, "show system capabilities | display xml": "<capabilities>"} {
		out, err := e.ExecuteForAuthorContext("lab", "admin", cmd, "operational", nil)
		if err != nil || !strings.Contains(out, want) {
			t.Fatalf("%s: %s %v", cmd, out, err)
		}
	}
	if err := e.ValidateCandidate(); err == nil || !strings.Contains(err.Error(), "ikev2_plugin.so not loaded") {
		t.Fatal(err)
	}
	plugins += "\n3. ikev2_plugin.so 26.10"
	if err := e.ValidateCandidate(); err != nil {
		t.Fatal(err)
	}
	plugins = "1. other_arca_fw_plugin.so 26.10\n2. af_packet_plugin.so 26.10"
	if err := e.ValidateCandidate(); err == nil || !strings.Contains(err.Error(), "security policies: arca_fw_plugin.so not loaded") {
		t.Fatal(err)
	}
	plugins = "unknown input"
	if err := e.ValidateCandidate(); err == nil || !strings.Contains(err.Error(), "cannot read VPP") {
		t.Fatal(err)
	}
}
