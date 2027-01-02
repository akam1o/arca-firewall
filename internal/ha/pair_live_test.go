package ha

import (
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/daemon"
	"github.com/akam1o/arca-firewall/internal/dataplane"
)

// One process per manager so the harness can simulate abrupt process loss.
// Interfaces and matching policies are preinstalled by vpp-pair.py.
func TestPairManagerLive(t *testing.T) {
	socket := os.Getenv("ARCA_PAIR_CLI")
	if socket == "" {
		t.Skip("isolated VPP pair only")
	}
	dp := &dataplane.VPPDataPlane{Runner: func(_ string, args ...string) ([]byte, error) {
		return exec.Command("vppctl", append([]string{"-s", socket}, args...)...).CombinedOutput()
	}}
	cfg := config.NewDefault()
	cfg.Normalize()
	engine := &daemon.Engine{Committed: cfg, DP: dp}
	m := NewManager(Config{
		Enabled: true, NodeID: os.Getenv("ARCA_PAIR_ID"), Preferred: os.Getenv("ARCA_PAIR_ROLE"),
		Token:      os.Getenv("ARCA_PAIR_TOKEN"),
		ListenAddr: os.Getenv("ARCA_PAIR_ADDR"), PeerURL: os.Getenv("ARCA_PAIR_PEER"),
		WitnessURL: "http://127.0.0.1:9500", Heartbeat: 200 * time.Millisecond,
		StandbyTimeout: time.Second, LeaseTTL: 5 * time.Second, PluginLease: 3,
	}, engine, &fakeIfaces{}, nil)
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
	time.Sleep(30 * time.Second)
	t.Fatal("pair harness did not terminate manager")
}
