package dataplane

import (
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

func lsysTestConfig(t *testing.T, lines ...string) config.Config {
	t.Helper()
	c := config.NewDefault()
	for _, line := range lines {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRenderVPPConfigLogicalSystems(t *testing.T) {
	c := lsysTestConfig(t,
		"set security zones security-zone trust interfaces eth0",
		"set security zones security-zone untrust interfaces eth9",
		"set security policies from-zone trust to-zone untrust policy p match application any",
		"set security policies from-zone trust to-zone untrust policy p then permit",
		"set logical-systems LS1 interfaces eth1 unit 0",
		"set logical-systems LS1 interfaces eth2 unit 0",
		"set logical-systems LS1 security zones security-zone trust interfaces eth1",
		"set logical-systems LS1 security zones security-zone untrust interfaces eth2",
		"set logical-systems LS1 security zones security-zone trust protection max-sessions 50",
		"set logical-systems LS1 security policies from-zone trust to-zone untrust policy p match application any",
		"set logical-systems LS1 security policies from-zone trust to-zone untrust policy p then permit",
		"set logical-systems LS2 interfaces eth3 unit 0",
		"set logical-systems LS2 security zones security-zone dmz interfaces eth3",
		"set logical-systems LS2 security screen ids-option s1 tcp land",
		"set logical-systems LS2 security zones security-zone dmz screen s1",
		"set system security-profile gold flow-session maximum 1000 reserved 100",
		"set system security-profile gold logical-system LS1",
		"set system security-profile base flow-session reserved 5000",
		"set system security-profile base root-logical-system",
	)
	got := renderVPPConfigAt(c, time.Now(), nil)
	table := c.LogicalSystemTable("LS1")
	if table < 1 {
		t.Fatalf("LS1 has table %d", table)
	}
	for _, want := range []string{
		"LSYS root 0 5000\nLSYS LS1 1000 100\nLSYS LS2 0 0\n",
		// LS2.dmz has no policy, so nothing is forwarded there, but its
		// screen is still counted for LS2.
		"ZONE_LSYS LS1.trust LS1\nZONE_LSYS LS1.untrust LS1\nZONE_LSYS LS2.dmz LS2\n",
		"ZONE_PROTECT LS1.trust 50 ",
		"IFACE eth0 trust\n",
		"IFACE eth1 LS1.trust " + strconv.Itoa(table) + "\n",
		"IFACE eth2 LS1.untrust " + strconv.Itoa(table) + "\n",
		"RULE trust untrust trust|untrust|p permit any 0 any any\n",
		"RULE LS1.trust LS1.untrust LS1.trust|LS1.untrust|p permit any 0 any any\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	for _, unwanted := range []string{"ZONE_LSYS trust", "ZONE_LSYS untrust", "IFACE eth3"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("unexpected %q in\n%s", unwanted, got)
		}
	}
	if strings.Index(got, "LSYS root") > strings.Index(got, "ZONE_LSYS") || strings.Index(got, "ZONE_LSYS") > strings.Index(got, "RULE ") {
		t.Errorf("the systems come before their zones, and those before the rules:\n%s", got)
	}

	// Without logical systems and limits the file is what it always was.
	plain := lsysTestConfig(t,
		"set security zones security-zone trust interfaces eth0",
		"set security zones security-zone untrust interfaces eth9",
		"set security policies from-zone trust to-zone untrust policy p match application any",
		"set security policies from-zone trust to-zone untrust policy p then permit",
	)
	if got := renderVPPConfigAt(plain, time.Now(), nil); strings.Contains(got, "LSYS") {
		t.Errorf("a configuration without logical systems names them:\n%s", got)
	}
	// A limit on the root system alone is still enforced.
	rootOnly := lsysTestConfig(t,
		"set system security-profile base flow-session maximum 2000",
		"set system security-profile base root-logical-system",
	)
	if got := renderVPPConfigAt(rootOnly, time.Now(), nil); !strings.Contains(got, "LSYS root 2000 0\n") || strings.Contains(got, "ZONE_LSYS") {
		t.Errorf("root limit:\n%s", got)
	}
}

func TestParseVPPShowRulesLogicalSystems(t *testing.T) {
	counters, st, ok := parseVPPShowRules(`RULE LS1.trust|LS1.untrust|p 7
ZONE LS1.trust 1 2 3 4 5
SCREEN LS1.trust 6
LSYS root 12 0 5000 0 1 0
LSYS LS1 40 1000 100 9 8 7
LSYS broken 1 2 3
LSYS LS2 x 0 0 0 0 0
STATS 4 5 6 52 100000
`)
	if !ok || st.ActiveSessions != 52 {
		t.Fatalf("stats %+v %v", st, ok)
	}
	for key, want := range map[string]uint64{
		LogicalSystemCounterKey("", "sessions"):           12,
		LogicalSystemCounterKey("", "reserved"):           5000,
		LogicalSystemCounterKey("", "pool-drops"):         1,
		LogicalSystemCounterKey("LS1", "sessions"):        40,
		LogicalSystemCounterKey("LS1", "maximum"):         1000,
		LogicalSystemCounterKey("LS1", "reserved"):        100,
		LogicalSystemCounterKey("LS1", "limit-drops"):     9,
		LogicalSystemCounterKey("LS1", "pool-drops"):      8,
		LogicalSystemCounterKey("LS1", "isolation-drops"): 7,
		ZoneCounterKey("LS1.trust", "screen-drops"):       6,
		RuleCommentPrefix + "LS1.trust|LS1.untrust|p":     7,
	} {
		if got, ok := counters[key]; !ok || got != want {
			t.Errorf("%s = %d (%v), want %d", key, got, ok, want)
		}
	}
	for _, key := range []string{LogicalSystemCounterKey("broken", "sessions"), LogicalSystemCounterKey("LS2", "sessions")} {
		if _, ok := counters[key]; ok {
			t.Errorf("malformed line produced %s", key)
		}
	}
}

func TestScopeKeepsOneSystem(t *testing.T) {
	cfg := config.NewDefault()
	for _, line := range []string{
		"set security zones security-zone trust",
		"set logical-systems LS1 security zones security-zone trust",
		"set logical-systems LS2 security zones security-zone trust",
	} {
		if err := cfg.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	counters := map[string]uint64{
		RuleCommentPrefix + "trust|untrust|p":         1,
		RuleCommentPrefix + "LS1.trust|LS1.untrust|p": 2,
		DenyCommentPrefix + "LS2.trust|LS2.untrust|p": 3,
		NATCommentPrefix + "r1":                       4,
		NATCommentPrefix + "LS1.r1":                   5,
		ZoneCounterKey("trust", "rate-drops"):         6,
		ZoneCounterKey("LS1.trust", "rate-drops"):     7,
		LogicalSystemCounterKey("", "sessions"):       8,
		LogicalSystemCounterKey("LS1", "sessions"):    9,
		LogicalSystemCounterKey("LS2", "sessions"):    10,
		DefaultDropComment:                            11,
	}
	want := map[string]map[string]uint64{
		"": {
			RuleCommentPrefix + "trust|untrust|p": 1, NATCommentPrefix + "r1": 4, ZoneCounterKey("trust", "rate-drops"): 6,
			LogicalSystemCounterKey("", "sessions"): 8, DefaultDropComment: 11,
		},
		"LS1": {
			RuleCommentPrefix + "trust|untrust|p": 2, NATCommentPrefix + "r1": 5, ZoneCounterKey("trust", "rate-drops"): 7,
			LogicalSystemCounterKey("LS1", "sessions"): 9,
		},
		"LS2": {DenyCommentPrefix + "trust|untrust|p": 3, LogicalSystemCounterKey("LS2", "sessions"): 10},
	}
	for lsys, expected := range want {
		if got := ScopeCounters(cfg, lsys, counters); !reflect.DeepEqual(got, expected) {
			t.Errorf("counters of %q = %v, want %v", lsys, got, expected)
		}
	}
	sessions := []Session{
		{Src: "10.0.0.1", Rule: "trust/untrust/p"},
		{Src: "10.0.0.1", Rule: "LS1.trust/LS1.untrust/p"},
		{Src: "10.0.0.1", Rule: "LS2.trust/LS2.untrust/p"},
		{Src: "10.0.0.2", Rule: "LS1.trust/LS1.untrust/q.r"},
		{Src: "10.0.0.3"},
	}
	for lsys, expected := range map[string][]string{
		"":    {"trust/untrust/p", ""},
		"LS1": {"trust/untrust/p", "trust/untrust/q.r"},
		"LS2": {"trust/untrust/p"},
	} {
		var got []string
		for _, s := range ScopeSessions(cfg, lsys, sessions) {
			got = append(got, s.Rule)
		}
		if !reflect.DeepEqual(got, expected) {
			t.Errorf("sessions of %q = %q, want %q", lsys, got, expected)
		}
	}
	if sessions[1].Rule != "LS1.trust/LS1.untrust/p" {
		t.Errorf("ScopeSessions changed the sessions it was given")
	}
	plain := config.NewDefault()
	if got := ScopeCounters(plain, "", counters); !reflect.DeepEqual(got, counters) {
		t.Errorf("without logical systems the counters changed: %v", got)
	}
	if got := ScopeSessions(plain, "", sessions); len(got) != len(sessions) {
		t.Errorf("without logical systems %d of %d sessions are left", len(got), len(sessions))
	}
}

// Run by scripts/logical-systems-pair.py against the standby of a pair. The
// script names the session delta and checks the logical systems afterwards.
func TestVPPLogicalSystemDeltaLive(t *testing.T) {
	path, _ := isolatedSockets(t, "ARCA_TEST_ISOLATED_LSYS_DIR")
	text, err := os.ReadFile(os.Getenv("ARCA_TEST_LSYS_DELTA"))
	if err != nil {
		t.Fatal(err)
	}
	dp := NewVPPDataPlane()
	defer dp.Close()
	dp.delta.path = path
	dp.binary = NewVPPSocketMonitor(path)
	dp.Runner = func(string, ...string) ([]byte, error) { t.Fatal("unexpected CLI fallback"); return nil, nil }
	before, err := dp.binary.Stats(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := dp.SyncSessions(string(text)); err != nil {
		t.Fatal(err)
	}
	after, err := dp.binary.Stats(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("binary API delta rows=%d sessions=%d->%d", strings.Count(string(text), "\n"), before.Sessions, after.Sessions)
}
