package dataplane

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestVPPProductionReadFallback(t *testing.T) {
	dp := NewVPPDataPlane()
	dp.binary = NewVPPSocketMonitor(filepath.Join(t.TempDir(), "missing.sock"))
	defer dp.Close()
	dp.Runner = func(name string, args ...string) ([]byte, error) {
		switch name + " " + strings.Join(args, " ") {
		case "vppctl arca-fw show rules":
			return []byte("STATS 10 3 4 1 500\n"), nil
		case "vppctl arca-fw show sessions":
			return []byte("SESSION udp ::1 0 ::2 80 ::1 0 ::2 80 a|b|c 12 7 900\n"), nil
		case "conntrack -L":
			return nil, nil
		default:
			t.Fatalf("unexpected %s %v", name, args)
			return nil, nil
		}
	}
	if st, err := dp.ConntrackStats(); err != nil || st != (ConntrackStats{Count: 1, Max: 500, InsertFailed: 4, Drop: 7}) {
		t.Fatalf("%+v %v", st, err)
	}
	ss, err := dp.Sessions(config.Config{})
	if err != nil || len(ss) != 1 || ss[0].Packets != 7 || ss[0].Bytes != 900 || ss[0].Rule != "a/b/c" {
		t.Fatalf("%+v %v", ss, err)
	}
}

// Set ARCA_TEST_VPP_DIR to a dedicated, quiescent VPP runtime directory.
func TestVPPSocketLive(t *testing.T) {
	dir := os.Getenv("ARCA_TEST_VPP_DIR")
	if dir == "" {
		t.Skip("ARCA_TEST_VPP_DIR unset")
	}
	m := NewVPPSocketMonitor(filepath.Join(dir, "api.sock"))
	defer m.Close()
	show := func(name string) string {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "vppctl", "-s", filepath.Join(dir, "cli.sock"), "arca-fw", "show", name).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v: %s", name, err, out)
		}
		return string(out)
	}
	check := func() {
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		st, err := m.Stats(ctx)
		if err != nil {
			t.Fatal(err)
		}
		ss, err := m.Sessions(ctx)
		if err != nil {
			t.Fatal(err)
		}
		q, err := m.QoS(ctx)
		if err != nil {
			t.Fatal(err)
		}
		stats, sessions, ok := CLIStatsFromVPPOutput(show("datapath"), show("rules"), show("sessions"))
		if !ok || stats.Shards == 0 || uint64(len(sessions)) != stats.Sessions {
			t.Fatalf("invalid CLI snapshot %+v", stats)
		}
		cmp := CompareVPPBinaryWithCLI(st, ss, stats, sessions)
		if !cmp.StatsMatch || !cmp.SessionsMatch {
			t.Fatalf("%+v", cmp)
		}
		if os.Getenv("ARCA_TEST_IPS_DNAT") == "1" {
			found := 0
			for _, s := range sessions {
				if s.Dst != "198.51.100.40" {
					continue
				}
				if s.Src != "192.0.1.2" || s.SrcPort != "42600" || s.DstPort != "41004" ||
					s.TransDst != "192.0.2.2" || s.TransDstPort != "41005" || s.Protocol != "udp" {
					t.Fatalf("unexpected IPS DNAT mapping: %+v", s)
				}
				found++
			}
			if found != 1 || len(sessions) != 5 || st.NATFailures != 0 {
				t.Fatalf("IPS DNAT: %+v sessions=%+v", st, sessions)
			}
		}
		dp := NewVPPDataPlane()
		dp.binary = m
		dp.Runner = func(name string, args ...string) ([]byte, error) {
			if name != "conntrack" {
				t.Fatalf("unexpected CLI fallback: %s %v", name, args)
			}
			return nil, nil
		}
		want := ConntrackStats{Count: len(sessions), Max: stats.SessionLimit, InsertFailed: stats.NATFailures, Drop: stats.NATFailures + stats.SessionLimitDrops}
		if got, err := dp.ConntrackStats(); err != nil || got != want {
			t.Fatalf("conntrack %+v want %+v: %v", got, want, err)
		}
		if got, err := dp.Sessions(config.Config{}); err != nil || sessionListKey(got) != sessionListKey(sessions) {
			t.Fatalf("sessions %+v: %v", got, err)
		}
		raw := show("qos")
		if !strings.HasPrefix(raw, "QOS_LINE ") {
			t.Fatalf("bad qos: %s", raw)
		}
		classes, valid := parseQoSRows(raw, true)
		if !valid {
			t.Fatalf("bad qos snapshot: %s", raw)
		}
		got, err := dp.QoSCounters()
		if err != nil {
			t.Fatal(err)
		}
		if ok, diff := CompareVPPBinaryQoSWithCLI(got, classes); !ok {
			t.Fatal(diff)
		}
		if ok, diff := CompareVPPBinaryQoSWithCLI(q, classes); !ok {
			t.Fatal(diff)
		}
		t.Logf("CLI matches: %+v sessions=%d qos=%+v", st, len(ss), q)
	}
	check()
	if os.Getenv("ARCA_TEST_VPP_RESTART") == "1" {
		t.Log("Restart the isolated VPP, then enter ready")
		var token string
		if _, err := fmt.Scanln(&token); err != nil || token != "ready" {
			t.Fatal("restart not confirmed")
		}
		check()
		n, _, last := m.MonitorCounters()
		if n != 1 {
			t.Fatalf("reconnects=%d last=%s", n, last)
		}
	}
}
