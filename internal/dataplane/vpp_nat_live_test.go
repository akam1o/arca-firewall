package dataplane

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

func TestVPPHostConstraints(t *testing.T) {
	entries := []string{"192.0.2.2", "2001:db8::2", "2001:db8:1::/64"}
	if got := constraintCSV(entries, true); got != "192.0.2.2/32,2001:db8::2/128,2001:db8:1::/64" {
		t.Fatal(got)
	}
	if entries[0] != "192.0.2.2" || entries[1] != "2001:db8::2" {
		t.Fatal("render mutated address book")
	}
}

func translatedPort(got, want string) bool {
	if want != "0" {
		return got == want
	}
	port, err := strconv.Atoi(got)
	return err == nil && port >= 1024 && port <= 65535
}

// All flows start on the wire. Only cleanup uses the HA writer.
func TestVPPNATRulesLive(t *testing.T) {
	path, cli := isolatedSockets(t, "ARCA_TEST_ISOLATED_NAT_DIR")
	dp := NewVPPDataPlane()
	defer dp.Close()
	dp.delta.path = path
	dp.binary = NewVPPSocketMonitor(path)
	dp.Runner = func(string, ...string) ([]byte, error) {
		t.Fatal("unexpected CLI fallback")
		return nil, nil
	}
	counters := func() map[string]uint64 {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), "vppctl", "-s", cli, "arca-fw", "show", "rules").CombinedOutput()
		if err != nil {
			t.Fatalf("rules: %s %v", out, err)
		}
		hits, _, _ := parseVPPShowRules(string(out))
		return hits
	}
	const src, dst = "192.0.1.2", "192.0.2.2"
	before, err := dp.binary.Stats(t.Context())
	if err != nil || before.Sessions != 2 {
		t.Fatalf("initial stats %+v: %v", before, err)
	}
	for _, tc := range []struct{ kind, peer, public, port, listen, sport string }{
		{"dnat", src, "198.51.100.40", "41004", "41005", "42201"},
		{"snat", "192.0.1.9", dst, "41006", "41006", "42202"},
	} {
		for _, proto := range []string{"udp", "tcp"} {
			name := tc.kind + "-" + proto
			initial := counters()
			// Source NAT without a port range picks a port from 1024-65535;
			// the helpers take 0 for "any of those".
			udpPort, tcpPort := "42000", tc.sport
			if tc.kind == "snat" {
				udpPort, tcpPort = "0", "0"
			}
			args := []string{os.Getenv("ARCA_TEST_UDP_HELPER"), src, dst, tc.listen, name, tc.peer, udpPort, tc.public, tc.port}
			want := "1"
			if proto == "tcp" {
				args = []string{os.Getenv("ARCA_TEST_TCP_HELPER"), src, dst, "1", "fin-server", tc.sport, tc.peer, tcpPort, tc.listen, tc.public, tc.port}
				want = "sent=1 received=1 accepted=1"
			}
			out, err := exec.CommandContext(t.Context(), "python3", args...).CombinedOutput()
			if err != nil || strings.TrimSpace(string(out)) != want {
				t.Fatalf("%s: %s %v", name, out, err)
			}
			if proto == "udp" {
				rows, err := dp.transitSessions()
				found := false
				for _, s := range rows {
					if s.Src == src && s.SrcPort == "42000" && s.Dst == tc.public && s.DstPort == tc.port &&
						s.TransSrc == tc.peer && translatedPort(s.TransSrcPort, udpPort) && s.TransDst == dst && s.TransDstPort == tc.listen {
						found = true
					}
				}
				if err != nil || !found || len(rows) != 3 {
					t.Fatalf("%s sessions: %+v %v", name, rows, err)
				}
				if err := dp.SyncSessions("DEL udp " + src + " 42000 " + tc.public + " " + tc.port + " 0\n"); err != nil {
					t.Fatal(err)
				}
			}
			hits := counters()
			for _, key := range []string{NATCommentPrefix + name, RuleCommentPrefix + "trust|untrust|" + name} {
				if hits[key] != initial[key]+1 {
					t.Fatalf("%s: %d -> %d, hits=%v", key, initial[key], hits[key], hits)
				}
			}
			after, err := dp.binary.Stats(t.Context())
			if err != nil || after.Drops != before.Drops || after.Sessions != before.Sessions || after.NATFailures != before.NATFailures {
				t.Fatalf("%s stats %+v -> %+v: %v", name, before, after, err)
			}
			t.Logf("%s: peer=%s target=%s:%s -> %s:%s policy=1 NAT=1 extra drops=0", name, tc.peer, tc.public, tc.port, dst, tc.listen)
		}
	}
}
