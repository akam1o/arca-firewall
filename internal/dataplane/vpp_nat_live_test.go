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

	// Three flows for the two ports of snat-full: the third datagram is not
	// delivered and counts as a NAT failure. A closed session gives its port
	// back to the next flow.
	initial := counters()
	flow := func(sport, want string) {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), "python3", os.Getenv("ARCA_TEST_UDP_HELPER"),
			src, dst, "41007", "snat-full", "192.0.1.9", "0", dst, "41007", sport).CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != want {
			t.Fatalf("snat-full from port %s: %s %v, want %s", sport, out, err, want)
		}
	}
	ports := func(want int) map[string]string {
		t.Helper()
		rows, err := dp.transitSessions()
		if err != nil {
			t.Fatal(err)
		}
		used := map[string]string{}
		for _, s := range rows {
			if s.DstPort == "41007" && s.TransSrc == "192.0.1.9" && (s.TransSrcPort == "43200" || s.TransSrcPort == "43201") {
				used[s.TransSrcPort] = s.SrcPort
			}
		}
		if len(used) != want || len(rows) != 2+want {
			t.Fatalf("snat-full sessions: %+v, want %d translated ports", rows, want)
		}
		return used
	}
	flow("42300", "1")
	flow("42301", "1")
	ports(2)
	flow("42302", "0")
	full, err := dp.binary.Stats(t.Context())
	if err != nil || full.NATFailures != before.NATFailures+1 || full.Drops != before.Drops+1 || full.Sessions != before.Sessions+2 {
		t.Fatalf("snat-full exhausted: %+v -> %+v: %v", before, full, err)
	}
	if err := dp.SyncSessions("DEL udp " + src + " 42300 " + dst + " 41007 0\n"); err != nil {
		t.Fatal(err)
	}
	flow("42303", "1")
	used := ports(2)
	reused := ""
	for port, sport := range used {
		if sport == "42303" {
			reused = port
		}
	}
	for _, sport := range []string{"42301", "42303"} {
		if err := dp.SyncSessions("DEL udp " + src + " " + sport + " " + dst + " 41007 0\n"); err != nil {
			t.Fatal(err)
		}
	}
	hits := counters()
	after, err := dp.binary.Stats(t.Context())
	if err != nil || reused == "" || after.NATFailures != before.NATFailures+1 || after.Drops != before.Drops+1 || after.Sessions != before.Sessions ||
		hits[NATCommentPrefix+"snat-full"] != initial[NATCommentPrefix+"snat-full"]+4 {
		t.Fatalf("snat-full: reused=%q stats %+v -> %+v hits %v -> %v: %v", reused, before, after, initial, hits, err)
	}
	t.Logf("snat-full: ports=43200-43201 sent=4 received=3 drops=%d NAT failures=%d reused port=%s",
		after.Drops-before.Drops, after.NATFailures-before.NATFailures, reused)
}
