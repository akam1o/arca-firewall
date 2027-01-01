package dataplane

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const delta4 = "SYNC tcp 10.0.0.1 1234 198.51.100.1 443 203.0.113.1 5000 198.51.100.1 443 a|b|web 60 1"

func TestSessionDeltaValidation(t *testing.T) {
	rows, err := parseSessionDeltas(delta4 + "\n" + delta4 + " 2 3\n" + delta4 + " 2 3 4095\nDEL icmpv6 ::1 - ::2 - 9\nEND\n")
	if err != nil || len(rows) != 4 || rows[0].Src[0] != 10 || rows[0].TransSrcPort != 5000 || rows[1].ToVrf != 3 || rows[2].PbrTable != 4095 || rows[3].Remove != 1 || rows[3].Family != 6 || rows[3].FromVrf != 9 {
		t.Fatalf("%+v %v", rows, err)
	}
	dp := VPPDataPlane{Runner: func(string, ...string) ([]byte, error) { t.Fatal("partial CLI update"); return nil, nil }}
	for _, bad := range []string{"DEL", "DEL udp ::1 2 10.1.1.1 3 0", "DEL tcp ::1 65536 ::2 3 1", delta4 + " 12", delta4 + " 1 2 65536", strings.Replace(delta4, "web", "web\x00", 1), strings.Replace(delta4, "443", "-1", 1), strings.Replace(delta4, "60 1", "60 2", 1)} {
		if err := dp.SyncSessions(delta4 + "\n" + bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if err := dp.SyncSessions("END\n"); err != nil {
		t.Fatal(err)
	}
}

// Run after the UDP fixture, inside scripts/vpp-api-traffic.sh.
func TestVPPSessionDeltaLive(t *testing.T) {
	path, cli := isolatedSockets(t, "ARCA_TEST_ISOLATED_DELTA_DIR")
	dp := NewVPPDataPlane()
	dp.delta.path = path
	dp.binary = NewVPPSocketMonitor(path)
	defer dp.Close()
	dp.Runner = func(string, ...string) ([]byte, error) { t.Fatal("unexpected CLI fallback"); return nil, nil }
	apply := func(text string) {
		t.Helper()
		if err := dp.SyncSessions(text); err != nil {
			t.Fatal(err)
		}
	}
	read := func(n int) []Session {
		t.Helper()
		rows, err := dp.transitSessions()
		if err != nil || len(rows) != n {
			t.Fatalf("sessions=%d want=%d err=%v", len(rows), n, err)
		}
		return rows
	}
	before := sessionListKey(read(2))
	initial, err := dp.binary.Stats(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range [][2]string{{"192.0.1.2", "192.0.2.2"}, {"2001:db8:1::2", "2001:db8:2::2"}} {
		src, dst := p[0], p[1]
		probe := func(want int) {
			t.Helper()
			out, err := exec.CommandContext(t.Context(), "python3", os.Getenv("ARCA_TEST_UDP_HELPER"), src, dst, "41001", "delta").CombinedOutput()
			if err != nil || strings.TrimSpace(string(out)) != fmt.Sprint(want) {
				t.Fatalf("%s want %d: %s %v", src, want, out, err)
			}
		}
		tuple := fmt.Sprintf("udp %s 42000 %s 41001", src, dst)
		upsert := fmt.Sprintf("SYNC %s %s 42000 %s 41001 trust|untrust|probe 60 0 0 0 0\n", tuple, src, dst)
		remove := "DEL " + tuple + " 0\n"
		probe(0)
		apply(upsert)
		probe(1)
		apply(strings.Replace(upsert, "60 0", "90 1", 1))
		found := false
		for _, row := range read(3) {
			if row.Src == src && row.DstPort == "41001" && row.Packets == 1 && row.Bytes > 0 && row.Expires >= 85 {
				found = true
			}
		}
		if !found {
			t.Fatalf("lost counters or TTL for %s", src)
		}
		apply(remove + remove)
		probe(0)
		t.Logf("%s default-deny -> synced -> deleted: sent=3 received=0/1/0", src)
	}
	after, err := dp.binary.Stats(t.Context())
	if err != nil || after.Drops != initial.Drops+4 {
		t.Fatalf("policy drops: before=%+v after=%+v err=%v", initial, after, err)
	}
	for _, p := range [][2]string{{"192.0.1.2", "192.0.2.2"}, {"2001:db8:1::2", "2001:db8:2::2"}} {
		src, dst := p[0], p[1]
		tuple := fmt.Sprintf("tcp %s 42002 %s 41002", src, dst)
		for stage, want := range []string{"0", "1", "0"} {
			prev, err := dp.binary.Stats(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			switch stage {
			case 1:
				apply(fmt.Sprintf("SYNC %s %s 42002 %s 41002 trust|untrust|probe 60 0 0 0 0\n", tuple, src, dst))
				read(3)
			case 2:
				read(3)
				apply("DEL " + tuple + " 0\n")
				read(2)
			}
			out, err := exec.CommandContext(t.Context(), "python3", os.Getenv("ARCA_TEST_TCP_HELPER"), src, dst, want, "silent").CombinedOutput()
			if err != nil || strings.TrimSpace(string(out)) != "sent=1 received="+want+" accepted="+want {
				t.Fatalf("%s stage %d: %s %v", tuple, stage, out, err)
			}
			t.Logf("%s stage %d: %s", tuple, stage, out)
			cur, err := dp.binary.Stats(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			wantDrops := prev.Drops
			if want == "0" {
				wantDrops++
			}
			if cur.Drops != wantDrops {
				t.Fatalf("%s stage %d drops: got %d want %d", tuple, stage, cur.Drops, wantDrops)
			}
		}
	}
	end, err := dp.binary.Stats(t.Context())
	if err != nil || end.Drops != after.Drops+4 {
		t.Fatalf("TCP drops: before=%+v after=%+v err=%v", after, end, err)
	}
	for _, p := range [][2]string{{"192.0.1.2", "192.0.2.2"}, {"2001:db8:1::2", "2001:db8:2::2"}} {
		src, dst := p[0], p[1]
		for _, side := range []string{"client", "server"} {
			apply(fmt.Sprintf("SYNC tcp %s 42002 %s 41002 %s 42002 %s 41002 trust|untrust|probe 60 0 0 0 0\n", src, dst, src, dst))
			read(3)
			out, err := exec.CommandContext(t.Context(), "python3", os.Getenv("ARCA_TEST_TCP_HELPER"), src, dst, "1", side).CombinedOutput()
			if err != nil || strings.TrimSpace(string(out)) != "sent=1 received=1 accepted=1" {
				t.Errorf("%s %s reset: %s %v", src, side, out, err)
			} else {
				t.Logf("%s %s RST sent=1 received=1 ECONNRESET", src, side)
			}
			read(2)
		}
	}
	resetStats, err := dp.binary.Stats(t.Context())
	if err != nil || resetStats.Drops != end.Drops {
		t.Fatalf("RST drops: before=%+v after=%+v err=%v", end, resetStats, err)
	}
	for _, p := range [][2]string{{"192.0.1.2", "192.0.2.2"}, {"2001:db8:1::2", "2001:db8:2::2"}} {
		src, dst := p[0], p[1]
		modes := []string{"fin-client", "fin-server"}
		if src == "192.0.1.2" {
			modes = append(modes, "client", "server", "fin-client", "fin-server")
		}
		for i, mode := range modes {
			port := 42100 + i
			host, mapped := src, port
			if i >= 2 {
				host, mapped = "192.0.1.9", 43100+i
			}
			apply(fmt.Sprintf("SYNC tcp %s %d %s 41002 %s %d %s 41002 trust|untrust|probe 60 0 0 0 0\n", src, port, dst, host, mapped, dst))
			read(3)
			out, err := exec.CommandContext(t.Context(), "python3", os.Getenv("ARCA_TEST_TCP_HELPER"), src, dst, "1", mode, fmt.Sprint(port), host, fmt.Sprint(mapped)).CombinedOutput()
			if err != nil || strings.TrimSpace(string(out)) != "sent=1 received=1 accepted=1" {
				t.Errorf("%s %s via %s: %s %v", src, mode, host, out, err)
			} else {
				t.Logf("%s %s via %s:%d passed", src, mode, host, mapped)
			}
			read(2)
		}
	}
	apply("SYNC udp 192.0.1.2 42000 192.0.2.2 41003 192.0.1.9 43109 192.0.2.2 41003 trust|untrust|probe 60 0 0 0 0\n")
	out, err := exec.CommandContext(t.Context(), "python3", os.Getenv("ARCA_TEST_UDP_HELPER"), "192.0.1.2", "192.0.2.2", "41003", "nat", "192.0.1.9", "43109").CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "1" {
		t.Fatalf("UDP SNAT: %s %v", out, err)
	}
	apply("DEL udp 192.0.1.2 42000 192.0.2.2 41003 0\n")
	read(2)
	t.Log("UDP SNAT request and reply delivered once")
	closed, err := dp.binary.Stats(t.Context())
	if err != nil || closed.Drops != end.Drops {
		t.Fatalf("teardown drops: before=%+v after=%+v err=%v", end, closed, err)
	}
	// A conflicting NAT binding must not overwrite the first owner.
	first := delta4 + " 7 8 42\n"
	conflict := strings.NewReplacer("10.0.0.1", "10.0.0.2", "198.51.100.1", "198.51.100.2").Replace(first)
	if err := dp.SyncSessions(first + conflict); err == nil || !strings.Contains(err.Error(), "1/2") {
		t.Fatalf("expected partial conflict, got %v", err)
	}
	read(3)
	// A reverse tuple and the same tuple in a different VRF must not delete it.
	apply("DEL tcp 198.51.100.1 443 10.0.0.1 1234 8\nDEL tcp 10.0.0.1 1234 198.51.100.1 443 0\n")
	read(3)
	apply(first)
	export, err := exec.Command("vppctl", "-s", cli, "arca-fw", "export", "sessions").CombinedOutput()
	if err != nil || !strings.Contains(string(export), "203.0.113.1 5000 198.51.100.1 443 a|b|web ") || !strings.Contains(string(export), " 1 7 8 42") {
		t.Fatalf("export: %s %v", export, err)
	}
	del := "DEL tcp 10.0.0.1 1234 198.51.100.1 443 7\n"
	apply(del + conflict)
	apply(strings.NewReplacer("10.0.0.1", "10.0.0.2", "198.51.100.1", "198.51.100.2").Replace(del))
	var add, remove strings.Builder
	for i := 0; i < 129; i++ {
		fmt.Fprintf(&add, "SYNC udp 10.1.0.1 %d 10.1.0.2 53 10.1.0.1 %d 10.1.0.2 53 bulk 60 0\n", 1000+i, 1000+i)
		fmt.Fprintf(&remove, "DEL udp 10.1.0.1 %d 10.1.0.2 53 0\n", 1000+i)
	}
	apply(add.String())
	read(131)
	apply(remove.String())
	if sessionListKey(read(2)) != before {
		t.Fatal("bulk sync changed unrelated sessions")
	}
	legacy := &VPPDataPlane{Runner: func(_ string, args ...string) ([]byte, error) {
		return exec.Command("vppctl", append([]string{"-s", cli}, args...)...).CombinedOutput()
	}}
	for _, tc := range []struct {
		name string
		dp   *VPPDataPlane
	}{{"CLI", legacy}, {"API", dp}} {
		start := time.Now()
		for i := 0; i < 100; i++ {
			if err := tc.dp.SyncSessions(first + del); err != nil {
				t.Fatal(err)
			}
		}
		t.Logf("%s 100 upsert/delete pairs: %s", tc.name, time.Since(start))
		if sessionListKey(read(2)) != before {
			t.Fatal("unrelated sessions changed")
		}
	}
}
