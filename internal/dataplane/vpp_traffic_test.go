package dataplane

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestVPPBridgeSetupLive(t *testing.T) {
	if os.Getenv("VPP_TEST_BRIDGE") != "1" {
		t.Skip("requires bridge lab")
	}
	_, cli := isolatedSockets(t, "ARCA_TEST_TRAFFIC_DIR")
	dir := os.Getenv("ARCA_TEST_TRAFFIC_DIR")
	raw, err := os.ReadFile(dir + "/config.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	rendered, err := os.ReadFile(dir + "/fw.conf")
	domains := 1
	if os.Getenv("VPP_TEST_VLAN") == "1" {
		domains = 2
	}
	if err != nil || string(rendered) != RenderVPPConfig(cfg) || len(cfg.BridgeDomains) != domains {
		t.Fatalf("reloaded bridge config mismatch: %v", err)
	}
	dp := NewVPPDataPlane()
	defer dp.Close()
	dp.Runner = func(name string, args ...string) ([]byte, error) {
		if name == "ip" {
			return exec.CommandContext(t.Context(), name, args...).CombinedOutput()
		}
		return exec.CommandContext(t.Context(), "vppctl", append([]string{"-s", cli}, args...)...).CombinedOutput()
	}
	if domains == 2 {
		if err := dp.reconcileInterfaces(cfg); err != nil {
			t.Fatal(err)
		}
	} else if err := dp.reconcileBridgeDomains(cfg, config.Config{}); err != nil {
		t.Fatal(err)
	}
	for _, bd := range cfg.BridgeDomains {
		out, err := dp.vppctl("show", "bridge-domain", fmt.Sprint(bd.DomainID), "detail")
		if err != nil {
			t.Fatal(err)
		}
		var members []string
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) > 0 && strings.HasPrefix(fields[0], "host-edge") {
				members = append(members, fields[0])
			}
		}
		sort.Strings(members)
		if len(members) != 2 || strings.Join(members, ",") != strings.Join(bd.Members, ",") {
			t.Fatalf("bridge %d members %v want %v: %s", bd.DomainID, members, bd.Members, out)
		}
	}
}

func TestVPPVLANLive(t *testing.T) {
	if os.Getenv("VPP_TEST_VLAN") != "1" {
		t.Skip("requires VLAN lab")
	}
	path, _ := isolatedSockets(t, "ARCA_TEST_TRAFFIC_DIR")
	dp := NewVPPDataPlane()
	defer dp.Close()
	dp.binary = NewVPPSocketMonitor(path)
	ctx := t.Context()
	stats := func() VPPBinaryStats {
		st, err := dp.binary.Stats(ctx)
		if err != nil || fmt.Sprint(st.Workers) != os.Getenv("VPP_TEST_WORKERS") {
			t.Fatalf("stats %+v: %v", st, err)
		}
		return st
	}
	before := stats()
	if before.Sessions != 0 || before.Drops != 0 {
		t.Fatalf("initial state %+v", before)
	}
	for _, vid := range []string{"100", "200"} {
		for _, family := range []string{"4", "6"} {
			for _, port := range []string{"41000", "41001"} {
				allowed := (vid == "100") == (port == "41000")
				want := "received=0 leaked=0 replies=0"
				packets, drops, sessions := before.Packets+1, before.Drops+1, before.Sessions
				if allowed {
					want = "received=1 leaked=0 replies=1"
					packets++
					drops--
					sessions++
				}
				out, err := exec.CommandContext(ctx, "python3", os.Getenv("ARCA_TEST_VLAN_HELPER"), vid, family, port).CombinedOutput()
				after := stats()
				t.Logf("VLAN %s IPv%s UDP %s: %s", vid, family, port, out)
				if err != nil || strings.TrimSpace(string(out)) != want || after.Packets != packets || after.Drops != drops || after.Sessions != sessions {
					t.Fatalf("want %s stats %+v -> %+v: %v", want, before, after, err)
				}
				before = after
			}
			prefix := "10." + vid + ".0."
			if family == "6" {
				prefix = "2001:db8:" + vid + "::"
			}
			src, dst := prefix+"1", prefix+"2"
			permit, deny := "41000", "41001"
			if vid == "200" {
				permit, deny = deny, permit
			}
			for i, mode := range []string{"silent", "fin-client", "fin-server", "client", "server"} {
				port, want, drops := permit, "1", before.Drops
				if mode == "silent" {
					port, want, drops = deny, "0", before.Drops+1
				}
				sport := fmt.Sprint(42400 + i)
				cmd := exec.CommandContext(ctx, "python3", os.Getenv("ARCA_TEST_TCP_HELPER"), src, dst, want, mode, sport, src, sport, port)
				cmd.Env = append(os.Environ(), "ARCA_TEST_TCP_VLAN="+vid)
				out, err := cmd.CombinedOutput()
				after := stats()
				t.Logf("VLAN %s IPv%s TCP %s %s: %s", vid, family, port, mode, out)
				expected := fmt.Sprintf("frames=%d leaked=0\nsent=1 received=%s accepted=%s", after.Packets-before.Packets, want, want)
				if err != nil || strings.TrimSpace(string(out)) != expected || after.Drops != drops || after.Sessions != before.Sessions {
					t.Fatalf("want %s stats %+v -> %+v: %v", expected, before, after, err)
				}
				before = after
			}
		}
	}
}

// Run with scripts/vpp-api-traffic.sh in its private network namespace.
func TestVPPAPITraffic(t *testing.T) {
	path, _ := isolatedSockets(t, "ARCA_TEST_TRAFFIC_DIR")
	dp := NewVPPDataPlane()
	dp.binary = NewVPPSocketMonitor(path)
	dp.lease.path = path
	dp.blocks.path = path
	defer dp.Close()
	dp.Runner = func(string, ...string) ([]byte, error) { t.Fatal("unexpected CLI fallback"); return nil, nil }
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	stats := func() VPPBinaryStats {
		st, err := dp.binary.Stats(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	if st := stats(); fmt.Sprint(st.Workers) != os.Getenv("VPP_TEST_WORKERS") || st.Sessions != 0 || st.Drops != 0 {
		t.Fatalf("unexpected initial state: %+v", st)
	}
	wantQoS := VPPBinaryQoS{Name: "gold"}
	bridge := os.Getenv("VPP_TEST_BRIDGE") == "1"
	wantSessions := map[string]uint64{}
	for _, pair := range [][2]string{{"192.0.1.2", "192.0.2.2"}, {"2001:db8:1::2", "2001:db8:2::2"}} {
		src, dst := pair[0], pair[1]
		header := 28 // IP and UDP
		if strings.Contains(src, ":") {
			header = 48
		}
		lease := func(seconds int) {
			if err := dp.SetLease(seconds); err != nil {
				t.Fatal(err)
			}
		}
		blocks := func(list ...string) {
			if err := dp.SetBlockedSources(list); err != nil {
				t.Fatal(err)
			}
		}
		probe := func(label string, port, want int) {
			t.Helper()
			before := stats()
			out, err := exec.CommandContext(ctx, "python3", os.Getenv("ARCA_TEST_UDP_HELPER"), src, dst, fmt.Sprint(port), label).CombinedOutput()
			if err != nil {
				t.Fatalf("%s: %s %v", label, out, err)
			}
			after := stats()
			t.Logf("%s %s sent=1 received=%s want=%d VPP packets=%d->%d drops=%d->%d", src, label, strings.TrimSpace(string(out)), want, before.Packets, after.Packets, before.Drops, after.Drops)
			if strings.TrimSpace(string(out)) != fmt.Sprint(want) || after.Packets <= before.Packets ||
				(bridge && after.Packets != before.Packets+1) {
				t.Fatalf("%s delivery or ingress mismatch", label)
			}
			// Routed QoS runs at ingress. L2 sessions count Ethernet headers.
			if !bridge {
				wantQoS.Packets++
				wantQoS.Bytes += uint64(header + len(label))
				q, err := dp.binary.QoS(ctx)
				if err != nil || len(q) != 1 || q[0] != wantQoS {
					t.Fatalf("ingress: %+v want %+v: %v", q, wantQoS, err)
				}
			}
			if want == 1 {
				wantSessions[src] += uint64(header + len(label))
				if bridge {
					wantSessions[src] += 14 // untagged Ethernet
				}
			}
			wantDrops := before.Drops
			if label == "default-deny" {
				wantDrops++
			}
			if after.Drops != wantDrops {
				t.Fatalf("policy drops %d want %d", after.Drops, wantDrops)
			}
		}
		lease(-1)
		probe("permit", 41000, 1)
		blocks(src)
		probe("blocked", 41000, 0)
		blocks()
		probe("unblocked", 41000, 1)
		lease(0)
		probe("fenced", 41000, 0)
		lease(30)
		probe("renewed", 41000, 1)
		lease(1)
		// VPP compares whole seconds using now > lease_until.
		time.Sleep(2100 * time.Millisecond)
		probe("expired", 41000, 0)
		lease(-1)
		probe("standalone", 41000, 1)
		probe("default-deny", 41001, 0)
		if bridge {
			for _, tc := range []struct{ port, want, mode string }{{"41001", "0", "silent"}, {"41002", "1", "fin-client"}, {"41002", "1", "server"}} {
				sport := "42300"
				if tc.mode == "server" {
					sport = "42301"
				}
				before := stats()
				out, err := exec.CommandContext(ctx, "python3", os.Getenv("ARCA_TEST_TCP_HELPER"), src, dst, tc.want, tc.mode, sport, src, sport, tc.port).CombinedOutput()
				after := stats()
				drops := before.Drops
				if tc.want == "0" {
					drops++
				}
				if err != nil || strings.TrimSpace(string(out)) != "sent=1 received="+tc.want+" accepted="+tc.want || after.Drops != drops || after.Sessions != before.Sessions || after.Packets <= before.Packets {
					t.Fatalf("bridge TCP %s %s %+v -> %+v: %s %v", src, tc.mode, before, after, out, err)
				}
				t.Logf("bridge TCP %s %s %s", src, tc.mode, out)
			}
		}
	}
	ss, err := dp.binary.Sessions(ctx)
	if err != nil || len(ss) != 2 {
		t.Fatalf("sessions: %+v %v", ss, err)
	}
	for _, s := range ss {
		// Session creation runs after L2 rewrite. Compare the exact observed
		// byte count with CLI in TestVPPSocketLive; require at least L3 bytes here.
		if s.Packets != 4 || wantSessions[s.Src] == 0 || s.Bytes < wantSessions[s.Src] ||
			(bridge && s.Bytes != wantSessions[s.Src]) {
			t.Fatalf("unexpected counters: %+v minimum bytes=%d", s, wantSessions[s.Src])
		}
		delete(wantSessions, s.Src)
	}
	q, err := dp.binary.QoS(ctx)
	if err != nil || len(q) != 1 || (!bridge && (q[0].Packets == 0 || q[0].Bytes == 0)) {
		t.Fatalf("QoS: %+v %v", q, err)
	}
	t.Logf("sessions=%+v qos=%+v", ss, q)
}
