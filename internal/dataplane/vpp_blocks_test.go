package dataplane

import (
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"testing"
	"time"

	fw "github.com/akam1o/arca-firewall/internal/binapi/arca_fw"
)

func blockHosts(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("10.1.%d.%d", i/256, i%256)
	}
	return out
}

func TestFlowValidationBeforeClear(t *testing.T) {
	dp := VPPDataPlane{Runner: func(string, ...string) ([]byte, error) { t.Fatal("changed existing list"); return nil, nil }}
	b := FlowBlock{Proto: "udp", Src: "192.0.2.1", Dst: "192.0.2.2", SrcPort: 65535}
	for _, bad := range []FlowBlock{{Src: b.Src, Dst: "::1"}, {Src: b.Src, Dst: b.Dst, SrcPort: -1}, {Src: b.Src, Dst: b.Dst, DstPort: 65536}, {Src: b.Src, Dst: b.Dst, Proto: "bad"}} {
		if dp.SetFlowBlocks([]FlowBlock{b, bad}) == nil {
			t.Fatal("accepted invalid flow")
		}
	}
	dp.flows = &writeSocket{path: t.TempDir() + "/missing"}
	if dp.SetFlowBlocks(nil) == nil {
		t.Fatal("missing API socket")
	}
	entries, err := flowEntries([]FlowBlock{b, b})
	if err != nil || len(entries) != 1 || entries[0].Sport != 65535 {
		t.Fatal(entries, err)
	}
}

func TestBlockValidationBeforeClear(t *testing.T) {
	dp := VPPDataPlane{Runner: func(string, ...string) ([]byte, error) { t.Fatal("changed existing list"); return nil, nil }}
	for _, sources := range [][]string{{"192.0.2.1", "bad"}, {"::1/129"}, {"fe80::1%eth0"}, {"192.0.2.1/"}, blockHosts(4097)} {
		if dp.SetBlockedSources(sources) == nil {
			t.Fatal("invalid input accepted")
		}
	}
	blocks, err := sourceBlocks([]string{"2001:db8::1/64", "192.0.2.1/25", "192.0.2.127/25", "::1"})
	if err != nil || len(blocks) != 3 || blocks[0].Family != 4 || blocks[0].Addr[3] != 0 || blocks[1].Prefix != 64 || blocks[2].Addr[15] != 1 {
		t.Fatalf("%+v %v", blocks, err)
	}
}

// Replaces and clears the source list on a disposable VPP only.
func TestVPPBlocksLive(t *testing.T) {
	apiPath, cliPath := isolatedSockets(t, "ARCA_TEST_ISOLATED_BLOCKS_DIR")
	dp := NewVPPDataPlane()
	dp.blocks.path = apiPath
	defer dp.Close()
	dp.Runner = func(string, ...string) ([]byte, error) { t.Fatal("unexpected CLI fallback"); return nil, nil }
	cli := &VPPDataPlane{Runner: func(_ string, args ...string) ([]byte, error) {
		return exec.Command("vppctl", append([]string{"-s", cliPath}, args...)...).CombinedOutput()
	}}
	dp.flows.path = apiPath
	flows := make([]FlowBlock, 1025)
	for i := range flows {
		flows[i] = FlowBlock{Proto: "udp", Src: "192.0.2.1", Dst: "192.0.2.2", SrcPort: i + 1, DstPort: 443}
	}
	if err := dp.SetFlowBlocks(flows[:1024]); err != nil {
		t.Fatal(err)
	}
	if dp.SetFlowBlocks(flows) == nil {
		t.Fatal("accepted excess flows")
	}
	readFlows := func(n int) {
		t.Helper()
		out, err := cli.Runner("", "arca-fw", "show", "flow-blocks")
		if err != nil || strings.Count(string(out), "FLOW ") != n || !strings.HasSuffix(strings.TrimSpace(string(out)), "END") {
			t.Fatalf("expected %d flows: %v (%d bytes)", n, err, len(out))
		}
	}
	readFlows(1024)
	if err := dp.SetFlowBlocks(nil); err != nil {
		t.Fatal(err)
	}
	readFlows(0)
	for _, backend := range []struct {
		name string
		dp   *VPPDataPlane
	}{{"CLI", cli}, {"API", dp}} {
		start := time.Now()
		if err := backend.dp.SetFlowBlocks(flows[:100]); err != nil {
			t.Fatal(err)
		}
		elapsed := time.Since(start)
		readFlows(100)
		t.Logf("%s replace 100 flows: %s", backend.name, elapsed)
		if err := backend.dp.SetFlowBlocks(nil); err != nil {
			t.Fatal(err)
		}
		readFlows(0)
	}
	check := func(want ...string) {
		t.Helper()
		out, err := cli.Runner("", "arca-fw", "show", "blocks")
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(string(out), "\r", "")), "\n")
		if lines[len(lines)-1] != "END" {
			t.Fatalf("missing END: %d lines", len(lines))
		}
		got := lines[:len(lines)-1]
		sort.Strings(got)
		expected := make([]string, len(want))
		for i, s := range want {
			expected[i] = "BLOCK " + s
		}
		sort.Strings(expected)
		if strings.Join(got, "\n") != strings.Join(expected, "\n") {
			t.Fatalf("CLI block contents differ: got %d want %d", len(got), len(expected))
		}
	}
	check()
	defer func() {
		if err := cli.SetBlockedSources(nil); err != nil {
			t.Error(err)
		}
	}()
	set := func(sources ...string) {
		t.Helper()
		if err := dp.SetBlockedSources(sources); err != nil {
			t.Fatal(err)
		}
	}
	set("192.0.2.129/25", "192.0.2.130/25", "2001:db8::1/64", "::1")
	check("192.0.2.128/25", "2001:db8::/64", "::1")
	bad, _ := sourceBlocks([]string{"192.0.2.1", "::1"})
	bad[1].Prefix = 129
	var reply fw.ArcaFwReplaceBlocksReply
	sent, err := dp.blocks.invoke(&fw.ArcaFwReplaceBlocks{Count: 2, Blocks: bad}, &reply)
	if !sent || err != nil || reply.Retval == 0 || reply.Applied != 0 {
		t.Fatalf("invalid batch: %+v %v", reply, err)
	}
	check("192.0.2.128/25", "2001:db8::/64", "::1")
	hosts := blockHosts(4096)
	set(hosts...)
	check(hosts...)
	set()
	check()
	for _, tc := range []struct {
		name   string
		target *VPPDataPlane
	}{{"CLI", cli}, {"API", dp}} {
		start := time.Now()
		for i := 0; i < 100; i++ {
			if err := tc.target.SetBlockedSources(hosts[i : i+4]); err != nil {
				t.Fatal(err)
			}
		}
		t.Logf("%s 100 replacements of 4 hosts: %s", tc.name, time.Since(start))
		check(hosts[99:103]...)
	}
}
