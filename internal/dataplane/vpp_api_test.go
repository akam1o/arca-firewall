package dataplane

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"
)

type fakeRPC struct {
	stats    VPPBinaryStatsReply
	sessions []VPPBinarySession
	calls    []string
	err      error
}

func (f *fakeRPC) Call(ctx context.Context, method string, req, resp any) error {
	f.calls = append(f.calls, method)
	if f.err != nil {
		return f.err
	}
	switch method {
	case "arca_fw_stats":
		*(resp.(*VPPBinaryStatsReply)) = f.stats
	case "arca_fw_sessions_dump":
		*(resp.(*[]VPPBinarySession)) = f.sessions
	}
	return nil
}

func TestVPPAPIAndGoVPPCompatibleReader(t *testing.T) {
	apiData, err := os.ReadFile("../../vpp-plugin/arca_fw.api")
	if err != nil {
		t.Fatal(err)
	}
	api := string(apiData)
	for _, want := range []string{
		"define arca_fw_stats", "define arca_fw_stats_reply",
		"define arca_fw_sessions_dump", "define arca_fw_sessions_details",
		"define arca_fw_qos_dump",
	} {
		if !strings.Contains(api, want) {
			t.Errorf("arca_fw.api missing %q", want)
		}
	}
	if _, err := os.Stat("../../vpp-plugin/arca_fw_api_handlers.c"); err != nil {
		t.Fatalf("missing API handler source: %v", err)
	}
	rpc := &fakeRPC{
		stats: VPPBinaryStatsReply{Workers: 4, Shards: 64, Packets: 100, Drops: 3, Sessions: 5},
		sessions: []VPPBinarySession{{
			Protocol: 6, SrcPort: 40000, DstPort: 443, TransSrcPort: 40000, TransDstPort: 443,
			Src:      [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 10},
			Dst:      [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 198, 51, 100, 10},
			TransSrc: [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 10},
			TransDst: [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 198, 51, 100, 10},
			RuleKey:  "trust|untrust|allow-web", Expires: 60,
		}},
	}
	reader := NewVPPRPCReader(rpc)
	mon := NewVPPBinaryMonitor(func() (VPPBinaryReader, error) { return reader, nil })
	defer mon.Close()
	stats, err := mon.Stats(context.Background())
	if err != nil || stats.Workers != 4 || stats.Sessions != 5 || stats.Packets != 100 {
		t.Fatalf("stats: %+v %v", stats, err)
	}
	sessions, err := mon.Sessions(context.Background())
	if err != nil || len(sessions) != 1 || sessions[0].Protocol != "tcp" || sessions[0].Src != "192.0.2.10" || sessions[0].Dst != "198.51.100.10" || sessions[0].Rule != "trust|untrust|allow-web" {
		t.Fatalf("sessions: %+v %v", sessions, err)
	}
	for _, want := range []string{"arca_fw_stats", "arca_fw_sessions_dump"} {
		found := false
		for _, c := range rpc.calls {
			if c == want {
				found = true
			}
		}
		if !found {
			t.Errorf("RPC call missing %q: %v", want, rpc.calls)
		}
	}
}

func TestVPPAPIHandlerBuildIntegrationAndQoSComparison(t *testing.T) {
	cmake, err := os.ReadFile("../../vpp-plugin/CMakeLists.txt")
	if err != nil {
		t.Fatal(err)
	}
	cm := string(cmake)
	for _, want := range []string{"API_FILES arca_fw.api", "arca_fw_api_handlers.c", "ARCA_FW_HAVE_GENERATED_API"} {
		if !strings.Contains(cm, want) {
			t.Errorf("CMakeLists missing API build integration %q", want)
		}
	}
	handlers, err := os.ReadFile("../../vpp-plugin/arca_fw_api_handlers.c")
	if err != nil {
		t.Fatal(err)
	}
	hs := string(handlers)
	for _, want := range []string{
		"vl_api_arca_fw_stats_t_handler", "vl_api_arca_fw_sessions_dump_t_handler",
		"vl_api_arca_fw_qos_dump_t_handler", "VL_API_ARCA_FW_SESSIONS_DETAILS",
		"VL_API_ARCA_FW_QOS_DETAILS", "arca_fw_base_msg_id", "setup_message_id_table",
		"#include \"arca_fw.api.c\"", "VLIB_INIT_FUNCTION",
	} {
		if !strings.Contains(hs, want) {
			t.Errorf("API handlers missing %q", want)
		}
	}
	for _, bad := range []string{"VLIB_API_INIT_FUNCTION", "skeleton"} {
		if strings.Contains(hs, bad) {
			t.Errorf("API handlers still contain %q", bad)
		}
	}
	rpc := &qosRPC{}
	reader := NewVPPRPCReader(rpc)
	qos, err := reader.QoS(context.Background())
	if err != nil || len(qos) != 1 || qos[0].Name != "voice" || qos[0].Drops != 2 {
		t.Fatalf("QoS read: %+v %v", qos, err)
	}
	if len(rpc.calls) != 1 || rpc.calls[0] != "arca_fw_qos_dump" {
		t.Fatalf("QoS RPC calls: %v", rpc.calls)
	}
	// CLI show qos equivalence.
	cliQoS, ok := ParseVPPShowQoS("QOS voice 10 2000 2\nEND\n")
	if !ok || len(cliQoS) != 1 || cliQoS[0] != qos[0] {
		t.Fatalf("QoS CLI comparison: %+v %v", cliQoS, ok)
	}
}

type qosRPC struct{ calls []string }

func (q *qosRPC) Call(ctx context.Context, method string, req, resp any) error {
	q.calls = append(q.calls, method)
	if method == "arca_fw_qos_dump" {
		*(resp.(*[]VPPBinaryQoS)) = []VPPBinaryQoS{{Name: "voice", Packets: 10, Bytes: 2000, Drops: 2}}
	}
	return nil
}

func TestVPPBinaryQoSMonitorReconnectAndCLICompare(t *testing.T) {
	base := []VPPBinaryQoS{{Name: "voice", Packets: 10, Bytes: 2000, Drops: 2}, {Name: "bulk", Packets: 5, Bytes: 9000, Drops: 0}}
	r1 := &fakeBinaryReader{stats: VPPBinaryStats{Workers: 2}, qos: base}
	r2 := &fakeBinaryReader{stats: VPPBinaryStats{Workers: 2}, qos: base}
	var mu sync.Mutex
	created := 0
	mon := NewVPPBinaryMonitor(func() (VPPBinaryReader, error) {
		mu.Lock()
		defer mu.Unlock()
		created++
		if created == 1 {
			return r1, nil
		}
		return r2, nil
	})
	defer mon.Close()
	got, err := mon.QoS(context.Background())
	if err != nil || len(got) != 2 {
		t.Fatalf("qos: %+v %v", got, err)
	}
	cli, ok := ParseVPPShowQoS("QOS voice 10 2000 2\nQOS bulk 5 9000 0\nEND\n")
	if !ok {
		t.Fatal("CLI QoS parse failed")
	}
	if match, diff := CompareVPPBinaryQoSWithCLI(got, cli); !match {
		t.Fatalf("QoS binary/CLI mismatch: %s", diff)
	}
	// VPP restart: first read errors and monitor reconnects to r2.
	r1.failNext = true
	got, err = mon.QoS(context.Background())
	if err != nil || len(got) != 2 {
		t.Fatalf("qos after reconnect: %+v %v", got, err)
	}
	reconnects, readErrors, _ := mon.MonitorCounters()
	if reconnects != 1 || readErrors != 1 || !r1.closed || created != 2 {
		t.Fatalf("reconnect counters: %d %d %v %d", reconnects, readErrors, r1.closed, created)
	}
	// Content difference with equal class counts must not match.
	bad := append([]VPPBinaryQoS(nil), got...)
	bad[0].Packets++
	if match, _ := CompareVPPBinaryQoSWithCLI(bad, cli); match {
		t.Fatal("different QoS content should not match")
	}
}

func TestVPPBinaryAPILiveValidationScriptsAndExperimentalDocs(t *testing.T) {
	apiScript, err := os.ReadFile("../../scripts/vpp-binary-api-validation.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"show plugins", "arca_fw_stats", "arca_fw_sessions_dump", "arca_fw_qos_dump", "show api message-table", "github.com/FDio/govpp"} {
		if !strings.Contains(string(apiScript), want) {
			t.Errorf("binary API validation script missing %q", want)
		}
	}
	ipsScript, err := os.ReadFile("../../scripts/vpp-ips-live-validation.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"arca-fw show inline", "arca-fw show datapath", "ARCA_VPP_IPS_TEST_CMD", "SKIP:"} {
		if !strings.Contains(string(ipsScript), want) {
			t.Errorf("IPS live validation script missing %q", want)
		}
	}
	doc, err := os.ReadFile("../../docs/vpp-binary-api.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"v0.48.25", "Experimental", "NOT_RUN", "setup_message_id_table", "vl_api_arca_fw_stats_t_handler", "L3"} {
		if !strings.Contains(string(doc), want) {
			t.Errorf("binary API doc missing %q", want)
		}
	}
}
