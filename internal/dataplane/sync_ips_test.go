package dataplane

import (
	"os"
	"strings"
	"testing"
)

func TestRenderVPPConfigSynchronousInlineIPS(t *testing.T) {
	c := transitionDataplaneConfig(t)
	for _, line := range []string{
		"set suricata enabled true",
		"set suricata eve-log /var/log/suricata/eve.json",
		"set suricata mode inline",
		"set suricata failure-policy drop",
		"set suricata inspection-timeout 750",
		"set suricata verdict-socket /run/arca-firewall/verdict.sock",
		"set suricata verdict-command /usr/local/bin/arca-verdict",
		"set security policies from-zone inside to-zone outside policy allow-web match protocol tcp destination-port 443",
		"set security policies from-zone inside to-zone outside policy allow-web then permit inspect",
		"set security policies from-zone inside to-zone outside policy allow-other match protocol tcp destination-port 80",
		"set security policies from-zone inside to-zone outside policy allow-other then permit",
	} {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	out := RenderVPPConfig(c)
	for _, want := range []string{
		"INLINE_SOCKET /run/arca-firewall/verdict.sock",
		"INLINE_TIMEOUT_MS 750",
		"INLINE_FAILURE drop",
		"INSPECT_RULE inside|outside|allow-web",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("VPP config missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "INSPECT_RULE inside|outside|allow-other") {
		t.Fatalf("non-inspected policy should not emit INSPECT_RULE:\n%s", out)
	}
	// Reactive IPS mode keeps the v0.22 behavior and emits no inline directives.
	c2 := c.Clone()
	c2.Suricata.Mode = "ips"
	out2 := RenderVPPConfig(c2)
	if strings.Contains(out2, "INLINE_SOCKET") || strings.Contains(out2, "INSPECT_RULE") {
		t.Fatalf("reactive IPS should not emit inline directives:\n%s", out2)
	}
}

func TestSynchronousInlineIPSPluginHooks(t *testing.T) {
	data, err := os.ReadFile("../../vpp-plugin/arca_fw.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, want := range []string{
		`strcmp (toks[0], "INLINE_SOCKET") == 0`,
		`strcmp (toks[0], "INLINE_TIMEOUT_MS") == 0`,
		`strcmp (toks[0], "INLINE_FAILURE") == 0`,
		`strcmp (toks[0], "INSPECT_RULE") == 0`,
		"inline_verdict_allow (",
		"inline_timeouts",
		`.path = "arca-fw show"`, `unformat (input, "inline")`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("vpp-plugin/arca_fw.c missing %q", want)
		}
	}
}

func TestAsyncInlineVerdictIsolationPluginHooks(t *testing.T) {
	data, err := os.ReadFile("../../vpp-plugin/arca_fw.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, want := range []string{
		"ARCA_VERDICT_QUEUE_MAX", "ARCA_VERDICT_CACHE_MAX",
		"arca_verdict_worker", "pthread_create", "inline_verdict_async",
		"inline_queue_drops", "verdict_gen", "INLINE_QUEUE pending=",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("vpp-plugin/arca_fw.c missing async verdict hook %q", want)
		}
	}
	// Packet paths must use the non-blocking async lookup, not the blocking helper.
	if strings.Contains(src, "!inline_verdict_allow (") {
		t.Error("packet path still calls blocking inline_verdict_allow")
	}
}

func TestFirstPacketBufferPluginHooks(t *testing.T) {
	data, err := os.ReadFile("../../vpp-plugin/arca_fw.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, want := range []string{
		"ARCA_IPS_BUFFER_MAX_PACKETS", "ARCA_IPS_BUFFER_MAX_BYTES",
		"ips_buffer_clear", "ips_buffer_store", "ips_buffer_release_allowed",
		"ips_buffer_reclaim", "ips_buffer_drops", "ips_buffer_expired",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("vpp-plugin/arca_fw.c missing first-packet buffer hook %q", want)
		}
	}
}

func TestParallelInlineVerdictWorkersPluginHooks(t *testing.T) {
	data, err := os.ReadFile("../../vpp-plugin/arca_fw.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, want := range []string{
		"ARCA_VERDICT_WORKERS 4", "verdict_threads[ARCA_VERDICT_WORKERS]",
		"verdict_workers_started", "pthread_create (&fw_main.verdict_threads[vi]",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("vpp-plugin/arca_fw.c missing parallel verdict hook %q", want)
		}
	}
}

func TestVerdictIndexingAndWorkerFailurePolicyPluginHooks(t *testing.T) {
	data, err := os.ReadFile("../../vpp-plugin/arca_fw.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, want := range []string{
		"ARCA_VERDICT_BUCKETS 256", "verdict_key_hash",
		"verdict_publish", "verdict_lookup", "verdict_read",
		"sem_post (&worker->ready)", "sem_wait (&w->ready)",
		"Worker startup failure must apply failure policy",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("vpp-plugin/arca_fw.c missing verdict index hook %q", want)
		}
	}
	start := strings.Index(src, "inline_verdict_async (u8 family")
	end := strings.Index(src[start:], "\n}\n")
	if start < 0 || end < 0 {
		t.Fatal("inline_verdict_async not found")
	}
	body := src[start : start+end]
	if strings.Contains(body, "inline_verdict_allow (") {
		t.Error("inline_verdict_async still falls back to synchronous socket I/O")
	}
}

func TestFirstPacketBufferVPPLivePathHooks(t *testing.T) {
	data, err := os.ReadFile("../../vpp-plugin/arca_fw.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, want := range []string{
		"ips_first_packet_gate", "ips_buffer_store", "ips_buffer_release_allowed",
		"ips_buffer_reclaim", "ips_buffer_resumed",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("vpp plugin missing live first-packet buffer hook %q", want)
		}
	}
	// All four routed/bridged IPv4/IPv6 inspection paths use the gate.
	if n := strings.Count(src, "!ips_first_packet_gate (vm, b, "); n != 4 {
		t.Errorf("expected 4 routed/bridged gate call sites, got %d", n)
	}
}

func TestIPSPendingDeniedDistinctionAndSnapshotHooks(t *testing.T) {
	data, err := os.ReadFile("../../vpp-plugin/arca_fw.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, want := range []string{
		"return -1;", "explicit deny: never buffer or forward",
		"pending (-1): retain first packet within bounded buffer/time limits",
		"arca_fw_api_snapshot_stats", "arca_fw_api_snapshot_sessions", "arca_fw_api_snapshot_qos",
		"arca_ips_held_t", "ips_buffer_now_ms", "ips_buffer_reclaim (vm, w, h)",
		"ips_buffer_store (vm, b,", "ips_buffer_release_allowed (vm, w, h)",
		"arca_ips_worker_t", "vlib_put_frame_to_node", "vlib_get_thread_index ()",
		"vlib_buffer_get_current (b)", "ARCA_IPS_BUFFER_MAX_PACKET_BYTES",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("vpp plugin missing pending/snapshot hook %q", want)
		}
	}
	handler, err := os.ReadFile("../../vpp-plugin/arca_fw_api_handlers.c")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"arca_fw_api_snapshot_stats", "arca_fw_api_snapshot_sessions", "arca_fw_api_snapshot_qos",
		"VL_API_ARCA_FW_SESSIONS_DETAILS", "VL_API_ARCA_FW_QOS_DETAILS",
		"setup_message_id_table", "#include \"arca_fw.api.c\"",
		"VL_API_ARCA_FW_STATS_REPLY + arca_fw_base_msg_id",
	} {
		if !strings.Contains(string(handler), want) {
			t.Errorf("API handlers missing snapshot/send hook %q", want)
		}
	}
}
