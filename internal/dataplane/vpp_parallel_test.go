package dataplane

import (
	"os"
	"strings"
	"testing"
)

func TestVPPParallelSessionNATAndQoSPluginHooks(t *testing.T) {
	data, err := os.ReadFile("../../vpp-plugin/arca_fw.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, want := range []string{
		"hash_locks[ARCA_NUM_SHARDS]",
		"nat_port_locks[ARCA_NUM_SHARDS]",
		"hash_stripe (const arca_key_t *k)",
		"nat_port_stripe (u32 ip, u8 proto, u16 vrf)",
		"nat_port_hint",
		"clib_spinlock_lock (&fw_main.hash_locks[stripe])",
		"clib_spinlock_lock (&fw_main.nat_port_locks[stripe])",
		"__atomic_load_n (&fw_main.qos_enabled, __ATOMIC_RELAXED)",
		"__atomic_store_n (&fw_main.qos_enabled",
		"for (int li = 0; li < ARCA_NUM_SHARDS; li++)",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("vpp plugin missing parallel processing hook %q", want)
		}
	}
	if strings.Contains(src, "clib_spinlock_lock (&fw_main.hash_lock)") {
		t.Error("global hash_lock still used for session lookups")
	}
	if strings.Contains(src, "clib_spinlock_lock (&fw_main.nat_port_lock)") {
		t.Error("global nat_port_lock still used for NAT port allocation")
	}
}

func TestParallelQoSPerClassLocksPluginHooks(t *testing.T) {
	data, err := os.ReadFile("../../vpp-plugin/arca_fw.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, want := range []string{
		"qos_class_locks[ARCA_MAX_QOS_CLASSES]",
		"clib_spinlock_lock (&fw_main.qos_class_locks[idx])",
		"clib_spinlock_unlock (&fw_main.qos_class_locks[idx])",
		"for (int qli = 0; qli < ARCA_MAX_QOS_CLASSES; qli++)",
		"Configuration arrays are immutable while packet paths hold shard locks",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("vpp plugin missing parallel QoS hook %q", want)
		}
	}
	// qos_apply must not take the global qos_lock (classification is lock-free;
	// rate control uses per-class locks).
	start := strings.Index(src, "qos_apply (vlib_main_t")
	end := strings.Index(src[start:], "\n}\n")
	if start < 0 || end < 0 {
		t.Fatal("qos_apply function not found")
	}
	body := src[start : start+end]
	if strings.Contains(body, "clib_spinlock_lock (&fw_main.qos_lock)") {
		t.Error("qos_apply still takes global qos_lock")
	}
}

func TestVPPFastPathLockContentionAndPerWorkerOptimizations(t *testing.T) {
	data, err := os.ReadFile("../../vpp-plugin/arca_fw.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, want := range []string{
		"CLIB_CACHE_LINE_ALIGN_MARK (cacheline0)",
		"arca_worker_stats_t",
		"fw_collect_worker_stats",
		"clib_spinlock_trylock (&sh->lock)",
		"u16 nexts_buf[VLIB_FRAME_SIZE]",
		"vlib_prefetch_buffer_header (pb, LOAD)",
		"vlib_prefetch_buffer_data (pb, LOAD)",
		"fw_owner_shard_hint4",
		"fw_owner_shard_hint6",
		"n_blocks_active",
		"n_flow_blocks_active",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("vpp-plugin/arca_fw.c missing fast-path optimization %q", want)
		}
	}
	// hash_lookup must use VPP bihash lock-free search without taking hash_locks.
	start := strings.Index(src, "hash_lookup (const arca_key_t *k, u64 *value)")
	if start < 0 {
		t.Fatal("hash_lookup not found")
	}
	end := strings.Index(src[start:], "\n}\n")
	if end < 0 {
		t.Fatal("hash_lookup end not found")
	}
	if strings.Contains(src[start:start+end], "clib_spinlock_lock") {
		t.Error("hash_lookup should be lock-free via clib_bihash_search_40_8")
	}
}

func TestVPPBlockRWLockPerWorkerEventsQoSCursorAndNonBlockingIPS(t *testing.T) {
	cData, err := os.ReadFile("../../vpp-plugin/arca_fw.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(cData)
	for _, want := range []string{
		"clib_rwlock_t block_lock",
		"clib_rwlock_init (&fw_main.block_lock)",
		"clib_rwlock_reader_lock (&fw_main.block_lock)",
		"clib_rwlock_writer_lock (&fw_main.block_lock)",
		"arca_worker_events_t",
		"fw_event_cmp_seq",
		"pthread_mutex_trylock (&fw_main.verdict_mu)",
		"u8 tmp_data[ARCA_IPS_BUFFER_MAX_PACKET_BYTES]",
		"arca_fw_qos_cursor_t *cursor",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("vpp-plugin/arca_fw.c missing %q", want)
		}
	}
	// block_add/block_del/show_blocks must not stall all 64 shards with lock_all_shards.
	for _, fn := range []string{"block_add (const char *text)", "block_del (const char *text)", "show_blocks (vlib_main_t *vm)", "flow_block_add (", "show_flow_blocks (vlib_main_t *vm)"} {
		s := strings.Index(src, fn)
		if s < 0 {
			t.Fatalf("%s not found", fn)
		}
		e := strings.Index(src[s:], "\n}\n")
		if e < 0 {
			t.Fatalf("%s end not found", fn)
		}
		if strings.Contains(src[s:s+e], "lock_all_shards") {
			t.Errorf("%s still calls lock_all_shards", fn)
		}
	}
	// inline_verdict_async must use non-blocking trylock, not blocking pthread_mutex_lock.
	vs := strings.Index(src, "inline_verdict_async (u8 family")
	ve := strings.Index(src[vs:], "\n}\n")
	if strings.Contains(src[vs:vs+ve], "pthread_mutex_lock") {
		t.Error("inline_verdict_async still calls blocking pthread_mutex_lock")
	}
	// qos_dump handler must stream via cursor.
	hData, err := os.ReadFile("../../vpp-plugin/arca_fw_api_handlers.c")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(hData), "arca_fw_qos_cursor_t cursor") {
		t.Error("arca_fw_api_handlers.c qos_dump missing cursor streaming")
	}
}
