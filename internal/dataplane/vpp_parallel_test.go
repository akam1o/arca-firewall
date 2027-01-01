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
