/*
 * arca-firewall VPP plugin
 *
 * Stateful IPv4/IPv6 zone-pair firewall and IPv4 NAT (SNAT, DNAT, static NAT) for VPP.
 * Control plane loads a generated text configuration with the CLI command
 * "arca-fw load <path>" and reads counters/sessions with "arca-fw show ...".
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdint.h>
#include <time.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <pthread.h>
#include <semaphore.h>
#include <arpa/inet.h>

#include <vlib/vlib.h>
#include <vppinfra/crypto/sha2.h>
#include <vnet/vnet.h>
#include <vnet/plugin/plugin.h>
#include <vnet/interface.h>
#include <vnet/feature/feature.h>
#include <vnet/fib/fib_table.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/ip6_packet.h>
#include <vnet/ip/ip4_inlines.h>
#include <vnet/ip/ip_packet.h>
#include <vnet/ip/ip.h>
#include <vnet/udp/udp.h>
#if __has_include(<vnet/l2/l2_in_out_feat_arc.h>)
#include <vnet/l2/l2_in_out_feat_arc.h>
#else
/* VPP 26.10 exports this symbol but omits its header from vpp-dev. */
extern int vnet_l2_feature_enable_disable (const char *, const char *, u32,
                                            int, void *, u32);
#endif
#include <vnet/tcp/tcp.h>
#include <vpp/app/version.h>
#include <vppinfra/lock.h>
#include <vppinfra/bihash_40_8.h>
#include <vppinfra/bihash_template.h>
#include <vppinfra/bihash_template.c>

#include "arca_fw_snapshot.h"

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "arca-firewall stateful firewall and NAT",
};

#define ARCA_MAX_ZONES 64
#define ARCA_MAX_ZONE_NAME 48
#define ARCA_MAX_LSYS 32
#define ARCA_MAX_LSYS_NAME 20
#define ARCA_MAX_RULES 4096
#define ARCA_MAX_NAT 256
#define ARCA_MAX_CIDRS 128
#define ARCA_MAX_SESSIONS 100000
#define ARCA_POLICY_BUCKETS 256
#define ARCA_MAX_IFACES 1024
#define ARCA_NUM_SHARDS 64
#define ARCA_SHARD_BITS 8

#define ARCA_KEY_RULE 128
#define ARCA_KEY_NAT 64

/* Application identification. A rule that names applications makes the
 * answer for a flow depend on its first bytes. */
#define ARCA_APP_UNKNOWN 1
#define ARCA_APP_HTTP 2
#define ARCA_APP_SSL 3
#define ARCA_APP_SSH 4
#define ARCA_APP_DNS 5
#define ARCA_APP_QUIC 6
#define ARCA_APP_NTP 7
#define ARCA_APP_MAX 8
#define ARCA_APP_ALL 0xfeu
#define ARCA_APP_BIT(a) (1u << (a))
#define ARCA_APP_TCP (ARCA_APP_BIT (ARCA_APP_UNKNOWN) | ARCA_APP_BIT (ARCA_APP_HTTP) | \
                      ARCA_APP_BIT (ARCA_APP_SSL) | ARCA_APP_BIT (ARCA_APP_SSH) | \
                      ARCA_APP_BIT (ARCA_APP_DNS))
#define ARCA_APP_UDP (ARCA_APP_BIT (ARCA_APP_UNKNOWN) | ARCA_APP_BIT (ARCA_APP_DNS) | \
                      ARCA_APP_BIT (ARCA_APP_QUIC) | ARCA_APP_BIT (ARCA_APP_NTP))
#define ARCA_APP_HEAD 16
#define ARCA_APP_STATE_PENDING 1
#define ARCA_APP_STATE_FINAL 2
_Static_assert (ARCA_APP_MAX == ARCA_FW_APPLICATIONS, "application table size");

static const char *const arca_app_names[ARCA_APP_MAX] = {
  "-", "junos:UNKNOWN", "junos:HTTP", "junos:SSL", "junos:SSH", "junos:DNS", "junos:QUIC", "junos:NTP",
};

typedef struct {
  u8 family; /* 4 or 6 */
  u8 prefix;
  u8 addr[16];
} arca_cidr_t;

typedef struct {
  int any;
  int none;
  int count;
  arca_cidr_t list[ARCA_MAX_CIDRS];
} arca_cidr_set_t;

typedef struct {
  u32 max_sessions;
  u32 session_rate;
  u32 session_burst;
  u32 packet_rate;
  u32 packet_burst;
  u8 anti_spoof;
  arca_cidr_set_t allowed_sources;
  u64 session_tokens;
  u64 packet_tokens;
  u32 session_last;
  u32 packet_last;
  u64 session_limit_drops;
  u64 rate_drops;
  u64 packet_drops;
  u64 spoof_drops;
} arca_zone_protect_t;

typedef struct {
  u32 syn_flood_threshold;
  u32 ip_sweep_threshold;
  u32 udp_flood_threshold;
  u32 flags;
  u32 active;
  u64 syn_tokens;
  u64 sweep_tokens;
  u64 udp_tokens;
  u32 syn_last;
  u32 sweep_last;
  u32 udp_last;
  u64 drops;
} arca_screen_t;

typedef struct {
  char key[ARCA_KEY_RULE];
  u8 from_zone;
  u8 to_zone;
  u8 action; /* 1 permit, 0 deny */
  u8 proto;  /* 6 tcp, 17 udp, 1 icmp, 0 any */
  u16 dport; /* 0 any */
  arca_cidr_set_t src;
  arca_cidr_set_t dst;
  u8 inspect;
  u32 apps; /* ARCA_APP_BIT of each application, 0 when the rule names none */
  u64 hits;
} arca_rule_t;

enum {
  ARCA_NAT_SNAT = 1,
  ARCA_NAT_DNAT = 2,
  ARCA_NAT_STATIC = 3,
  ARCA_NAT_TWICE = 4,
};

typedef struct {
  char name[ARCA_KEY_NAT];
  u8 kind;
  u8 from_zone;
  u8 to_zone;
  u8 proto;
  u16 dport;
  arca_cidr_set_t src;
  arca_cidr_set_t dst;
  u32 translate_ip;
  u32 translate_ip2;
  u32 pool_ips[16];
  int pool_count;
  u16 port_start;
  u16 port_end;
  u16 translate_port;
  u32 internal_ip;
  u32 external_ip;
  u8 internal_zone;
  u8 external_zone;
  u8 to_iface; /* source NAT to the address of the output interface */
  u64 attempts;
} arca_nat_t;

typedef struct {
  char name[ARCA_KEY_NAT];
  u8 from_zone;
  u8 to_zone;
  u16 block_size;
  u32 inside_start;
  u32 inside_end;
  u32 outside_start;
  u32 outside_end;
} arca_cgnat_t;

typedef struct {
  u8 used;
  u8 family;
  u8 proto;
  u8 from_zone;
  u8 to_zone;
  u8 nat_flags;
  u8 seen_reply;
  u8 pending;
  u8 fin_seen;
  u8 fin_acked;
  u32 fin_end[2];
  u8 nat_port_claimed;
  u8 lsys; /* logical system charged for the session, 0 root */
  u32 gen;
  u16 from_vrf;
  u16 to_vrf;
  u16 pbr_table;
  u16 nat_rule;
  u32 o_src, o_dst, t_src, t_dst;
  u8 o_src6[16], o_dst6[16], t_src6[16], t_dst6[16];
  u16 o_sport, o_dport, t_sport, t_dport;
  u64 packets;
  u64 bytes;
  u64 last_seen;
  u32 timeout;
  /* While pending, rule_key names the first candidate and the session has
   * produced neither a hit nor an event. The first bytes of each direction
   * are kept by sequence number until they name the application. */
  u8 app;
  u8 app_state;
  u8 app_isn_set;
  u8 app_have[2];
  u32 app_isn[2];
  u8 app_head[2][ARCA_APP_HEAD];
  char rule_key[ARCA_KEY_RULE];
  char nat_name[ARCA_KEY_NAT];
} arca_session_t;

#define ARCA_MAX_EVENTS 1024
#define ARCA_MAX_BLOCKS 4096
#define ARCA_MAX_FLOW_BLOCKS 1024
#define ARCA_MAX_IPSEC_LOCAL 64
#define ARCA_MAX_PBR 256
#define ARCA_MAX_CGNAT 128
#define ARCA_MAX_QOS_CLASSES 32
#define ARCA_MAX_QOS_CLASSIFIERS 128
#define ARCA_VERDICT_QUEUE_MAX 256
#define ARCA_VERDICT_CACHE_MAX 1024
#define ARCA_VERDICT_WORKERS 4
#define ARCA_VERDICT_BUCKETS 256
#define ARCA_CLEANUP_BATCH 32
#define ARCA_MAX_WORKERS 64
#define ARCA_IPS_BUFFER_MAX_PACKETS 64
#define ARCA_IPS_BUFFER_MAX_BYTES 262144
#define ARCA_IPS_BUFFER_MAX_PACKET_BYTES 2048

typedef struct {
  u8 used;
  u8 family;
  u8 prefix;
  u8 addr[16];
} arca_block_t;

typedef struct {
  u8 used;
  u8 family;
  u8 proto;
  u16 sport;
  u16 dport;
  u8 src[16];
  u8 dst[16];
} arca_flow_block_t;

typedef struct {
  u8 family;
  u8 local[16];
  u8 remote[16];
} arca_ipsec_local_t;

typedef struct {
  char name[32];
  u8 queue;
  u8 priority;
  u8 has_dscp;
  u8 dscp;
  u32 rate_kbps;
  u32 burst_bytes;
  u32 police_rate_kbps;
  u32 police_burst_bytes;
  u32 queue_limit;
  u64 tokens;
  u64 police_tokens;
  u64 last_us;
  u64 police_last_us;
  u64 packets;
  u64 bytes;
  u64 drops;
} arca_qos_class_t;

typedef struct {
  char name[32];
  u8 proto;
  u16 dport;
  arca_cidr_set_t src;
  arca_cidr_set_t dst;
  u8 has_dscp;
  u8 dscp;
  char class_name[32];
  int class_idx;
} arca_qos_classifier_t;

typedef struct {
  u8 family;
  u8 proto;
  u16 sport;
  u16 dport;
  u8 src[16];
  u8 dst[16];
  char rule_key[ARCA_KEY_RULE];
} arca_verdict_key_t;

typedef struct {
  u32 bi, dst, shard;
  u16 dport, pbr_table;
  char nat_name[ARCA_KEY_NAT];
} arca_ips_dnat_t;

typedef struct {
  arca_verdict_key_t key;
  arca_ips_dnat_t dnat;
  u32 stored_ms, worker, len, bi, node_index;
  u8 used, retry, from_zone, to_zone;
} arca_ips_held_t;

typedef struct {
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline);
  u32 count, bytes, last_poll;
  u32 dispatch_count;
  arca_ips_dnat_t dispatch[ARCA_IPS_BUFFER_MAX_PACKETS];
  arca_ips_held_t slots[ARCA_IPS_BUFFER_MAX_PACKETS];
} arca_ips_worker_t;

static arca_ips_worker_t ips_workers[ARCA_MAX_WORKERS];

/* Readers may race reuse. All shared snapshot words are atomic, even
 * when a changed sequence will cause the reader to discard the copy. */
typedef struct {
  arca_verdict_key_t key;
  u32 gen, deadline;
  int verdict;
} arca_verdict_record_t;

typedef struct {
  u64 seq;
  u32 words[sizeof (arca_verdict_record_t) / sizeof (u32)];
} arca_verdict_snapshot_t;
_Static_assert (sizeof (arca_verdict_record_t) % 4 == 0 &&
                __atomic_always_lock_free (8, 0) && __atomic_always_lock_free (4, 0),
                "atomic verdict snapshots required");

typedef struct {
  arca_verdict_snapshot_t record;
  char path[256], fz[ARCA_MAX_ZONE_NAME], tz[ARCA_MAX_ZONE_NAME];
  u32 timeout;
  int failure_drop;
} arca_verdict_pending_t;

/* Each socket worker owns a disjoint set of hash buckets and slots. */
#define ARCA_QUEUE_PER_WORKER (ARCA_VERDICT_QUEUE_MAX / ARCA_VERDICT_WORKERS)
#define ARCA_QUEUE_EPOCH (4ULL * ARCA_VERDICT_BUCKETS)
_Static_assert (ARCA_VERDICT_QUEUE_MAX % ARCA_VERDICT_WORKERS == 0 &&
                ARCA_VERDICT_CACHE_MAX % ARCA_VERDICT_BUCKETS == 0 &&
                ARCA_VERDICT_BUCKETS % ARCA_VERDICT_WORKERS == 0, "uneven verdict slots");
typedef struct {
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline);
  sem_t ready;
  u32 head, index;
  int started;
} arca_verdict_worker_t;

typedef struct {
  u8 from_zone; /* 0 = any */
  u8 proto;     /* 0 = any */
  u16 dport;
  u16 table;
  arca_cidr_set_t src;
  arca_cidr_set_t dst;
} arca_pbr_t;

typedef struct {
  u64 seq;
  u8 kind; /* 1 start, 2 close */
  u8 family;
  u8 proto;
  u8 app;
  u32 o_src, o_dst, t_src, t_dst;
  u8 o_src6[16], o_dst6[16], t_src6[16], t_dst6[16];
  u16 o_sport, o_dport, t_sport, t_dport;
  char rule_key[ARCA_KEY_RULE];
  char reason[32];
  u32 timestamp;
} arca_event_t;

typedef struct {
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  clib_spinlock_t lock;
  arca_session_t *sessions;
  int max_sessions;
  int *free_list;
  int free_top;
  int active_sessions;
  /* Shard lock protects both the free list and its inverse index. */
  u64 *occupied;
  /* Reverse index by rule key and NAT name. Last row covers references
   * absent from the current bank (e.g. pending DNAT and HA imports). */
  u64 *policy_slots;
  int slot_words;
  u32 next_gen;
  u64 rule_hits[ARCA_MAX_RULES];
  u64 nat_attempts[ARCA_MAX_NAT];
  u64 default_drops;
  u64 flow_block_drops;
  u64 session_limit_drops;
  u64 nat_failures;
  u64 nat_no_address; /* also counted in nat_failures */
  u64 lsys_limit_drops[ARCA_MAX_LSYS + 1];     /* own maximum reached */
  u64 lsys_pool_drops[ARCA_MAX_LSYS + 1];      /* firewall full or the rest reserved */
  u64 lsys_isolation_drops[ARCA_MAX_LSYS + 1]; /* towards another system */
  u64 app_sessions[ARCA_APP_MAX]; /* sessions identified, by application */
  u64 appid_denied;               /* closed by the policy of the application */
  u64 appid_nosyn_drops;          /* TCP without a session that did not open one */
  u64 appid_ooo_drops;            /* data that could not be placed before identification */
  u64 appid_frag_drops;           /* fragments before identification */
  u32 app_pending;
  arca_zone_protect_t zone_protect[ARCA_MAX_ZONES + 1];
  arca_screen_t screen[ARCA_MAX_ZONES + 1];
  u32 cleanup_cursor;
  u32 last_cleanup;
} arca_shard_t;

typedef struct {
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u64 dp_packets;
  u64 lock_acquisitions;
  u64 lock_waits;
  u64 lock_wait_us;
} arca_worker_stats_t;

#define ARCA_WORKER_MAX_EVENTS 256
typedef struct {
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  clib_spinlock_t lock;
  arca_event_t events[ARCA_WORKER_MAX_EVENTS];
  int head;
  int count;
} arca_worker_events_t;

typedef struct {
  u32 ip;
  u16 port;
  u8 proto;
  u8 pad;
  u16 vrf;
  u16 pad2;
} arca_nat_port_key_t;

typedef struct {
  const char *name;
  int index;
  u8 changed;
} arca_policy_ref_t;

/* Only the main-thread config loader writes the inactive bank. Readers
 * hold a shard lock or the config lock until finished with all aliases. */
typedef struct {
  arca_rule_t rules[ARCA_MAX_RULES];
  int pair_rule_head[ARCA_MAX_ZONES + 1][ARCA_MAX_ZONES + 1];
  int rule_next[ARCA_MAX_RULES];
  arca_nat_t nat[ARCA_MAX_NAT];
  arca_pbr_t pbr[ARCA_MAX_PBR];
  arca_cgnat_t cgnat[ARCA_MAX_CGNAT];
  arca_policy_ref_t by_rule[ARCA_MAX_RULES];
  arca_policy_ref_t by_nat[ARCA_MAX_NAT];
} arca_policy_bank_t;

static arca_policy_bank_t policy_banks[2];

typedef struct {
  vlib_main_t *vm;
  u32 zone_by_iface[ARCA_MAX_IFACES];
  u16 vrf_by_iface[ARCA_MAX_IFACES];
  /* Lowest IPv4 address of each interface in host order, 0 for none. Only
   * the main thread stores it; the workers load it for a new session. */
  u32 iface_ip4[ARCA_MAX_IFACES];
  int n_nat_iface;
  char zone_names[ARCA_MAX_ZONES][ARCA_MAX_ZONE_NAME];
  int n_zones;
  arca_zone_protect_t zone_protect[ARCA_MAX_ZONES + 1];
  arca_screen_t screen[ARCA_MAX_ZONES + 1];
  u32 zone_active_sessions[ARCA_MAX_ZONES + 1];
  u8 zone_seen[ARCA_MAX_ZONES]; /* named by the configuration being read */
  /* Logical systems. Number 0 is the root system, which also holds the
   * zones no ZONE_LSYS line names. */
  char lsys_names[ARCA_MAX_LSYS][ARCA_MAX_LSYS_NAME];
  int n_lsys;
  u8 lsys_seen[ARCA_MAX_LSYS];
  u8 zone_lsys[ARCA_MAX_ZONES + 1];
  u32 lsys_max[ARCA_MAX_LSYS + 1];
  u32 lsys_reserved[ARCA_MAX_LSYS + 1];
  u32 lsys_active[ARCA_MAX_LSYS + 1];
  u8 lsys_limits;   /* some system has a maximum or a reservation */
  u8 lsys_reserves; /* some system has a reservation */

  arca_policy_bank_t *bank;
  arca_rule_t *rules;
  int n_rules;
  int (*pair_rule_head)[ARCA_MAX_ZONES + 1];
  int *rule_next;
  arca_nat_t *nat;
  int n_nat;
  arca_pbr_t *pbr;
  int n_pbr;
  arca_cgnat_t *cgnat;
  int n_cgnat;

  u32 session_limit;
  u32 timeout_tcp_established;
  u32 timeout_tcp_unreplied;
  u32 timeout_udp;
  u32 timeout_icmp;

  arca_session_t *sessions;
  int sessions_inited;
  int *free_list;
  int free_top;
  int active_sessions;
  int next_scan;

  clib_bihash_40_8_t session_hash;
  int hash_inited;

  u64 default_drops;
  u64 session_limit_drops;
  u64 nat_failures;

  arca_event_t events[ARCA_MAX_EVENTS];
  int event_head;
  int event_count;
  u64 event_seq;

  u64 lease_deadline; /* monotonic milliseconds; 0 disabled, 1 fenced */

  arca_block_t blocks[ARCA_MAX_BLOCKS];
  arca_flow_block_t flow_blocks[ARCA_MAX_FLOW_BLOCKS];
  u32 n_blocks_active;
  u32 n_flow_blocks_active;
  u8 inspection_drop;
  char inline_socket[256];
  u32 inline_timeout_ms;
  u8 inline_failure_drop;
  u64 inline_checks;
  u64 inline_allows;
  u64 inline_drops;
  u64 inline_failures;
  u64 inline_timeouts;
  u64 inline_queue_drops;
  u64 dp_packets;
  u64 worker_packets[ARCA_MAX_WORKERS];
  u64 lock_acquisitions;
  u64 lock_waits;
  u64 lock_wait_us;
  arca_worker_stats_t worker_stats[ARCA_MAX_WORKERS];
  u64 ips_buffer_drops;
  u64 ips_buffer_expired;
  u64 ips_buffer_cleared;
  u64 ips_buffer_resumed;
  u64 ips_buffer_denied;
  arca_verdict_pending_t verdict_queue[ARCA_VERDICT_QUEUE_MAX];
  arca_verdict_worker_t verdict_workers[ARCA_VERDICT_WORKERS];
  arca_verdict_snapshot_t verdict_cache[ARCA_VERDICT_CACHE_MAX];
  pthread_t verdict_threads[ARCA_VERDICT_WORKERS];
  int verdict_thread_started;
  u32 verdict_gen;

  arca_ipsec_local_t ipsec_local[ARCA_MAX_IPSEC_LOCAL];
  int n_ipsec_local;

  arca_qos_class_t qos_classes[ARCA_MAX_QOS_CLASSES];
  int n_qos_classes;
  arca_qos_classifier_t qos_classifiers[ARCA_MAX_QOS_CLASSIFIERS];
  int n_qos_classifiers;
  u32 qos_line_rate;
  char qos_default_name[32];
  int qos_default_idx;

  arca_shard_t *shards;
  arca_worker_events_t *worker_events;
  clib_rwlock_t block_lock;
  clib_spinlock_t hash_locks[ARCA_NUM_SHARDS];
  clib_spinlock_t nat_port_locks[ARCA_NUM_SHARDS];
  u32 nat_port_hint;
  clib_bihash_40_8_t nat_port_hash;
  int nat_port_inited;
  u8 qos_enabled;
  clib_spinlock_t event_lock;
  clib_spinlock_t qos_class_locks[ARCA_MAX_QOS_CLASSES];
  clib_spinlock_t lock;
} arca_fw_main_t;

static arca_fw_main_t fw_main;
/* Written and queried only by the main thread. Failed loads retain the old digest. */
static u8 active_config_digest[32];
static u64 active_config_generation;

static void
bind_policy_bank (arca_fw_main_t *cfg, arca_policy_bank_t *bank)
{
  cfg->bank = bank;
  cfg->rules = bank->rules;
  cfg->pair_rule_head = bank->pair_rule_head;
  cfg->rule_next = bank->rule_next;
  cfg->nat = bank->nat;
  cfg->pbr = bank->pbr;
  cfg->cgnat = bank->cgnat;
}

#define ARCA_SESSION_LIMIT_REACHED() \
  (__atomic_load_n (&fw_main.active_sessions, __ATOMIC_RELAXED) >= (int) fw_main.session_limit)

/* Whether a new session from zone has to be refused: 1 when the firewall is
 * full or what is left of it is reserved for other logical systems, 2 when
 * the zone's own system is at its maximum. A system below its reservation is
 * admitted as long as the firewall is not full. The check and the creation
 * are not one step, so concurrent workers can overshoot a limit by about one
 * session each, as they always could the global one. */
static int
fw_session_limit_reached (u8 zone)
{
  if (ARCA_SESSION_LIMIT_REACHED ())
    return 1;
  if (!fw_main.lsys_limits)
    return 0;
  u8 l = fw_main.zone_lsys[zone];
  u32 mine = __atomic_load_n (&fw_main.lsys_active[l], __ATOMIC_RELAXED);
  if (fw_main.lsys_max[l] && mine >= fw_main.lsys_max[l])
    return 2;
  if (!fw_main.lsys_reserves || mine < fw_main.lsys_reserved[l])
    return 0;
  u64 held = 0;
  for (int k = 0; k <= fw_main.n_lsys; k++) {
    u32 active = __atomic_load_n (&fw_main.lsys_active[k], __ATOMIC_RELAXED);
    held += active > fw_main.lsys_reserved[k] ? active : fw_main.lsys_reserved[k];
  }
  return held >= fw_main.session_limit;
}

static void
fw_session_limit_drop (arca_shard_t *sh, u8 zone, int why)
{
  sh->session_limit_drops++;
  if (why == 2)
    sh->lsys_limit_drops[fw_main.zone_lsys[zone]]++;
  else
    sh->lsys_pool_drops[fw_main.zone_lsys[zone]]++;
}

/* Zones of different logical systems never exchange packets, whatever the
 * rules and the routes say. */
static_always_inline int
fw_lsys_apart (arca_shard_t *sh, u8 from_zone, u8 to_zone)
{
  u8 l = fw_main.zone_lsys[from_zone];
  if (PREDICT_TRUE (l == fw_main.zone_lsys[to_zone]))
    return 0;
  sh->lsys_isolation_drops[l]++;
  return 1;
}

static void
fw_lsys_account_dec (u8 lsys)
{
  if (lsys > ARCA_MAX_LSYS)
    return;
  u32 old = __atomic_load_n (&fw_main.lsys_active[lsys], __ATOMIC_RELAXED);
  while (old > 0 && !__atomic_compare_exchange_n (&fw_main.lsys_active[lsys], &old, old - 1, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
    ;
}

static void
fw_lsys_account_move (arca_session_t *s, u8 lsys)
{
  if (s->lsys == lsys || lsys > ARCA_MAX_LSYS)
    return;
  fw_lsys_account_dec (s->lsys);
  __atomic_add_fetch (&fw_main.lsys_active[lsys], 1, __ATOMIC_RELAXED);
  s->lsys = lsys;
}

static void
lock_all_shards (void)
{
  for (int i = 0; i < ARCA_NUM_SHARDS; i++)
    clib_spinlock_lock (&fw_main.shards[i].lock);
}

static void
unlock_all_shards (void)
{
  for (int i = ARCA_NUM_SHARDS - 1; i >= 0; i--)
    clib_spinlock_unlock (&fw_main.shards[i].lock);
}

static u32
shard_for_packet (u8 family, u8 proto, const u8 *src, const u8 *dst, u16 sport, u16 dport)
{
  u32 h = 2166136261u;
  int len = family == 6 ? 16 : 4;
  h = (h ^ family) * 16777619u;
  h = (h ^ proto) * 16777619u;
  for (int i = 0; i < len; i++)
    h = (h ^ src[i]) * 16777619u;
  for (int i = 0; i < len; i++)
    h = (h ^ dst[i]) * 16777619u;
  h = (h ^ (sport & 0xff)) * 16777619u;
  h = (h ^ ((sport >> 8) & 0xff)) * 16777619u;
  h = (h ^ (dport & 0xff)) * 16777619u;
  h = (h ^ ((dport >> 8) & 0xff)) * 16777619u;
  return h % ARCA_NUM_SHARDS;
}

static u64
pack_session_val (int shard, int idx, u32 gen)
{
  return ((u64) gen << 32) | ((u64) (shard & 0xff) << 24) | (u64) (idx + 1);
}

static int
unpack_session_val (u64 val, int *shard, int *idx, u32 *gen)
{
  if (val == 0)
    return 0;
  int sh = (int) ((val >> 24) & 0xff);
  int i = (int) (val & 0xffffff) - 1;
  if (sh < 0 || sh >= ARCA_NUM_SHARDS || i < 0 || i >= fw_main.shards[sh].max_sessions)
    return 0;
  *shard = sh;
  *idx = i;
  *gen = (u32) (val >> 32);
  return 1;
}

static int parse_proto (const char *s);
static const char *proto_name (u8 proto);

typedef struct {
  u8 family;
  u8 proto;
  u16 sport;
  u16 dport;
  u8 src[16];
  u8 dst[16];
  u16 vrf;
} arca_key_t;

static u32
arca_now (void)
{
  return (u32) vlib_time_now (vlib_get_main ());
}

static int
is_local_ipsec (u8 family, const u8 *src, const u8 *dst)
{
  int len = family == 6 ? 16 : 4;
  for (int i = 0; i < fw_main.n_ipsec_local; i++) {
    arca_ipsec_local_t *p = &fw_main.ipsec_local[i];
    if (p->family != family)
      continue;
    if ((memcmp (src, p->local, len) == 0 && memcmp (dst, p->remote, len) == 0) ||
        (memcmp (src, p->remote, len) == 0 && memcmp (dst, p->local, len) == 0))
      return 1;
  }
  return 0;
}

/* IP-in-IP between the two ends of an IPsec tunnel is the payload of the
   tunnel without ESP: the tunnel has no SA, or the sender is not the peer. */
static int
is_bare_ipsec_tunnel (u8 family, u8 proto, const u8 *src, const u8 *dst)
{
  return (proto == 4 || proto == 41) && is_local_ipsec (family, src, dst);
}

static int
prefix_match (const u8 *a, const u8 *b, u8 prefix)
{
  int full = prefix / 8;
  int rem = prefix % 8;
  if (full > 0 && memcmp (a, b, full) != 0)
    return 0;
  if (rem) {
    u8 mask = (u8) (0xff << (8 - rem));
    if ((a[full] & mask) != (b[full] & mask))
      return 0;
  }
  return 1;
}

static int
block_lookup (u8 family, const u8 *ip)
{
  if (__atomic_load_n (&fw_main.n_blocks_active, __ATOMIC_RELAXED) == 0)
    return 0;
  int matched = 0;
  clib_rwlock_reader_lock (&fw_main.block_lock);
  for (int i = 0; i < ARCA_MAX_BLOCKS; i++) {
    arca_block_t *b = &fw_main.blocks[i];
    if (b->used && b->family == family && prefix_match (b->addr, ip, b->prefix)) {
      matched = 1;
      break;
    }
  }
  clib_rwlock_reader_unlock (&fw_main.block_lock);
  return matched;
}

static int
block_parse (const char *text, arca_block_t *out)
{
  memset (out, 0, sizeof (*out));
  char buf[128];
  snprintf (buf, sizeof (buf), "%s", text);
  char *slash = strchr (buf, '/');
  int prefix = -1;
  if (slash) {
    *slash = 0;
    char *endp = NULL;
    long v = strtol (slash + 1, &endp, 10);
    if (!endp || *endp != 0 || v < 0)
      return -1;
    prefix = (int) v;
  }
  if (strchr (buf, ':')) {
    if (inet_pton (AF_INET6, buf, out->addr) != 1)
      return -1;
    if (prefix < 0)
      prefix = 128;
    if (prefix > 128)
      return -1;
    out->family = 6;
  } else {
    if (inet_pton (AF_INET, buf, out->addr) != 1)
      return -1;
    if (prefix < 0)
      prefix = 32;
    if (prefix > 32)
      return -1;
    out->family = 4;
  }
  out->prefix = (u8) prefix;
  int full = prefix / 8;
  int rem = prefix % 8;
  int max = out->family == 4 ? 4 : 16;
  if (rem && full < max)
    out->addr[full] &= (u8) (0xff << (8 - rem));
  for (int i = full + (rem ? 1 : 0); i < max; i++)
    out->addr[i] = 0;
  return 0;
}

static int
block_same (const arca_block_t *a, const arca_block_t *b)
{
  if (a->family != b->family || a->prefix != b->prefix)
    return 0;
  int len = a->family == 4 ? 4 : 16;
  return memcmp (a->addr, b->addr, len) == 0;
}

static int
block_add (const char *text)
{
  arca_block_t nb;
  if (block_parse (text, &nb) != 0)
    return -1;
  clib_rwlock_writer_lock (&fw_main.block_lock);
  int free_idx = -1;
  for (int i = 0; i < ARCA_MAX_BLOCKS; i++) {
    arca_block_t *b = &fw_main.blocks[i];
    if (b->used && block_same (b, &nb)) {
      clib_rwlock_writer_unlock (&fw_main.block_lock);
      return 0;
    }
    if (!b->used && free_idx < 0)
      free_idx = i;
  }
  if (free_idx < 0) {
    clib_rwlock_writer_unlock (&fw_main.block_lock);
    return -2;
  }
  fw_main.blocks[free_idx] = nb;
  fw_main.blocks[free_idx].used = 1;
  __atomic_add_fetch (&fw_main.n_blocks_active, 1, __ATOMIC_RELAXED);
  clib_rwlock_writer_unlock (&fw_main.block_lock);
  return 0;
}

static int
block_del (const char *text)
{
  arca_block_t nb;
  if (block_parse (text, &nb) != 0)
    return -1;
  clib_rwlock_writer_lock (&fw_main.block_lock);
  for (int i = 0; i < ARCA_MAX_BLOCKS; i++) {
    arca_block_t *b = &fw_main.blocks[i];
    if (b->used && block_same (b, &nb)) {
      b->used = 0;
      if (fw_main.n_blocks_active > 0)
        __atomic_sub_fetch (&fw_main.n_blocks_active, 1, __ATOMIC_RELAXED);
      break;
    }
  }
  clib_rwlock_writer_unlock (&fw_main.block_lock);
  return 0;
}

/* Each packed API record is family, prefix and 16 network-order bytes.
 * Validate before taking the writer lock, including canonical host bits. */
int
arca_fw_replace_blocks (const unsigned char *entries, unsigned int count)
{
  if (count > ARCA_MAX_BLOCKS)
    return -1;
  for (u32 i = 0; i < count; i++) {
    const u8 *p = entries + i * 18;
    if ((p[0] != 4 && p[0] != 6) || p[1] > (p[0] == 4 ? 32 : 128) ||
        (i && memcmp (p - 18, p, 18) >= 0))
      return -1;
    for (int j = p[1] / 8; j < 16; j++) {
      int bits = j == p[1] / 8 ? p[1] % 8 : 0;
      if (p[2 + j] & (0xff >> bits))
        return -1;
    }
  }
  clib_rwlock_writer_lock (&fw_main.block_lock);
  memset (fw_main.blocks, 0, sizeof (fw_main.blocks));
  for (u32 i = 0; i < count; i++) {
    const u8 *p = entries + i * 18;
    arca_block_t *b = &fw_main.blocks[i];
    b->used = 1;
    b->family = p[0];
    b->prefix = p[1];
    memcpy (b->addr, p + 2, sizeof (b->addr));
  }
  __atomic_store_n (&fw_main.n_blocks_active, count, __ATOMIC_RELAXED);
  clib_rwlock_writer_unlock (&fw_main.block_lock);
  return 0;
}

static void
block_clear (void)
{
  clib_rwlock_writer_lock (&fw_main.block_lock);
  memset (fw_main.blocks, 0, sizeof (fw_main.blocks));
  __atomic_store_n (&fw_main.n_blocks_active, 0, __ATOMIC_RELAXED);
  clib_rwlock_writer_unlock (&fw_main.block_lock);
}

static void
show_blocks (vlib_main_t *vm)
{
  clib_rwlock_reader_lock (&fw_main.block_lock);
  for (int i = 0; i < ARCA_MAX_BLOCKS; i++) {
    arca_block_t *b = &fw_main.blocks[i];
    if (!b->used)
      continue;
    char buf[INET6_ADDRSTRLEN + 8];
    if (b->family == 4) {
      char ip[INET_ADDRSTRLEN];
      inet_ntop (AF_INET, b->addr, ip, sizeof (ip));
      if (b->prefix == 32)
        snprintf (buf, sizeof (buf), "%s", ip);
      else
        snprintf (buf, sizeof (buf), "%s/%u", ip, b->prefix);
    } else {
      char ip[INET6_ADDRSTRLEN];
      inet_ntop (AF_INET6, b->addr, ip, sizeof (ip));
      if (b->prefix == 128)
        snprintf (buf, sizeof (buf), "%s", ip);
      else
        snprintf (buf, sizeof (buf), "%s/%u", ip, b->prefix);
    }
    vlib_cli_output (vm, "BLOCK %s", buf);
  }
  clib_rwlock_reader_unlock (&fw_main.block_lock);
  vlib_cli_output (vm, "END");
}

static int
flow_block_lookup (arca_shard_t *sh, u8 family, u8 proto, const u8 *src, const u8 *dst, u16 sport, u16 dport)
{
  if (__atomic_load_n (&fw_main.n_flow_blocks_active, __ATOMIC_RELAXED) == 0)
    return 0;
  int len = family == 6 ? 16 : 4;
  int matched = 0;
  clib_rwlock_reader_lock (&fw_main.block_lock);
  for (int i = 0; i < ARCA_MAX_FLOW_BLOCKS; i++) {
    arca_flow_block_t *b = &fw_main.flow_blocks[i];
    if (!b->used || b->family != family)
      continue;
    if (b->proto != 0 && b->proto != proto)
      continue;
    int forward = memcmp (b->src, src, len) == 0 && memcmp (b->dst, dst, len) == 0;
    int reverse = memcmp (b->src, dst, len) == 0 && memcmp (b->dst, src, len) == 0;
    if (forward && (b->sport == 0 || b->sport == sport) &&
        (b->dport == 0 || b->dport == dport)) {
      matched = 1;
      break;
    }
    if (reverse && (b->sport == 0 || b->sport == dport) &&
        (b->dport == 0 || b->dport == sport)) {
      matched = 1;
      break;
    }
  }
  clib_rwlock_reader_unlock (&fw_main.block_lock);
  if (matched)
    sh->flow_block_drops++;
  return matched;
}

static int
flow_block_add (const char *proto_text, const char *src_text, u16 sport,
                const char *dst_text, u16 dport)
{
  int proto = parse_proto (proto_text);
  if (proto < 0)
    return -1;
  arca_flow_block_t nb;
  memset (&nb, 0, sizeof (nb));
  nb.proto = (u8) proto;
  nb.sport = sport;
  nb.dport = dport;
  if (strchr (src_text, ':') || strchr (dst_text, ':')) {
    if (inet_pton (AF_INET6, src_text, nb.src) != 1 || inet_pton (AF_INET6, dst_text, nb.dst) != 1)
      return -1;
    nb.family = 6;
  } else {
    if (inet_pton (AF_INET, src_text, nb.src) != 1 || inet_pton (AF_INET, dst_text, nb.dst) != 1)
      return -1;
    nb.family = 4;
  }
  clib_rwlock_writer_lock (&fw_main.block_lock);
  int free_idx = -1;
  for (int i = 0; i < ARCA_MAX_FLOW_BLOCKS; i++) {
    arca_flow_block_t *b = &fw_main.flow_blocks[i];
    if (b->used && b->family == nb.family && b->proto == nb.proto &&
        b->sport == nb.sport && b->dport == nb.dport &&
        memcmp (b->src, nb.src, 16) == 0 && memcmp (b->dst, nb.dst, 16) == 0) {
      clib_rwlock_writer_unlock (&fw_main.block_lock);
      return 0;
    }
    if (!b->used && free_idx < 0)
      free_idx = i;
  }
  if (free_idx < 0) {
    clib_rwlock_writer_unlock (&fw_main.block_lock);
    return -2;
  }
  fw_main.flow_blocks[free_idx] = nb;
  fw_main.flow_blocks[free_idx].used = 1;
  __atomic_add_fetch (&fw_main.n_flow_blocks_active, 1, __ATOMIC_RELAXED);
  clib_rwlock_writer_unlock (&fw_main.block_lock);
  return 0;
}

int
arca_fw_replace_flows (const unsigned char *entries, unsigned int count)
{
  if (count > ARCA_MAX_FLOW_BLOCKS)
    return -1;
  arca_flow_block_t *next = calloc (ARCA_MAX_FLOW_BLOCKS, sizeof (*next));
  if (!next)
    return -1;
  static const u8 zero[12];
  for (u32 i = 0; i < count; i++) {
    const u8 *p = entries + i * 38;
    arca_flow_block_t *b = &next[i];
    b->family = p[0];
    b->proto = p[1];
    b->sport = (p[2] << 8) | p[3];
    b->dport = (p[4] << 8) | p[5];
    if ((i && memcmp (p - 38, p, 38) >= 0) ||
        (b->family != 4 && b->family != 6) ||
        (b->family == 4 && (memcmp (p + 10, zero, 12) || memcmp (p + 26, zero, 12))) ||
        (b->proto != 0 && b->proto != 1 && b->proto != 6 &&
         b->proto != 17 && b->proto != 50 && b->proto != 58)) {
      free (next);
      return -1;
    }
    memcpy (b->src, p + 6, 16);
    memcpy (b->dst, p + 22, 16);
    b->used = 1;
  }
  clib_rwlock_writer_lock (&fw_main.block_lock);
  memcpy (fw_main.flow_blocks, next, sizeof (fw_main.flow_blocks));
  __atomic_store_n (&fw_main.n_flow_blocks_active, count, __ATOMIC_RELEASE);
  clib_rwlock_writer_unlock (&fw_main.block_lock);
  free (next);
  return 0;
}

static void
flow_block_clear (void)
{
  clib_rwlock_writer_lock (&fw_main.block_lock);
  memset (fw_main.flow_blocks, 0, sizeof (fw_main.flow_blocks));
  __atomic_store_n (&fw_main.n_flow_blocks_active, 0, __ATOMIC_RELAXED);
  clib_rwlock_writer_unlock (&fw_main.block_lock);
}

static void
show_flow_blocks (vlib_main_t *vm)
{
  clib_rwlock_reader_lock (&fw_main.block_lock);
  for (int i = 0; i < ARCA_MAX_FLOW_BLOCKS; i++) {
    arca_flow_block_t *b = &fw_main.flow_blocks[i];
    if (!b->used)
      continue;
    char sb[INET6_ADDRSTRLEN], db[INET6_ADDRSTRLEN];
    inet_ntop (b->family == 6 ? AF_INET6 : AF_INET, b->src, sb, sizeof (sb));
    inet_ntop (b->family == 6 ? AF_INET6 : AF_INET, b->dst, db, sizeof (db));
    vlib_cli_output (vm, "FLOW %s %s %u %s %u", proto_name (b->proto), sb, b->sport, db, b->dport);
  }
  clib_rwlock_reader_unlock (&fw_main.block_lock);
  vlib_cli_output (vm, "END");
}

static u32
ip_to_host (u32 net)
{
  return ntohl (net);
}

static u32
host_to_net (u32 host)
{
  return htonl (host);
}

/* RFC 1624: adjust only rewritten words, including the pseudo-header.
 * No payload access is needed, even for chained buffers. */
static u16
nat_checksum (u16 checksum, u32 src, u32 dst, u16 sport, u16 dport,
              u32 new_src, u32 new_dst, u16 new_sport, u16 new_dport)
{
  u32 sum = (u16) ~ntohs (checksum);
  sum += (~src >> 16) + (u16) ~src + (~dst >> 16) + (u16) ~dst;
  sum += (u16) ~sport + (u16) ~dport;
  sum += (new_src >> 16) + (u16) new_src + (new_dst >> 16) + (u16) new_dst;
  sum += new_sport + new_dport;
  while (sum >> 16)
    sum = (sum & 0xffff) + (sum >> 16);
  return htons ((u16) ~sum);
}

static void
u32_to_bytes (u32 ip, u8 out[4])
{
  out[0] = (ip >> 24) & 0xff;
  out[1] = (ip >> 16) & 0xff;
  out[2] = (ip >> 8) & 0xff;
  out[3] = ip & 0xff;
}

static int
cidr_contains (const arca_cidr_t *c, u8 family, const u8 *ip)
{
  if (c->family != family)
    return 0;
  int full = c->prefix / 8;
  int rem = c->prefix % 8;
  if (memcmp (c->addr, ip, full) != 0)
    return 0;
  if (rem) {
    u8 mask = (u8) (0xff << (8 - rem));
    if ((c->addr[full] & mask) != (ip[full] & mask))
      return 0;
  }
  return 1;
}

static int
cidr_set_contains (const arca_cidr_set_t *s, u8 family, const u8 *ip)
{
  if (s->none)
    return 0;
  if (s->any)
    return 1;
  for (int i = 0; i < s->count; i++)
    if (cidr_contains (&s->list[i], family, ip))
      return 1;
  return 0;
}

static int
parse_cidr (const char *s, arca_cidr_t *out)
{
  char buf[128];
  snprintf (buf, sizeof (buf), "%s", s);
  char *slash = strchr (buf, '/');
  int prefix = -1;
  if (slash) {
    char *end = NULL;
    *slash = 0;
    long v = strtol (slash + 1, &end, 10);
    if (end == slash + 1 || *end != 0 || v < 0 || v > 128)
      return -1;
    prefix = (int) v;
  }
  memset (out, 0, sizeof (*out));
  if (strchr (buf, ':')) {
    if (prefix < 0)
      prefix = 128;
    if (prefix < 0 || prefix > 128)
      return -1;
    if (inet_pton (AF_INET6, buf, out->addr) != 1)
      return -1;
    out->family = 6;
  } else {
    if (prefix < 0)
      prefix = 32;
    if (prefix < 0 || prefix > 32)
      return -1;
    if (inet_pton (AF_INET, buf, out->addr) != 1)
      return -1;
    out->family = 4;
  }
  out->prefix = (u8) prefix;
  int full = prefix / 8;
  int rem = prefix % 8;
  if (rem && full < 16)
    out->addr[full] &= (u8) (0xff << (8 - rem));
  for (int i = full + (rem ? 1 : 0); i < 16; i++)
    out->addr[i] = 0;
  return 0;
}

static int
parse_cidr_csv (const char *csv, arca_cidr_set_t *set)
{
  memset (set, 0, sizeof (*set));
  if (strcmp (csv, "any") == 0 || strcmp (csv, "-") == 0) {
    set->any = 1;
    return 0;
  }
  if (strcmp (csv, "none") == 0) {
    set->none = 1;
    return 0;
  }
  char buf[4096];
  snprintf (buf, sizeof (buf), "%s", csv);
  char *save = NULL;
  for (char *tok = strtok_r (buf, ",", &save); tok; tok = strtok_r (NULL, ",", &save)) {
    if (set->count >= ARCA_MAX_CIDRS)
      return -1;
    if (parse_cidr (tok, &set->list[set->count]) != 0)
      return -1;
    set->count++;
  }
  if (set->count == 0)
    set->any = 1;
  return 0;
}

static int
parse_proto (const char *s)
{
  if (strcmp (s, "any") == 0 || strcmp (s, "0") == 0)
    return 0;
  if (strcmp (s, "icmp") == 0 || strcmp (s, "1") == 0)
    return 1;
  if (strcmp (s, "tcp") == 0 || strcmp (s, "6") == 0)
    return 6;
  if (strcmp (s, "udp") == 0 || strcmp (s, "17") == 0)
    return 17;
  if (strcmp (s, "icmpv6") == 0 || strcmp (s, "58") == 0)
    return 58;
  if (strcmp (s, "esp") == 0 || strcmp (s, "50") == 0)
    return 50;
  return -1;
}

static const char *
proto_name (u8 proto)
{
  switch (proto) {
  case 1: return "icmp";
  case 6: return "tcp";
  case 17: return "udp";
  case 58: return "icmpv6";
  case 50: return "esp";
  default: return "any";
  }
}

static int
qos_class_index (const arca_fw_main_t *cfg, const char *name)
{
  for (int i = 0; i < cfg->n_qos_classes; i++)
    if (strcmp (cfg->qos_classes[i].name, name) == 0)
      return i;
  return -1;
}

static int
qos_resolve (arca_fw_main_t *cfg, char *err, int err_len)
{
  cfg->qos_default_idx = -1;
  if (cfg->qos_default_name[0])
    cfg->qos_default_idx = qos_class_index (cfg, cfg->qos_default_name);
  for (int i = 0; i < cfg->n_qos_classifiers; i++) {
    arca_qos_classifier_t *cl = &cfg->qos_classifiers[i];
    cl->class_idx = qos_class_index (cfg, cl->class_name);
    if (cl->class_idx < 0) {
      snprintf (err, err_len, "qos classifier %s references unknown class %s", cl->name, cl->class_name);
      return -1;
    }
  }
  return 0;
}

/* Token bucket in bytes. The clock is in microseconds: a whole-second clock
   refills at most burst_bytes per second whatever the configured rate. */
static void
qos_refill (u64 *tokens, u64 *last_us, u32 rate_kbps, u32 burst_bytes, u64 now_us)
{
  if (burst_bytes == 0)
    burst_bytes = 1500;
  if (*last_us == 0) {
    *tokens = burst_bytes;
    *last_us = now_us;
    return;
  }
  if (rate_kbps == 0 || now_us <= *last_us)
    return;
  u64 rate_bytes = (u64) rate_kbps * 125;
  u64 delta = now_us - *last_us;
  u64 secs = delta / 1000000, frac = delta % 1000000;
  if (secs > burst_bytes / rate_bytes) {
    *tokens = burst_bytes;
    *last_us = now_us;
    return;
  }
  u64 add = rate_bytes * secs + rate_bytes * frac / 1000000;
  if (add == 0)
    return; /* keep the clock so intervals shorter than one byte add up */
  *tokens += add;
  if (*tokens >= burst_bytes) {
    *tokens = burst_bytes;
    *last_us = now_us;
  } else {
    *last_us += add * 1000000 / rate_bytes;
  }
}

static int
qos_apply (vlib_main_t *vm, vlib_buffer_t *b, int family, ip4_header_t *ip4,
           ip6_header_t *ip6, u8 proto, u16 dport, const u8 *src, const u8 *dst)
{
  if (!__atomic_load_n (&fw_main.qos_enabled, __ATOMIC_RELAXED))
    return 1;
  /* Configuration arrays are immutable while packet workers run
     (reload uses the VPP barrier); classification runs without a global QoS
     lock so unrelated classes do not contend. */
  int idx = fw_main.qos_default_idx;
  for (int i = 0; i < fw_main.n_qos_classifiers; i++) {
    arca_qos_classifier_t *cl = &fw_main.qos_classifiers[i];
    if (cl->proto != 0 && cl->proto != proto)
      continue;
    if (cl->dport != 0 && cl->dport != dport)
      continue;
    if (cl->has_dscp) {
      u8 cur_dscp = 0;
      if (family == 4 && ip4)
        cur_dscp = ip4->tos >> 2;
      else if (family == 6 && ip6) {
        u32 w = ntohl (*(u32 *) ip6);
        cur_dscp = (u8) ((w >> 22) & 0x3f);
      }
      if (cur_dscp != cl->dscp)
        continue;
    }
    if (!cidr_set_contains (&cl->src, (u8) family, src))
      continue;
    if (!cidr_set_contains (&cl->dst, (u8) family, dst))
      continue;
    idx = cl->class_idx;
    break;
  }
  if (idx < 0 || idx >= fw_main.n_qos_classes)
    return 1;
  arca_qos_class_t *qc = &fw_main.qos_classes[idx];
  if (qc->has_dscp) {
    if (family == 4 && ip4) {
      ip4_header_set_dscp (ip4, qc->dscp);
      ip4->checksum = ip4_header_checksum (ip4);
    } else if (family == 6 && ip6) {
      u32 w = ntohl (*(u32 *) ip6);
      w = (w & ~0x0ff00000u) | ((u32) qc->dscp << 22);
      *(u32 *) ip6 = htonl (w);
    }
  }
  u32 len = vlib_buffer_length_in_chain (vm, b);
  u64 now = (u64) (vlib_time_now (vm) * 1e6) + 1;
  clib_spinlock_lock (&fw_main.qos_class_locks[idx]);
  if (qc->police_rate_kbps > 0) {
    qos_refill (&qc->police_tokens, &qc->police_last_us, qc->police_rate_kbps, qc->police_burst_bytes, now);
    if (qc->police_tokens < len) {
      qc->drops++;
      clib_spinlock_unlock (&fw_main.qos_class_locks[idx]);
      return 0;
    }
    qc->police_tokens -= len;
  }
  if (qc->rate_kbps > 0) {
    qos_refill (&qc->tokens, &qc->last_us, qc->rate_kbps, qc->burst_bytes, now);
    if (qc->tokens < len) {
      qc->drops++;
      clib_spinlock_unlock (&fw_main.qos_class_locks[idx]);
      return 0;
    }
    qc->tokens -= len;
  }
  qc->packets++;
  qc->bytes += len;
  clib_spinlock_unlock (&fw_main.qos_class_locks[idx]);
  return 1;
}

/* A name keeps its number from one configuration to the next: sessions and
 * live counts refer to it, and a commit in one logical system must not
 * renumber the zones of another. The table starts with the names in use. A
 * new name takes a free number, and only when none is left one that this
 * configuration has not named so far; if that name does come later it gets
 * another number, and the sessions of its rules are pruned as changed. */
static int
stable_id (char *names, int width, int max, int *count, u8 *seen, const char *name)
{
  int spare = -1;
  for (int i = 0; i < *count; i++) {
    const char *have = names + i * width;
    if (strcmp (have, name) == 0) {
      seen[i] = 1;
      return i + 1;
    }
    if (spare < 0 && !have[0])
      spare = i;
  }
  if (spare < 0 && *count < max)
    spare = (*count)++;
  for (int i = 0; spare < 0 && i < *count; i++)
    if (!seen[i])
      spare = i;
  if (spare < 0)
    return -1;
  snprintf (names + spare * width, width, "%s", name);
  seen[spare] = 1;
  return spare + 1;
}

static int
zone_id (arca_fw_main_t *cfg, const char *name)
{
  return stable_id (cfg->zone_names[0], ARCA_MAX_ZONE_NAME, ARCA_MAX_ZONES, &cfg->n_zones,
                    cfg->zone_seen, name);
}

/* The root system is number 0 and has no entry in the table. */
static int
lsys_id (arca_fw_main_t *cfg, const char *name)
{
  if (strcmp (name, "root") == 0)
    return 0;
  return stable_id (cfg->lsys_names[0], ARCA_MAX_LSYS_NAME, ARCA_MAX_LSYS, &cfg->n_lsys,
                    cfg->lsys_seen, name);
}

/* Frees the numbers the configuration did not name and sums up its limits. */
static void
lsys_resolve (arca_fw_main_t *cfg)
{
  for (int i = 0; i < cfg->n_zones; i++)
    if (!cfg->zone_seen[i])
      cfg->zone_names[i][0] = 0;
  while (cfg->n_zones > 0 && !cfg->zone_names[cfg->n_zones - 1][0])
    cfg->n_zones--;
  for (int i = 0; i < cfg->n_lsys; i++)
    if (!cfg->lsys_seen[i])
      cfg->lsys_names[i][0] = 0;
  while (cfg->n_lsys > 0 && !cfg->lsys_names[cfg->n_lsys - 1][0])
    cfg->n_lsys--;
  for (int l = 0; l <= ARCA_MAX_LSYS; l++) {
    cfg->lsys_reserves |= cfg->lsys_reserved[l] != 0;
    cfg->lsys_limits |= cfg->lsys_max[l] != 0 || cfg->lsys_reserved[l] != 0;
  }
}

static int
iface_sw_if_index (const char *name, u32 *out)
{
  unformat_input_t in;
  unformat_init_string (&in, name, strlen (name));
  u32 idx = ~0;
  int ok = unformat (&in, "%U", unformat_vnet_sw_interface, vnet_get_main (), &idx);
  unformat_free (&in);
  if (!ok || idx == ~0)
    return -1;
  *out = idx;
  return 0;
}

static void
make_key4 (u32 src, u32 dst, u16 sport, u16 dport, u8 proto, u16 vrf, arca_key_t *k)
{
  memset (k, 0, sizeof (*k));
  k->family = 4;
  k->proto = proto;
  k->sport = sport;
  k->dport = dport;
  k->vrf = vrf;
  u32_to_bytes (src, k->src);
  u32_to_bytes (dst, k->dst);
}

static void
make_key6 (const u8 *src, const u8 *dst, u16 sport, u16 dport, u8 proto, u16 vrf, arca_key_t *k)
{
  memset (k, 0, sizeof (*k));
  k->family = 6;
  k->proto = proto;
  k->sport = sport;
  k->dport = dport;
  k->vrf = vrf;
  memcpy (k->src, src, 16);
  memcpy (k->dst, dst, 16);
}

static void
key_to_kv (const arca_key_t *k, clib_bihash_kv_40_8_t *kv)
{
  memset (kv, 0, sizeof (*kv));
  memcpy (kv->key, k, sizeof (*k));
}

static u32
hash_stripe (const arca_key_t *k)
{
  const u8 *p = (const u8 *) k;
  u32 h = 2166136261u;
  for (size_t i = 0; i < sizeof (*k); i++) {
    h ^= p[i];
    h *= 16777619u;
  }
  return h % ARCA_NUM_SHARDS;
}

static int
hash_lookup (const arca_key_t *k, u64 *value)
{
  if (!fw_main.hash_inited)
    return 0;
  clib_bihash_kv_40_8_t kv;
  key_to_kv (k, &kv);
  /* VPP bihash supports concurrent lock-free readers; hash_add/hash_del
     serialize writers per stripe under hash_locks[stripe]. */
  int found = clib_bihash_search_40_8 (&fw_main.session_hash, &kv, &kv) == 0;
  if (found)
    *value = kv.value;
  return found;
}

static int
fw_owner_shard_hint4 (u32 rx, u32 src, u32 dst, u16 sport, u16 dport, u8 proto,
                      const u8 *src_b, const u8 *dst_b)
{
  u16 vrf = rx < ARCA_MAX_IFACES ? __atomic_load_n (&fw_main.vrf_by_iface[rx], __ATOMIC_RELAXED) : 0;
  arca_key_t hk;
  make_key4 (src, dst, sport, dport, proto, vrf, &hk);
  u64 hval = 0;
  int owner_sh = -1, sidx = -1;
  u32 gen = 0;
  if (hash_lookup (&hk, &hval) && unpack_session_val (hval, &owner_sh, &sidx, &gen))
    return owner_sh;
  return (int) shard_for_packet (4, proto, src_b, dst_b, sport, dport);
}

static int
fw_owner_shard_hint6 (u32 rx, const u8 *src, const u8 *dst, u16 sport, u16 dport, u8 proto)
{
  u16 vrf = rx < ARCA_MAX_IFACES ? __atomic_load_n (&fw_main.vrf_by_iface[rx], __ATOMIC_RELAXED) : 0;
  arca_key_t hk;
  make_key6 (src, dst, sport, dport, proto, vrf, &hk);
  u64 hval = 0;
  int owner_sh = -1, sidx = -1;
  u32 gen = 0;
  if (hash_lookup (&hk, &hval) && unpack_session_val (hval, &owner_sh, &sidx, &gen))
    return owner_sh;
  return (int) shard_for_packet (6, proto, src, dst, sport, dport);
}

static void
hash_add (const arca_key_t *k, u64 value)
{
  if (!fw_main.hash_inited)
    return;
  clib_bihash_kv_40_8_t kv;
  key_to_kv (k, &kv);
  kv.value = value;
  u32 stripe = hash_stripe (k);
  clib_spinlock_lock (&fw_main.hash_locks[stripe]);
  clib_bihash_add_del_40_8 (&fw_main.session_hash, &kv, 1);
  clib_spinlock_unlock (&fw_main.hash_locks[stripe]);
}

static void
hash_del (const arca_key_t *k)
{
  if (!fw_main.hash_inited)
    return;
  clib_bihash_kv_40_8_t kv;
  key_to_kv (k, &kv);
  kv.value = 0;
  u32 stripe = hash_stripe (k);
  clib_spinlock_lock (&fw_main.hash_locks[stripe]);
  clib_bihash_add_del_40_8 (&fw_main.session_hash, &kv, 0);
  clib_spinlock_unlock (&fw_main.hash_locks[stripe]);
}

static void
nat_port_to_kv (const arca_nat_port_key_t *k, clib_bihash_kv_40_8_t *kv)
{
  memset (kv, 0, sizeof (*kv));
  memcpy (kv->key, k, sizeof (*k));
}

static u32
nat_port_stripe (u32 ip, u8 proto, u16 vrf)
{
  u32 h = ip ^ ((u32) proto << 24) ^ ((u32) vrf << 8);
  h ^= h >> 16;
  return h % ARCA_NUM_SHARDS;
}

static int
nat_port_claim (u32 ip, u8 proto, u16 port, u16 vrf)
{
  if (!fw_main.nat_port_inited)
    return 1;
  arca_nat_port_key_t nk = { .ip = ip, .port = port, .proto = proto, .vrf = vrf };
  clib_bihash_kv_40_8_t kv;
  nat_port_to_kv (&nk, &kv);
  u32 stripe = nat_port_stripe (ip, proto, vrf);
  clib_spinlock_lock (&fw_main.nat_port_locks[stripe]);
  int exists = clib_bihash_search_40_8 (&fw_main.nat_port_hash, &kv, &kv) == 0;
  if (!exists) {
    kv.value = 1;
    clib_bihash_add_del_40_8 (&fw_main.nat_port_hash, &kv, 1);
  }
  clib_spinlock_unlock (&fw_main.nat_port_locks[stripe]);
  return !exists;
}

static void
nat_port_release (u32 ip, u8 proto, u16 port, u16 vrf)
{
  if (!fw_main.nat_port_inited)
    return;
  arca_nat_port_key_t nk = { .ip = ip, .port = port, .proto = proto, .vrf = vrf };
  clib_bihash_kv_40_8_t kv;
  nat_port_to_kv (&nk, &kv);
  u32 stripe = nat_port_stripe (ip, proto, vrf);
  clib_spinlock_lock (&fw_main.nat_port_locks[stripe]);
  clib_bihash_add_del_40_8 (&fw_main.nat_port_hash, &kv, 0);
  clib_spinlock_unlock (&fw_main.nat_port_locks[stripe]);
}

static u32
fw_session_timeout (u8 proto, u8 seen_reply)
{
  switch (proto) {
  case 6:
    return seen_reply ? fw_main.timeout_tcp_established : fw_main.timeout_tcp_unreplied;
  case 17:
    return fw_main.timeout_udp;
  case 1:
  case 58:
    return fw_main.timeout_icmp;
  default:
    return fw_main.timeout_udp;
  }
}

static arca_policy_ref_t *policy_ref_find (arca_policy_ref_t *, int, const char *);

static u32
policy_bucket (const char *name)
{
  u32 h = 2166136261u;
  while (*name)
    h = (h ^ (u8) *name++) * 16777619u;
  return h % ARCA_POLICY_BUCKETS;
}

/* Same ownership as the flow hash: shard lock or quiescent workers.
 * Remove using the original names before overwriting a pending/HA slot. */
static void
session_policy_index (arca_shard_t *sh, int idx, const arca_session_t *s, int add)
{
  u64 bit = (u64) 1 << (idx % 64);
  u64 *base = sh->policy_slots + idx / 64;
  u64 *rule = base + policy_bucket (s->rule_key) * sh->slot_words;
  u64 *nat = s->nat_name[0] ? base + policy_bucket (s->nat_name) * sh->slot_words : NULL;
  u64 *unknown = base + ARCA_POLICY_BUCKETS * sh->slot_words;
  if (!add) {
    *rule &= ~bit;
    if (nat)
      *nat &= ~bit;
    *unknown &= ~bit;
    return;
  }
  *rule |= bit;
  if (nat)
    *nat |= bit;
  if (!policy_ref_find (fw_main.bank->by_rule, fw_main.n_rules, s->rule_key) ||
      (nat && !policy_ref_find (fw_main.bank->by_nat, fw_main.n_nat, s->nat_name)))
    *unknown |= bit;
}

static void
fw_session_add_keys (int shard, int idx, arca_session_t *s)
{
  session_policy_index (&fw_main.shards[shard], idx, s, 1);
  u64 val = pack_session_val (shard, idx, s->gen);
  arca_key_t k;
  if (s->family == 6) {
    int translated = memcmp (s->t_src6, s->o_src6, 16) != 0 ||
                     memcmp (s->t_dst6, s->o_dst6, 16) != 0 ||
                     s->t_sport != s->o_sport || s->t_dport != s->o_dport;
    make_key6 (s->o_src6, s->o_dst6, s->o_sport, s->o_dport, s->proto, s->from_vrf, &k);
    hash_add (&k, val);
    make_key6 (s->o_dst6, s->o_src6, s->o_dport, s->o_sport, s->proto, s->to_vrf, &k);
    hash_add (&k, val);
    if (translated) {
      make_key6 (s->t_src6, s->t_dst6, s->t_sport, s->t_dport, s->proto, s->from_vrf, &k);
      hash_add (&k, val);
      make_key6 (s->t_dst6, s->t_src6, s->t_dport, s->t_sport, s->proto, s->to_vrf, &k);
      hash_add (&k, val);
    }
    return;
  }
  int translated = s->t_src != s->o_src || s->t_dst != s->o_dst ||
                   s->t_sport != s->o_sport || s->t_dport != s->o_dport;
  make_key4 (s->o_src, s->o_dst, s->o_sport, s->o_dport, s->proto, s->from_vrf, &k);
  hash_add (&k, val);
  make_key4 (s->o_dst, s->o_src, s->o_dport, s->o_sport, s->proto, s->to_vrf, &k);
  hash_add (&k, val);
  if (translated) {
    make_key4 (s->t_src, s->t_dst, s->t_sport, s->t_dport, s->proto, s->from_vrf, &k);
    hash_add (&k, val);
    make_key4 (s->t_dst, s->t_src, s->t_dport, s->t_sport, s->proto, s->to_vrf, &k);
    hash_add (&k, val);
  }
}

static void
fw_session_del_keys (arca_session_t *s)
{
  arca_key_t k;
  if (s->family == 6) {
    int translated = memcmp (s->t_src6, s->o_src6, 16) != 0 ||
                     memcmp (s->t_dst6, s->o_dst6, 16) != 0 ||
                     s->t_sport != s->o_sport || s->t_dport != s->o_dport;
    make_key6 (s->o_src6, s->o_dst6, s->o_sport, s->o_dport, s->proto, s->from_vrf, &k);
    hash_del (&k);
    make_key6 (s->o_dst6, s->o_src6, s->o_dport, s->o_sport, s->proto, s->to_vrf, &k);
    hash_del (&k);
    if (translated) {
      make_key6 (s->t_src6, s->t_dst6, s->t_sport, s->t_dport, s->proto, s->from_vrf, &k);
      hash_del (&k);
      make_key6 (s->t_dst6, s->t_src6, s->t_dport, s->t_sport, s->proto, s->to_vrf, &k);
      hash_del (&k);
    }
    return;
  }
  int translated = s->t_src != s->o_src || s->t_dst != s->o_dst ||
                   s->t_sport != s->o_sport || s->t_dport != s->o_dport;
  make_key4 (s->o_src, s->o_dst, s->o_sport, s->o_dport, s->proto, s->from_vrf, &k);
  hash_del (&k);
  make_key4 (s->o_dst, s->o_src, s->o_dport, s->o_sport, s->proto, s->to_vrf, &k);
  hash_del (&k);
  if (translated) {
    make_key4 (s->t_src, s->t_dst, s->t_sport, s->t_dport, s->proto, s->from_vrf, &k);
    hash_del (&k);
    make_key4 (s->t_dst, s->t_src, s->t_dport, s->t_sport, s->proto, s->to_vrf, &k);
    hash_del (&k);
  }
}

static void
fw_event_add (int kind, arca_session_t *s, const char *reason)
{
  arca_event_t tmp;
  memset (&tmp, 0, sizeof (tmp));
  tmp.seq = __atomic_add_fetch (&fw_main.event_seq, 1, __ATOMIC_RELAXED);
  tmp.kind = (u8) kind;
  tmp.family = s->family;
  tmp.proto = s->proto;
  tmp.o_src = s->o_src;
  tmp.o_dst = s->o_dst;
  tmp.t_src = s->t_src;
  tmp.t_dst = s->t_dst;
  memcpy (tmp.o_src6, s->o_src6, 16);
  memcpy (tmp.o_dst6, s->o_dst6, 16);
  memcpy (tmp.t_src6, s->t_src6, 16);
  memcpy (tmp.t_dst6, s->t_dst6, 16);
  tmp.o_sport = s->o_sport;
  tmp.o_dport = s->o_dport;
  tmp.t_sport = s->t_sport;
  tmp.t_dport = s->t_dport;
  tmp.app = s->app_state == ARCA_APP_STATE_FINAL ? s->app : 0;
  snprintf (tmp.rule_key, sizeof (tmp.rule_key), "%s", s->rule_key);
  if (reason)
    snprintf (tmp.reason, sizeof (tmp.reason), "%s", reason);
  tmp.timestamp = (u32) time (NULL);
  if (fw_main.worker_events) {
    u32 widx = vlib_get_thread_index ();
    if (widx >= ARCA_MAX_WORKERS)
      widx = 0;
    arca_worker_events_t *we = &fw_main.worker_events[widx];
    clib_spinlock_lock (&we->lock);
    arca_event_t *ev;
    if (we->count < ARCA_WORKER_MAX_EVENTS) {
      ev = &we->events[(we->head + we->count) % ARCA_WORKER_MAX_EVENTS];
      we->count++;
    } else {
      ev = &we->events[we->head];
      we->head = (we->head + 1) % ARCA_WORKER_MAX_EVENTS;
    }
    *ev = tmp;
    clib_spinlock_unlock (&we->lock);
    return;
  }
  clib_spinlock_lock (&fw_main.event_lock);
  arca_event_t *ev;
  if (fw_main.event_count < ARCA_MAX_EVENTS) {
    ev = &fw_main.events[(fw_main.event_head + fw_main.event_count) % ARCA_MAX_EVENTS];
    fw_main.event_count++;
  } else {
    ev = &fw_main.events[fw_main.event_head];
    fw_main.event_head = (fw_main.event_head + 1) % ARCA_MAX_EVENTS;
  }
  *ev = tmp;
  clib_spinlock_unlock (&fw_main.event_lock);
}

static void
fw_session_free_reason (int shard, int idx, const char *reason)
{
  arca_shard_t *sh = &fw_main.shards[shard];
  arca_session_t *s = &sh->sessions[idx];
  if (!s->used)
    return;
  if (s->app_state == ARCA_APP_STATE_PENDING) {
    if (sh->app_pending)
      sh->app_pending--;
  } else if (s->rule_key[0] != 0) {
    fw_event_add (2, s, reason ? reason : "close");
  }
  session_policy_index (sh, idx, s, 0);
  fw_session_del_keys (s);
  if (s->nat_port_claimed)
    nat_port_release (s->t_src, s->proto, s->t_sport, s->from_vrf);
  if (s->from_zone > 0 && s->from_zone <= ARCA_MAX_ZONES) {
    u32 old = __atomic_load_n (&fw_main.zone_active_sessions[s->from_zone], __ATOMIC_RELAXED);
    while (old > 0 && !__atomic_compare_exchange_n (&fw_main.zone_active_sessions[s->from_zone], &old, old - 1, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
      ;
  }
  fw_lsys_account_dec (s->lsys);
  s->used = 0;
  sh->occupied[idx / 64] &= ~((u64) 1 << (idx % 64));
  if (sh->active_sessions > 0)
    sh->active_sessions--;
  __atomic_sub_fetch (&fw_main.active_sessions, 1, __ATOMIC_RELAXED);
  if (sh->free_top < sh->max_sessions)
    sh->free_list[sh->free_top++] = idx;
}

static void
fw_session_free (int shard, int idx)
{
  fw_session_free_reason (shard, idx, NULL);
}

typedef struct {
  u32 ack, end;
} arca_tcp_seq_t;

static inline void
tcp_sequence (arca_tcp_seq_t *seq, tcp_header_t *tcp, int len)
{
  seq->ack = ntohl (tcp->ack_number);
  seq->end = ntohl (tcp->seq_number) + len - tcp_header_bytes (tcp) +
             !!(tcp->flags & 1) + !!(tcp->flags & 2);
}

static void
fw_session_tcp_event (int shard, int sidx, int forward, u8 tcp_flags, const arca_tcp_seq_t *seq)
{
  arca_session_t *s = &fw_main.shards[shard].sessions[sidx];
  if (!s->used || s->proto != 6)
    return;
  if (tcp_flags & 0x04) {
    fw_session_free_reason (shard, sidx, "tcp-reset");
    return;
  }
  /* Keep both directions and the NAT binding through the final ACK. */
  int peer = !forward;
  if ((tcp_flags & 0x10) && (s->fin_seen & (1 << peer)) && seq->ack == s->fin_end[peer])
    s->fin_acked |= 1 << peer;
  if ((tcp_flags & 1) && !(s->fin_seen & (1 << forward))) {
    s->fin_end[forward] = seq->end;
    s->fin_seen |= 1 << forward;
  }
  if (s->fin_acked == 3)
    fw_session_free_reason (shard, sidx, "tcp-close");
  else if (s->fin_seen == 3 && s->timeout > 30)
    s->timeout = 30;
}

static int
fw_session_expired (arca_session_t *s, u32 now)
{
  return (u32) (now - s->last_seen) >= s->timeout;
}

static int
fw_sessions_cleanup_step (int shard, u32 now, int limit)
{
  arca_shard_t *sh = &fw_main.shards[shard];
  int reclaimed = 0;
  int scanned = 0;
  while (scanned < limit && scanned < sh->max_sessions) {
    int i = (int) (sh->cleanup_cursor % (u32) sh->max_sessions);
    sh->cleanup_cursor = (sh->cleanup_cursor + 1) % (u32) sh->max_sessions;
    if (sh->sessions[i].used && fw_session_expired (&sh->sessions[i], now)) {
      fw_session_free_reason (shard, i, "timeout");
      reclaimed++;
    }
    scanned++;
  }
  sh->last_cleanup = now;
  return reclaimed;
}

static void
fw_sessions_cleanup (int shard, u32 now)
{
  arca_shard_t *sh = &fw_main.shards[shard];
  for (int i = 0; i < sh->max_sessions; i++) {
    if (sh->sessions[i].used && fw_session_expired (&sh->sessions[i], now))
      fw_session_free_reason (shard, i, "timeout");
  }
  sh->last_cleanup = now;
}

static int
fw_session_alloc (int shard)
{
  arca_shard_t *sh = &fw_main.shards[shard];
  if (sh->free_top == 0) {
    fw_sessions_cleanup (shard, arca_now ());
    if (sh->free_top == 0)
      return -1;
  }
  int idx = sh->free_list[--sh->free_top];
  sh->occupied[idx / 64] |= (u64) 1 << (idx % 64);
  return idx;
}

/* The caller may free the returned slot before asking for its successor. */
static inline int
next_occupied (const arca_shard_t *sh, const u64 *slots, int start)
{
  if (start >= sh->max_sessions)
    return sh->max_sessions;
  int word = start / 64;
  u64 bits = slots[word] & (~(u64) 0 << (start % 64));
  while (!bits) {
    if (++word * 64 >= sh->max_sessions)
      return sh->max_sessions;
    bits = slots[word];
  }
  return word * 64 + __builtin_ctzll (bits);
}

static int
alloc_snat_port (u32 src_ip, u8 proto, u16 start, u16 end, u16 vrf)
{
  if (end < start)
    return -1;
  u32 span = (u32) end - (u32) start + 1;
  u32 off = __atomic_fetch_add (&fw_main.nat_port_hint, 1, __ATOMIC_RELAXED) % span;
  for (u32 i = 0; i < span; i++) {
    u32 p = (u32) start + ((off + i) % span);
    if (nat_port_claim (src_ip, proto, (u16) p, vrf))
      return (int) p;
  }
  return -1;
}

static int
match_app (u8 rule_proto, u16 rule_dport, u8 proto, u16 dport)
{
  if (rule_proto != 0 && rule_proto != proto)
    return 0;
  if ((proto == 6 || proto == 17) && rule_dport != 0 && rule_dport != dport)
    return 0;
  return 1;
}

static int
rule_matches (arca_rule_t *r, u8 from_zone, u8 to_zone, u8 proto, u16 dport,
              u8 family, const u8 *src, const u8 *dst)
{
  if (r->from_zone != from_zone || r->to_zone != to_zone)
    return 0;
  if (!match_app (r->proto, r->dport, proto, dport))
    return 0;
  if (!cidr_set_contains (&r->src, family, src))
    return 0;
  if (!cidr_set_contains (&r->dst, family, dst))
    return 0;
  return 1;
}

static int
app_id_by_name (const char *name)
{
  for (int i = 1; i < ARCA_APP_MAX; i++)
    if (strcmp (name, arca_app_names[i]) == 0)
      return i;
  return -1;
}

/* "any" or a comma-separated list of application names. */
static int
parse_apps (const char *csv, u32 *apps)
{
  if (strcmp (csv, "any") == 0) {
    *apps = ARCA_APP_ALL;
    return 0;
  }
  char buf[256];
  if (strlen (csv) >= sizeof (buf))
    return -1;
  snprintf (buf, sizeof (buf), "%s", csv);
  u32 out = 0;
  char *save = NULL;
  for (char *tok = strtok_r (buf, ",", &save); tok; tok = strtok_r (NULL, ",", &save)) {
    int id = app_id_by_name (tok);
    if (id < 0)
      return -1;
    out |= ARCA_APP_BIT (id);
  }
  if (!out)
    return -1;
  *apps = out;
  return 0;
}

/* With app 0 the application is not known yet. The rules that name one and
 * could still apply are candidates, up to the first rule that names none.
 * When a candidate permits, *pending is set and the first candidate is
 * returned; when none does, the first candidate denies the flow now. With
 * an application the first rule that accepts it is the answer. */
static int
policy_lookup (u8 from_zone, u8 to_zone, u8 proto, u16 dport, u8 family,
               const u8 *src, const u8 *dst, u8 app, int *pending)
{
  u32 possible = proto == 6 ? ARCA_APP_TCP : proto == 17 ? ARCA_APP_UDP : ARCA_APP_BIT (ARCA_APP_UNKNOWN);
  int first = -1, permit = 0;
  for (int r = fw_main.pair_rule_head[from_zone][to_zone]; r >= 0; r = fw_main.rule_next[r]) {
    arca_rule_t *rule = &fw_main.rules[r];
    if (!rule_matches (rule, from_zone, to_zone, proto, dport, family, src, dst))
      continue;
    if (app) {
      if (!rule->apps || (rule->apps & ARCA_APP_BIT (app)))
        return r;
      continue;
    }
    if (!rule->apps) {
      if (first < 0)
        return r;
      permit |= rule->action;
      break;
    }
    if (!(rule->apps & possible))
      continue;
    if (first < 0)
      first = r;
    permit |= rule->action;
  }
  if (app)
    return -1;
  if (first >= 0 && permit)
    *pending = 1;
  return first;
}

enum { APP_SIG_NO, APP_SIG_MATCH, APP_SIG_PARTIAL };

/* Each signature answers for a prefix of n bytes and never reads past it. */
static int
app_sig_tls (const u8 *p, int n)
{
  if ((n > 0 && p[0] != 0x16) || (n > 1 && p[1] != 0x03) || (n > 2 && p[2] > 0x04) ||
      (n > 5 && p[5] != 0x01) || (n > 9 && p[9] != 0x03))
    return APP_SIG_NO;
  return n > 9 ? APP_SIG_MATCH : APP_SIG_PARTIAL;
}

static int
app_sig_http (const u8 *p, int n)
{
  static const char *const methods[] = {
    "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE ",
  };
  int partial = 0;
  for (int i = 0; i < (int) ARRAY_LEN (methods); i++) {
    int len = (int) strlen (methods[i]);
    if (memcmp (p, methods[i], n < len ? n : len) != 0)
      continue;
    if (n <= len)
      partial = 1;
    else if (p[len] > 0x20 && p[len] < 0x7f)
      return APP_SIG_MATCH;
  }
  return partial ? APP_SIG_PARTIAL : APP_SIG_NO;
}

static int
app_sig_ssh (const u8 *p, int n)
{
  if (memcmp (p, "SSH-", n < 4 ? n : 4) != 0 || (n > 4 && p[4] != '1' && p[4] != '2') ||
      (n > 5 && p[5] != '.'))
    return APP_SIG_NO;
  return n > 5 ? APP_SIG_MATCH : APP_SIG_PARTIAL;
}

/* The 12-byte header of a standard query with one question. */
static int
app_sig_dns_header (const u8 *h, int n)
{
  if ((n > 2 && (h[2] & 0xfe)) || (n > 3 && (h[3] & 0xcf)) || (n > 4 && h[4]) ||
      (n > 5 && h[5] != 1) || (n > 6 && h[6]) || (n > 7 && h[7]) || (n > 8 && h[8]) ||
      (n > 9 && h[9]) || (n > 10 && h[10]) || (n > 11 && h[11] > 2))
    return APP_SIG_NO;
  return n > 11 ? APP_SIG_MATCH : APP_SIG_PARTIAL;
}

static int
app_sig_dns_tcp (const u8 *p, int n)
{
  if (n > 1 && (((u32) p[0] << 8) | p[1]) < 17)
    return APP_SIG_NO;
  return n > 2 ? app_sig_dns_header (p + 2, n - 2) : APP_SIG_PARTIAL;
}

static u8
app_classify_udp (const u8 *p, int n)
{
  if (n >= 17 && app_sig_dns_header (p, 12) == APP_SIG_MATCH)
    return ARCA_APP_DNS;
  if (n >= 1200 && (p[0] & 0xc0) == 0xc0) {
    u32 version = ((u32) p[1] << 24) | ((u32) p[2] << 16) | ((u32) p[3] << 8) | p[4];
    if ((version == 1 && (p[0] & 0x30) == 0x00) || (version == 0x6b3343cf && (p[0] & 0x30) == 0x10))
      return ARCA_APP_QUIC;
  }
  if (n >= 48 && (n - 48) % 4 == 0 && p[1] <= 16) {
    int version = (p[0] >> 3) & 7, mode = p[0] & 7;
    if (version >= 1 && version <= 4 && (mode == 1 || mode == 3))
      return ARCA_APP_NTP;
  }
  return ARCA_APP_UNKNOWN;
}

/* 0 while the bytes held so far leave more than one answer open. Every
 * signature is decided within ARCA_APP_HEAD bytes. */
static u8
app_classify_tcp (const arca_session_t *s)
{
  if (s->app_have[1]) {
    /* Only SSH lets the server speak first. */
    int r = app_sig_ssh (s->app_head[1], s->app_have[1]);
    if (r == APP_SIG_MATCH)
      return ARCA_APP_SSH;
    if (r == APP_SIG_NO)
      return ARCA_APP_UNKNOWN;
  }
  if (!s->app_have[0])
    return 0;
  const u8 *p = s->app_head[0];
  int n = s->app_have[0];
  int tls = app_sig_tls (p, n), http = app_sig_http (p, n);
  int ssh = app_sig_ssh (p, n), dns = app_sig_dns_tcp (p, n);
  if (tls == APP_SIG_MATCH)
    return ARCA_APP_SSL;
  if (http == APP_SIG_MATCH)
    return ARCA_APP_HTTP;
  if (ssh == APP_SIG_MATCH)
    return ARCA_APP_SSH;
  if (dns == APP_SIG_MATCH)
    return ARCA_APP_DNS;
  if (n < ARCA_APP_HEAD && (tls == APP_SIG_PARTIAL || http == APP_SIG_PARTIAL ||
                            ssh == APP_SIG_PARTIAL || dns == APP_SIG_PARTIAL))
    return 0;
  return ARCA_APP_UNKNOWN;
}

/* What follows the TCP or UDP header in the first buffer. */
typedef struct {
  u8 *data;
  int len;
  u32 seq; /* TCP sequence number of data[0] */
  u8 ok;
  u8 frag;
} arca_app_payload_t;

static void
app_payload_l4 (vlib_buffer_t *b, u8 proto, u8 *l4, int l4_len, arca_app_payload_t *p)
{
  u8 *end = (u8 *) vlib_buffer_get_current (b) + b->current_length;
  if (l4 >= end)
    return;
  if (l4_len > end - l4)
    l4_len = (int) (end - l4);
  int hdr;
  if (proto == 6) {
    tcp_header_t *tcp = (tcp_header_t *) l4;
    if (l4_len < (int) sizeof (*tcp))
      return;
    hdr = tcp_header_bytes (tcp);
    if (hdr < (int) sizeof (*tcp) || hdr > l4_len)
      return;
    p->seq = ntohl (tcp->seq_number) + !!(tcp->flags & 2);
  } else if (proto == 17) {
    hdr = sizeof (udp_header_t);
    if (l4_len < hdr)
      return;
  } else {
    return;
  }
  p->data = l4 + hdr;
  p->len = l4_len - hdr;
  p->ok = 1;
}

static void
app_payload4 (vlib_buffer_t *b, ip4_header_t *ip4, arca_app_payload_t *p)
{
  memset (p, 0, sizeof (*p));
  p->frag = (ip4->flags_and_fragment_offset & clib_host_to_net_u16 (0x3fff)) != 0;
  int l4_off = ip4_header_bytes (ip4);
  app_payload_l4 (b, ip4->protocol, (u8 *) ip4 + l4_off, (int) ntohs (ip4->length) - l4_off, p);
}

static void
app_payload6 (vlib_buffer_t *b, ip6_header_t *ip6, arca_app_payload_t *p)
{
  memset (p, 0, sizeof (*p));
  u8 *end = (u8 *) vlib_buffer_get_current (b) + b->current_length;
  u8 nh = ip6->protocol;
  int rem = ntohs (ip6->payload_length);
  u8 *l4 = (u8 *) ip6 + 40;
  while (nh == 0 || nh == 43 || nh == 60 || nh == 44) {
    if (rem < 8 || l4 + 8 > end)
      return;
    int hlen = nh == 44 ? 8 : ((int) l4[1] + 1) * 8;
    if (hlen > rem)
      return;
    if (nh == 44)
      p->frag = 1;
    nh = l4[0];
    l4 += hlen;
    rem -= hlen;
  }
  app_payload_l4 (b, nh, l4, rem, p);
}

/* The application is known: the session takes its policy now. Returns 1
 * when that policy refuses it; the session is gone then. */
static int
app_finalize (int shard, int sidx, u8 app)
{
  arca_shard_t *sh = &fw_main.shards[shard];
  arca_session_t *s = &sh->sessions[sidx];
  u8 family = s->family == 6 ? 6 : 4, src[16], dst[16];
  if (family == 6) {
    memcpy (src, s->o_src6, 16);
    memcpy (dst, s->t_dst6, 16);
  } else {
    u32_to_bytes (s->o_src, src);
    u32_to_bytes (s->t_dst, dst);
  }
  int matched = policy_lookup (s->from_zone, s->to_zone, s->proto, s->t_dport, family, src, dst, app, NULL);
  arca_rule_t *rule = matched < 0 ? NULL : &fw_main.rules[matched];
  if (rule)
    sh->rule_hits[matched]++;
  else
    sh->default_drops++;
  /* The first packet is long gone, so it cannot be handed to inspection. */
  if (!rule || !rule->action || rule->inspect) {
    sh->appid_denied++;
    fw_session_free (shard, sidx);
    return 1;
  }
  session_policy_index (sh, sidx, s, 0);
  snprintf (s->rule_key, sizeof (s->rule_key), "%s", rule->key);
  session_policy_index (sh, sidx, s, 1);
  s->app = app;
  s->app_state = ARCA_APP_STATE_FINAL;
  if (sh->app_pending)
    sh->app_pending--;
  sh->app_sessions[app]++;
  fw_event_add (1, s, NULL);
  return 0;
}

/* One packet of a TCP session that is still being identified; shard lock
 * held. Bytes count only where their sequence number places them, so data
 * beyond a hole waits for the hole to be filled and a second copy may not
 * differ from the first. Returns 1 when the packet must be dropped; the
 * session may be gone then. */
static int
app_session_packet (int shard, int sidx, int forward, u8 tcp_flags, const arca_app_payload_t *p)
{
  arca_shard_t *sh = &fw_main.shards[shard];
  arca_session_t *s = &sh->sessions[sidx];
  int dir = !forward;
  u8 bit = (u8) (1 << dir);
  if (p->frag) {
    sh->appid_frag_drops++;
    return 1;
  }
  if (!p->ok) {
    sh->appid_ooo_drops++;
    return 1;
  }
  if (tcp_flags & 0x04)
    return 0;
  if (tcp_flags & 0x02) {
    if ((s->app_isn_set & bit) && s->app_isn[dir] != p->seq) {
      /* A new attempt may replace one that has carried no data. */
      if (s->app_have[0] || s->app_have[1]) {
        sh->appid_ooo_drops++;
        return 1;
      }
      if (forward)
        s->app_isn_set = 0;
    }
    s->app_isn[dir] = p->seq;
    s->app_isn_set |= bit;
  }
  if (p->len == 0)
    return 0;
  int have = s->app_have[dir];
  i32 off = (i32) (p->seq - s->app_isn[dir]);
  if (!(s->app_isn_set & bit) || off < 0 || off > have) {
    sh->appid_ooo_drops++;
    return 1;
  }
  int held = have - off;
  if (memcmp (p->data, s->app_head[dir] + off, held < p->len ? held : p->len) != 0) {
    sh->appid_ooo_drops++;
    return 1;
  }
  if (p->len > held && have < ARCA_APP_HEAD) {
    int n = p->len - held;
    if (n > ARCA_APP_HEAD - have)
      n = ARCA_APP_HEAD - have;
    memcpy (s->app_head[dir] + have, p->data + held, n);
    s->app_have[dir] = (u8) (have + n);
  }
  u8 app = app_classify_tcp (s);
  return app ? app_finalize (shard, sidx, app) : 0;
}

/* The first packet found candidates that depend on the application. TCP
 * has to open the session with a SYN so that every byte is seen in order;
 * anything else is identified from this packet. Returns the rule, -1 for
 * the default drop or -2 for a drop that is counted here. */
static int
app_first_packet (arca_shard_t *sh, int candidate, u8 from_zone, u8 to_zone, u8 proto, u16 dport,
                  u8 family, const u8 *src, const u8 *dst, u8 tcp_flags,
                  const arca_app_payload_t *p, u8 *app, int *wait)
{
  if (p->frag) {
    sh->appid_frag_drops++;
    *wait = 0;
    return -2;
  }
  if (proto == 6) {
    if ((tcp_flags & 0x17) == 0x02 && p->ok)
      return candidate;
    sh->appid_nosyn_drops++;
    *wait = 0;
    return -2;
  }
  *wait = 0;
  *app = proto == 17 && p->ok ? app_classify_udp (p->data, p->len) : ARCA_APP_UNKNOWN;
  int ignored = 0;
  return policy_lookup (from_zone, to_zone, proto, dport, family, src, dst, *app, &ignored);
}

/* Record what the first packet decided for a session that has its keys.
 * Returns 1 when that packet must be dropped; the session may be gone. */
static int
app_session_start (int shard, int sidx, u8 app, int wait, u8 tcp_flags, const arca_app_payload_t *p)
{
  arca_shard_t *sh = &fw_main.shards[shard];
  arca_session_t *s = &sh->sessions[sidx];
  s->app = 0;
  s->app_state = 0;
  s->app_isn_set = 0;
  s->app_have[0] = s->app_have[1] = 0;
  if (wait) {
    s->app_state = ARCA_APP_STATE_PENDING;
    sh->app_pending++;
    return app_session_packet (shard, sidx, 1, tcp_flags, p);
  }
  if (app) {
    s->app = app;
    s->app_state = ARCA_APP_STATE_FINAL;
    sh->app_sessions[app]++;
  }
  fw_event_add (1, s, NULL);
  return 0;
}

/* The lookup nodes read sw_if_index[VLIB_TX] as a FIB index. Returns -1
   when the table does not exist, so the caller drops instead of routing
   through the default table. */
static int
pbr_steer (vlib_buffer_t *b, u8 family, u32 table)
{
  u32 fib = fib_table_find (family == 6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4, table);
  if (fib == ~0u)
    return -1;
  vnet_buffer (b)->sw_if_index[VLIB_TX] = fib;
  return 0;
}

static int
pbr_lookup (u8 family, u8 from_zone, u8 proto, u16 dport, const u8 *src, const u8 *dst)
{
  for (int i = 0; i < fw_main.n_pbr; i++) {
    arca_pbr_t *r = &fw_main.pbr[i];
    if (r->from_zone && r->from_zone != from_zone)
      continue;
    if (!match_app (r->proto, r->dport, proto, dport))
      continue;
    if (!cidr_set_contains (&r->src, family, src))
      continue;
    if (!cidr_set_contains (&r->dst, family, dst))
      continue;
    return (int) r->table;
  }
  return 0;
}

static void
inline_counter_add (u64 *counter)
{
  __atomic_add_fetch (counter, 1, __ATOMIC_RELAXED);
}

static u32 ips_buffer_now_ms (void);
static u32 ips_buffer_max_age_ms (void);

/* Deadlines are at most 60s away. Signed subtraction handles clock wrap. */
static int
inline_wait (struct pollfd *pfd, u32 deadline)
{
  for (;;) {
    i32 left = (i32) (deadline - ips_buffer_now_ms ());
    if (left <= 0)
      return 0;
    int rc = poll (pfd, 1, left);
    if (rc >= 0 || errno != EINTR)
      return rc;
  }
}

static int
inline_write_all (int fd, const char *buf, size_t len, u32 deadline)
{
  size_t off = 0;
  while (off < len) {
    struct pollfd pfd = { .fd = fd, .events = POLLOUT };
    int pr = inline_wait (&pfd, deadline);
    if (pr <= 0)
      return pr == 0 ? -2 : -1;
    ssize_t n = send (fd, buf + off, len - off, MSG_NOSIGNAL);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK)
        continue;
      return -1;
    }
    off += (size_t) n;
  }
  return 0;
}

/* Ask the daemon's synchronous verdict server about a new inspected flow.
   Returns 1 to allow and 0 to drop. Socket failure/timeout follows the
   configured failure policy. */
static int
inline_verdict_allow (u8 family, u8 proto, const u8 *src, const u8 *dst,
                      u16 sport, u16 dport, const char *rule_key,
                      const arca_verdict_pending_t *slot, u32 deadline)
{
  const char *path = slot->path, *fz = slot->fz, *tz = slot->tz;
  int failure_drop = slot->failure_drop;
  u32 timeout = slot->timeout;
  u32 start = ips_buffer_now_ms ();
  i32 remaining = (i32) (deadline - start);
  if (remaining <= 0)
    return 0; /* expired in queue; caller discards without caching */
  if (timeout < (u32) remaining)
    deadline = start + timeout;
  inline_counter_add (&fw_main.inline_checks);
  if (!path[0]) {
    inline_counter_add (&fw_main.inline_failures);
    if (failure_drop) {
      inline_counter_add (&fw_main.inline_drops);
      return 0;
    }
    inline_counter_add (&fw_main.inline_allows);
    return 1;
  }
  char src_s[INET6_ADDRSTRLEN] = {0}, dst_s[INET6_ADDRSTRLEN] = {0};
  if (family == 6) {
    inet_ntop (AF_INET6, src, src_s, sizeof (src_s));
    inet_ntop (AF_INET6, dst, dst_s, sizeof (dst_s));
  } else {
    inet_ntop (AF_INET, src, src_s, sizeof (src_s));
    inet_ntop (AF_INET, dst, dst_s, sizeof (dst_s));
  }
  char req[1024];
  int rlen = snprintf (req, sizeof (req), "CHECK %u %s %s %u %s %u %s %s %s\n",
                       family, proto_name (proto), src_s, sport, dst_s, dport, fz, tz, rule_key);
  if (rlen <= 0 || (size_t) rlen >= sizeof (req)) {
    inline_counter_add (&fw_main.inline_failures);
    if (failure_drop) {
      inline_counter_add (&fw_main.inline_drops);
      return 0;
    }
    inline_counter_add (&fw_main.inline_allows);
    return 1;
  }
  int fd = socket (AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
  if (fd < 0) {
    inline_counter_add (&fw_main.inline_failures);
    if (failure_drop) {
      inline_counter_add (&fw_main.inline_drops);
      return 0;
    }
    inline_counter_add (&fw_main.inline_allows);
    return 1;
  }
  struct sockaddr_un addr;
  memset (&addr, 0, sizeof (addr));
  addr.sun_family = AF_UNIX;
  snprintf (addr.sun_path, sizeof (addr.sun_path), "%s", path);
  int rc = connect (fd, (struct sockaddr *) &addr, sizeof (addr));
  if (rc < 0 && errno == EINPROGRESS) {
    struct pollfd pfd = { .fd = fd, .events = POLLOUT };
    int pr = inline_wait (&pfd, deadline);
    if (pr == 0) {
      close (fd);
      inline_counter_add (&fw_main.inline_failures);
      inline_counter_add (&fw_main.inline_timeouts);
      if (failure_drop) {
        inline_counter_add (&fw_main.inline_drops);
        return 0;
      }
      inline_counter_add (&fw_main.inline_allows);
      return 1;
    }
    if (pr < 0) {
      close (fd);
      inline_counter_add (&fw_main.inline_failures);
      if (failure_drop) {
        inline_counter_add (&fw_main.inline_drops);
        return 0;
      }
      inline_counter_add (&fw_main.inline_allows);
      return 1;
    }
    int soerr = 0;
    socklen_t slen = sizeof (soerr);
    if (getsockopt (fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) != 0 || soerr != 0)
      rc = -1;
    else
      rc = 0;
  }
  if (rc < 0) {
    close (fd);
    inline_counter_add (&fw_main.inline_failures);
    if (failure_drop) {
      inline_counter_add (&fw_main.inline_drops);
      return 0;
    }
    inline_counter_add (&fw_main.inline_allows);
    return 1;
  }
  int wr = inline_write_all (fd, req, (size_t) rlen, deadline);
  if (wr != 0) {
    close (fd);
    inline_counter_add (&fw_main.inline_failures);
    if (wr == -2)
      inline_counter_add (&fw_main.inline_timeouts);
    if (failure_drop) {
      inline_counter_add (&fw_main.inline_drops);
      return 0;
    }
    inline_counter_add (&fw_main.inline_allows);
    return 1;
  }
  char resp[64] = {0};
  size_t got = 0;
  int timed_out = 0;
  while (got + 1 < sizeof (resp)) {
    struct pollfd pfd = { .fd = fd, .events = POLLIN };
    int pr = inline_wait (&pfd, deadline);
    if (pr == 0) {
      timed_out = 1;
      break;
    }
    if (pr < 0) {
      if (errno == EINTR)
        continue;
      break;
    }
    ssize_t n = recv (fd, resp + got, sizeof (resp) - 1 - got, 0);
    if (n <= 0)
      break;
    got += (size_t) n;
    resp[got] = 0;
    if (strchr (resp, '\n'))
      break;
  }
  close (fd);
  if (timed_out) {
    inline_counter_add (&fw_main.inline_failures);
    inline_counter_add (&fw_main.inline_timeouts);
    if (failure_drop) {
      inline_counter_add (&fw_main.inline_drops);
      return 0;
    }
    inline_counter_add (&fw_main.inline_allows);
    return 1;
  }
  char *rp = resp;
  while (*rp == ' ' || *rp == '\t')
    rp++;
  if (strncasecmp (rp, "ALLOW", 5) == 0 || strncasecmp (rp, "PASS", 4) == 0) {
    inline_counter_add (&fw_main.inline_allows);
    return 1;
  }
  if (strncasecmp (rp, "DROP", 4) == 0 || strncasecmp (rp, "DENY", 4) == 0) {
    inline_counter_add (&fw_main.inline_drops);
    return 0;
  }
  inline_counter_add (&fw_main.inline_failures);
  if (failure_drop) {
    inline_counter_add (&fw_main.inline_drops);
    return 0;
  }
  inline_counter_add (&fw_main.inline_allows);
  return 1;
}

static void
fw_collect_worker_stats (u64 *packets, u64 *lock_acq, u64 *lock_waits, u64 *lock_wait_us)
{
  u64 p = __atomic_load_n (&fw_main.dp_packets, __ATOMIC_RELAXED);
  u64 a = __atomic_load_n (&fw_main.lock_acquisitions, __ATOMIC_RELAXED);
  u64 w = __atomic_load_n (&fw_main.lock_waits, __ATOMIC_RELAXED);
  u64 u = __atomic_load_n (&fw_main.lock_wait_us, __ATOMIC_RELAXED);
  for (u32 wi = 0; wi < ARCA_MAX_WORKERS; wi++) {
    p += __atomic_load_n (&fw_main.worker_stats[wi].dp_packets, __ATOMIC_RELAXED);
    a += __atomic_load_n (&fw_main.worker_stats[wi].lock_acquisitions, __ATOMIC_RELAXED);
    w += __atomic_load_n (&fw_main.worker_stats[wi].lock_waits, __ATOMIC_RELAXED);
    u += __atomic_load_n (&fw_main.worker_stats[wi].lock_wait_us, __ATOMIC_RELAXED);
  }
  if (packets)
    *packets = p;
  if (lock_acq)
    *lock_acq = a;
  if (lock_waits)
    *lock_waits = w;
  if (lock_wait_us)
    *lock_wait_us = u;
}

static void
fw_shard_lock_timed (vlib_main_t *vm, arca_shard_t *sh)
{
  u32 widx = vlib_get_thread_index ();
  if (widx >= ARCA_MAX_WORKERS)
    widx = 0;
  arca_worker_stats_t *ws = &fw_main.worker_stats[widx];
  if (clib_spinlock_trylock (&sh->lock)) {
    ws->lock_acquisitions++;
    return;
  }
  f64 t0 = vlib_time_now (vm);
  clib_spinlock_lock (&sh->lock);
  f64 t1 = vlib_time_now (vm);
  ws->lock_acquisitions++;
  ws->lock_waits++;
  if (t1 > t0) {
    u64 us = (u64) ((t1 - t0) * 1000000.0);
    if (us > 0)
      ws->lock_wait_us += us;
  }
}

/* A drop that is decided before the packet has an owner shard. */
static void
count_default_drop (vlib_main_t *vm)
{
  arca_shard_t *sh = &fw_main.shards[0];
  fw_shard_lock_timed (vm, sh);
  sh->default_drops++;
  clib_spinlock_unlock (&sh->lock);
}

static void
verdict_key_init (arca_verdict_key_t *k, u8 family, u8 proto, const u8 *src, const u8 *dst,
                  u16 sport, u16 dport, const char *rule_key)
{
  memset (k, 0, sizeof (*k));
  k->family = family;
  k->proto = proto;
  k->sport = sport;
  k->dport = dport;
  size_t len = family == 6 ? 16 : 4;
  memcpy (k->src, src, len);
  memcpy (k->dst, dst, len);
  snprintf (k->rule_key, sizeof (k->rule_key), "%s", rule_key ? rule_key : "");
}

static int
verdict_key_equal (const arca_verdict_key_t *a, const arca_verdict_key_t *b)
{
  size_t len = a->family == 6 ? 16 : 4;
  return a->family == b->family && a->proto == b->proto &&
         a->sport == b->sport && a->dport == b->dport &&
         memcmp (a->src, b->src, len) == 0 && memcmp (a->dst, b->dst, len) == 0 &&
         strcmp (a->rule_key, b->rule_key) == 0;
}

static u32
verdict_key_hash (const arca_verdict_key_t *k)
{
  const u8 *p = (const u8 *) k;
  u32 h = 2166136261u;
  for (size_t i = 0; i < sizeof (*k); i++) {
    h ^= p[i];
    h *= 16777619u;
  }
  return h % ARCA_VERDICT_BUCKETS;
}

/* Sequence low bits: 0 free, 1 reserved, 2 published. A pending
 * producer owns the slot until publication; only its socket thread can
 * retire it. Cache slots have a single writer. */
static void
verdict_publish (arca_verdict_snapshot_t *s, u64 seq, const arca_verdict_record_t *r)
{
  for (int i = 0; i < ARRAY_LEN (s->words); i++) {
    u32 word;
    memcpy (&word, (const u8 *) r + i * 4, 4);
    __atomic_store_n (&s->words[i], word, __ATOMIC_RELAXED);
  }
  __atomic_store_n (&s->seq, seq, __ATOMIC_RELEASE);
}

static int
verdict_read (arca_verdict_snapshot_t *s, u64 seq, arca_verdict_record_t *r)
{
  for (int i = 0; i < ARRAY_LEN (s->words); i++) {
    u32 word = __atomic_load_n (&s->words[i], __ATOMIC_RELAXED);
    memcpy ((u8 *) r + i * 4, &word, 4);
  }
  __atomic_thread_fence (__ATOMIC_ACQUIRE);
  return seq == __atomic_load_n (&s->seq, __ATOMIC_RELAXED);
}

static int
verdict_lookup (const arca_verdict_key_t *key, u32 bucket, u32 now)
{
  for (int i = bucket; i < ARCA_VERDICT_CACHE_MAX; i += ARCA_VERDICT_BUCKETS) {
    arca_verdict_snapshot_t *s = &fw_main.verdict_cache[i];
    u64 seq = __atomic_load_n (&s->seq, __ATOMIC_ACQUIRE);
    arca_verdict_record_t r;
    if ((seq & 3) == 2 && verdict_read (s, seq, &r) &&
        r.gen == __atomic_load_n (&fw_main.verdict_gen, __ATOMIC_ACQUIRE) &&
        (i32) (r.deadline - now) > 0 && verdict_key_equal (&r.key, key))
      return r.verdict;
  }
  return -1;
}

static void *
arca_verdict_worker (void *arg)
{
  arca_verdict_worker_t *w = arg;
  u32 cursor[ARCA_VERDICT_BUCKETS] = {0};
  for (;;) {
    if (sem_wait (&w->ready))
      continue;
    for (int n = 0; n < ARCA_QUEUE_PER_WORKER; n++) {
      int idx = w->index * ARCA_QUEUE_PER_WORKER + w->head++ % ARCA_QUEUE_PER_WORKER;
      arca_verdict_pending_t *slot = &fw_main.verdict_queue[idx];
      u64 seq = __atomic_load_n (&slot->record.seq, __ATOMIC_ACQUIRE);
      arca_verdict_record_t r;
      if ((seq & 3) != 2 || !verdict_read (&slot->record, seq, &r))
        continue;
      if (r.gen == __atomic_load_n (&fw_main.verdict_gen, __ATOMIC_ACQUIRE)) {
        arca_verdict_key_t *k = &r.key;
        r.verdict = inline_verdict_allow (k->family, k->proto, k->src, k->dst,
                                          k->sport, k->dport, k->rule_key, slot, r.deadline);
        u32 now = ips_buffer_now_ms ();
        if ((i32) (r.deadline - now) > 0 &&
            r.gen == __atomic_load_n (&fw_main.verdict_gen, __ATOMIC_ACQUIRE)) {
          u32 b = verdict_key_hash (k);
          u32 way = cursor[b]++ % (ARCA_VERDICT_CACHE_MAX / ARCA_VERDICT_BUCKETS);
          arca_verdict_snapshot_t *s = &fw_main.verdict_cache[b + way * ARCA_VERDICT_BUCKETS];
          u64 old = __atomic_load_n (&s->seq, __ATOMIC_RELAXED) & ~3ULL;
          __atomic_store_n (&s->seq, old + 5, __ATOMIC_RELAXED);
          __atomic_thread_fence (__ATOMIC_RELEASE);
          r.deadline = now + clib_max (2u, slot->timeout / 1000) * 1000;
          verdict_publish (s, old + 6, &r);
        }
      }
      __atomic_store_n (&slot->record.seq, seq - seq % ARCA_QUEUE_EPOCH + ARCA_QUEUE_EPOCH,
                        __ATOMIC_RELEASE);
      break;
    }
  }
  return NULL;
}

/* Non-blocking verdict lookup/submission. Returns 1 allow, 0 drop or pending.
   Socket I/O is performed only by the bounded worker queue, never in a VPP
   worker or while holding a shard lock. */
static int
inline_verdict_async (u8 family, u8 proto, const u8 *src, const u8 *dst,
                      u16 sport, u16 dport, u8 from_zone, u8 to_zone,
                      const char *rule_key, u32 stored_ms)
{
  arca_verdict_key_t key;
  verdict_key_init (&key, family, proto, src, dst, sport, dport, rule_key);
  u32 bucket = verdict_key_hash (&key);
  arca_verdict_worker_t *worker = &fw_main.verdict_workers[bucket % ARCA_VERDICT_WORKERS];
  if (!worker->started) {
    /* Worker startup failure must apply failure policy, never fall back to
       synchronous socket I/O on the forwarding worker. */
    inline_counter_add (&fw_main.inline_checks);
    inline_counter_add (&fw_main.inline_failures);
    if (fw_main.inline_failure_drop) {
      inline_counter_add (&fw_main.inline_drops);
      return 0;
    }
    inline_counter_add (&fw_main.inline_allows);
    return 1;
  }
  u32 now = ips_buffer_now_ms ();
  int v = verdict_lookup (&key, bucket, now);
  if (v >= 0) {
    inline_counter_add (&fw_main.inline_checks);
    if (v) inline_counter_add (&fw_main.inline_allows); else inline_counter_add (&fw_main.inline_drops);
    return v;
  }
  u32 gen = __atomic_load_n (&fw_main.verdict_gen, __ATOMIC_ACQUIRE);
  arca_verdict_pending_t *slot = NULL;
  u64 free_seq = 0;
  /* Tag reservations so unrelated buckets progress even if a producer
   * is descheduled. Published matches still require the entire key. */
  u64 tag = 4ULL * bucket;
  /* Same-key producers scan in the same order. Retry on any concurrent
   * reservation or reuse rather than submitting a duplicate. */
  for (int i = 0; i < ARCA_QUEUE_PER_WORKER; i++) {
    arca_verdict_pending_t *q = &fw_main.verdict_queue[worker->index * ARCA_QUEUE_PER_WORKER + i];
    u64 seq = __atomic_load_n (&q->record.seq, __ATOMIC_ACQUIRE);
    if (!(seq & 3)) {
      if (!slot) { slot = q; free_seq = seq; }
      continue;
    }
    if (seq % ARCA_QUEUE_EPOCH / 4 != bucket)
      continue;
    arca_verdict_record_t r;
    if ((seq & 3) != 2 || !verdict_read (&q->record, seq, &r))
      return -2;
    if (r.gen == gen && verdict_key_equal (&r.key, &key))
      return (i32) (r.deadline - now) <= 0 ? -2 : -1;
  }
  if (!slot) {
    inline_counter_add (&fw_main.inline_checks);
    inline_counter_add (&fw_main.inline_failures);
    inline_counter_add (&fw_main.inline_queue_drops);
    if (fw_main.inline_failure_drop) {
      inline_counter_add (&fw_main.inline_drops);
      return 0;
    }
    inline_counter_add (&fw_main.inline_allows);
    return 1;
  }
  if (!__atomic_compare_exchange_n (&slot->record.seq, &free_seq, free_seq + tag + 1, 0,
                                    __ATOMIC_SEQ_CST, __ATOMIC_RELAXED))
    return -2;
  /* Recheck after reservation: an earlier slot may have become free
   * while scanning. Defer to the next poll on a racing claim. */
  for (int i = 0; i < ARCA_QUEUE_PER_WORKER; i++) {
    arca_verdict_pending_t *q = &fw_main.verdict_queue[worker->index * ARCA_QUEUE_PER_WORKER + i];
    if (q == slot)
      continue;
    u64 seq = __atomic_load_n (&q->record.seq, __ATOMIC_SEQ_CST);
    if (seq % ARCA_QUEUE_EPOCH / 4 != bucket)
      continue;
    arca_verdict_record_t r;
    if ((seq & 3) == 1 ||
        ((seq & 3) == 2 && (!verdict_read (&q->record, seq, &r) ||
                            (r.gen == gen && verdict_key_equal (&r.key, &key))))) {
      __atomic_store_n (&slot->record.seq, free_seq + ARCA_QUEUE_EPOCH, __ATOMIC_RELEASE);
      return -2;
    }
  }
  v = verdict_lookup (&key, bucket, ips_buffer_now_ms ());
  if (v >= 0) {
    __atomic_store_n (&slot->record.seq, free_seq + ARCA_QUEUE_EPOCH, __ATOMIC_RELEASE);
    return v;
  }
  memcpy (slot->path, fw_main.inline_socket, sizeof (slot->path));
  snprintf (slot->fz, sizeof (slot->fz), "%s", from_zone && from_zone <= ARCA_MAX_ZONES &&
            fw_main.zone_names[from_zone - 1][0] ? fw_main.zone_names[from_zone - 1] : "any");
  snprintf (slot->tz, sizeof (slot->tz), "%s", to_zone && to_zone <= ARCA_MAX_ZONES &&
            fw_main.zone_names[to_zone - 1][0] ? fw_main.zone_names[to_zone - 1] : "any");
  slot->timeout = fw_main.inline_timeout_ms ? fw_main.inline_timeout_ms : 1000;
  slot->failure_drop = fw_main.inline_failure_drop;
  arca_verdict_record_t r = { .key = key, .gen = gen, .deadline = stored_ms + ips_buffer_max_age_ms () };
  __atomic_thread_fence (__ATOMIC_RELEASE);
  verdict_publish (&slot->record, free_seq + tag + 2, &r);
  sem_post (&worker->ready);
  return -1;
}

static u64
arca_monotonic_ms (void)
{
  struct timespec ts;
  clock_gettime (CLOCK_MONOTONIC, &ts);
  return (u64) ts.tv_sec * 1000 + ts.tv_nsec / 1000000u;
}

static u32
ips_buffer_now_ms (void)
{
  return (u32) arca_monotonic_ms ();
}

static inline int
lease_expired (void)
{
  u64 lease = __atomic_load_n (&fw_main.lease_deadline, __ATOMIC_ACQUIRE);
  return lease && (lease == 1 || arca_monotonic_ms () >= lease);
}

static u32
ips_buffer_max_age_ms (void)
{
  /* Match inspection-timeout and the socket default. A longer hold would
   * publish short-timeout fallback decisions as ordinary cached verdicts. */
  u32 ms = fw_main.inline_timeout_ms ? fw_main.inline_timeout_ms : 1000;
  if (ms < 10)
    ms = 10;
  if (ms > 60000)
    ms = 60000;
  return ms;
}

static void
ips_buffer_reclaim (vlib_main_t *vm, arca_ips_worker_t *w, arca_ips_held_t *h)
{
  vlib_buffer_free_one (vm, h->bi);
  h->used = 0;
  w->bytes -= h->len;
  w->count--;
}

static void
ips_buffer_clear (void)
{
  /* The non-MP-safe load/update CLI runs under VPP's worker barrier. */
  for (int wi = 0; wi < ARCA_MAX_WORKERS; wi++) {
    arca_ips_worker_t *w = &ips_workers[wi];
    for (int i = 0; w->count && i < ARCA_IPS_BUFFER_MAX_PACKETS; i++)
      if (w->slots[i].used) {
        ips_buffer_reclaim (fw_main.vm, w, &w->slots[i]);
        inline_counter_add (&fw_main.ips_buffer_cleared);
      }
  }
}

static void
ips_buffer_release_allowed (vlib_main_t *vm, arca_ips_worker_t *w, arca_ips_held_t *h)
{
  ASSERT (h->worker == vlib_get_thread_index ());
  /* One-shot authorization for this copy only, including fail-open timeouts
   * which have no cache entry. The target consumes it before any early exit. */
  ASSERT (w->dispatch_count < ARCA_IPS_BUFFER_MAX_PACKETS);
  h->dnat.bi = h->bi;
  w->dispatch[w->dispatch_count++] = h->dnat;
  vlib_frame_t *f = vlib_get_frame_to_node (vm, h->node_index);
  u32 *to = vlib_frame_vector_args (f);
  to[0] = h->bi;
  f->n_vectors = 1;
  h->used = 0;
  w->bytes -= h->len;
  w->count--;
  vlib_put_frame_to_node (vm, h->node_index, f);
  inline_counter_add (&fw_main.ips_buffer_resumed);
}

static_always_inline int
ips_take_dispatch (u32 bi, arca_ips_dnat_t *saved)
{
  u32 wi = vlib_get_thread_index ();
  if (wi >= ARCA_MAX_WORKERS)
    return 0;
  arca_ips_worker_t *w = &ips_workers[wi];
  if (PREDICT_FALSE (w->dispatch_count)) {
    for (u32 j = 0; j < w->dispatch_count; j++) {
      if (w->dispatch[j].bi != bi)
        continue;
      if (saved)
        *saved = w->dispatch[j];
      w->dispatch[j] = w->dispatch[--w->dispatch_count];
      return 1;
    }
  }
  return 0;
}

/* Only the forwarding thread that made the copy ever dispatches it. The
 * socket threads publish verdicts, never VPP buffers or frames. */
static uword
arca_ips_poll (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 wi = vlib_get_thread_index ();
  if (wi >= ARCA_MAX_WORKERS)
    return 0;
  arca_ips_worker_t *w = &ips_workers[wi];
  u32 now = ips_buffer_now_ms (), sent = 0;
  if (now == w->last_poll)
    return 0;
  w->last_poll = now;
  for (int i = 0; w->count && i < ARCA_IPS_BUFFER_MAX_PACKETS; i++) {
    arca_ips_held_t *h = &w->slots[i];
    if (!h->used)
      continue;
    int expired = now - h->stored_ms >= ips_buffer_max_age_ms ();
    if (expired && fw_main.inline_failure_drop) {
      ips_buffer_reclaim (vm, w, h);
      inline_counter_add (&fw_main.ips_buffer_expired);
      continue;
    }
    arca_verdict_key_t *k = &h->key;
    u32 bucket = verdict_key_hash (k);
    int verdict = -1;
    if (h->retry && !expired) {
      verdict = inline_verdict_async (k->family, k->proto, k->src, k->dst, k->sport,
                                      k->dport, h->from_zone, h->to_zone, k->rule_key, h->stored_ms);
      h->retry = verdict == -2;
    } else {
      verdict = verdict_lookup (k, bucket, now);
      if (expired && verdict < 0) {
        inline_counter_add (&fw_main.ips_buffer_expired);
        verdict = 1;
      }
    }
    if (verdict > 0) {
      ips_buffer_release_allowed (vm, w, h);
      sent++;
    } else if (!verdict) {
      ips_buffer_reclaim (vm, w, h);
      inline_counter_add (&fw_main.ips_buffer_denied);
    }
  }
  if (!w->count)
    vlib_node_set_state (vm, node->node_index, VLIB_NODE_STATE_DISABLED);
  return sent;
}

VLIB_REGISTER_NODE (arca_ips_poll_node) = {
  .function = arca_ips_poll,
  .name = "arca-ips-resume",
  .type = VLIB_NODE_TYPE_INPUT,
  .state = VLIB_NODE_STATE_DISABLED,
};

static void
ips_buffer_store (vlib_main_t *vm, vlib_buffer_t *b, u32 node_index, u32 config_index,
                  const arca_verdict_key_t *key, u8 from_zone, u8 to_zone, int retry,
                  const arca_session_t *pending, int shard, u32 stored_ms)
{
  u32 wi = vlib_get_thread_index (), len = vlib_buffer_length_in_chain (vm, b);
  if ((pending && !pending->nat_name[0]) || wi >= ARCA_MAX_WORKERS || !len || len > ARCA_IPS_BUFFER_MAX_PACKET_BYTES)
    goto full;
  arca_ips_worker_t *w = &ips_workers[wi];
  if (w->count + w->dispatch_count >= ARCA_IPS_BUFFER_MAX_PACKETS || w->bytes + len > ARCA_IPS_BUFFER_MAX_BYTES)
    goto full;
  for (int i = 0; i < ARCA_IPS_BUFFER_MAX_PACKETS; i++) {
    arca_ips_held_t *h = &w->slots[i];
    if (h->used)
      continue;
    /* vlib_buffer_copy allocates the entire chain and copies both opaque
     * areas. Rewind the feature cursor so re-entry advances it only once. */
    vlib_buffer_t *copy = vlib_buffer_copy (vm, b);
    if (!copy)
      goto full;
    copy->current_config_index = config_index;
    *h = (arca_ips_held_t) { .key = *key, .used = 1, .worker = wi, .len = len,
      .bi = vlib_get_buffer_index (vm, copy), .node_index = node_index,
      .stored_ms = stored_ms, .retry = retry,
      .from_zone = from_zone, .to_zone = to_zone };
    if (pending) {
      h->dnat = (arca_ips_dnat_t) { .bi = h->bi, .dst = pending->o_dst,
        .dport = pending->o_dport, .shard = shard, .pbr_table = pending->pbr_table };
      memcpy (h->dnat.nat_name, pending->nat_name, sizeof (h->dnat.nat_name));
    }
    w->bytes += len;
    if (!w->count++)
      vlib_node_set_state (vm, arca_ips_poll_node.index, VLIB_NODE_STATE_POLLING);
    return;
  }
full:
  inline_counter_add (&fw_main.ips_buffer_drops);
}

/* Routed and bridged IPv4/IPv6 paths enter this gate. Pending flows retain the
   first packet in the bounded per-worker buffer; an allowed cached verdict
   releases it on the original worker exactly once, while denied/pending packets
   are not forwarded. Saturation, timeout and reload reclaim retained entries. */
static int
ips_first_packet_gate (vlib_main_t *vm, vlib_buffer_t *b, u8 family, u8 proto,
                       const u8 *src, const u8 *dst, u16 sport, u16 dport,
                       u8 from_zone, u8 to_zone, const char *rule_key,
                       u32 node_index, u32 config_index, const arca_session_t *pending, int shard)
{
  u32 stored_ms = ips_buffer_now_ms ();
  int verdict = inline_verdict_async (family, proto, src, dst, sport, dport, from_zone, to_zone, rule_key, stored_ms);
  if (verdict > 0)
    return 1;
  if (verdict == 0)
    return 0; /* explicit deny: never buffer or forward */
  /* pending (-1): retain first packet within bounded buffer/time limits */
  arca_verdict_key_t key;
  verdict_key_init (&key, family, proto, src, dst, sport, dport, rule_key);
  ips_buffer_store (vm, b, node_index, config_index, &key, from_zone, to_zone, verdict == -2, pending, shard, stored_ms);
  return 0;
}

static int
cidr_set_equal (const arca_cidr_set_t *a, const arca_cidr_set_t *b)
{
  if (a->any != b->any || a->none != b->none || a->count != b->count)
    return 0;
  for (int i = 0; i < a->count && i < ARCA_MAX_CIDRS; i++) {
    if (a->list[i].family != b->list[i].family ||
        a->list[i].prefix != b->list[i].prefix ||
        memcmp (a->list[i].addr, b->list[i].addr, 16) != 0)
      return 0;
  }
  return 1;
}

static void
rule_index_build (arca_fw_main_t *cfg)
{
  for (int f = 0; f <= ARCA_MAX_ZONES; f++)
    for (int t = 0; t <= ARCA_MAX_ZONES; t++)
      cfg->pair_rule_head[f][t] = -1;
  for (int i = cfg->n_rules - 1; i >= 0; i--) {
    u8 f = cfg->rules[i].from_zone;
    u8 t = cfg->rules[i].to_zone;
    if (f > ARCA_MAX_ZONES || t > ARCA_MAX_ZONES)
      continue;
    cfg->rule_next[i] = cfg->pair_rule_head[f][t];
    cfg->pair_rule_head[f][t] = i;
  }
}

static int
rule_cfg_equal (const arca_rule_t *a, const arca_rule_t *b)
{
  return a->from_zone == b->from_zone && a->to_zone == b->to_zone &&
         a->action == b->action && a->proto == b->proto && a->dport == b->dport &&
         a->inspect == b->inspect && a->apps == b->apps && strcmp (a->key, b->key) == 0 &&
         cidr_set_equal (&a->src, &b->src) && cidr_set_equal (&a->dst, &b->dst);
}

static int
nat_cfg_equal (const arca_nat_t *a, const arca_nat_t *b)
{
  if (a->kind != b->kind || a->from_zone != b->from_zone || a->to_zone != b->to_zone ||
      a->proto != b->proto || a->dport != b->dport ||
      a->translate_ip != b->translate_ip || a->translate_ip2 != b->translate_ip2 ||
      a->pool_count != b->pool_count || a->port_start != b->port_start ||
      a->port_end != b->port_end || a->translate_port != b->translate_port ||
      a->internal_ip != b->internal_ip || a->external_ip != b->external_ip ||
      a->internal_zone != b->internal_zone || a->external_zone != b->external_zone ||
      a->to_iface != b->to_iface || strcmp (a->name, b->name) != 0)
    return 0;
  for (int i = 0; i < a->pool_count && i < 16; i++)
    if (a->pool_ips[i] != b->pool_ips[i])
      return 0;
  return cidr_set_equal (&a->src, &b->src) && cidr_set_equal (&a->dst, &b->dst);
}

static int
policy_ref_cmp (const void *a, const void *b)
{
  const arca_policy_ref_t *x = a, *y = b;
  int cmp = strcmp (x->name, y->name);
  return cmp ? cmp : x->index - y->index;
}

/* Lower bound preserves the first configured match for repeated keys. */
static arca_policy_ref_t *
policy_ref_find (arca_policy_ref_t *refs, int count, const char *name)
{
  int lo = 0, hi = count;
  while (lo < hi) {
    int mid = lo + (hi - lo) / 2;
    if (strcmp (refs[mid].name, name) < 0)
      lo = mid + 1;
    else
      hi = mid;
  }
  return lo < count && !strcmp (refs[lo].name, name) ? &refs[lo] : NULL;
}

/* Sessions taken over from a peer or a file carry no zone. The rule that
 * admitted them names their logical system. */
static u8
fw_rule_lsys (const char *rule_key)
{
  if (!fw_main.n_lsys || !fw_main.bank || !rule_key[0])
    return 0;
  const arca_policy_ref_t *r = policy_ref_find (fw_main.bank->by_rule, fw_main.n_rules, rule_key);
  return r ? fw_main.zone_lsys[fw_main.rules[r->index].from_zone] : 0;
}

static void
prune_sessions_for_config (const u8 *dirty, int full)
{
  for (int sh = 0; sh < ARCA_NUM_SHARDS; sh++) {
    arca_shard_t *shd = &fw_main.shards[sh];
    if (!shd->active_sessions)
      continue;
    u64 candidates[((ARCA_MAX_SESSIONS + ARCA_NUM_SHARDS - 1) / ARCA_NUM_SHARDS + 256 + 63) / 64];
    const u64 *slots = shd->occupied;
    if (!full) {
      const u64 *unknown = shd->policy_slots + ARCA_POLICY_BUCKETS * shd->slot_words;
      memcpy (candidates, unknown, shd->slot_words * sizeof (u64));
      for (int b = 0; b < ARCA_POLICY_BUCKETS; b++)
        if (dirty[b])
          for (int j = 0; j < shd->slot_words; j++)
            candidates[j] |= shd->policy_slots[b * shd->slot_words + j];
      slots = candidates;
    }
    /* A bucket collision only adds candidates. Check full keys before free. */
    for (int i = next_occupied (shd, slots, 0); i < shd->max_sessions; i = next_occupied (shd, slots, i + 1)) {
      arca_session_t *s = &shd->sessions[i];
      if (!s->used)
        continue;
      const arca_policy_ref_t *rule = policy_ref_find (fw_main.bank->by_rule, fw_main.n_rules, s->rule_key);
      if (!rule) {
        fw_session_free_reason (sh, i, "rule-removed");
        continue;
      }
      if (rule->changed) {
        fw_session_free_reason (sh, i, "rule-changed");
        continue;
      }
      if (s->nat_name[0]) {
        const arca_policy_ref_t *nat = policy_ref_find (fw_main.bank->by_nat, fw_main.n_nat, s->nat_name);
        if (!nat) {
          fw_session_free_reason (sh, i, "nat-removed");
          continue;
        }
        if (nat->changed)
          fw_session_free_reason (sh, i, "nat-changed");
      }
    }
    /* Surviving references were checked against the newly installed bank. */
    memset (shd->policy_slots + ARCA_POLICY_BUCKETS * shd->slot_words, 0, shd->slot_words * sizeof (u64));
  }
}

/* Source NAT to the address of the output interface. The address is the
 * numerically lowest IPv4 address of the interface, so it does not depend on
 * the order in which the addresses were added. skip leaves out an address
 * that is being removed and add counts one that is being added, so the
 * result is the same whether VPP calls back before or after it changes the
 * interface. */
static u32
nat_iface_lowest_ip4 (u32 sw_if_index, u32 skip, u32 add)
{
  ip_lookup_main_t *lm = &ip4_main.lookup_main;
  ip_interface_address_t *ia = 0;
  u32 lowest = add;
  /* An unnumbered interface reads the address list of another interface,
   * whose changes VPP does not report for it: it has no address here. */
  if (vnet_get_sw_interface (vnet_get_main (), sw_if_index)->flags & VNET_SW_INTERFACE_FLAG_UNNUMBERED)
    return 0;
  foreach_ip_interface_address (lm, ia, sw_if_index, 0 /* honor unnumbered */, ({
    ip4_address_t *a = ip_interface_address_get_address (lm, ia);
    u32 ip = clib_net_to_host_u32 (a->as_u32);
    if (ip && ip != skip && (!lowest || ip < lowest))
      lowest = ip;
  }));
  return lowest;
}

static void
nat_iface_refresh_all (void)
{
  vnet_interface_main_t *im = &vnet_get_main ()->interface_main;
  for (u32 i = 0; i < ARCA_MAX_IFACES; i++) {
    u32 ip = pool_is_free_index (im->sw_interfaces, i) ? 0 : nat_iface_lowest_ip4 (i, 0, 0);
    __atomic_store_n (&fw_main.iface_ip4[i], ip, __ATOMIC_RELAXED);
  }
}

static int
nat_iface_zone_has_ip (u8 zone, u32 ip)
{
  for (u32 i = 0; i < ARCA_MAX_IFACES; i++)
    if (fw_main.zone_by_iface[i] == zone && fw_main.iface_ip4[i] == ip)
      return 1;
  return 0;
}

/* A session that an interface rule translated to an address the interface
 * no longer has can not get its replies. Each shard is taken in turn: a
 * worker that read the old address holds its shard until the session is
 * stored, and the new address is stored before the first shard is taken. */
static void
nat_iface_prune_address (u32 ip, u16 vrf)
{
  for (int sh = 0; sh < ARCA_NUM_SHARDS; sh++) {
    arca_shard_t *shd = &fw_main.shards[sh];
    clib_spinlock_lock (&shd->lock);
    for (int i = next_occupied (shd, shd->occupied, 0); i < shd->max_sessions; i = next_occupied (shd, shd->occupied, i + 1)) {
      arca_session_t *s = &shd->sessions[i];
      if (!s->used || s->family == 6 || s->t_src != ip || s->to_vrf != vrf || !s->nat_name[0])
        continue;
      const arca_policy_ref_t *nat = policy_ref_find (fw_main.bank->by_nat, fw_main.n_nat, s->nat_name);
      if (nat && fw_main.nat[nat->index].to_iface)
        fw_session_free_reason (sh, i, "nat-address-removed");
    }
    clib_spinlock_unlock (&shd->lock);
  }
}

/* Runs on the main thread, with or without the worker barrier. */
static void
nat_iface_address_change (ip4_main_t *im, uword opaque, u32 sw_if_index, ip4_address_t *address,
                          u32 address_length, u32 if_address_index, u32 is_del)
{
  if (sw_if_index >= ARCA_MAX_IFACES)
    return;
  u32 ip = clib_net_to_host_u32 (address->as_u32);
  u32 lowest = is_del ? nat_iface_lowest_ip4 (sw_if_index, ip, 0) : nat_iface_lowest_ip4 (sw_if_index, 0, ip);
  __atomic_store_n (&fw_main.iface_ip4[sw_if_index], lowest, __ATOMIC_RELAXED);
  if (is_del && fw_main.n_nat_iface && fw_main.shards)
    nat_iface_prune_address (ip, fw_main.vrf_by_iface[sw_if_index]);
}

static void
clear_all_sessions (void)
{
  lock_all_shards ();
  for (int sh = 0; sh < ARCA_NUM_SHARDS; sh++) {
    arca_shard_t *shd = &fw_main.shards[sh];
    for (int i = 0; i < shd->max_sessions; i++)
      if (shd->sessions[i].used)
        fw_session_free_reason (sh, i, "config-reload");
  }
  unlock_all_shards ();
}

typedef struct {
  int src, dst;
  u64 value;
} arca_counter_move_t;

/* Gather before scattering so permutations and duplicate destinations
 * are safe. Unchanged counters at stable positions need no writes. */
static void
migrate_counters (u64 *values, arca_counter_move_t *moves, int count)
{
  for (int i = 0; i < count; i++) {
    moves[i].value = values[moves[i].src];
    values[moves[i].src] = 0;
  }
  for (int i = 0; i < count; i++)
    if (moves[i].dst >= 0)
      values[moves[i].dst] += moves[i].value;
}

static int
ensure_fw_features (char *err, int err_len)
{
  static const struct { const char *arc, *node; int l2; } features[] = {
    { "ip4-unicast", "arca-fw-prerouting", 0 },
    { "ip4-output", "arca-fw-postrouting", 0 },
    { "ip6-unicast", "arca-fw-prerouting-v6", 0 },
    { "ip6-output", "arca-fw-postrouting-v6", 0 },
    { "l2-output-ip4", "arca-fw-l2-ip4", 1 },
    { "l2-output-ip6", "arca-fw-l2-ip6", 1 },
  };
  vnet_main_t *vnm = vnet_get_main ();
  vnet_sw_interface_t *sw;
  pool_foreach (sw, vnm->interface_main.sw_interfaces) {
    if (sw->type != VNET_SW_INTERFACE_TYPE_HARDWARE &&
        sw->type != VNET_SW_INTERFACE_TYPE_SUB &&
        sw->type != VNET_SW_INTERFACE_TYPE_PIPE)
      continue;
    for (int i = 0; i < ARRAY_LEN (features); i++) {
      const char *arc = features[i].arc, *node = features[i].node;
      u32 idx = sw->sw_if_index;
      /* Check live state, including unassigned and recycled interfaces. */
      if (vnet_feature_is_enabled (arc, node, idx) == 1)
        continue;
      int rc = features[i].l2 ? vnet_l2_feature_enable_disable (arc, node, idx, 1, NULL, 0) :
                                vnet_feature_enable_disable (arc, node, idx, 1, NULL, 0);
      if (rc || vnet_feature_is_enabled (arc, node, idx) != 1) {
        snprintf (err, err_len, "cannot enable %s on interface %u (%d)", node, idx, rc);
        return -1;
      }
    }
  }
  return 0;
}

#ifdef ARCA_FW_RELOAD_TRACE
/* Isolated lab build only. Python's monotonic_ns uses this same clock. */
static u64
reload_trace_ns (void)
{
  struct timespec ts;
  clock_gettime (CLOCK_MONOTONIC, &ts);
  return (u64) ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}
#endif

static int
load_config_file (const char *path, char *err, int err_len, int incremental)
{
#ifdef ARCA_FW_RELOAD_TRACE
  u64 entered = reload_trace_ns ();
#endif
  FILE *f = fopen (path, "r");
  if (!f) {
    snprintf (err, err_len, "open %s failed", path);
    return -1;
  }

  arca_fw_main_t *next = clib_mem_alloc (sizeof (*next));
  memset (next, 0, sizeof (*next));
  bind_policy_bank (next, &policy_banks[fw_main.bank == &policy_banks[0]]);
  memset (next->bank, 0, sizeof (*next->bank));
  next->vm = fw_main.vm;
  next->session_limit = 100000;
  next->timeout_tcp_established = 3600;
  next->timeout_tcp_unreplied = 30;
  next->timeout_udp = 30;
  next->timeout_icmp = 30;
  next->n_zones = fw_main.n_zones;
  memcpy (next->zone_names, fw_main.zone_names, sizeof (next->zone_names));
  next->n_lsys = fw_main.n_lsys;
  memcpy (next->lsys_names, fw_main.lsys_names, sizeof (next->lsys_names));

  char line[8192];
  int lineno = 0;
  int rc = 0;
  clib_sha2_ctx_t hash;
  clib_sha2_init (&hash, CLIB_SHA2_256);
  while (fgets (line, sizeof (line), f)) {
    clib_sha2_update (&hash, (const u8 *) line, strlen (line));
    lineno++;
    char *p = line;
    while (*p == ' ' || *p == '\t')
      p++;
    if (*p == '\n' || *p == '\r' || *p == 0 || *p == '#')
      continue;
    size_t len = strlen (p);
    while (len > 0 && (p[len - 1] == '\n' || p[len - 1] == '\r' || p[len - 1] == ' ' || p[len - 1] == '\t'))
      p[--len] = 0;

    char *toks[32];
    int nt = 0;
    char *save = NULL;
    for (char *t = strtok_r (p, " \t", &save); t && nt < 32; t = strtok_r (NULL, " \t", &save))
      toks[nt++] = t;
    if (nt == 0)
      continue;

    if (strcmp (toks[0], "FLOW") == 0 && nt == 6) {
      next->session_limit = (u32) strtoul (toks[1], NULL, 10);
      next->timeout_tcp_established = (u32) strtoul (toks[2], NULL, 10);
      next->timeout_tcp_unreplied = (u32) strtoul (toks[3], NULL, 10);
      next->timeout_udp = (u32) strtoul (toks[4], NULL, 10);
      next->timeout_icmp = (u32) strtoul (toks[5], NULL, 10);
    } else if (strcmp (toks[0], "INLINE_SOCKET") == 0 && nt == 2) {
      if (toks[1][0] != '/') {
        snprintf (err, err_len, "line %d: invalid inline socket path", lineno);
        rc = -1;
        break;
      }
      snprintf (next->inline_socket, sizeof (next->inline_socket), "%s", toks[1]);
    } else if (strcmp (toks[0], "INLINE_TIMEOUT_MS") == 0 && nt == 2) {
      next->inline_timeout_ms = (u32) strtoul (toks[1], NULL, 10);
    } else if (strcmp (toks[0], "INLINE_FAILURE") == 0 && nt == 2) {
      if (strcmp (toks[1], "drop") == 0)
        next->inline_failure_drop = 1;
      else if (strcmp (toks[1], "pass") == 0)
        next->inline_failure_drop = 0;
      else {
        snprintf (err, err_len, "line %d: invalid inline failure policy", lineno);
        rc = -1;
        break;
      }
    } else if (strcmp (toks[0], "INSPECT_RULE") == 0 && nt == 2) {
      int found = 0;
      for (int ri = 0; ri < next->n_rules; ri++) {
        if (strcmp (next->rules[ri].key, toks[1]) == 0) {
          next->rules[ri].inspect = 1;
          found = 1;
          break;
        }
      }
      if (!found) {
        snprintf (err, err_len, "line %d: inspect rule not found", lineno);
        rc = -1;
        break;
      }
    } else if (strcmp (toks[0], "IPSEC_LOCAL") == 0 && nt == 3) {
      if (next->n_ipsec_local >= ARCA_MAX_IPSEC_LOCAL) {
        snprintf (err, err_len, "line %d: too many ipsec local pairs", lineno);
        rc = -1;
        break;
      }
      arca_ipsec_local_t *pair = &next->ipsec_local[next->n_ipsec_local];
      memset (pair, 0, sizeof (*pair));
      if (strchr (toks[1], ':') || strchr (toks[2], ':')) {
        if (inet_pton (AF_INET6, toks[1], pair->local) != 1 ||
            inet_pton (AF_INET6, toks[2], pair->remote) != 1) {
          snprintf (err, err_len, "line %d: invalid ipsec local pair", lineno);
          rc = -1;
          break;
        }
        pair->family = 6;
      } else {
        if (inet_pton (AF_INET, toks[1], pair->local) != 1 ||
            inet_pton (AF_INET, toks[2], pair->remote) != 1) {
          snprintf (err, err_len, "line %d: invalid ipsec local pair", lineno);
          rc = -1;
          break;
        }
        pair->family = 4;
      }
      next->n_ipsec_local++;
    } else if (strcmp (toks[0], "LSYS") == 0 && nt == 4) {
      int l = lsys_id (next, toks[1]);
      if (l < 0) {
        snprintf (err, err_len, "line %d: too many logical systems", lineno);
        rc = -1;
        break;
      }
      next->lsys_max[l] = (u32) strtoul (toks[2], NULL, 10);
      next->lsys_reserved[l] = (u32) strtoul (toks[3], NULL, 10);
      if (next->lsys_max[l] && next->lsys_reserved[l] > next->lsys_max[l]) {
        snprintf (err, err_len, "line %d: logical system reserves more than its maximum", lineno);
        rc = -1;
        break;
      }
    } else if (strcmp (toks[0], "ZONE_LSYS") == 0 && nt == 3) {
      int z = zone_id (next, toks[1]);
      int l = lsys_id (next, toks[2]);
      if (z <= 0 || z > ARCA_MAX_ZONES || l < 0) {
        snprintf (err, err_len, "line %d: invalid zone_lsys", lineno);
        rc = -1;
        break;
      }
      next->zone_lsys[z] = (u8) l;
    } else if (strcmp (toks[0], "ZONE_PROTECT") == 0 && nt == 9) {
      int z = zone_id (next, toks[1]);
      if (z <= 0 || z > ARCA_MAX_ZONES) {
        snprintf (err, err_len, "line %d: invalid zone_protect zone", lineno);
        rc = -1;
        break;
      }
      arca_zone_protect_t *zp = &next->zone_protect[z];
      zp->max_sessions = (u32) strtoul (toks[2], NULL, 10);
      zp->session_rate = (u32) strtoul (toks[3], NULL, 10);
      zp->session_burst = (u32) strtoul (toks[4], NULL, 10);
      zp->packet_rate = (u32) strtoul (toks[5], NULL, 10);
      zp->packet_burst = (u32) strtoul (toks[6], NULL, 10);
      zp->anti_spoof = (u8) atoi (toks[7]);
      if (zp->session_rate && !zp->session_burst)
        zp->session_burst = zp->session_rate;
      if (zp->packet_rate && !zp->packet_burst)
        zp->packet_burst = zp->packet_rate;
      if (parse_cidr_csv (toks[8], &zp->allowed_sources) != 0) {
        snprintf (err, err_len, "line %d: invalid zone_protect cidr", lineno);
        rc = -1;
        break;
      }
    } else if (strcmp (toks[0], "SCREEN") == 0 && nt == 8) {
      int z = zone_id (next, toks[1]);
      if (z <= 0 || z > ARCA_MAX_ZONES) {
        snprintf (err, err_len, "line %d: invalid screen zone", lineno);
        rc = -1;
        break;
      }
      arca_screen_t *sc = &next->screen[z];
      memset (sc, 0, sizeof (*sc));
      sc->syn_flood_threshold = (u32) strtoul (toks[3], NULL, 10);
      sc->ip_sweep_threshold = (u32) strtoul (toks[4], NULL, 10);
      sc->udp_flood_threshold = (u32) strtoul (toks[5], NULL, 10);
      sc->flags = (u32) strtoul (toks[6], NULL, 10);
      sc->active = (u32) strtoul (toks[7], NULL, 10);
    } else if (strcmp (toks[0], "IFACE") == 0 && (nt == 3 || nt == 4)) {
      u32 idx;
      if (iface_sw_if_index (toks[1], &idx) != 0) {
        snprintf (err, err_len, "line %d: interface %s not found", lineno, toks[1]);
        rc = -1;
        break;
      }
      int z = zone_id (next, toks[2]);
      if (z <= 0 || idx >= ARCA_MAX_IFACES) {
        snprintf (err, err_len, "line %d: invalid zone/interface", lineno);
        rc = -1;
        break;
      }
      u32 vrf = 0;
      if (nt == 4) {
        vrf = (u32) strtoul (toks[3], NULL, 10);
        if (vrf > 65535) {
          snprintf (err, err_len, "line %d: invalid vrf table", lineno);
          rc = -1;
          break;
        }
      }
      next->zone_by_iface[idx] = (u32) z;
      next->vrf_by_iface[idx] = (u16) vrf;
    } else if (strcmp (toks[0], "BRIDGE") == 0 && (nt == 3 || nt == 4)) {
      u32 bd_id = (u32) strtoul (toks[2], NULL, 10);
      if (bd_id < 1 || bd_id > 16777215) {
        snprintf (err, err_len, "line %d: invalid bridge domain id", lineno);
        rc = -1;
        break;
      }
      if (nt == 4) {
        char members[4096];
        snprintf (members, sizeof (members), "%s", toks[3]);
        char *msave = NULL;
        for (char *m = strtok_r (members, ",", &msave); m; m = strtok_r (NULL, ",", &msave)) {
          u32 idx;
          if (iface_sw_if_index (m, &idx) != 0) {
            snprintf (err, err_len, "line %d: bridge member %s not found", lineno, m);
            rc = -1;
            break;
          }
        }
        if (rc != 0)
          break;
      }
    } else if (strcmp (toks[0], "PBR") == 0 && nt == 7) {
      if (next->n_pbr >= ARCA_MAX_PBR) {
        snprintf (err, err_len, "line %d: too many pbr rules", lineno);
        rc = -1;
        break;
      }
      arca_pbr_t *pr = &next->pbr[next->n_pbr++];
      memset (pr, 0, sizeof (*pr));
      if (strcmp (toks[1], "any") == 0) {
        pr->from_zone = 0;
      } else {
        int z = zone_id (next, toks[1]);
        if (z <= 0 || z > ARCA_MAX_ZONES) {
          snprintf (err, err_len, "line %d: invalid pbr from-zone", lineno);
          rc = -1;
          break;
        }
        pr->from_zone = (u8) z;
      }
      if (parse_cidr_csv (toks[2], &pr->src) != 0 || parse_cidr_csv (toks[3], &pr->dst) != 0) {
        snprintf (err, err_len, "line %d: invalid pbr cidr", lineno);
        rc = -1;
        break;
      }
      int proto = parse_proto (toks[4]);
      if (proto < 0) {
        snprintf (err, err_len, "line %d: invalid pbr proto", lineno);
        rc = -1;
        break;
      }
      pr->proto = (u8) proto;
      pr->dport = (u16) strtoul (toks[5], NULL, 10);
      u32 table = (u32) strtoul (toks[6], NULL, 10);
      if (table < 1 || table > 65535) {
        snprintf (err, err_len, "line %d: invalid pbr table", lineno);
        rc = -1;
        break;
      }
      pr->table = (u16) table;
    } else if (strcmp (toks[0], "CGNAT") == 0 && nt == 9) {
      if (next->n_cgnat >= ARCA_MAX_CGNAT) {
        snprintf (err, err_len, "line %d: too many cgnat rules", lineno);
        rc = -1;
        break;
      }
      arca_cgnat_t *cg = &next->cgnat[next->n_cgnat++];
      memset (cg, 0, sizeof (*cg));
      snprintf (cg->name, sizeof (cg->name), "%s", toks[1]);
      if (strcmp (toks[2], "any") != 0) {
        int z = zone_id (next, toks[2]);
        if (z <= 0 || z > ARCA_MAX_ZONES) {
          snprintf (err, err_len, "line %d: invalid cgnat from-zone", lineno);
          rc = -1;
          break;
        }
        cg->from_zone = (u8) z;
      }
      if (strcmp (toks[3], "any") != 0) {
        int z = zone_id (next, toks[3]);
        if (z <= 0 || z > ARCA_MAX_ZONES) {
          snprintf (err, err_len, "line %d: invalid cgnat to-zone", lineno);
          rc = -1;
          break;
        }
        cg->to_zone = (u8) z;
      }
      struct in_addr in;
      if (inet_pton (AF_INET, toks[4], &in) != 1) { snprintf (err, err_len, "line %d: invalid cgnat inside-start", lineno); rc = -1; break; }
      cg->inside_start = ntohl (in.s_addr);
      if (inet_pton (AF_INET, toks[5], &in) != 1) { snprintf (err, err_len, "line %d: invalid cgnat inside-end", lineno); rc = -1; break; }
      cg->inside_end = ntohl (in.s_addr);
      if (inet_pton (AF_INET, toks[6], &in) != 1) { snprintf (err, err_len, "line %d: invalid cgnat outside-start", lineno); rc = -1; break; }
      cg->outside_start = ntohl (in.s_addr);
      if (inet_pton (AF_INET, toks[7], &in) != 1) { snprintf (err, err_len, "line %d: invalid cgnat outside-end", lineno); rc = -1; break; }
      cg->outside_end = ntohl (in.s_addr);
      u32 bs = (u32) strtoul (toks[8], NULL, 10);
      if (bs < 1 || bs > 64512) { snprintf (err, err_len, "line %d: invalid cgnat block-size", lineno); rc = -1; break; }
      cg->block_size = (u16) bs;
    } else if (strcmp (toks[0], "QOS_LINE") == 0 && nt == 2) {
      next->qos_line_rate = (u32) strtoul (toks[1], NULL, 10);
    } else if (strcmp (toks[0], "QOS_DEFAULT") == 0 && nt == 2) {
      snprintf (next->qos_default_name, sizeof (next->qos_default_name), "%s", toks[1]);
    } else if (strcmp (toks[0], "QOS_CLASS") == 0 && nt == 10) {
      if (next->n_qos_classes >= ARCA_MAX_QOS_CLASSES) {
        snprintf (err, err_len, "line %d: too many qos classes", lineno);
        rc = -1;
        break;
      }
      arca_qos_class_t *qc = &next->qos_classes[next->n_qos_classes++];
      memset (qc, 0, sizeof (*qc));
      snprintf (qc->name, sizeof (qc->name), "%s", toks[1]);
      qc->queue = (u8) atoi (toks[2]);
      qc->priority = (u8) atoi (toks[3]);
      int dscp = atoi (toks[4]);
      if (dscp >= 0) {
        qc->has_dscp = 1;
        qc->dscp = (u8) dscp;
      }
      qc->rate_kbps = (u32) strtoul (toks[5], NULL, 10);
      qc->burst_bytes = (u32) strtoul (toks[6], NULL, 10);
      qc->police_rate_kbps = (u32) strtoul (toks[7], NULL, 10);
      qc->police_burst_bytes = (u32) strtoul (toks[8], NULL, 10);
      qc->queue_limit = (u32) strtoul (toks[9], NULL, 10);
    } else if (strcmp (toks[0], "QOS_CLASSIFIER") == 0 && nt == 8) {
      if (next->n_qos_classifiers >= ARCA_MAX_QOS_CLASSIFIERS) {
        snprintf (err, err_len, "line %d: too many qos classifiers", lineno);
        rc = -1;
        break;
      }
      arca_qos_classifier_t *cl = &next->qos_classifiers[next->n_qos_classifiers++];
      memset (cl, 0, sizeof (*cl));
      snprintf (cl->name, sizeof (cl->name), "%s", toks[1]);
      int proto = parse_proto (toks[2]);
      if (proto < 0) {
        snprintf (err, err_len, "line %d: invalid qos protocol", lineno);
        rc = -1;
        break;
      }
      cl->proto = (u8) proto;
      cl->dport = (u16) strtoul (toks[3], NULL, 10);
      if (parse_cidr_csv (toks[4], &cl->src) != 0 || parse_cidr_csv (toks[5], &cl->dst) != 0) {
        snprintf (err, err_len, "line %d: invalid qos cidr", lineno);
        rc = -1;
        break;
      }
      int dscp = atoi (toks[6]);
      if (dscp >= 0) {
        cl->has_dscp = 1;
        cl->dscp = (u8) dscp;
      }
      snprintf (cl->class_name, sizeof (cl->class_name), "%s", toks[7]);
    } else if (strcmp (toks[0], "RULE") == 0 && (nt == 9 || nt == 10)) {
      if (next->n_rules >= ARCA_MAX_RULES) {
        snprintf (err, err_len, "line %d: too many rules", lineno);
        rc = -1;
        break;
      }
      arca_rule_t *r = &next->rules[next->n_rules++];
      memset (r, 0, sizeof (*r));
      snprintf (r->key, sizeof (r->key), "%s", toks[3]);
      int fz = zone_id (next, toks[1]);
      int tz = zone_id (next, toks[2]);
      if (fz <= 0 || tz <= 0 || strcmp (toks[3], "any") == 0) {
        snprintf (err, err_len, "line %d: invalid rule", lineno);
        rc = -1;
        break;
      }
      r->from_zone = (u8) fz;
      r->to_zone = (u8) tz;
      r->action = strcmp (toks[4], "permit") == 0 ? 1 : 0;
      int proto = parse_proto (toks[5]);
      if (proto < 0) {
        snprintf (err, err_len, "line %d: invalid proto", lineno);
        rc = -1;
        break;
      }
      r->proto = (u8) proto;
      r->dport = (u16) strtoul (toks[6], NULL, 10);
      if (parse_cidr_csv (toks[7], &r->src) != 0 || parse_cidr_csv (toks[8], &r->dst) != 0) {
        snprintf (err, err_len, "line %d: invalid cidr", lineno);
        rc = -1;
        break;
      }
      if (nt == 10 && parse_apps (toks[9], &r->apps) != 0) {
        snprintf (err, err_len, "line %d: invalid application", lineno);
        rc = -1;
        break;
      }
    } else if (strcmp (toks[0], "SNAT") == 0 && nt == 11) {
      if (next->n_nat >= ARCA_MAX_NAT) {
        snprintf (err, err_len, "line %d: too many nat rules", lineno);
        rc = -1;
        break;
      }
      arca_nat_t *n = &next->nat[next->n_nat++];
      memset (n, 0, sizeof (*n));
      n->kind = ARCA_NAT_SNAT;
      snprintf (n->name, sizeof (n->name), "%s", toks[1]);
      int fz = zone_id (next, toks[2]), tz = zone_id (next, toks[3]);
      int proto = parse_proto (toks[4]);
      if (fz <= 0 || tz <= 0 || proto < 0) {
        snprintf (err, err_len, "line %d: invalid snat", lineno);
        rc = -1;
        break;
      }
      n->from_zone = (u8) fz;
      n->to_zone = (u8) tz;
      n->proto = (u8) proto;
      n->dport = (u16) strtoul (toks[5], NULL, 10);
      if (parse_cidr_csv (toks[6], &n->src) != 0 || parse_cidr_csv (toks[7], &n->dst) != 0) {
        snprintf (err, err_len, "line %d: invalid snat cidr", lineno);
        rc = -1;
        break;
      }
      struct in_addr in;
      if (inet_pton (AF_INET, toks[8], &in) != 1) {
        snprintf (err, err_len, "line %d: invalid snat address", lineno);
        rc = -1;
        break;
      }
      n->translate_ip = ntohl (in.s_addr);
      n->port_start = (u16) strtoul (toks[9], NULL, 10);
      n->port_end = (u16) strtoul (toks[10], NULL, 10);
    } else if (strcmp (toks[0], "SNAT_IFACE") == 0 && nt == 10) {
      if (next->n_nat >= ARCA_MAX_NAT) {
        snprintf (err, err_len, "line %d: too many nat rules", lineno);
        rc = -1;
        break;
      }
      arca_nat_t *n = &next->nat[next->n_nat++];
      memset (n, 0, sizeof (*n));
      n->kind = ARCA_NAT_SNAT;
      n->to_iface = 1;
      snprintf (n->name, sizeof (n->name), "%s", toks[1]);
      int fz = zone_id (next, toks[2]), tz = zone_id (next, toks[3]);
      int proto = parse_proto (toks[4]);
      if (fz <= 0 || tz <= 0 || proto < 0) {
        snprintf (err, err_len, "line %d: invalid snat interface", lineno);
        rc = -1;
        break;
      }
      n->from_zone = (u8) fz;
      n->to_zone = (u8) tz;
      n->proto = (u8) proto;
      n->dport = (u16) strtoul (toks[5], NULL, 10);
      if (parse_cidr_csv (toks[6], &n->src) != 0 || parse_cidr_csv (toks[7], &n->dst) != 0) {
        snprintf (err, err_len, "line %d: invalid snat interface cidr", lineno);
        rc = -1;
        break;
      }
      n->port_start = (u16) strtoul (toks[8], NULL, 10);
      n->port_end = (u16) strtoul (toks[9], NULL, 10);
    } else if (strcmp (toks[0], "SNAT_POOL") == 0 && nt == 11) {
      if (next->n_nat >= ARCA_MAX_NAT) {
        snprintf (err, err_len, "line %d: too many nat rules", lineno);
        rc = -1;
        break;
      }
      arca_nat_t *n = &next->nat[next->n_nat++];
      memset (n, 0, sizeof (*n));
      n->kind = ARCA_NAT_SNAT;
      snprintf (n->name, sizeof (n->name), "%s", toks[1]);
      int fz = zone_id (next, toks[2]), tz = zone_id (next, toks[3]);
      int proto = parse_proto (toks[4]);
      if (fz <= 0 || tz <= 0 || proto < 0) {
        snprintf (err, err_len, "line %d: invalid snat pool", lineno);
        rc = -1;
        break;
      }
      n->from_zone = (u8) fz;
      n->to_zone = (u8) tz;
      n->proto = (u8) proto;
      n->dport = (u16) strtoul (toks[5], NULL, 10);
      if (parse_cidr_csv (toks[6], &n->src) != 0 || parse_cidr_csv (toks[7], &n->dst) != 0) {
        snprintf (err, err_len, "line %d: invalid snat pool cidr", lineno);
        rc = -1;
        break;
      }
      char poolbuf[2048];
      snprintf (poolbuf, sizeof (poolbuf), "%s", toks[8]);
      char *psave = NULL;
      int bad = 0;
      for (char *tok = strtok_r (poolbuf, ",", &psave); tok; tok = strtok_r (NULL, ",", &psave)) {
        if (n->pool_count >= 16) { bad = 1; break; }
        struct in_addr in;
        if (inet_pton (AF_INET, tok, &in) != 1) { bad = 1; break; }
        n->pool_ips[n->pool_count++] = ntohl (in.s_addr);
      }
      if (bad || n->pool_count == 0) {
        snprintf (err, err_len, "line %d: invalid snat pool addresses", lineno);
        rc = -1;
        break;
      }
      n->port_start = (u16) strtoul (toks[9], NULL, 10);
      n->port_end = (u16) strtoul (toks[10], NULL, 10);
    } else if (strcmp (toks[0], "TWICE") == 0 && nt == 13) {
      if (next->n_nat >= ARCA_MAX_NAT) {
        snprintf (err, err_len, "line %d: too many nat rules", lineno);
        rc = -1;
        break;
      }
      arca_nat_t *n = &next->nat[next->n_nat++];
      memset (n, 0, sizeof (*n));
      n->kind = ARCA_NAT_TWICE;
      snprintf (n->name, sizeof (n->name), "%s", toks[1]);
      int fz = zone_id (next, toks[2]), tz = zone_id (next, toks[3]);
      int proto = parse_proto (toks[4]);
      if (fz <= 0 || tz <= 0 || proto < 0) {
        snprintf (err, err_len, "line %d: invalid twice nat", lineno);
        rc = -1;
        break;
      }
      n->from_zone = (u8) fz;
      n->to_zone = (u8) tz;
      n->proto = (u8) proto;
      n->dport = (u16) strtoul (toks[5], NULL, 10);
      if (parse_cidr_csv (toks[6], &n->src) != 0 || parse_cidr_csv (toks[7], &n->dst) != 0) {
        snprintf (err, err_len, "line %d: invalid twice nat cidr", lineno);
        rc = -1;
        break;
      }
      struct in_addr in1, in2;
      if (inet_pton (AF_INET, toks[8], &in1) != 1 || inet_pton (AF_INET, toks[9], &in2) != 1) {
        snprintf (err, err_len, "line %d: invalid twice nat addresses", lineno);
        rc = -1;
        break;
      }
      n->translate_ip2 = ntohl (in1.s_addr);
      n->translate_ip = ntohl (in2.s_addr);
      n->translate_port = (u16) strtoul (toks[10], NULL, 10);
      n->port_start = (u16) strtoul (toks[11], NULL, 10);
      n->port_end = (u16) strtoul (toks[12], NULL, 10);
    } else if (strcmp (toks[0], "DNAT") == 0 && nt == 10) {
      if (next->n_nat >= ARCA_MAX_NAT) {
        snprintf (err, err_len, "line %d: too many nat rules", lineno);
        rc = -1;
        break;
      }
      arca_nat_t *n = &next->nat[next->n_nat++];
      memset (n, 0, sizeof (*n));
      n->kind = ARCA_NAT_DNAT;
      snprintf (n->name, sizeof (n->name), "%s", toks[1]);
      int fz = zone_id (next, toks[2]), tz = zone_id (next, toks[3]);
      int proto = parse_proto (toks[4]);
      if (fz <= 0 || tz <= 0 || proto < 0) {
        snprintf (err, err_len, "line %d: invalid dnat", lineno);
        rc = -1;
        break;
      }
      n->from_zone = (u8) fz;
      n->to_zone = (u8) tz;
      n->proto = (u8) proto;
      n->dport = (u16) strtoul (toks[5], NULL, 10);
      if (parse_cidr_csv (toks[6], &n->src) != 0 || parse_cidr_csv (toks[7], &n->dst) != 0) {
        snprintf (err, err_len, "line %d: invalid dnat cidr", lineno);
        rc = -1;
        break;
      }
      struct in_addr in;
      if (inet_pton (AF_INET, toks[8], &in) != 1) {
        snprintf (err, err_len, "line %d: invalid dnat address", lineno);
        rc = -1;
        break;
      }
      n->translate_ip = ntohl (in.s_addr);
      n->translate_port = (u16) strtoul (toks[9], NULL, 10);
    } else if (strcmp (toks[0], "STATIC") == 0 && nt == 6) {
      if (next->n_nat >= ARCA_MAX_NAT) {
        snprintf (err, err_len, "line %d: too many nat rules", lineno);
        rc = -1;
        break;
      }
      arca_nat_t *n = &next->nat[next->n_nat++];
      memset (n, 0, sizeof (*n));
      n->kind = ARCA_NAT_STATIC;
      snprintf (n->name, sizeof (n->name), "%s", toks[1]);
      int iz = zone_id (next, toks[2]), ez = zone_id (next, toks[3]);
      struct in_addr in1, in2;
      if (iz <= 0 || ez <= 0 || inet_pton (AF_INET, toks[4], &in1) != 1 || inet_pton (AF_INET, toks[5], &in2) != 1) {
        snprintf (err, err_len, "line %d: invalid static nat", lineno);
        rc = -1;
        break;
      }
      n->internal_zone = (u8) iz;
      n->external_zone = (u8) ez;
      n->internal_ip = ntohl (in1.s_addr);
      n->external_ip = ntohl (in2.s_addr);
    } else {
      snprintf (err, err_len, "line %d: unknown/invalid directive %s", lineno, toks[0]);
      rc = -1;
      break;
    }
  }
  if (ferror (f)) {
    snprintf (err, err_len, "configuration read failed");
    rc = -1;
  }
  fclose (f);
  if (rc == 0)
    lsys_resolve (next);
  if (rc == 0)
    rule_index_build (next);
  if (rc == 0)
    rc = qos_resolve (next, err, err_len);
  if (rc != 0) {
    clib_mem_free (next);
    return -1;
  }

  /* Only the main thread loads configurations. Prepare the inactive
   * bank before stopping workers; never wait for a barrier under a lock. */
  int old_n_rules = fw_main.n_rules;
  int old_n_nat = fw_main.n_nat;
  const arca_rule_t *old_rules = fw_main.rules;
  const arca_nat_t *old_nat = fw_main.nat;
  /* Resolve stable identities once while forwarding still runs. Only
   * the counter values themselves must be read after quiescing shards. */
  arca_counter_move_t *rule_map = old_n_rules ? clib_mem_alloc (sizeof (*rule_map) * old_n_rules) : NULL;
  arca_counter_move_t *nat_map = old_n_nat ? clib_mem_alloc (sizeof (*nat_map) * old_n_nat) : NULL;
  int nr = 0, nn = 0;
  u8 dirty[ARCA_POLICY_BUCKETS] = {0};
  arca_policy_ref_t *rules = next->bank->by_rule, *nat = next->bank->by_nat;
  for (int i = 0; i < next->n_rules; i++)
    rules[i] = (arca_policy_ref_t) { .name = next->rules[i].key, .index = i };
  for (int i = 0; i < next->n_nat; i++)
    nat[i] = (arca_policy_ref_t) { .name = next->nat[i].name, .index = i };
  qsort (rules, next->n_rules, sizeof (*rules), policy_ref_cmp);
  qsort (nat, next->n_nat, sizeof (*nat), policy_ref_cmp);
  /* Reverse traversal makes the first old definition decisive for pruning.
   * Full loads also prune, but only incremental updates migrate counters. */
  for (int i = old_n_rules - 1; i >= 0; i--) {
    arca_policy_ref_t *r = policy_ref_find (rules, next->n_rules, old_rules[i].key);
    if (r)
      r->changed = !rule_cfg_equal (&old_rules[i], &next->rules[r->index]);
    if (!r || r->changed)
      dirty[policy_bucket (old_rules[i].key)] = 1;
    int dst = incremental && r && !r->changed ? r->index : -1;
    if (dst != i)
      rule_map[nr++] = (arca_counter_move_t) { .src = i, .dst = dst };
  }
  for (int i = old_n_nat - 1; i >= 0; i--) {
    arca_policy_ref_t *r = policy_ref_find (nat, next->n_nat, old_nat[i].name);
    if (r)
      r->changed = !nat_cfg_equal (&old_nat[i], &next->nat[r->index]);
    if (!r || r->changed)
      dirty[policy_bucket (old_nat[i].name)] = 1;
    int dst = incremental && r && !r->changed ? r->index : -1;
    if (dst != i)
      nat_map[nn++] = (arca_counter_move_t) { .src = i, .dst = dst };
  }
  int sync = vlib_num_workers () && !vlib_worker_thread_barrier_held ();
#ifdef ARCA_FW_RELOAD_TRACE
  u64 prepared = reload_trace_ns ();
#endif
  if (sync)
    vlib_worker_thread_barrier_sync (fw_main.vm);
#ifdef ARCA_FW_RELOAD_TRACE
  u64 acquired = reload_trace_ns (), finished;
#endif
  if (ensure_fw_features (err, err_len)) {
    rc = -1;
    goto finish_reload;
  }
  clib_spinlock_lock (&fw_main.lock);
  /* A zone or logical system that an update leaves in place keeps its drop
   * counts and the state of its rate limiters. */
  u8 zone_kept[ARCA_MAX_ZONES + 1] = { 0 }, lsys_kept[ARCA_MAX_LSYS + 1] = { 0 };
  lsys_kept[0] = incremental;
  for (int z = 1; incremental && z <= ARCA_MAX_ZONES; z++)
    zone_kept[z] = next->zone_names[z - 1][0] &&
                   !strcmp (fw_main.zone_names[z - 1], next->zone_names[z - 1]);
  for (int l = 1; incremental && l <= ARCA_MAX_LSYS; l++)
    lsys_kept[l] = next->lsys_names[l - 1][0] &&
                   !strcmp (fw_main.lsys_names[l - 1], next->lsys_names[l - 1]);
  fw_main.n_zones = next->n_zones;
  memcpy (fw_main.zone_names, next->zone_names, sizeof (fw_main.zone_names));
  fw_main.n_lsys = next->n_lsys;
  memcpy (fw_main.lsys_names, next->lsys_names, sizeof (fw_main.lsys_names));
  memcpy (fw_main.zone_lsys, next->zone_lsys, sizeof (fw_main.zone_lsys));
  memcpy (fw_main.lsys_max, next->lsys_max, sizeof (fw_main.lsys_max));
  memcpy (fw_main.lsys_reserved, next->lsys_reserved, sizeof (fw_main.lsys_reserved));
  fw_main.lsys_limits = next->lsys_limits;
  fw_main.lsys_reserves = next->lsys_reserves;
  memcpy (fw_main.zone_by_iface, next->zone_by_iface, sizeof (fw_main.zone_by_iface));
  memcpy (fw_main.vrf_by_iface, next->vrf_by_iface, sizeof (fw_main.vrf_by_iface));
  memcpy (fw_main.zone_protect, next->zone_protect, sizeof (fw_main.zone_protect));
  memcpy (fw_main.screen, next->screen, sizeof (fw_main.screen));
  bind_policy_bank (&fw_main, next->bank);
  fw_main.n_rules = next->n_rules;
  fw_main.n_nat = next->n_nat;
  fw_main.n_nat_iface = 0;
  for (int i = 0; i < fw_main.n_nat; i++)
    fw_main.n_nat_iface += fw_main.nat[i].to_iface;
  /* The address callback keeps the addresses current. Reading them again
   * here only repairs an event this plugin did not see. */
  nat_iface_refresh_all ();
  fw_main.n_pbr = next->n_pbr;
  fw_main.n_cgnat = next->n_cgnat;
  memcpy (fw_main.inline_socket, next->inline_socket, sizeof (fw_main.inline_socket));
  fw_main.inline_timeout_ms = next->inline_timeout_ms;
  fw_main.inline_failure_drop = next->inline_failure_drop;
  __atomic_add_fetch (&fw_main.verdict_gen, 1, __ATOMIC_RELEASE);
  ips_buffer_clear ();
  fw_main.session_limit = next->session_limit;
  fw_main.timeout_tcp_established = next->timeout_tcp_established;
  fw_main.timeout_tcp_unreplied = next->timeout_tcp_unreplied;
  fw_main.timeout_udp = next->timeout_udp;
  fw_main.timeout_icmp = next->timeout_icmp;
  memcpy (fw_main.ipsec_local, next->ipsec_local, sizeof (fw_main.ipsec_local));
  fw_main.n_ipsec_local = next->n_ipsec_local;
  memcpy (fw_main.qos_classes, next->qos_classes, sizeof (fw_main.qos_classes));
  fw_main.n_qos_classes = next->n_qos_classes;
  memcpy (fw_main.qos_classifiers, next->qos_classifiers, sizeof (fw_main.qos_classifiers));
  fw_main.n_qos_classifiers = next->n_qos_classifiers;
  fw_main.qos_line_rate = next->qos_line_rate;
  memcpy (fw_main.qos_default_name, next->qos_default_name, sizeof (fw_main.qos_default_name));
  fw_main.qos_default_idx = next->qos_default_idx;
  __atomic_store_n (&fw_main.qos_enabled, (next->n_qos_classes > 0 || next->n_qos_classifiers > 0), __ATOMIC_RELAXED);
  for (int qi = 0; qi < fw_main.n_qos_classes; qi++) {
    fw_main.qos_classes[qi].tokens = fw_main.qos_classes[qi].burst_bytes;
    fw_main.qos_classes[qi].police_tokens = fw_main.qos_classes[qi].police_burst_bytes;
    fw_main.qos_classes[qi].last_us = 0;
    fw_main.qos_classes[qi].police_last_us = 0;
    fw_main.qos_classes[qi].packets = 0;
    fw_main.qos_classes[qi].bytes = 0;
    fw_main.qos_classes[qi].drops = 0;
  }
  /* Session creation, zone changes and removal already maintain the live
   * counts. Pruning below debits only the sessions actually invalidated. */
  {
    u32 reload_now = arca_now ();
    for (int sh = 0; sh < ARCA_NUM_SHARDS; sh++) {
      arca_shard_t *shd = &fw_main.shards[sh];
      for (int l = 0; l <= ARCA_MAX_LSYS; l++)
        if (!lsys_kept[l])
          shd->lsys_limit_drops[l] = shd->lsys_pool_drops[l] = shd->lsys_isolation_drops[l] = 0;
      shd->zone_protect[0] = fw_main.zone_protect[0];
      shd->screen[0] = fw_main.screen[0];
      for (int z = 1; z <= ARCA_MAX_ZONES; z++) {
        arca_zone_protect_t *zp = &shd->zone_protect[z];
        arca_screen_t *sc = &shd->screen[z];
        u64 zone_drops[4] = { zp->session_limit_drops, zp->rate_drops, zp->packet_drops, zp->spoof_drops };
        u64 zone_tokens[2] = { zp->session_tokens, zp->packet_tokens };
        u32 zone_last[2] = { zp->session_last, zp->packet_last };
        u32 zone_rate[4] = { zp->session_rate, zp->session_burst, zp->packet_rate, zp->packet_burst };
        arca_screen_t screen_was = *sc;
        *zp = fw_main.zone_protect[z];
        *sc = fw_main.screen[z];
        zp->session_tokens = zp->session_burst;
        zp->packet_tokens = zp->packet_burst;
        zp->session_last = reload_now;
        zp->packet_last = reload_now;
        sc->syn_tokens = sc->syn_flood_threshold;
        sc->sweep_tokens = sc->ip_sweep_threshold;
        sc->udp_tokens = sc->udp_flood_threshold;
        sc->syn_last = reload_now;
        sc->sweep_last = reload_now;
        sc->udp_last = reload_now;
        if (!zone_kept[z])
          continue;
        zp->session_limit_drops = zone_drops[0];
        zp->rate_drops = zone_drops[1];
        zp->packet_drops = zone_drops[2];
        zp->spoof_drops = zone_drops[3];
        sc->drops = screen_was.drops;
        if (zp->session_rate == zone_rate[0] && zp->session_burst == zone_rate[1]) {
          zp->session_tokens = zone_tokens[0];
          zp->session_last = zone_last[0];
        }
        if (zp->packet_rate == zone_rate[2] && zp->packet_burst == zone_rate[3]) {
          zp->packet_tokens = zone_tokens[1];
          zp->packet_last = zone_last[1];
        }
        if (sc->syn_flood_threshold == screen_was.syn_flood_threshold) {
          sc->syn_tokens = screen_was.syn_tokens;
          sc->syn_last = screen_was.syn_last;
        }
        if (sc->ip_sweep_threshold == screen_was.ip_sweep_threshold) {
          sc->sweep_tokens = screen_was.sweep_tokens;
          sc->sweep_last = screen_was.sweep_last;
        }
        if (sc->udp_flood_threshold == screen_was.udp_flood_threshold) {
          sc->udp_tokens = screen_was.udp_tokens;
          sc->udp_last = screen_was.udp_last;
        }
      }
    }
  }
  for (int sh = 0; sh < ARCA_NUM_SHARDS; sh++) {
    migrate_counters (fw_main.shards[sh].rule_hits, rule_map, nr);
    migrate_counters (fw_main.shards[sh].nat_attempts, nat_map, nn);
  }
  prune_sessions_for_config (dirty, !incremental);
  clib_spinlock_unlock (&fw_main.lock);
finish_reload:
  if (!rc) {
    clib_sha2_final (&hash, active_config_digest);
    active_config_generation++;
  }
#ifdef ARCA_FW_RELOAD_TRACE
  finished = reload_trace_ns ();
#endif
  if (sync)
    vlib_worker_thread_barrier_release (fw_main.vm);
#ifdef ARCA_FW_RELOAD_TRACE
  if (incremental && !rc)
    fprintf (stderr, "AF_UPDATE %d %llu %llu %llu %llu %llu\n", sync,
             (unsigned long long) entered, (unsigned long long) prepared,
             (unsigned long long) acquired, (unsigned long long) finished,
             (unsigned long long) reload_trace_ns ());
#endif
  clib_mem_free (next);
  if (rule_map)
    clib_mem_free (rule_map);
  if (nat_map)
    clib_mem_free (nat_map);
  return rc;
}

static int
zone_take_tokens (u64 *tokens, u32 *last, u32 rate, u32 burst, u32 now)
{
  if (rate == 0)
    return 1;
  if (burst == 0)
    burst = rate;
  if (now > *last) {
    u64 add = (u64) (now - *last) * (u64) rate;
    *tokens += add;
    if (*tokens > (u64) burst)
      *tokens = (u64) burst;
    *last = now;
  }
  if (*tokens > 0) {
    (*tokens)--;
    return 1;
  }
  return 0;
}

static int
zone_anti_spoof_drop (arca_shard_t *sh, u8 zone, u8 family, const u8 *src)
{
  if (zone == 0 || zone > ARCA_MAX_ZONES)
    return 0;
  arca_zone_protect_t *zp = &sh->zone_protect[zone];
  if (!zp->anti_spoof)
    return 0;
  if (cidr_set_contains (&zp->allowed_sources, family, src))
    return 0;
  zp->spoof_drops++;
  return 1;
}

static int
zone_packet_allow (arca_shard_t *sh, u8 zone, u32 now)
{
  if (zone == 0 || zone > ARCA_MAX_ZONES)
    return 1;
  arca_zone_protect_t *zp = &sh->zone_protect[zone];
  if (zp->packet_rate == 0)
    return 1;
  if (!zone_take_tokens (&zp->packet_tokens, &zp->packet_last,
                         zp->packet_rate, zp->packet_burst, now)) {
    zp->packet_drops++;
    return 0;
  }
  return 1;
}

static int
zone_session_allow (arca_shard_t *sh, u8 zone, u32 now)
{
  if (zone == 0 || zone > ARCA_MAX_ZONES)
    return 1;
  arca_zone_protect_t *zp = &sh->zone_protect[zone];
  if (zp->max_sessions &&
      __atomic_load_n (&fw_main.zone_active_sessions[zone], __ATOMIC_RELAXED) >= zp->max_sessions) {
    zp->session_limit_drops++;
    return 0;
  }
  if (zp->session_rate &&
      !zone_take_tokens (&zp->session_tokens, &zp->session_last,
                         zp->session_rate, zp->session_burst, now)) {
    zp->rate_drops++;
    return 0;
  }
  return 1;
}

static int
screen_allow (arca_shard_t *sh, u8 zone, u8 family, const u8 *src, const u8 *dst, u8 proto,
              u16 sport, u16 dport, u8 tcp_flags, u32 now)
{
  if (zone == 0 || zone > ARCA_MAX_ZONES)
    return 1;
  arca_screen_t *sc = &sh->screen[zone];
  if (!sc->active)
    return 1;
  if ((sc->flags & 1) && proto == 6 && sport == dport) {
    if ((family == 4 && memcmp (src, dst, 4) == 0) ||
        (family == 6 && memcmp (src, dst, 16) == 0)) {
      sc->drops++;
      return 0;
    }
  }
  if (proto == 6 && (tcp_flags & 0x02) && sc->syn_flood_threshold > 0) {
    if (!zone_take_tokens (&sc->syn_tokens, &sc->syn_last,
                           sc->syn_flood_threshold, sc->syn_flood_threshold, now)) {
      sc->drops++;
      return 0;
    }
  }
  if (proto == 17 && sc->udp_flood_threshold > 0) {
    if (!zone_take_tokens (&sc->udp_tokens, &sc->udp_last,
                           sc->udp_flood_threshold, sc->udp_flood_threshold, now)) {
      sc->drops++;
      return 0;
    }
  }
  if (sc->ip_sweep_threshold > 0) {
    if (!zone_take_tokens (&sc->sweep_tokens, &sc->sweep_last,
                           sc->ip_sweep_threshold, sc->ip_sweep_threshold, now)) {
      sc->drops++;
      return 0;
    }
  }
  return 1;
}

static void
fw_session_mark_active (int shard, arca_session_t *s, u8 zone, u8 lsys)
{
  arca_shard_t *sh = &fw_main.shards[shard];
  s->lsys = lsys <= ARCA_MAX_LSYS ? lsys : 0;
  __atomic_add_fetch (&fw_main.lsys_active[s->lsys], 1, __ATOMIC_RELAXED);
  sh->active_sessions++;
  __atomic_add_fetch (&fw_main.active_sessions, 1, __ATOMIC_RELAXED);
  if (zone > 0 && zone <= ARCA_MAX_ZONES)
    __atomic_add_fetch (&fw_main.zone_active_sessions[zone], 1, __ATOMIC_RELAXED);
}

static void
fw_zone_account_inc (u8 zone)
{
  if (zone > 0 && zone <= ARCA_MAX_ZONES)
    __atomic_add_fetch (&fw_main.zone_active_sessions[zone], 1, __ATOMIC_RELAXED);
}

static void
fw_zone_account_dec (u8 zone)
{
  if (zone > 0 && zone <= ARCA_MAX_ZONES) {
    u32 old = __atomic_load_n (&fw_main.zone_active_sessions[zone], __ATOMIC_RELAXED);
    while (old > 0 && !__atomic_compare_exchange_n (&fw_main.zone_active_sessions[zone], &old, old - 1, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
      ;
  }
}

/* ---------------- packet processing ---------------- */

static char *arca_fw_error_strings[] = {
  "arca-firewall denied packet",
};

static int parse_packet6 (vlib_buffer_t *b, int l3_off, ip6_header_t **ip6p, u8 *proto,
                          u8 *src, u8 *dst, u16 *sport, u16 *dport, int *has_ports, u8 *icmp_type, u8 *tcp_flags, arca_tcp_seq_t *seq);

static uword
arca_fw_prerouting_v6_fn (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 n = frame->n_vectors;
  u32 *from = vlib_frame_vector_args (frame);
  u16 nexts_buf[VLIB_FRAME_SIZE];
  u16 *nexts = n <= VLIB_FRAME_SIZE ? nexts_buf : clib_mem_alloc (VLIB_BUFFER_ENQUEUE_MIN_SIZE (n) * sizeof (u16));
  u32 now = arca_now ();
  {
    u32 widx = vlib_get_thread_index ();
    if (widx >= ARCA_MAX_WORKERS)
      widx = 0;
    fw_main.worker_stats[widx].dp_packets += n;
  }
  for (u32 i = 0; i < n; i++) {
    if (i + 2 < n) {
      vlib_buffer_t *pb = vlib_get_buffer (vm, from[i + 2]);
      vlib_prefetch_buffer_header (pb, LOAD);
      vlib_prefetch_buffer_data (pb, LOAD);
    }
    vlib_buffer_t *b = vlib_get_buffer (vm, from[i]);
    vnet_feature_next_u16 (&nexts[i], b);
    ip6_header_t *ip6;
    u8 proto, src[16], dst[16];
    u16 sport, dport;
    int has_ports;
    u8 icmp_type, tcp_flags;
    if (parse_packet6 (b, 0, &ip6, &proto, src, dst, &sport, &dport, &has_ports, &icmp_type, &tcp_flags, NULL) != 0) {
      nexts[i] = 0;
      continue;
    }
    if (__atomic_load_n (&fw_main.qos_enabled, __ATOMIC_RELAXED) && !qos_apply (vm, b, 6, NULL, ip6, proto, dport, src, dst)) {
      nexts[i] = 0;
      continue;
    }
    int shard = fw_owner_shard_hint6 (vnet_buffer (b)->sw_if_index[VLIB_RX], src, dst, sport, dport, proto);
    arca_shard_t *sh = &fw_main.shards[shard];
    fw_shard_lock_timed (vm, sh);
    if (sh->last_cleanup != now)
      fw_sessions_cleanup_step (shard, now, ARCA_CLEANUP_BATCH);
    if (lease_expired ()) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (fw_main.inspection_drop) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (is_bare_ipsec_tunnel (6, proto, src, dst)) {
      sh->default_drops++;
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (block_lookup (6, src) || flow_block_lookup (sh, 6, proto, src, dst, sport, dport)) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    u32 rx6 = vnet_buffer (b)->sw_if_index[VLIB_RX];
    u16 vrf6 = (rx6 < ARCA_MAX_IFACES) ? fw_main.vrf_by_iface[rx6] : 0;
    u8 from_zone6 = rx6 < ARCA_MAX_IFACES ? (u8) fw_main.zone_by_iface[rx6] : 0;
    if (zone_anti_spoof_drop (sh, from_zone6, 6, src)) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    arca_key_t k;
    make_key6 (src, dst, sport, dport, proto, vrf6, &k);
    u64 val = 0;
    int found6 = 0, pbr_drop = 0;
    int owner_sh = -1, sidx = -1;
    u32 gen = 0;
    if (hash_lookup (&k, &val) && unpack_session_val (val, &owner_sh, &sidx, &gen)) {
      if (owner_sh != shard) {
        clib_spinlock_unlock (&sh->lock);
        shard = owner_sh;
        sh = &fw_main.shards[shard];
        fw_shard_lock_timed (vm, sh);
      }
      arca_session_t *s = &sh->sessions[sidx];
      if (s->used && s->gen == gen && s->family == 6 && !fw_session_expired (s, now)) {
        found6 = 1;
        int reverse = (memcmp (src, s->o_dst6, 16) == 0 && memcmp (dst, s->o_src6, 16) == 0 &&
                       sport == s->o_dport && dport == s->o_sport);
        if (reverse)
          s->seen_reply = 1;
        if (!reverse && s->pbr_table && pbr_steer (b, 6, s->pbr_table) != 0)
          pbr_drop = 1;
        s->packets++;
        s->bytes += vlib_buffer_length_in_chain (vm, b);
        s->last_seen = now;
        s->timeout = fw_session_timeout (s->proto, s->seen_reply);
        /* Postrouting still needs the session to authorize the closing packet. */
      } else if (s->used && s->gen == gen && fw_session_expired (s, now)) {
        fw_session_free (shard, sidx);
      } else {
        hash_del (&k);
      }
    }
    if (!found6) {
      int pbr_table = pbr_lookup (6, from_zone6, proto, dport, src, dst);
      if (pbr_table && pbr_steer (b, 6, (u32) pbr_table) != 0)
        pbr_drop = 1;
    }
    if (pbr_drop) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (!found6 && !zone_packet_allow (sh, from_zone6, now)) {
      nexts[i] = 0;
    }
    clib_spinlock_unlock (&sh->lock);
  }
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, n);
  if (nexts != nexts_buf)
    clib_mem_free (nexts);
  return n;
}

VLIB_NODE_FN (arca_fw_prerouting_v6_node) (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return arca_fw_prerouting_v6_fn (vm, node, frame);
}

static uword
arca_fw_postrouting_v6_fn (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 n = frame->n_vectors;
  u32 *from = vlib_frame_vector_args (frame);
  u16 nexts_buf[VLIB_FRAME_SIZE];
  u16 *nexts = n <= VLIB_FRAME_SIZE ? nexts_buf : clib_mem_alloc (VLIB_BUFFER_ENQUEUE_MIN_SIZE (n) * sizeof (u16));
  u32 now = arca_now ();
  {
    u32 widx = vlib_get_thread_index ();
    if (widx >= ARCA_MAX_WORKERS)
      widx = 0;
    fw_main.worker_stats[widx].dp_packets += n;
  }
  for (u32 i = 0; i < n; i++) {
    if (i + 2 < n) {
      vlib_buffer_t *pb = vlib_get_buffer (vm, from[i + 2]);
      vlib_prefetch_buffer_header (pb, LOAD);
      vlib_prefetch_buffer_data (pb, LOAD);
    }
    vlib_buffer_t *b = vlib_get_buffer (vm, from[i]);
    int resumed = ips_take_dispatch (from[i], NULL);
    u32 feature_cursor = b->current_config_index;
    vnet_feature_next_u16 (&nexts[i], b);
    u32 rx = vnet_buffer (b)->sw_if_index[VLIB_RX];
    u32 tx = vnet_buffer (b)->sw_if_index[VLIB_TX];
    ip6_header_t *ip6;
    u8 proto, src[16], dst[16];
    u16 sport, dport;
    int has_ports;
    u8 icmp_type, tcp_flags;
    int l3_off = vnet_buffer (b)->ip.save_rewrite_length;
    arca_tcp_seq_t seq = {0};
    int parsed = parse_packet6 (b, l3_off, &ip6, &proto, src, dst, &sport, &dport, &has_ports, &icmp_type, &tcp_flags, &seq) == 0;
    /* VPP marks what an IPv6 tunnel sends as locally originated, so this
       comes before the exemption for the firewall's own packets. */
    if (parsed && is_bare_ipsec_tunnel (6, proto, src, dst)) {
      count_default_drop (vm);
      nexts[i] = 0;
      continue;
    }
    if ((b->flags & VNET_BUFFER_F_LOCALLY_ORIGINATED) || rx == ~0u || rx == 0)
      continue;
    if (rx >= ARCA_MAX_IFACES || !parsed) {
      nexts[i] = 0;
      continue;
    }
    if (proto == 58 && icmp_type >= 1 && icmp_type <= 4)
      continue; /* allow ICMPv6 errors for PMTUD/ND control */
    if (proto == 17 && rx == tx &&
        (sport == 500 || dport == 500 || sport == 4500 || dport == 4500))
      continue; /* same-interface IKEv2 response */
    if ((proto == 50 || (proto == 17 && (sport == 4500 || dport == 4500))) &&
        is_local_ipsec (6, src, dst))
      continue; /* locally terminated/encapsulated IPv6 IPsec or ESP-in-UDP */
    int shard = fw_owner_shard_hint6 (rx, src, dst, sport, dport, proto);
    arca_shard_t *sh = &fw_main.shards[shard];
    fw_shard_lock_timed (vm, sh);
    if (sh->last_cleanup != now)
      fw_sessions_cleanup_step (shard, now, ARCA_CLEANUP_BATCH);
    if (lease_expired ()) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (fw_main.inspection_drop) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    u16 from_vrf = rx < ARCA_MAX_IFACES ? fw_main.vrf_by_iface[rx] : 0;
    arca_key_t k;
    make_key6 (src, dst, sport, dport, proto, from_vrf, &k);
    u64 val = 0;
    int owner_sh = -1, sidx = -1;
    u32 gen = 0;
    arca_session_t *s = NULL;
    int found = 0;
    if (hash_lookup (&k, &val) && unpack_session_val (val, &owner_sh, &sidx, &gen)) {
      if (owner_sh != shard) {
        clib_spinlock_unlock (&sh->lock);
        shard = owner_sh;
        sh = &fw_main.shards[shard];
        fw_shard_lock_timed (vm, sh);
      }
      arca_session_t *cand = &sh->sessions[sidx];
      if (cand->used && cand->gen == gen && cand->family == 6 && !fw_session_expired (cand, now)) {
        found = 1;
        s = cand;
      } else if (cand->used && cand->gen == gen && fw_session_expired (cand, now)) {
        fw_session_free (shard, sidx);
      } else {
        hash_del (&k);
      }
    }
    u8 from_zone = rx < ARCA_MAX_IFACES ? (u8) fw_main.zone_by_iface[rx] : 0;
    u8 to_zone = tx < ARCA_MAX_IFACES ? (u8) fw_main.zone_by_iface[tx] : 0;
    from_vrf = rx < ARCA_MAX_IFACES ? fw_main.vrf_by_iface[rx] : 0;
    u16 to_vrf = tx < ARCA_MAX_IFACES ? fw_main.vrf_by_iface[tx] : 0;
    int pbr_table = 0;
    if (s && s->pbr_table)
      pbr_table = s->pbr_table;
    else
      pbr_table = pbr_lookup (6, from_zone, proto, dport, src, dst);
    if (s && !s->pending) {
      int forward = (memcmp (src, s->o_src6, 16) == 0 && memcmp (dst, s->o_dst6, 16) == 0 &&
                     sport == s->o_sport && dport == s->o_dport);
      s->last_seen = now;
      s->timeout = fw_session_timeout (s->proto, s->seen_reply);
      if (s->app_state == ARCA_APP_STATE_PENDING) {
        arca_app_payload_t pl;
        app_payload6 (b, ip6, &pl);
        if (app_session_packet (shard, sidx, forward, tcp_flags, &pl)) {
          nexts[i] = 0;
          clib_spinlock_unlock (&sh->lock);
          continue;
        }
      }
      fw_session_tcp_event (shard, sidx, forward, tcp_flags, &seq);
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (!from_zone || !to_zone || fw_lsys_apart (sh, from_zone, to_zone)) {
      if (s)
        fw_session_free (shard, sidx);
      sh->default_drops++;
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (!screen_allow (sh, from_zone, 6, src, dst, proto, sport, dport, tcp_flags, now)) {
      if (s)
        fw_session_free (shard, sidx);
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    int app_wait = 0;
    u8 app = 0;
    arca_app_payload_t pl = {0};
    int matched = policy_lookup (from_zone, to_zone, proto, dport, 6, src, dst, 0, &app_wait);
    if (app_wait) {
      app_payload6 (b, ip6, &pl);
      matched = app_first_packet (sh, matched, from_zone, to_zone, proto, dport, 6, src, dst,
                                  tcp_flags, &pl, &app, &app_wait);
    }
    if (matched < 0) {
      if (s)
        fw_session_free (shard, sidx);
      if (matched == -1)
        sh->default_drops++;
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    arca_rule_t *rule = &fw_main.rules[matched];
    if (!resumed && !app_wait)
      sh->rule_hits[matched]++;
    if (!app_wait && !rule->action) {
      if (s)
        fw_session_free (shard, sidx);
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (!app_wait && !resumed && !s && rule->inspect &&
        !ips_first_packet_gate (vm, b, 6, proto, src, dst, sport, dport, from_zone, to_zone, rule->key,
                                node->node_index, feature_cursor, NULL, 0)) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (!s && fw_session_limit_reached (from_zone)) {
      fw_sessions_cleanup (shard, now);
      int refused = fw_session_limit_reached (from_zone);
      if (refused) {
        fw_session_limit_drop (sh, from_zone, refused);
        nexts[i] = 0;
        clib_spinlock_unlock (&sh->lock);
        continue;
      }
    }
    if (!zone_session_allow (sh, from_zone, now)) {
      if (s)
        fw_session_free (shard, sidx);
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (s) {
      session_policy_index (sh, sidx, s, 0);
      u8 old_zone = s->from_zone;
      /* Keep existing hash aliases in place while adding the updated keys so a
         concurrent worker never sees a lookup miss for this flow. Stale aliases
         are removed lazily by generation mismatch checks. */
      s->gen = ++sh->next_gen;
      s->pending = 0;
      s->from_zone = from_zone;
      s->to_zone = to_zone;
      s->from_vrf = from_vrf;
      s->to_vrf = to_vrf;
      if (!s->pbr_table && pbr_table)
        s->pbr_table = (u16) pbr_table;
      if (old_zone != from_zone) {
        fw_zone_account_dec (old_zone);
        fw_zone_account_inc (from_zone);
      }
      fw_lsys_account_move (s, fw_main.zone_lsys[from_zone]);
      s->last_seen = now;
      s->timeout = fw_session_timeout (proto, 0);
      s->packets++;
      s->bytes += vlib_buffer_length_in_chain (vm, b);
      snprintf (s->rule_key, sizeof (s->rule_key), "%s", rule->key);
      fw_session_add_keys (shard, sidx, s);
      if (app_session_start (shard, sidx, app, app_wait, tcp_flags, &pl)) {
        nexts[i] = 0;
        clib_spinlock_unlock (&sh->lock);
        continue;
      }
    } else {
      int idx = fw_session_alloc (shard);
      if (idx < 0) {
        sh->session_limit_drops++;
        nexts[i] = 0;
        clib_spinlock_unlock (&sh->lock);
        continue;
      }
      s = &sh->sessions[idx];
      sidx = idx;
      memset (s, 0, sizeof (*s));
      s->used = 1;
      s->gen = ++sh->next_gen;
      s->family = 6;
      s->proto = proto;
      s->from_zone = from_zone;
      s->to_zone = to_zone;
      s->from_vrf = from_vrf;
      s->to_vrf = to_vrf;
      s->pbr_table = (u16) pbr_table;
      fw_session_mark_active (shard, s, from_zone, fw_main.zone_lsys[from_zone]);
      memcpy (s->o_src6, src, 16);
      memcpy (s->o_dst6, dst, 16);
      memcpy (s->t_src6, src, 16);
      memcpy (s->t_dst6, dst, 16);
      s->o_sport = s->t_sport = sport;
      s->o_dport = s->t_dport = dport;
      s->last_seen = now;
      s->timeout = fw_session_timeout (proto, 0);
      s->packets = 1;
      s->bytes = vlib_buffer_length_in_chain (vm, b);
      snprintf (s->rule_key, sizeof (s->rule_key), "%s", rule->key);
      fw_session_add_keys (shard, sidx, s);
      if (app_session_start (shard, sidx, app, app_wait, tcp_flags, &pl)) {
        nexts[i] = 0;
        clib_spinlock_unlock (&sh->lock);
        continue;
      }
    }
    clib_spinlock_unlock (&sh->lock);
  }
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, n);
  if (nexts != nexts_buf)
    clib_mem_free (nexts);
  return n;
}

VLIB_NODE_FN (arca_fw_postrouting_v6_node) (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return arca_fw_postrouting_v6_fn (vm, node, frame);
}

VLIB_REGISTER_NODE (arca_fw_prerouting_v6_node) = {
  .name = "arca-fw-prerouting-v6",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ARRAY_LEN (arca_fw_error_strings),
  .error_strings = arca_fw_error_strings,
  .n_next_nodes = 1,
  .next_nodes = {
    [0] = "error-drop",
  },
};

VNET_FEATURE_INIT (arca_fw_prerouting_v6_feature, static) = {
  .arc_name = "ip6-unicast",
  .node_name = "arca-fw-prerouting-v6",
  .runs_before = VNET_FEATURES ("ip6-flow-classify"),
};

VLIB_REGISTER_NODE (arca_fw_postrouting_v6_node) = {
  .name = "arca-fw-postrouting-v6",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ARRAY_LEN (arca_fw_error_strings),
  .error_strings = arca_fw_error_strings,
  .n_next_nodes = 1,
  .next_nodes = {
    [0] = "error-drop",
  },
};

VNET_FEATURE_INIT (arca_fw_postrouting_v6_feature, static) = {
  .arc_name = "ip6-output",
  .node_name = "arca-fw-postrouting-v6",
  .runs_before = VNET_FEATURES ("ip6-dvr-reinject", "interface-output"),
};

static int
parse_packet (vlib_buffer_t *b, int l3_off, ip4_header_t **ip4p, u8 *proto, u32 *src, u32 *dst,
              u16 *sport, u16 *dport, int *has_ports, u8 *tcp_flags, arca_tcp_seq_t *seq)
{
  ip4_header_t *ip4 = (ip4_header_t *) (vlib_buffer_get_current (b) + l3_off);
  *ip4p = ip4;
  *proto = ip4->protocol;
  *src = ntohl (ip4->src_address.as_u32);
  *dst = ntohl (ip4->dst_address.as_u32);
  *sport = 0;
  *dport = 0;
  *has_ports = 0;
  *tcp_flags = 0;
  int l4_off = ip4_header_bytes (ip4);
  u16 total = ntohs (ip4->length);
  if (total < l4_off)
    return -1;
  int l4_len = total - l4_off;
  u8 *l4 = (u8 *) ip4 + l4_off;
  if (*proto == 6 && l4_len >= sizeof (tcp_header_t)) {
    tcp_header_t *tcp = (tcp_header_t *) l4;
    if (tcp_header_bytes (tcp) < sizeof (*tcp) || tcp_header_bytes (tcp) > l4_len)
      return -1;
    if (seq)
      tcp_sequence (seq, tcp, l4_len);
    *sport = ntohs (tcp->src_port);
    *dport = ntohs (tcp->dst_port);
    *tcp_flags = tcp->flags;
    *has_ports = 1;
  } else if (*proto == 17 && l4_len >= sizeof (udp_header_t)) {
    udp_header_t *udp = (udp_header_t *) l4;
    *sport = ntohs (udp->src_port);
    *dport = ntohs (udp->dst_port);
    *has_ports = 1;
  } else if (*proto == 1 && l4_len >= 8) {
    u16 id = ((u16) l4[4] << 8) | l4[5];
    *sport = id;
    *dport = id;
    *has_ports = 1;
  }
  return 0;
}

static int
parse_packet6 (vlib_buffer_t *b, int l3_off, ip6_header_t **ip6p, u8 *proto,
               u8 *src, u8 *dst, u16 *sport, u16 *dport, int *has_ports, u8 *icmp_type, u8 *tcp_flags, arca_tcp_seq_t *seq)
{
  ip6_header_t *ip6 = (ip6_header_t *) (vlib_buffer_get_current (b) + l3_off);
  *ip6p = ip6;
  memcpy (src, ip6->src_address.as_u8, 16);
  memcpy (dst, ip6->dst_address.as_u8, 16);
  u8 nh = ip6->protocol;
  int rem = ntohs (ip6->payload_length);
  u8 *l4 = (u8 *) ip6 + 40;
  while (rem > 0 && (nh == 0 || nh == 43 || nh == 60 || nh == 44)) {
    if (rem < 8)
      return -1;
    if (nh == 44) {
      u8 next = l4[0];
      u16 off = (((u16) l4[2] << 8) | l4[3]) >> 3;
      l4 += 8;
      rem -= 8;
      nh = next;
      if (off)
        break;
    } else {
      u8 next = l4[0];
      int hlen = ((int) l4[1] + 1) * 8;
      if (hlen > rem)
        return -1;
      l4 += hlen;
      rem -= hlen;
      nh = next;
    }
  }
  *proto = nh;
  *sport = 0;
  *dport = 0;
  *has_ports = 0;
  *icmp_type = 0;
  *tcp_flags = 0;
  if (nh == 6 && rem >= (int) sizeof (tcp_header_t)) {
    tcp_header_t *tcp = (tcp_header_t *) l4;
    if (tcp_header_bytes (tcp) < sizeof (*tcp) || tcp_header_bytes (tcp) > rem)
      return -1;
    if (seq)
      tcp_sequence (seq, tcp, rem);
    *sport = ntohs (tcp->src_port);
    *dport = ntohs (tcp->dst_port);
    *tcp_flags = tcp->flags;
    *has_ports = 1;
  } else if (nh == 17 && rem >= (int) sizeof (udp_header_t)) {
    udp_header_t *udp = (udp_header_t *) l4;
    *sport = ntohs (udp->src_port);
    *dport = ntohs (udp->dst_port);
    *has_ports = 1;
  } else if (nh == 58 && rem >= 8) {
    u8 type = l4[0];
    *icmp_type = type;
    if (type == 128 || type == 129) {
      u16 id = ((u16) l4[4] << 8) | l4[5];
      *sport = id;
      *dport = id;
    }
    *has_ports = 1;
  }
  return 0;
}

static void
rewrite_packet (vlib_buffer_t *b, int l3_off, ip4_header_t *ip4, u8 proto, u32 new_src, u32 new_dst,
                u16 new_sport, u16 new_dport)
{
  u32 old_src = ntohl (ip4->src_address.as_u32);
  u32 old_dst = ntohl (ip4->dst_address.as_u32);
  int l4_off = ip4_header_bytes (ip4);
  u16 total = ntohs (ip4->length);
  int l4_len = total - l4_off;
  u8 *l4 = (u8 *) ip4 + l4_off;
  u16 sport = new_sport, dport = new_dport;
  if (proto == 6 && l4_len >= sizeof (tcp_header_t)) {
    tcp_header_t *tcp = (tcp_header_t *) l4;
    sport = ntohs (tcp->src_port);
    dport = ntohs (tcp->dst_port);
    if (old_src != new_src || old_dst != new_dst || sport != new_sport || dport != new_dport) {
      tcp->checksum = nat_checksum (tcp->checksum, old_src, old_dst, sport, dport, new_src, new_dst, new_sport, new_dport);
      tcp->src_port = htons (new_sport);
      tcp->dst_port = htons (new_dport);
    }
  } else if (proto == 17 && l4_len >= sizeof (udp_header_t)) {
    udp_header_t *udp = (udp_header_t *) l4;
    sport = ntohs (udp->src_port);
    dport = ntohs (udp->dst_port);
    if (old_src != new_src || old_dst != new_dst || sport != new_sport || dport != new_dport) {
      if (udp->checksum) {
        u16 csum = nat_checksum (udp->checksum, old_src, old_dst, sport, dport, new_src, new_dst, new_sport, new_dport);
        udp->checksum = csum ? csum : 0xffff;
      }
      udp->src_port = htons (new_sport);
      udp->dst_port = htons (new_dport);
    }
  }
  if (new_src != old_src)
    ip4->src_address.as_u32 = host_to_net (new_src);
  if (new_dst != old_dst)
    ip4->dst_address.as_u32 = host_to_net (new_dst);
  if (new_src != old_src || new_dst != old_dst) {
    ip4->checksum = ip4_header_checksum (ip4);
  }
}

static int
nat_match_rule (arca_nat_t *n, u8 from_zone, u8 to_zone, u8 proto, u16 dport,
                u32 src, u32 dst)
{
  if (n->from_zone != from_zone || n->to_zone != to_zone)
    return 0;
  if (!match_app (n->proto, n->dport, proto, dport))
    return 0;
  u8 sb[4], db[4];
  u32_to_bytes (src, sb);
  u32_to_bytes (dst, db);
  if (!cidr_set_contains (&n->src, 4, sb))
    return 0;
  if (!cidr_set_contains (&n->dst, 4, db))
    return 0;
  return 1;
}

/* Returns index of matched DNAT rule (0-based) or -1. */
static int
apply_dnat_rules (arca_shard_t *sh, u8 from_zone, u8 proto, u32 src, u32 dst, u16 dport,
                  u32 *new_dst, u16 *new_dport)
{
  for (int i = 0; i < fw_main.n_nat; i++) {
    arca_nat_t *n = &fw_main.nat[i];
    if (n->kind == ARCA_NAT_DNAT || n->kind == ARCA_NAT_TWICE) {
      u8 sb[4], db[4];
      u32_to_bytes (src, sb);
      u32_to_bytes (dst, db);
      if (n->from_zone != from_zone || !match_app (n->proto, n->dport, proto, dport) ||
          !cidr_set_contains (&n->src, 4, sb) || !cidr_set_contains (&n->dst, 4, db))
        continue;
      *new_dst = n->translate_ip;
      *new_dport = n->translate_port ? n->translate_port : dport;
      sh->nat_attempts[i]++;
      return i;
    } else if (n->kind == ARCA_NAT_STATIC) {
      if (from_zone != n->external_zone || dst != n->external_ip)
        continue;
      *new_dst = n->internal_ip;
      *new_dport = dport;
      sh->nat_attempts[i]++;
      return i;
    }
  }
  return -1;
}

static int
apply_cgnat_rules (arca_shard_t *sh, u8 from_zone, u8 to_zone, u8 proto, u32 o_src, u16 o_sport,
                   u16 from_vrf, u32 *new_src, u16 *new_sport, u8 *nat_flags,
                   u8 *port_claimed, char *nat_name, int nat_name_len)
{
  for (int i = 0; i < fw_main.n_cgnat; i++) {
    arca_cgnat_t *r = &fw_main.cgnat[i];
    if (r->from_zone && r->from_zone != from_zone)
      continue;
    if (r->to_zone && r->to_zone != to_zone)
      continue;
    if (o_src < r->inside_start || o_src > r->inside_end)
      continue;
    u64 usable = 65535 - 1024 + 1;
    u64 blocks_per_ip = usable / r->block_size;
    if (!blocks_per_ip) {
      sh->nat_failures++;
      return -1;
    }
    u64 outside_count = (u64) (r->outside_end - r->outside_start) + 1;
    u64 total_blocks = outside_count * blocks_per_ip;
    u64 index = (u64) (o_src - r->inside_start);
    if (index >= total_blocks) {
      sh->nat_failures++;
      return -1;
    }
    u32 addr_idx = (u32) (index % outside_count);
    u64 block_idx = index / outside_count;
    u32 out_ip = r->outside_start + addr_idx;
    u16 pstart = (u16) (1024 + block_idx * r->block_size);
    u16 pend = (u16) (pstart + r->block_size - 1);
    *nat_flags |= 1;
    snprintf (nat_name, nat_name_len, "%s", r->name);
    *new_src = out_ip;
    if (proto == 6 || proto == 17) {
      int chosen = -1;
      if (o_sport >= pstart && o_sport <= pend &&
          nat_port_claim (out_ip, proto, o_sport, from_vrf))
        chosen = (int) o_sport;
      if (chosen < 0) {
        for (u32 p = pstart; p <= pend; p++) {
          if (nat_port_claim (out_ip, proto, (u16) p, from_vrf)) {
            chosen = (int) p;
            break;
          }
        }
      }
      if (chosen < 0) {
        sh->nat_failures++;
        return -1;
      }
      *new_sport = (u16) chosen;
      *port_claimed = 1;
    } else {
      *new_sport = o_sport;
    }
    return 1;
  }
  return 0;
}

static int
apply_snat_rules (arca_shard_t *sh, u8 from_zone, u8 to_zone, u8 proto, u32 o_src, u32 o_dst,
                  u16 o_sport, u16 o_dport, u16 from_vrf, u32 tx, u32 *new_src, u16 *new_sport,
                  u8 *nat_flags, u8 *port_claimed, char *nat_name, int nat_name_len)
{
  *new_src = o_src;
  *new_sport = o_sport;
  *nat_flags = 0;
  *port_claimed = 0;
  int cg = apply_cgnat_rules (sh, from_zone, to_zone, proto, o_src, o_sport, from_vrf,
                              new_src, new_sport, nat_flags, port_claimed, nat_name, nat_name_len);
  if (cg < 0)
    return -1;
  if (cg > 0)
    return 0;
  for (int i = 0; i < fw_main.n_nat; i++) {
    arca_nat_t *n = &fw_main.nat[i];
    if (n->kind == ARCA_NAT_SNAT) {
      if (!nat_match_rule (n, from_zone, to_zone, proto, o_dport, o_src, o_dst))
        continue;
      sh->nat_attempts[i]++;
      *nat_flags |= 1;
      snprintf (nat_name, nat_name_len, "%s", n->name);
      if (n->pool_count > 0) {
        int allocated = 0;
        if (n->port_start && (proto == 6 || proto == 17)) {
          for (int j = 0; j < n->pool_count; j++) {
            int p = alloc_snat_port (n->pool_ips[j], proto, n->port_start, n->port_end, from_vrf);
            if (p >= 0) {
              *new_src = n->pool_ips[j];
              *new_sport = (u16) p;
              *port_claimed = 1;
              allocated = 1;
              break;
            }
          }
        } else if (proto == 6 || proto == 17) {
          for (int j = 0; j < n->pool_count; j++) {
            if (nat_port_claim (n->pool_ips[j], proto, o_sport, from_vrf)) {
              *new_src = n->pool_ips[j];
              *new_sport = o_sport;
              *port_claimed = 1;
              allocated = 1;
              break;
            }
          }
        } else {
          *new_src = n->pool_ips[0];
          allocated = 1;
        }
        if (!allocated) {
          sh->nat_failures++;
          return -1;
        }
        return 0;
      }
      u32 translate_ip = n->translate_ip;
      if (n->to_iface) {
        /* An interface without an address drops the packet: it must not
         * leave with its original source. */
        translate_ip = tx < ARCA_MAX_IFACES ? __atomic_load_n (&fw_main.iface_ip4[tx], __ATOMIC_RELAXED) : 0;
        if (!translate_ip) {
          sh->nat_failures++;
          sh->nat_no_address++;
          return -1;
        }
      }
      *new_src = translate_ip;
      if (n->port_start && (proto == 6 || proto == 17)) {
        int p = alloc_snat_port (translate_ip, proto, n->port_start, n->port_end, from_vrf);
        if (p < 0) {
          sh->nat_failures++;
          return -1;
        }
        *new_sport = (u16) p;
        *port_claimed = 1;
      }
      return 0;
    } else if (n->kind == ARCA_NAT_TWICE) {
      if (!nat_match_rule (n, from_zone, to_zone, proto, o_dport, o_src, o_dst))
        continue;
      *new_src = n->translate_ip2;
      *nat_flags |= 1;
      snprintf (nat_name, nat_name_len, "%s", n->name);
      if (n->port_start && (proto == 6 || proto == 17)) {
        int p = alloc_snat_port (n->translate_ip2, proto, n->port_start, n->port_end, from_vrf);
        if (p < 0) {
          sh->nat_failures++;
          return -1;
        }
        *new_sport = (u16) p;
        *port_claimed = 1;
      }
      return 0;
    } else if (n->kind == ARCA_NAT_STATIC) {
      if (from_zone != n->internal_zone || to_zone != n->external_zone || o_src != n->internal_ip)
        continue;
      sh->nat_attempts[i]++;
      *new_src = n->external_ip;
      *nat_flags |= 1;
      snprintf (nat_name, nat_name_len, "%s", n->name);
      return 0;
    }
  }
  return 0;
}

static uword
arca_fw_prerouting_fn (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 n = frame->n_vectors;
  u32 *from = vlib_frame_vector_args (frame);
  u16 nexts_buf[VLIB_FRAME_SIZE];
  u16 *nexts = n <= VLIB_FRAME_SIZE ? nexts_buf : clib_mem_alloc (VLIB_BUFFER_ENQUEUE_MIN_SIZE (n) * sizeof (u16));
  u32 now = arca_now ();
  {
    u32 widx = vlib_get_thread_index ();
    if (widx >= ARCA_MAX_WORKERS)
      widx = 0;
    fw_main.worker_stats[widx].dp_packets += n;
  }
  for (u32 i = 0; i < n; i++) {
    if (i + 2 < n) {
      vlib_buffer_t *pb = vlib_get_buffer (vm, from[i + 2]);
      vlib_prefetch_buffer_header (pb, LOAD);
      vlib_prefetch_buffer_data (pb, LOAD);
    }
    vlib_buffer_t *b = vlib_get_buffer (vm, from[i]);
    vnet_feature_next_u16 (&nexts[i], b);
    ip4_header_t *ip4;
    u8 proto;
    u32 src, dst;
    u16 sport, dport;
    int has_ports;
    u8 tcp_flags;
    if (parse_packet (b, 0, &ip4, &proto, &src, &dst, &sport, &dport, &has_ports, &tcp_flags, NULL) != 0) {
      nexts[i] = 0;
      continue;
    }
    u8 src_b[4], dst_b[4];
    u32_to_bytes (src, src_b);
    u32_to_bytes (dst, dst_b);
    if (__atomic_load_n (&fw_main.qos_enabled, __ATOMIC_RELAXED) && !qos_apply (vm, b, 4, ip4, NULL, proto, dport, src_b, dst_b)) {
      nexts[i] = 0;
      continue;
    }
    int shard = fw_owner_shard_hint4 (vnet_buffer (b)->sw_if_index[VLIB_RX], src, dst, sport, dport, proto, src_b, dst_b);
    arca_shard_t *sh = &fw_main.shards[shard];
    fw_shard_lock_timed (vm, sh);
    if (lease_expired ()) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (fw_main.inspection_drop) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (is_bare_ipsec_tunnel (4, proto, src_b, dst_b)) {
      sh->default_drops++;
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (block_lookup (4, src_b) || flow_block_lookup (sh, 4, proto, src_b, dst_b, sport, dport)) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    u32 rx = vnet_buffer (b)->sw_if_index[VLIB_RX];
    u16 from_vrf = rx < ARCA_MAX_IFACES ? fw_main.vrf_by_iface[rx] : 0;
    u8 from_zone = rx < ARCA_MAX_IFACES ? (u8) fw_main.zone_by_iface[rx] : 0;
    if (zone_anti_spoof_drop (sh, from_zone, 4, src_b)) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    arca_key_t k;
    make_key4 (src, dst, sport, dport, proto, from_vrf, &k);
    u64 val = 0;
    int owner_sh = -1, sidx = -1;
    u32 gen = 0;
    arca_session_t *s = NULL;
    if (hash_lookup (&k, &val) && unpack_session_val (val, &owner_sh, &sidx, &gen)) {
      if (owner_sh != shard) {
        clib_spinlock_unlock (&sh->lock);
        shard = owner_sh;
        sh = &fw_main.shards[shard];
        fw_shard_lock_timed (vm, sh);
      }
      arca_session_t *cand = &sh->sessions[sidx];
      if (cand->used && cand->gen == gen && !fw_session_expired (cand, now)) {
        s = cand;
      } else if (cand->used && cand->gen == gen && fw_session_expired (cand, now)) {
        fw_session_free (shard, sidx);
      } else {
        hash_del (&k);
      }
    }
    if (s) {
      int forward = 0;
      if (s->pending)
        forward = 1;
      if (src == s->o_src && dst == s->o_dst && sport == s->o_sport && dport == s->o_dport)
        forward = 1;
      else if (src == s->t_src && dst == s->t_dst && sport == s->t_sport && dport == s->t_dport)
        forward = 1;
      if (forward) {
        rewrite_packet (b, 0, ip4, proto, s->t_src, s->t_dst, s->t_sport, s->t_dport);
        if (s->pbr_table && pbr_steer (b, 4, s->pbr_table) != 0)
          nexts[i] = 0;
      } else {
        rewrite_packet (b, 0, ip4, proto, s->o_dst, s->o_src, s->o_dport, s->o_sport);
        s->seen_reply = 1;
      }
      s->packets++;
      s->bytes += vlib_buffer_length_in_chain (vm, b);
      s->last_seen = now;
      s->timeout = fw_session_timeout (s->proto, s->seen_reply);
      /* Keep translated keys and NAT ownership through the output lookup. */
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    int pbr_table = pbr_lookup (4, from_zone, proto, dport, src_b, dst_b);
    if (pbr_table && pbr_steer (b, 4, (u32) pbr_table) != 0) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (!zone_packet_allow (sh, from_zone, now)) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (!screen_allow (sh, from_zone, 4, src_b, dst_b, proto, sport, dport, tcp_flags, now)) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (from_zone && has_ports) {
      u32 new_dst = dst;
      u16 new_dport = dport;
      int nat = apply_dnat_rules (sh, from_zone, proto, src, dst, dport, &new_dst, &new_dport);
      if (nat >= 0) {
        if (fw_session_limit_reached (from_zone)) {
          fw_sessions_cleanup (shard, now);
          int refused = fw_session_limit_reached (from_zone);
          if (refused) {
            fw_session_limit_drop (sh, from_zone, refused);
            nexts[i] = 0;
            clib_spinlock_unlock (&sh->lock);
            continue;
          }
        }
        int idx = fw_session_alloc (shard);
        if (idx < 0) {
          sh->session_limit_drops++;
          nexts[i] = 0;
          clib_spinlock_unlock (&sh->lock);
          continue;
        }
        arca_session_t *ns = &sh->sessions[idx];
        memset (ns, 0, sizeof (*ns));
        ns->used = 1;
        ns->gen = ++sh->next_gen;
        ns->pending = 1;
        ns->proto = proto;
        ns->from_vrf = from_vrf;
        ns->to_vrf = 0;
        ns->pbr_table = (u16) pbr_table;
        ns->o_src = src;
        ns->o_dst = dst;
        ns->o_sport = sport;
        ns->o_dport = dport;
        ns->t_src = src;
        ns->t_dst = new_dst;
        ns->t_sport = sport;
        ns->t_dport = new_dport;
        ns->last_seen = now;
        ns->timeout = fw_session_timeout (proto, 0);
        snprintf (ns->nat_name, sizeof (ns->nat_name), "%s", fw_main.nat[nat].name);
        /* Charged to the system it came in through before a rule confirms
         * it, so that unconfirmed sessions cannot use up the shared room. */
        fw_session_mark_active (shard, ns, 0, fw_main.zone_lsys[from_zone]);
        fw_session_add_keys (shard, idx, ns);
        rewrite_packet (b, 0, ip4, proto, src, new_dst, sport, new_dport);
      }
    }
    clib_spinlock_unlock (&sh->lock);
  }
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, n);
  if (nexts != nexts_buf)
    clib_mem_free (nexts);
  return n;
}

VLIB_NODE_FN (arca_fw_prerouting_node) (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return arca_fw_prerouting_fn (vm, node, frame);
}

static uword
arca_fw_postrouting_fn (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 n = frame->n_vectors;
  u32 *from = vlib_frame_vector_args (frame);
  u16 nexts_buf[VLIB_FRAME_SIZE];
  u16 *nexts = n <= VLIB_FRAME_SIZE ? nexts_buf : clib_mem_alloc (VLIB_BUFFER_ENQUEUE_MIN_SIZE (n) * sizeof (u16));
  u32 now = arca_now ();
  {
    u32 widx = vlib_get_thread_index ();
    if (widx >= ARCA_MAX_WORKERS)
      widx = 0;
    fw_main.worker_stats[widx].dp_packets += n;
  }
  for (u32 i = 0; i < n; i++) {
    if (i + 2 < n) {
      vlib_buffer_t *pb = vlib_get_buffer (vm, from[i + 2]);
      vlib_prefetch_buffer_header (pb, LOAD);
      vlib_prefetch_buffer_data (pb, LOAD);
    }
    vlib_buffer_t *b = vlib_get_buffer (vm, from[i]);
    arca_ips_dnat_t saved;
    int resumed = ips_take_dispatch (from[i], &saved);
    const arca_ips_dnat_t *dnat = resumed && saved.nat_name[0] ? &saved : NULL;
    u32 feature_cursor = b->current_config_index;
    vnet_feature_next_u16 (&nexts[i], b);
    u32 rx = vnet_buffer (b)->sw_if_index[VLIB_RX];
    u32 tx = vnet_buffer (b)->sw_if_index[VLIB_TX];
    ip4_header_t *ip4;
    u8 proto;
    u32 cur_src, cur_dst;
    u16 cur_sport, cur_dport;
    int has_ports;
    u8 tcp_flags;
    int l3_off = vnet_buffer (b)->ip.save_rewrite_length;
    arca_tcp_seq_t seq = {0};
    int parsed = parse_packet (b, l3_off, &ip4, &proto, &cur_src, &cur_dst, &cur_sport, &cur_dport, &has_ports, &tcp_flags, &seq) == 0;
    u8 ipsec_src_b[4], ipsec_dst_b[4];
    u32_to_bytes (cur_src, ipsec_src_b);
    u32_to_bytes (cur_dst, ipsec_dst_b);
    /* Before the exemption for the firewall's own packets, as for IPv6. */
    if (parsed && is_bare_ipsec_tunnel (4, proto, ipsec_src_b, ipsec_dst_b)) {
      count_default_drop (vm);
      nexts[i] = 0;
      continue;
    }
    if ((b->flags & VNET_BUFFER_F_LOCALLY_ORIGINATED) || rx == ~0u || rx == 0)
      continue;
    if (rx >= ARCA_MAX_IFACES || !parsed) {
      nexts[i] = 0;
      continue;
    }
    if (proto == 17 && rx == tx &&
        (cur_sport == 500 || cur_dport == 500 || cur_sport == 4500 || cur_dport == 4500))
      continue;
    if ((proto == 50 || (proto == 17 && (cur_sport == 4500 || cur_dport == 4500))) &&
        is_local_ipsec (4, ipsec_src_b, ipsec_dst_b))
      continue;
    int shard = dnat ? (int) dnat->shard : fw_owner_shard_hint4 (rx, cur_src, cur_dst, cur_sport, cur_dport, proto, ipsec_src_b, ipsec_dst_b);
    arca_shard_t *sh = &fw_main.shards[shard];
    fw_shard_lock_timed (vm, sh);
    if (lease_expired ()) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (fw_main.inspection_drop) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    u16 from_vrf = rx < ARCA_MAX_IFACES ? fw_main.vrf_by_iface[rx] : 0;
    arca_key_t k;
    make_key4 (cur_src, cur_dst, cur_sport, cur_dport, proto, from_vrf, &k);
    u64 val = 0;
    int owner_sh = -1, sidx = -1;
    u32 gen = 0;
    arca_session_t *s = NULL;
    if (dnat) {
      arca_key_t original;
      make_key4 (cur_src, dnat->dst, cur_sport, dnat->dport, proto, from_vrf, &original);
      /* A newer flow may own either alias. Never overwrite its mapping. */
      if (hash_lookup (&original, &val) || hash_lookup (&k, &val)) {
        nexts[i] = 0;
        clib_spinlock_unlock (&sh->lock);
        continue;
      }
    } else if (hash_lookup (&k, &val) && unpack_session_val (val, &owner_sh, &sidx, &gen)) {
      if (owner_sh != shard) {
        clib_spinlock_unlock (&sh->lock);
        shard = owner_sh;
        sh = &fw_main.shards[shard];
        fw_shard_lock_timed (vm, sh);
      }
      arca_session_t *cand = &sh->sessions[sidx];
      if (cand->used && cand->gen == gen && !fw_session_expired (cand, now)) {
        s = cand;
      } else if (cand->used && cand->gen == gen && fw_session_expired (cand, now)) {
        fw_session_free (shard, sidx);
      } else {
        hash_del (&k);
      }
    }
    u8 from_zone = rx < ARCA_MAX_IFACES ? (u8) fw_main.zone_by_iface[rx] : 0;
    u8 to_zone = tx < ARCA_MAX_IFACES ? (u8) fw_main.zone_by_iface[tx] : 0;
    from_vrf = rx < ARCA_MAX_IFACES ? fw_main.vrf_by_iface[rx] : 0;
    u16 to_vrf = tx < ARCA_MAX_IFACES ? fw_main.vrf_by_iface[tx] : 0;
    if (resumed && s && s->pending) {
      /* A new DNAT reservation acquired this tuple during inspection. */
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (s && !s->pending) {
      int forward = (cur_src == s->t_src && cur_dst == s->t_dst &&
                     cur_sport == s->t_sport && cur_dport == s->t_dport);
      if (s->app_state == ARCA_APP_STATE_PENDING) {
        arca_app_payload_t pl;
        app_payload4 (b, ip4, &pl);
        if (app_session_packet (shard, sidx, forward, tcp_flags, &pl)) {
          nexts[i] = 0;
          clib_spinlock_unlock (&sh->lock);
          continue;
        }
      }
      fw_session_tcp_event (shard, sidx, forward, tcp_flags, &seq);
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (!from_zone || !to_zone || fw_lsys_apart (sh, from_zone, to_zone)) {
      if (s)
        fw_session_free (shard, sidx);
      sh->default_drops++;
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    u32 p_src, p_dst;
    u16 p_sport, p_dport;
    if (s) {
      p_src = s->o_src;
      p_sport = s->o_sport;
      p_dst = s->t_dst;
      p_dport = s->t_dport;
    } else {
      p_src = cur_src;
      p_sport = cur_sport;
      p_dst = cur_dst;
      p_dport = cur_dport;
    }
    u8 p_src_b[4], p_dst_b[4];
    u32_to_bytes (p_src, p_src_b);
    u32_to_bytes (p_dst, p_dst_b);
    int pbr_table = 0;
    if (dnat) {
      pbr_table = dnat->pbr_table;
    } else if (s && s->pbr_table) {
      pbr_table = s->pbr_table;
    } else if (s) {
      u8 os[4], od[4];
      u32_to_bytes (s->o_src, os);
      u32_to_bytes (s->o_dst, od);
      pbr_table = pbr_lookup (4, from_zone, proto, s->o_dport, os, od);
    } else {
      u8 cs[4], cd[4];
      u32_to_bytes (cur_src, cs);
      u32_to_bytes (cur_dst, cd);
      pbr_table = pbr_lookup (4, from_zone, proto, cur_dport, cs, cd);
    }
    int app_wait = 0;
    u8 app = 0;
    arca_app_payload_t pl = {0};
    int matched = policy_lookup (from_zone, to_zone, proto, p_dport, 4, p_src_b, p_dst_b, 0, &app_wait);
    if (app_wait) {
      app_payload4 (b, ip4, &pl);
      matched = app_first_packet (sh, matched, from_zone, to_zone, proto, p_dport, 4, p_src_b, p_dst_b,
                                  tcp_flags, &pl, &app, &app_wait);
    }
    if (matched < 0) {
      if (s)
        fw_session_free (shard, sidx);
      if (matched == -1)
        sh->default_drops++;
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    arca_rule_t *rule = &fw_main.rules[matched];
    if (!resumed && !app_wait)
      sh->rule_hits[matched]++;
    if (!app_wait && !rule->action) {
      if (s)
        fw_session_free (shard, sidx);
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (!app_wait && !resumed && (!s || s->pending) && rule->inspect &&
        !ips_first_packet_gate (vm, b, 4, proto, p_src_b, p_dst_b, p_sport, p_dport, from_zone, to_zone, rule->key,
                                node->node_index, feature_cursor, s, shard)) {
      if (s)
        fw_session_free (shard, sidx);
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (!s && fw_session_limit_reached (from_zone)) {
      fw_sessions_cleanup (shard, now);
      int refused = fw_session_limit_reached (from_zone);
      if (refused) {
        fw_session_limit_drop (sh, from_zone, refused);
        nexts[i] = 0;
        clib_spinlock_unlock (&sh->lock);
        continue;
      }
    }
    if (!zone_session_allow (sh, from_zone, now)) {
      if (s)
        fw_session_free (shard, sidx);
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    u32 o_src, o_dst;
    u16 o_sport, o_dport;
    u32 t_dst;
    u16 t_dport;
    if (s) {
      o_src = s->o_src;
      o_dst = s->o_dst;
      o_sport = s->o_sport;
      o_dport = s->o_dport;
      t_dst = s->t_dst;
      t_dport = s->t_dport;
    } else {
      o_src = cur_src;
      o_dst = dnat ? dnat->dst : cur_dst;
      o_sport = cur_sport;
      o_dport = dnat ? dnat->dport : cur_dport;
      t_dst = cur_dst;
      t_dport = cur_dport;
    }
    u32 t_src = o_src;
    u16 t_sport = o_sport;
    u8 nat_flags = 0;
    u8 port_claimed = 0;
    char nat_name[ARCA_KEY_NAT] = {0};
    if (dnat)
      memcpy (nat_name, dnat->nat_name, sizeof (nat_name));
    else if (s && s->nat_name[0])
      snprintf (nat_name, sizeof (nat_name), "%s", s->nat_name);
    if (apply_snat_rules (sh, from_zone, to_zone, proto, o_src, o_dst,
                          o_sport, o_dport, from_vrf, tx, &t_src, &t_sport,
                          &nat_flags, &port_claimed, nat_name, sizeof (nat_name)) != 0) {
      if (s)
        fw_session_free (shard, sidx);
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (s) {
      session_policy_index (sh, sidx, s, 0);
      u8 old_zone = s->from_zone;
      /* Keep existing hash aliases in place while adding the updated keys so a
         concurrent worker never sees a lookup miss for this flow. Stale aliases
         are removed lazily by generation mismatch checks. */
      s->gen = ++sh->next_gen;
      s->pending = 0;
      s->from_zone = from_zone;
      s->to_zone = to_zone;
      if (old_zone != from_zone) {
        fw_zone_account_dec (old_zone);
        fw_zone_account_inc (from_zone);
      }
      fw_lsys_account_move (s, fw_main.zone_lsys[from_zone]);
      s->from_vrf = from_vrf;
      s->to_vrf = to_vrf;
      if (!s->pbr_table && pbr_table)
        s->pbr_table = (u16) pbr_table;
      s->nat_flags = nat_flags;
      s->nat_port_claimed = port_claimed;
      s->t_src = t_src;
      s->t_sport = t_sport;
      s->last_seen = now;
      s->timeout = fw_session_timeout (proto, 0);
      s->packets++;
      s->bytes += vlib_buffer_length_in_chain (vm, b);
      snprintf (s->rule_key, sizeof (s->rule_key), "%s", rule->key);
      if (nat_name[0])
        snprintf (s->nat_name, sizeof (s->nat_name), "%s", nat_name);
      fw_session_add_keys (shard, sidx, s);
      if (app_session_start (shard, sidx, app, app_wait, tcp_flags, &pl)) {
        nexts[i] = 0;
        clib_spinlock_unlock (&sh->lock);
        continue;
      }
    } else {
      int idx = fw_session_alloc (shard);
      if (idx < 0) {
        if (port_claimed)
          nat_port_release (t_src, proto, t_sport, from_vrf);
        sh->session_limit_drops++;
        nexts[i] = 0;
        clib_spinlock_unlock (&sh->lock);
        continue;
      }
      s = &sh->sessions[idx];
      sidx = idx;
      memset (s, 0, sizeof (*s));
      s->used = 1;
      s->gen = ++sh->next_gen;
      s->proto = proto;
      s->from_zone = from_zone;
      s->to_zone = to_zone;
      s->from_vrf = from_vrf;
      s->to_vrf = to_vrf;
      s->pbr_table = (u16) pbr_table;
      s->nat_flags = nat_flags;
      s->nat_port_claimed = port_claimed;
      s->o_src = o_src;
      s->o_dst = o_dst;
      s->o_sport = o_sport;
      s->o_dport = o_dport;
      s->t_src = t_src;
      s->t_dst = t_dst;
      s->t_sport = t_sport;
      s->t_dport = t_dport;
      s->last_seen = now;
      s->timeout = fw_session_timeout (proto, 0);
      s->packets = 1;
      s->bytes = vlib_buffer_length_in_chain (vm, b);
      snprintf (s->rule_key, sizeof (s->rule_key), "%s", rule->key);
      if (nat_name[0])
        snprintf (s->nat_name, sizeof (s->nat_name), "%s", nat_name);
      fw_session_mark_active (shard, s, from_zone, fw_main.zone_lsys[from_zone]);
      fw_session_add_keys (shard, sidx, s);
      if (app_session_start (shard, sidx, app, app_wait, tcp_flags, &pl)) {
        nexts[i] = 0;
        clib_spinlock_unlock (&sh->lock);
        continue;
      }
    }
    rewrite_packet (b, l3_off, ip4, proto, t_src, t_dst, t_sport, t_dport);
    clib_spinlock_unlock (&sh->lock);
  }
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, n);
  if (nexts != nexts_buf)
    clib_mem_free (nexts);
  return n;
}

VLIB_NODE_FN (arca_fw_postrouting_node) (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return arca_fw_postrouting_fn (vm, node, frame);
}



VLIB_REGISTER_NODE (arca_fw_prerouting_node) = {
  .name = "arca-fw-prerouting",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ARRAY_LEN (arca_fw_error_strings),
  .error_strings = arca_fw_error_strings,
  .n_next_nodes = 1,
  .next_nodes = {
    [0] = "error-drop",
  },
};

VNET_FEATURE_INIT (arca_fw_prerouting_feature, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "arca-fw-prerouting",
  .runs_before = VNET_FEATURES ("ip4-flow-classify"),
};

VLIB_REGISTER_NODE (arca_fw_postrouting_node) = {
  .name = "arca-fw-postrouting",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ARRAY_LEN (arca_fw_error_strings),
  .error_strings = arca_fw_error_strings,
  .n_next_nodes = 1,
  .next_nodes = {
    [0] = "error-drop",
  },
};

VNET_FEATURE_INIT (arca_fw_postrouting_feature, static) = {
  .arc_name = "ip4-output",
  .node_name = "arca-fw-postrouting",
  .runs_before = VNET_FEATURES ("ip4-dvr-reinject", "interface-output"),
};


/* ---------------- transparent L2 bridge firewall ---------------- */

static int
l2_ip_offset (vlib_main_t *vm, vlib_buffer_t *b, u16 want_ethertype, int *l3_off)
{
  u32 len = vlib_buffer_length_in_chain (vm, b);
  if (len < 14)
    return -1;
  u8 *p = vlib_buffer_get_current (b);
  u16 et = ((u16) p[12] << 8) | p[13];
  int off = 14;
  while ((et == 0x8100 || et == 0x88a8 || et == 0x9100) && off + 4 <= (int) len) {
    et = ((u16) p[off + 2] << 8) | p[off + 3];
    off += 4;
  }
  if (et != want_ethertype)
    return -1;
  *l3_off = off;
  return 0;
}

static uword
arca_fw_l2_ip4_fn (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 n = frame->n_vectors;
  u32 *from = vlib_frame_vector_args (frame);
  u16 nexts_buf[VLIB_FRAME_SIZE];
  u16 *nexts = n <= VLIB_FRAME_SIZE ? nexts_buf : clib_mem_alloc (VLIB_BUFFER_ENQUEUE_MIN_SIZE (n) * sizeof (u16));
  u32 now = arca_now ();
  {
    u32 widx = vlib_get_thread_index ();
    if (widx >= ARCA_MAX_WORKERS)
      widx = 0;
    fw_main.worker_stats[widx].dp_packets += n;
  }
  for (u32 i = 0; i < n; i++) {
    if (i + 2 < n) {
      vlib_buffer_t *pb = vlib_get_buffer (vm, from[i + 2]);
      vlib_prefetch_buffer_header (pb, LOAD);
      vlib_prefetch_buffer_data (pb, LOAD);
    }
    vlib_buffer_t *b = vlib_get_buffer (vm, from[i]);
    int resumed = ips_take_dispatch (from[i], NULL);
    u32 feature_cursor = b->current_config_index;
    vnet_feature_next_u16 (&nexts[i], b);
    u32 rx = vnet_buffer (b)->sw_if_index[VLIB_RX];
    u32 tx = vnet_buffer (b)->sw_if_index[VLIB_TX];
    if (rx == ~0u || tx == ~0u || rx >= ARCA_MAX_IFACES || tx >= ARCA_MAX_IFACES) {
      nexts[i] = 0;
      continue;
    }
    int l3_off = 0;
    if (l2_ip_offset (vm, b, 0x0800, &l3_off) != 0) {
      nexts[i] = 0;
      continue;
    }
    ip4_header_t *ip4;
    u8 proto;
    u32 src, dst;
    u16 sport, dport;
    int has_ports;
    u8 tcp_flags;
    arca_tcp_seq_t seq = {0};
    if (parse_packet (b, l3_off, &ip4, &proto, &src, &dst, &sport, &dport, &has_ports, &tcp_flags, &seq) != 0) {
      nexts[i] = 0;
      continue;
    }
    u8 src_b[4], dst_b[4];
    u32_to_bytes (src, src_b);
    u32_to_bytes (dst, dst_b);
    int shard = fw_owner_shard_hint4 (rx, src, dst, sport, dport, proto, src_b, dst_b);
    arca_shard_t *sh = &fw_main.shards[shard];
    fw_shard_lock_timed (vm, sh);
    if (lease_expired ()) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (fw_main.inspection_drop) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (block_lookup (4, src_b) || flow_block_lookup (sh, 4, proto, src_b, dst_b, sport, dport)) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    u16 from_vrf = rx < ARCA_MAX_IFACES ? fw_main.vrf_by_iface[rx] : 0;
    u16 to_vrf = tx < ARCA_MAX_IFACES ? fw_main.vrf_by_iface[tx] : 0;
    u8 from_zone = rx < ARCA_MAX_IFACES ? (u8) fw_main.zone_by_iface[rx] : 0;
    u8 to_zone = tx < ARCA_MAX_IFACES ? (u8) fw_main.zone_by_iface[tx] : 0;
    if (zone_anti_spoof_drop (sh, from_zone, 4, src_b)) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    arca_key_t k;
    make_key4 (src, dst, sport, dport, proto, from_vrf, &k);
    u64 val = 0;
    int owner_sh = -1, sidx = -1;
    u32 gen = 0;
    arca_session_t *s = NULL;
    if (hash_lookup (&k, &val) && unpack_session_val (val, &owner_sh, &sidx, &gen)) {
      if (owner_sh != shard) {
        clib_spinlock_unlock (&sh->lock);
        shard = owner_sh;
        sh = &fw_main.shards[shard];
        fw_shard_lock_timed (vm, sh);
      }
      arca_session_t *cand = &sh->sessions[sidx];
      if (cand->used && cand->gen == gen && cand->family == 4 && !fw_session_expired (cand, now)) {
        s = cand;
      } else if (cand->used && cand->gen == gen && fw_session_expired (cand, now)) {
        fw_session_free (shard, sidx);
      } else {
        hash_del (&k);
      }
    }
    if (s) {
      int forward = (src == s->o_src && dst == s->o_dst &&
                     sport == s->o_sport && dport == s->o_dport);
      if (!forward)
        s->seen_reply = 1;
      s->packets++;
      s->bytes += vlib_buffer_length_in_chain (vm, b);
      s->last_seen = now;
      s->timeout = fw_session_timeout (s->proto, s->seen_reply);
      if (s->app_state == ARCA_APP_STATE_PENDING) {
        arca_app_payload_t pl;
        app_payload4 (b, ip4, &pl);
        if (app_session_packet (shard, sidx, forward, tcp_flags, &pl)) {
          nexts[i] = 0;
          clib_spinlock_unlock (&sh->lock);
          continue;
        }
      }
      fw_session_tcp_event (shard, sidx, forward, tcp_flags, &seq);
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (!from_zone || !to_zone || fw_lsys_apart (sh, from_zone, to_zone)) {
      sh->default_drops++;
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (!zone_packet_allow (sh, from_zone, now) ||
        !screen_allow (sh, from_zone, 4, src_b, dst_b, proto, sport, dport, tcp_flags, now)) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    int app_wait = 0;
    u8 app = 0;
    arca_app_payload_t pl = {0};
    int matched = policy_lookup (from_zone, to_zone, proto, dport, 4, src_b, dst_b, 0, &app_wait);
    if (app_wait) {
      app_payload4 (b, ip4, &pl);
      matched = app_first_packet (sh, matched, from_zone, to_zone, proto, dport, 4, src_b, dst_b,
                                  tcp_flags, &pl, &app, &app_wait);
    }
    if (matched < 0) {
      if (matched == -1)
        sh->default_drops++;
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    arca_rule_t *rule = &fw_main.rules[matched];
    if (!resumed && !app_wait)
      sh->rule_hits[matched]++;
    if (!app_wait && !rule->action) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (!app_wait && !resumed && !s && rule->inspect &&
        !ips_first_packet_gate (vm, b, 4, proto, src_b, dst_b, sport, dport, from_zone, to_zone, rule->key,
                                node->node_index, feature_cursor, NULL, 0)) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (fw_session_limit_reached (from_zone)) {
      fw_sessions_cleanup (shard, now);
      int refused = fw_session_limit_reached (from_zone);
      if (refused) {
        fw_session_limit_drop (sh, from_zone, refused);
        nexts[i] = 0;
        clib_spinlock_unlock (&sh->lock);
        continue;
      }
    }
    if (!zone_session_allow (sh, from_zone, now)) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    int idx = fw_session_alloc (shard);
    if (idx < 0) {
      sh->session_limit_drops++;
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    s = &sh->sessions[idx];
    memset (s, 0, sizeof (*s));
    s->used = 1;
    s->gen = ++sh->next_gen;
    s->family = 4;
    s->proto = proto;
    s->from_zone = from_zone;
    s->to_zone = to_zone;
    s->from_vrf = from_vrf;
    s->to_vrf = to_vrf;
    s->o_src = s->t_src = src;
    s->o_dst = s->t_dst = dst;
    s->o_sport = s->t_sport = sport;
    s->o_dport = s->t_dport = dport;
    s->last_seen = now;
    s->timeout = fw_session_timeout (proto, 0);
    s->packets = 1;
    s->bytes = vlib_buffer_length_in_chain (vm, b);
    snprintf (s->rule_key, sizeof (s->rule_key), "%s", rule->key);
    fw_session_mark_active (shard, s, from_zone, fw_main.zone_lsys[from_zone]);
    fw_session_add_keys (shard, idx, s);
    if (app_session_start (shard, idx, app, app_wait, tcp_flags, &pl))
      nexts[i] = 0;
    clib_spinlock_unlock (&sh->lock);
  }
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, n);
  if (nexts != nexts_buf)
    clib_mem_free (nexts);
  return n;
}

static uword
arca_fw_l2_ip6_fn (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 n = frame->n_vectors;
  u32 *from = vlib_frame_vector_args (frame);
  u16 nexts_buf[VLIB_FRAME_SIZE];
  u16 *nexts = n <= VLIB_FRAME_SIZE ? nexts_buf : clib_mem_alloc (VLIB_BUFFER_ENQUEUE_MIN_SIZE (n) * sizeof (u16));
  u32 now = arca_now ();
  {
    u32 widx = vlib_get_thread_index ();
    if (widx >= ARCA_MAX_WORKERS)
      widx = 0;
    fw_main.worker_stats[widx].dp_packets += n;
  }
  for (u32 i = 0; i < n; i++) {
    if (i + 2 < n) {
      vlib_buffer_t *pb = vlib_get_buffer (vm, from[i + 2]);
      vlib_prefetch_buffer_header (pb, LOAD);
      vlib_prefetch_buffer_data (pb, LOAD);
    }
    vlib_buffer_t *b = vlib_get_buffer (vm, from[i]);
    int resumed = ips_take_dispatch (from[i], NULL);
    u32 feature_cursor = b->current_config_index;
    vnet_feature_next_u16 (&nexts[i], b);
    u32 rx = vnet_buffer (b)->sw_if_index[VLIB_RX];
    u32 tx = vnet_buffer (b)->sw_if_index[VLIB_TX];
    if (rx == ~0u || tx == ~0u || rx >= ARCA_MAX_IFACES || tx >= ARCA_MAX_IFACES) {
      nexts[i] = 0;
      continue;
    }
    int l3_off = 0;
    if (l2_ip_offset (vm, b, 0x86dd, &l3_off) != 0) {
      nexts[i] = 0;
      continue;
    }
    ip6_header_t *ip6;
    u8 proto, src[16], dst[16];
    u16 sport, dport;
    int has_ports;
    u8 icmp_type, tcp_flags;
    arca_tcp_seq_t seq = {0};
    if (parse_packet6 (b, l3_off, &ip6, &proto, src, dst, &sport, &dport, &has_ports, &icmp_type, &tcp_flags, &seq) != 0) {
      nexts[i] = 0;
      continue;
    }
    if (proto == 58 && ((icmp_type >= 1 && icmp_type <= 4) ||
                        (icmp_type >= 133 && icmp_type <= 136)))
      continue; /* allow ICMPv6 errors and ND (RS/RA/NS/NA) for transparent bridging */
    int shard = fw_owner_shard_hint6 (rx, src, dst, sport, dport, proto);
    arca_shard_t *sh = &fw_main.shards[shard];
    fw_shard_lock_timed (vm, sh);
    if (lease_expired ()) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (fw_main.inspection_drop) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (block_lookup (6, src) || flow_block_lookup (sh, 6, proto, src, dst, sport, dport)) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    u16 from_vrf = rx < ARCA_MAX_IFACES ? fw_main.vrf_by_iface[rx] : 0;
    u16 to_vrf = tx < ARCA_MAX_IFACES ? fw_main.vrf_by_iface[tx] : 0;
    u8 from_zone = rx < ARCA_MAX_IFACES ? (u8) fw_main.zone_by_iface[rx] : 0;
    u8 to_zone = tx < ARCA_MAX_IFACES ? (u8) fw_main.zone_by_iface[tx] : 0;
    if (zone_anti_spoof_drop (sh, from_zone, 6, src)) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    arca_key_t k;
    make_key6 (src, dst, sport, dport, proto, from_vrf, &k);
    u64 val = 0;
    int owner_sh = -1, sidx = -1;
    u32 gen = 0;
    arca_session_t *s = NULL;
    if (hash_lookup (&k, &val) && unpack_session_val (val, &owner_sh, &sidx, &gen)) {
      if (owner_sh != shard) {
        clib_spinlock_unlock (&sh->lock);
        shard = owner_sh;
        sh = &fw_main.shards[shard];
        fw_shard_lock_timed (vm, sh);
      }
      arca_session_t *cand = &sh->sessions[sidx];
      if (cand->used && cand->gen == gen && cand->family == 6 && !fw_session_expired (cand, now)) {
        s = cand;
      } else if (cand->used && cand->gen == gen && fw_session_expired (cand, now)) {
        fw_session_free (shard, sidx);
      } else {
        hash_del (&k);
      }
    }
    if (s) {
      int forward = (memcmp (src, s->o_src6, 16) == 0 && memcmp (dst, s->o_dst6, 16) == 0 &&
                     sport == s->o_sport && dport == s->o_dport);
      if (!forward)
        s->seen_reply = 1;
      s->packets++;
      s->bytes += vlib_buffer_length_in_chain (vm, b);
      s->last_seen = now;
      s->timeout = fw_session_timeout (s->proto, s->seen_reply);
      if (s->app_state == ARCA_APP_STATE_PENDING) {
        arca_app_payload_t pl;
        app_payload6 (b, ip6, &pl);
        if (app_session_packet (shard, sidx, forward, tcp_flags, &pl)) {
          nexts[i] = 0;
          clib_spinlock_unlock (&sh->lock);
          continue;
        }
      }
      fw_session_tcp_event (shard, sidx, forward, tcp_flags, &seq);
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (!from_zone || !to_zone || fw_lsys_apart (sh, from_zone, to_zone)) {
      sh->default_drops++;
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (!zone_packet_allow (sh, from_zone, now) ||
        !screen_allow (sh, from_zone, 6, src, dst, proto, sport, dport, tcp_flags, now)) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    int app_wait = 0;
    u8 app = 0;
    arca_app_payload_t pl = {0};
    int matched = policy_lookup (from_zone, to_zone, proto, dport, 6, src, dst, 0, &app_wait);
    if (app_wait) {
      app_payload6 (b, ip6, &pl);
      matched = app_first_packet (sh, matched, from_zone, to_zone, proto, dport, 6, src, dst,
                                  tcp_flags, &pl, &app, &app_wait);
    }
    if (matched < 0) {
      if (matched == -1)
        sh->default_drops++;
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    arca_rule_t *rule = &fw_main.rules[matched];
    if (!resumed && !app_wait)
      sh->rule_hits[matched]++;
    if (!app_wait && !rule->action) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (!app_wait && !resumed && !s && rule->inspect &&
        !ips_first_packet_gate (vm, b, 6, proto, src, dst, sport, dport, from_zone, to_zone, rule->key,
                                node->node_index, feature_cursor, NULL, 0)) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    if (fw_session_limit_reached (from_zone)) {
      fw_sessions_cleanup (shard, now);
      int refused = fw_session_limit_reached (from_zone);
      if (refused) {
        fw_session_limit_drop (sh, from_zone, refused);
        nexts[i] = 0;
        clib_spinlock_unlock (&sh->lock);
        continue;
      }
    }
    if (!zone_session_allow (sh, from_zone, now)) {
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    int idx = fw_session_alloc (shard);
    if (idx < 0) {
      sh->session_limit_drops++;
      nexts[i] = 0;
      clib_spinlock_unlock (&sh->lock);
      continue;
    }
    s = &sh->sessions[idx];
    memset (s, 0, sizeof (*s));
    s->used = 1;
    s->gen = ++sh->next_gen;
    s->family = 6;
    s->proto = proto;
    s->from_zone = from_zone;
    s->to_zone = to_zone;
    s->from_vrf = from_vrf;
    s->to_vrf = to_vrf;
    memcpy (s->o_src6, src, 16);
    memcpy (s->o_dst6, dst, 16);
    memcpy (s->t_src6, src, 16);
    memcpy (s->t_dst6, dst, 16);
    s->o_sport = s->t_sport = sport;
    s->o_dport = s->t_dport = dport;
    s->last_seen = now;
    s->timeout = fw_session_timeout (proto, 0);
    s->packets = 1;
    s->bytes = vlib_buffer_length_in_chain (vm, b);
    snprintf (s->rule_key, sizeof (s->rule_key), "%s", rule->key);
    fw_session_mark_active (shard, s, from_zone, fw_main.zone_lsys[from_zone]);
    fw_session_add_keys (shard, idx, s);
    if (app_session_start (shard, idx, app, app_wait, tcp_flags, &pl))
      nexts[i] = 0;
    clib_spinlock_unlock (&sh->lock);
  }
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, n);
  if (nexts != nexts_buf)
    clib_mem_free (nexts);
  return n;
}

VLIB_NODE_FN (arca_fw_l2_ip4_node) (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return arca_fw_l2_ip4_fn (vm, node, frame);
}

VLIB_REGISTER_NODE (arca_fw_l2_ip4_node) = {
  .name = "arca-fw-l2-ip4",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ARRAY_LEN (arca_fw_error_strings),
  .error_strings = arca_fw_error_strings,
  .n_next_nodes = 1,
  .next_nodes = {
    [0] = "error-drop",
  },
};

VNET_FEATURE_INIT (arca_fw_l2_ip4_feature, static) = {
  .arc_name = "l2-output-ip4",
  .node_name = "arca-fw-l2-ip4",
  .runs_before = VNET_FEATURES ("l2-output-feat-arc-end"),
};

VLIB_NODE_FN (arca_fw_l2_ip6_node) (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return arca_fw_l2_ip6_fn (vm, node, frame);
}

VLIB_REGISTER_NODE (arca_fw_l2_ip6_node) = {
  .name = "arca-fw-l2-ip6",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ARRAY_LEN (arca_fw_error_strings),
  .error_strings = arca_fw_error_strings,
  .n_next_nodes = 1,
  .next_nodes = {
    [0] = "error-drop",
  },
};

VNET_FEATURE_INIT (arca_fw_l2_ip6_feature, static) = {
  .arc_name = "l2-output-ip6",
  .node_name = "arca-fw-l2-ip6",
  .runs_before = VNET_FEATURES ("l2-output-feat-arc-end"),
};

/* ---------------- CLI ---------------- */

void
arca_fw_set_lease (int seconds, unsigned char *active, unsigned int *remaining)
{
  u64 deadline = seconds > 0 ? arca_monotonic_ms () + (u64) seconds * 1000 : seconds == 0;
  __atomic_store_n (&fw_main.lease_deadline, deadline, __ATOMIC_RELEASE);
  if (active)
    *active = seconds >= 0;
  if (remaining)
    *remaining = seconds > 0 ? seconds : 0;
}

int
arca_fw_api_snapshot_stats (arca_fw_api_stats_snapshot_t *out)
{
  if (!out)
    return -1;
  memset (out, 0, sizeof (*out));
  out->workers = vlib_num_workers ();
  out->shards = ARCA_NUM_SHARDS;
  u64 dp_pkts = 0;
  fw_collect_worker_stats (&dp_pkts, NULL, NULL, NULL);
  out->packets = dp_pkts;
  out->sessions = (unsigned long long) __atomic_load_n (&fw_main.active_sessions, __ATOMIC_RELAXED);
  out->session_limit = fw_main.session_limit;
  /* Match show rules: these counters belong to the session shards. */
  for (int i = 0; fw_main.shards && i < ARCA_NUM_SHARDS; i++) {
    arca_shard_t *shd = &fw_main.shards[i];
    clib_spinlock_lock (&shd->lock);
    out->drops += shd->default_drops;
    out->session_limit_drops += shd->session_limit_drops;
    out->nat_failures += shd->nat_failures;
    clib_spinlock_unlock (&shd->lock);
  }
  out->drops += out->session_limit_drops + out->nat_failures;
  return 0;
}

int
arca_fw_api_snapshot_sessions (arca_fw_api_session_snapshot_t *out, int max,
                               arca_fw_session_cursor_t *cursor)
{
  if (!out || max <= 0 || !fw_main.shards)
    return 0;
  int count = 0;
  u32 now = arca_now ();
  while (cursor->shard < ARCA_NUM_SHARDS && count < max) {
    arca_shard_t *shd = &fw_main.shards[cursor->shard];
    clib_spinlock_lock (&shd->lock);
    while (cursor->slot < shd->max_sessions && count < max) {
      arca_session_t *s = &shd->sessions[cursor->slot++];
      if (!s->used || fw_session_expired (s, now))
        continue;
      arca_fw_api_session_snapshot_t *d = &out[count++];
      memset (d, 0, sizeof (*d));
      d->protocol = s->proto;
      d->family = s->family == 6 ? 6 : 4;
      d->packets = s->packets;
      d->bytes = s->bytes;
      if (s->family == 6) {
        memcpy (d->src, s->o_src6, 16);
        memcpy (d->dst, s->o_dst6, 16);
        memcpy (d->trans_src, s->t_src6, 16);
        memcpy (d->trans_dst, s->t_dst6, 16);
      } else {
        u32 vals[4] = { s->o_src, s->o_dst, s->t_src, s->t_dst };
        u8 *dsts[4] = { d->src, d->dst, d->trans_src, d->trans_dst };
        for (int k = 0; k < 4; k++) {
          dsts[k][12] = (u8) (vals[k] >> 24);
          dsts[k][13] = (u8) (vals[k] >> 16);
          dsts[k][14] = (u8) (vals[k] >> 8);
          dsts[k][15] = (u8) vals[k];
        }
      }
      d->src_port = s->o_sport;
      d->dst_port = s->o_dport;
      d->trans_src_port = s->t_sport;
      d->trans_dst_port = s->t_dport;
      snprintf (d->rule_key, sizeof (d->rule_key), "%s", s->rule_key);
      d->application = s->app_state == ARCA_APP_STATE_PENDING ? ARCA_FW_APPLICATION_PENDING : s->app;
      u32 remaining = s->last_seen + s->timeout > now ? s->last_seen + s->timeout - now : 0;
      d->expires = remaining;
    }
    if (cursor->slot >= shd->max_sessions) {
      cursor->shard++;
      cursor->slot = 0;
    }
    clib_spinlock_unlock (&shd->lock);
  }
  return count;
}

int
arca_fw_api_snapshot_qos (arca_fw_api_qos_snapshot_t *out, int max,
                          arca_fw_qos_cursor_t *cursor)
{
  if (!out || max <= 0 || !cursor)
    return 0;
  int count = 0;
  while (cursor->index < fw_main.n_qos_classes && count < max) {
    int i = cursor->index++;
    arca_qos_class_t *qc = &fw_main.qos_classes[i];
    clib_spinlock_lock (&fw_main.qos_class_locks[i]);
    arca_fw_api_qos_snapshot_t *d = &out[count++];
    memset (d, 0, sizeof (*d));
    snprintf (d->name, sizeof (d->name), "%s", qc->name);
    d->packets = qc->packets;
    d->bytes = qc->bytes;
    d->drops = qc->drops;
    clib_spinlock_unlock (&fw_main.qos_class_locks[i]);
  }
  return count;
}

static void
show_qos (vlib_main_t *vm)
{
  vlib_cli_output (vm, "QOS_LINE %u", fw_main.qos_line_rate);
  if (fw_main.qos_default_name[0])
    vlib_cli_output (vm, "QOS_DEFAULT %s", fw_main.qos_default_name);
  for (int i = 0; i < fw_main.n_qos_classes; i++) {
    arca_qos_class_t *qc = &fw_main.qos_classes[i];
    clib_spinlock_lock (&fw_main.qos_class_locks[i]);
    u64 packets = qc->packets, bytes = qc->bytes, drops = qc->drops;
    clib_spinlock_unlock (&fw_main.qos_class_locks[i]);
    vlib_cli_output (vm, "QOS %s %llu %llu %llu", qc->name,
                     (unsigned long long) packets,
                     (unsigned long long) bytes,
                     (unsigned long long) drops);
  }
  vlib_cli_output (vm, "END");
}

static void
show_rules (vlib_main_t *vm)
{
#ifdef ARCA_FW_RELOAD_TRACE
  u64 entered = reload_trace_ns ();
  int held = vlib_num_workers () && vlib_worker_thread_barrier_held ();
#endif
  /* Snapshot per-shard counters one shard at a time so packet processing on
     other shards continues while statistics are collected. */
  clib_spinlock_lock (&fw_main.lock);
  int nr = fw_main.n_rules;
  int nn = fw_main.n_nat;
  int nz = fw_main.n_zones;
  u64 *rule_hits = nr > 0 ? clib_mem_alloc (sizeof (u64) * nr) : NULL;
  u64 *nat_attempts = nn > 0 ? clib_mem_alloc (sizeof (u64) * nn) : NULL;
  u64 z_session_limit[ARCA_MAX_ZONES + 1] = {0};
  u64 z_rate[ARCA_MAX_ZONES + 1] = {0};
  u64 z_packet[ARCA_MAX_ZONES + 1] = {0};
  u64 z_spoof[ARCA_MAX_ZONES + 1] = {0};
  u64 z_screen[ARCA_MAX_ZONES + 1] = {0};
  u64 l_limit[ARCA_MAX_LSYS + 1] = {0};
  u64 l_pool[ARCA_MAX_LSYS + 1] = {0};
  u64 l_isolation[ARCA_MAX_LSYS + 1] = {0};
  if (rule_hits)
    memset (rule_hits, 0, sizeof (u64) * nr);
  if (nat_attempts)
    memset (nat_attempts, 0, sizeof (u64) * nn);
  u64 default_drops = 0, session_limit_drops = 0, nat_failures = 0;
  for (int sh = 0; sh < ARCA_NUM_SHARDS; sh++) {
    arca_shard_t *shd = &fw_main.shards[sh];
    clib_spinlock_lock (&shd->lock);
    for (int i = 0; i < nr; i++)
      rule_hits[i] += shd->rule_hits[i];
    for (int i = 0; i < nn; i++)
      nat_attempts[i] += shd->nat_attempts[i];
    for (int z = 1; z <= nz && z <= ARCA_MAX_ZONES; z++) {
      arca_zone_protect_t *zp = &shd->zone_protect[z];
      z_session_limit[z] += zp->session_limit_drops;
      z_rate[z] += zp->rate_drops;
      z_packet[z] += zp->packet_drops;
      z_spoof[z] += zp->spoof_drops;
      z_screen[z] += shd->screen[z].drops;
    }
    for (int l = 0; l <= fw_main.n_lsys; l++) {
      l_limit[l] += shd->lsys_limit_drops[l];
      l_pool[l] += shd->lsys_pool_drops[l];
      l_isolation[l] += shd->lsys_isolation_drops[l];
    }
    default_drops += shd->default_drops;
    session_limit_drops += shd->session_limit_drops;
    nat_failures += shd->nat_failures;
    clib_spinlock_unlock (&shd->lock);
  }
  for (int i = 0; i < nr; i++)
    vlib_cli_output (vm, "RULE %s %llu", fw_main.rules[i].key, (unsigned long long) rule_hits[i]);
  for (int i = 0; i < nn; i++)
    vlib_cli_output (vm, "NAT %s %llu", fw_main.nat[i].name, (unsigned long long) nat_attempts[i]);
  for (int z = 1; z <= nz; z++) {
    if (!fw_main.zone_names[z - 1][0])
      continue;
    vlib_cli_output (vm, "ZONE %s %llu %llu %llu %llu %u", fw_main.zone_names[z - 1],
                     (unsigned long long) z_session_limit[z], (unsigned long long) z_rate[z],
                     (unsigned long long) z_packet[z], (unsigned long long) z_spoof[z],
                     __atomic_load_n (&fw_main.zone_active_sessions[z], __ATOMIC_RELAXED));
    vlib_cli_output (vm, "SCREEN %s %llu", fw_main.zone_names[z - 1], (unsigned long long) z_screen[z]);
  }
  /* One line for the root system and one for each logical system, once any
   * is configured or limited: sessions, maximum, reservation, refusals at the
   * maximum, refusals for lack of room, packets towards another system. */
  for (int l = 0; (fw_main.n_lsys || fw_main.lsys_limits) && l <= fw_main.n_lsys; l++) {
    if (l && !fw_main.lsys_names[l - 1][0])
      continue;
    vlib_cli_output (vm, "LSYS %s %u %u %u %llu %llu %llu", l ? fw_main.lsys_names[l - 1] : "root",
                     __atomic_load_n (&fw_main.lsys_active[l], __ATOMIC_RELAXED),
                     fw_main.lsys_max[l], fw_main.lsys_reserved[l],
                     (unsigned long long) l_limit[l], (unsigned long long) l_pool[l],
                     (unsigned long long) l_isolation[l]);
  }
  vlib_cli_output (vm, "STATS %llu %llu %llu %d %u", (unsigned long long) default_drops,
                   (unsigned long long) session_limit_drops, (unsigned long long) nat_failures,
                   __atomic_load_n (&fw_main.active_sessions, __ATOMIC_RELAXED),
                   fw_main.session_limit);
  vlib_cli_output (vm, "SHARDS %d", ARCA_NUM_SHARDS);
  if (rule_hits)
    clib_mem_free (rule_hits);
  if (nat_attempts)
    clib_mem_free (nat_attempts);
  clib_spinlock_unlock (&fw_main.lock);
#ifdef ARCA_FW_RELOAD_TRACE
  fprintf (stderr, "AF_RULES %d %llu %llu\n", held, (unsigned long long) entered,
           (unsigned long long) reload_trace_ns ());
#endif
}

static void
show_sessions (vlib_main_t *vm)
{
  u32 now = arca_now ();
  int max_sessions = fw_main.shards[0].max_sessions;
  arca_session_t *tmp = clib_mem_alloc (sizeof (arca_session_t) * max_sessions);
  for (int sh = 0; sh < ARCA_NUM_SHARDS; sh++) {
    arca_shard_t *shd = &fw_main.shards[sh];
    int count = 0;
    clib_spinlock_lock (&shd->lock);
    for (int i = 0; i < shd->max_sessions; i++) {
      arca_session_t *s = &shd->sessions[i];
      if (!s->used)
        continue;
      tmp[count++] = *s;
    }
    clib_spinlock_unlock (&shd->lock);
    for (int i = 0; i < count; i++) {
      arca_session_t *s = &tmp[i];
      if (fw_session_expired (s, now))
        continue;
      u32 rem = s->timeout - (u32) (now - s->last_seen);
      char os[INET6_ADDRSTRLEN], od[INET6_ADDRSTRLEN], ts[INET6_ADDRSTRLEN], td[INET6_ADDRSTRLEN];
      if (s->family == 6) {
        inet_ntop (AF_INET6, s->o_src6, os, sizeof (os));
        inet_ntop (AF_INET6, s->o_dst6, od, sizeof (od));
        inet_ntop (AF_INET6, s->t_src6, ts, sizeof (ts));
        inet_ntop (AF_INET6, s->t_dst6, td, sizeof (td));
      } else {
        struct in_addr a;
        a.s_addr = htonl (s->o_src); inet_ntop (AF_INET, &a, os, sizeof (os));
        a.s_addr = htonl (s->o_dst); inet_ntop (AF_INET, &a, od, sizeof (od));
        a.s_addr = htonl (s->t_src); inet_ntop (AF_INET, &a, ts, sizeof (ts));
        a.s_addr = htonl (s->t_dst); inet_ntop (AF_INET, &a, td, sizeof (td));
      }
      char osp[8] = "-", odp[8] = "-", tsp[8] = "-", tdp[8] = "-";
      if (s->proto == 6 || s->proto == 17) {
        snprintf (osp, sizeof (osp), "%u", s->o_sport);
        snprintf (odp, sizeof (odp), "%u", s->o_dport);
        snprintf (tsp, sizeof (tsp), "%u", s->t_sport);
        snprintf (tdp, sizeof (tdp), "%u", s->t_dport);
      }
      const char *app = s->app_state == ARCA_APP_STATE_PENDING ? " pending" : "";
      vlib_cli_output (vm, "SESSION %s %s %s %s %s %s %s %s %s %s %u %llu %llu%s%s", proto_name (s->proto),
                       os, osp, od, odp, ts, tsp, td, tdp, s->rule_key, rem,
                       (unsigned long long) s->packets, (unsigned long long) s->bytes,
                       s->app_state == ARCA_APP_STATE_FINAL ? " " : app,
                       s->app_state == ARCA_APP_STATE_FINAL ? arca_app_names[s->app] : "");
    }
  }
  clib_mem_free (tmp);
  vlib_cli_output (vm, "END");
}

static void
export_sessions (vlib_main_t *vm)
{
  u32 now = arca_now ();
  int max_sessions = fw_main.shards[0].max_sessions;
  arca_session_t *tmp = clib_mem_alloc (sizeof (arca_session_t) * max_sessions);
  for (int sh = 0; sh < ARCA_NUM_SHARDS; sh++) {
    arca_shard_t *shd = &fw_main.shards[sh];
    int count = 0;
    clib_spinlock_lock (&shd->lock);
    for (int i = 0; i < shd->max_sessions; i++) {
      arca_session_t *s = &shd->sessions[i];
      if (!s->used)
        continue;
      tmp[count++] = *s;
    }
    clib_spinlock_unlock (&shd->lock);
    for (int i = 0; i < count; i++) {
      arca_session_t *s = &tmp[i];
      if (fw_session_expired (s, now) || s->app_state == ARCA_APP_STATE_PENDING)
        continue;
      u32 rem = s->timeout - (u32) (now - s->last_seen);
      char os[INET6_ADDRSTRLEN], od[INET6_ADDRSTRLEN], ts[INET6_ADDRSTRLEN], td[INET6_ADDRSTRLEN];
      if (s->family == 6) {
        inet_ntop (AF_INET6, s->o_src6, os, sizeof (os));
        inet_ntop (AF_INET6, s->o_dst6, od, sizeof (od));
        inet_ntop (AF_INET6, s->t_src6, ts, sizeof (ts));
        inet_ntop (AF_INET6, s->t_dst6, td, sizeof (td));
      } else {
        struct in_addr a;
        a.s_addr = htonl (s->o_src); inet_ntop (AF_INET, &a, os, sizeof (os));
        a.s_addr = htonl (s->o_dst); inet_ntop (AF_INET, &a, od, sizeof (od));
        a.s_addr = htonl (s->t_src); inet_ntop (AF_INET, &a, ts, sizeof (ts));
        a.s_addr = htonl (s->t_dst); inet_ntop (AF_INET, &a, td, sizeof (td));
      }
      char osp[8] = "-", odp[8] = "-", tsp[8] = "-", tdp[8] = "-";
      if (s->proto == 6 || s->proto == 17) {
        snprintf (osp, sizeof (osp), "%u", s->o_sport);
        snprintf (odp, sizeof (odp), "%u", s->o_dport);
        snprintf (tsp, sizeof (tsp), "%u", s->t_sport);
        snprintf (tdp, sizeof (tdp), "%u", s->t_dport);
      }
      vlib_cli_output (vm, "SYNC %s %s %s %s %s %s %s %s %s %s %u %u %u %u %u%s%s",
                       proto_name (s->proto), os, osp, od, odp, ts, tsp, td, tdp,
                       s->rule_key, rem, s->seen_reply, s->from_vrf, s->to_vrf, s->pbr_table,
                       s->app ? " " : "", s->app ? arca_app_names[s->app] : "");
    }
  }
  clib_mem_free (tmp);
  vlib_cli_output (vm, "END");
}

static void
reset_sessions_silent (void)
{
  for (int sh = 0; sh < ARCA_NUM_SHARDS; sh++) {
    arca_shard_t *shd = &fw_main.shards[sh];
    for (int i = 0; i < shd->max_sessions; i++) {
      arca_session_t *s = &shd->sessions[i];
      if (s->used) {
        if (s->nat_port_claimed)
          nat_port_release (s->t_src, s->proto, s->t_sport, s->from_vrf);
        fw_session_del_keys (s);
      }
      s->used = 0;
    }
    shd->active_sessions = 0;
    shd->app_pending = 0;
    memset (shd->occupied, 0, sizeof (u64) * ((shd->max_sessions + 63) / 64));
    memset (shd->policy_slots, 0, sizeof (u64) * shd->slot_words * (ARCA_POLICY_BUCKETS + 1));
    shd->free_top = 0;
    for (int i = shd->max_sessions - 1; i >= 0; i--)
      shd->free_list[shd->free_top++] = i;
  }
  __atomic_store_n (&fw_main.active_sessions, 0, __ATOMIC_RELAXED);
  memset (fw_main.zone_active_sessions, 0, sizeof (fw_main.zone_active_sessions));
  memset (fw_main.lsys_active, 0, sizeof (fw_main.lsys_active));
}

static int
parse_proto_name (const char *s)
{
  int p = parse_proto (s);
  return p;
}

static int
alloc_import_session (u8 family, u8 proto, const u8 *src, const u8 *dst, u16 sport, u16 dport, int *out_shard)
{
  int preferred = (int) shard_for_packet (family, proto, src, dst, sport, dport);
  for (int off = 0; off < ARCA_NUM_SHARDS; off++) {
    int sh = (preferred + off) % ARCA_NUM_SHARDS;
    int idx = fw_session_alloc (sh);
    if (idx >= 0) {
      *out_shard = sh;
      return idx;
    }
  }
  return -1;
}

static int
import_sessions_file (vlib_main_t *vm, const char *path)
{
  FILE *f = fopen (path, "r");
  if (!f) {
    vlib_cli_output (vm, "ERR open %s failed", path);
    return -1;
  }
  lock_all_shards ();
  reset_sessions_silent ();
  u32 now = arca_now ();
  char line[4096];
  while (fgets (line, sizeof (line), f)) {
    char *toks[32];
    int nt = 0;
    char *save = NULL;
    for (char *t = strtok_r (line, " \t\r\n", &save); t && nt < 32; t = strtok_r (NULL, " \t\r\n", &save))
      toks[nt++] = t;
    if ((nt != 13 && nt != 15 && nt != 16 && nt != 17) || strcmp (toks[0], "SYNC") != 0)
      continue;
    int proto = parse_proto_name (toks[1]);
    int app = nt == 17 ? app_id_by_name (toks[16]) : 0;
    if (proto < 0 || app < 0)
      continue;
    u8 src6[16], dst6[16], tsrc6[16], tdst6[16];
    memset (src6, 0, sizeof (src6));
    memset (dst6, 0, sizeof (dst6));
    memset (tsrc6, 0, sizeof (tsrc6));
    memset (tdst6, 0, sizeof (tdst6));
    int family = strchr (toks[2], ':') ? 6 : 4;
    int ok = 1;
    if (family == 6) {
      if (inet_pton (AF_INET6, toks[2], src6) != 1 || inet_pton (AF_INET6, toks[4], dst6) != 1 ||
          inet_pton (AF_INET6, toks[6], tsrc6) != 1 || inet_pton (AF_INET6, toks[8], tdst6) != 1)
        ok = 0;
    } else {
      if (inet_pton (AF_INET, toks[2], src6) != 1 || inet_pton (AF_INET, toks[4], dst6) != 1 ||
          inet_pton (AF_INET, toks[6], tsrc6) != 1 || inet_pton (AF_INET, toks[8], tdst6) != 1)
        ok = 0;
    }
    if (!ok)
      continue;
    u16 osp = strcmp (toks[3], "-") ? (u16) atoi (toks[3]) : 0;
    u16 odp = strcmp (toks[5], "-") ? (u16) atoi (toks[5]) : 0;
    u16 tsp = strcmp (toks[7], "-") ? (u16) atoi (toks[7]) : 0;
    u16 tdp = strcmp (toks[9], "-") ? (u16) atoi (toks[9]) : 0;
    u32 rem = (u32) strtoul (toks[11], NULL, 10);
    if (rem == 0)
      rem = 1;
    int shard = -1;
    int idx = alloc_import_session ((u8) family, (u8) proto, src6, dst6, osp, odp, &shard);
    if (idx < 0)
      break;
    arca_shard_t *sh = &fw_main.shards[shard];
    arca_session_t *s = &sh->sessions[idx];
    memset (s, 0, sizeof (*s));
    s->used = 1;
    s->gen = ++sh->next_gen;
    s->family = (u8) family;
    s->proto = (u8) proto;
    if (family == 6) {
      memcpy (s->o_src6, src6, 16);
      memcpy (s->o_dst6, dst6, 16);
      memcpy (s->t_src6, tsrc6, 16);
      memcpy (s->t_dst6, tdst6, 16);
    } else {
      memcpy (&s->o_src, src6, 4);
      memcpy (&s->o_dst, dst6, 4);
      memcpy (&s->t_src, tsrc6, 4);
      memcpy (&s->t_dst, tdst6, 4);
      s->o_src = ntohl (s->o_src);
      s->o_dst = ntohl (s->o_dst);
      s->t_src = ntohl (s->t_src);
      s->t_dst = ntohl (s->t_dst);
    }
    s->o_sport = osp;
    s->o_dport = odp;
    s->t_sport = tsp;
    s->t_dport = tdp;
    s->last_seen = now;
    s->timeout = rem;
    s->seen_reply = (u8) atoi (toks[12]);
    if (nt >= 15) {
      s->from_vrf = (u16) strtoul (toks[13], NULL, 10);
      s->to_vrf = (u16) strtoul (toks[14], NULL, 10);
    }
    if (nt >= 16)
      s->pbr_table = (u16) strtoul (toks[15], NULL, 10);
    s->app = (u8) app;
    s->app_state = app ? ARCA_APP_STATE_FINAL : 0;
    snprintf (s->rule_key, sizeof (s->rule_key), "%s", toks[10]);
    if (family == 4 && (s->o_src != s->t_src || s->o_sport != s->t_sport))
      s->nat_flags = 1;
    if (s->nat_flags && family == 4 && (s->proto == 6 || s->proto == 17) &&
        nat_port_claim (s->t_src, s->proto, s->t_sport, s->from_vrf))
      s->nat_port_claimed = 1;
    fw_session_mark_active (shard, s, 0, fw_rule_lsys (s->rule_key));
    fw_session_add_keys (shard, idx, s);
  }
  fclose (f);
  unlock_all_shards ();
  vlib_cli_output (vm, "OK");
  return 0;
}

/* All shards are held for a bounded batch. Never treat a reverse or a NAT
 * alias as the original tuple, even if it hashes to a valid session. */
static int
apply_session_delta (const arca_fw_delta_t *d, u32 now)
{
  arca_key_t keys[4];
  make_key6 (d->src, d->dst, d->src_port, d->dst_port, d->protocol, d->from_vrf, &keys[0]);
  make_key6 (d->dst, d->src, d->dst_port, d->src_port, d->protocol, d->to_vrf, &keys[1]);
  make_key6 (d->trans_src, d->trans_dst, d->trans_src_port, d->trans_dst_port,
             d->protocol, d->from_vrf, &keys[2]);
  make_key6 (d->trans_dst, d->trans_src, d->trans_dst_port, d->trans_src_port,
             d->protocol, d->to_vrf, &keys[3]);
  for (int i = 0; i < 4; i++) {
    keys[i].family = d->family;
    if (d->family == 4) {
      memset (keys[i].src + 4, 0, 12);
      memset (keys[i].dst + 4, 0, 12);
    }
  }
  int shard = -1, idx = -1;
  u64 owner = 0;
  u32 gen;
  arca_session_t *old = NULL;
  if (hash_lookup (&keys[0], &owner)) {
    if (!unpack_session_val (owner, &shard, &idx, &gen))
      return -1;
    old = &fw_main.shards[shard].sessions[idx];
    if (!old->used || old->gen != gen)
      return -1;
    arca_key_t orig;
    if (old->family == 6)
      make_key6 (old->o_src6, old->o_dst6, old->o_sport, old->o_dport, old->proto, old->from_vrf, &orig);
    else
      make_key4 (old->o_src, old->o_dst, old->o_sport, old->o_dport, old->proto, old->from_vrf, &orig);
    if (memcmp (&orig, &keys[0], sizeof (orig)))
      return d->remove ? 0 : -1;
  }
  if (d->remove) {
    if (old)
      fw_session_free_reason (shard, idx, "ha-sync");
    return 0;
  }
  if (!old && ARCA_SESSION_LIMIT_REACHED ())
    return -1;
  for (int i = 1; i < 4; i++) {
    u64 other;
    if (hash_lookup (&keys[i], &other) && other != owner)
      return -1;
  }
  arca_session_t next = {
    .used = 1, .family = d->family, .proto = d->protocol,
    .o_sport = d->src_port, .o_dport = d->dst_port,
    .t_sport = d->trans_src_port, .t_dport = d->trans_dst_port,
    .from_vrf = d->from_vrf, .to_vrf = d->to_vrf, .pbr_table = d->pbr_table,
    .last_seen = now, .timeout = d->expires, .seen_reply = d->seen_reply,
    .app = d->application, .app_state = d->application ? ARCA_APP_STATE_FINAL : 0,
  };
  _Static_assert (sizeof (next.rule_key) == sizeof (d->rule_key), "delta rule key size");
  memcpy (next.rule_key, d->rule_key, sizeof (next.rule_key));
  if (d->family == 6) {
    memcpy (next.o_src6, d->src, 16);
    memcpy (next.o_dst6, d->dst, 16);
    memcpy (next.t_src6, d->trans_src, 16);
    memcpy (next.t_dst6, d->trans_dst, 16);
  } else {
    memcpy (&next.o_src, d->src, 4);
    memcpy (&next.o_dst, d->dst, 4);
    memcpy (&next.t_src, d->trans_src, 4);
    memcpy (&next.t_dst, d->trans_dst, 4);
    next.o_src = ntohl (next.o_src);
    next.o_dst = ntohl (next.o_dst);
    next.t_src = ntohl (next.t_src);
    next.t_dst = ntohl (next.t_dst);
    next.nat_flags = next.o_src != next.t_src || next.o_sport != next.t_sport;
  }
  int keep_port = old && old->nat_port_claimed && next.nat_flags &&
                  old->t_src == next.t_src && old->t_sport == next.t_sport;
  if (next.nat_flags && (next.proto == 6 || next.proto == 17)) {
    if (!keep_port && !nat_port_claim (next.t_src, next.proto, next.t_sport, next.from_vrf))
      return -1;
    next.nat_port_claimed = 1;
  }
  if (old) {
    next.packets = old->packets;
    next.bytes = old->bytes;
    next.from_zone = old->from_zone;
    next.to_zone = old->to_zone;
    next.lsys = old->lsys;
    session_policy_index (&fw_main.shards[shard], idx, old, 0);
    fw_session_del_keys (old);
    if (old->app_state == ARCA_APP_STATE_PENDING && fw_main.shards[shard].app_pending)
      fw_main.shards[shard].app_pending--;
    if (old->nat_port_claimed && !keep_port)
      nat_port_release (old->t_src, old->proto, old->t_sport, old->from_vrf);
  } else {
    idx = alloc_import_session (d->family, d->protocol, d->src, d->dst,
                                d->src_port, d->dst_port, &shard);
    if (idx < 0) {
      if (next.nat_port_claimed)
        nat_port_release (next.t_src, next.proto, next.t_sport, next.from_vrf);
      return -1;
    }
    fw_session_mark_active (shard, &next, 0, fw_rule_lsys (next.rule_key));
  }
  arca_shard_t *sh = &fw_main.shards[shard];
  next.gen = ++sh->next_gen;
  sh->sessions[idx] = next;
  fw_session_add_keys (shard, idx, &sh->sessions[idx]);
  return 0;
}

unsigned int
arca_fw_apply_deltas (const arca_fw_delta_t *rows, unsigned int count)
{
  if (!fw_main.shards || !fw_main.hash_inited || count > ARCA_FW_DELTA_BATCH)
    return 0;
  lock_all_shards ();
  u32 now = arca_now (), i = 0;
  while (i < count && apply_session_delta (&rows[i], now) == 0)
    i++;
  unlock_all_shards ();
  return i;
}

static int
session_matches_orig (arca_session_t *s, int family, int proto, const char *src, const char *dst,
                      u16 sport, u16 dport, u16 from_vrf)
{
  if (!s->used || s->family != family || s->proto != proto || s->from_vrf != from_vrf)
    return 0;
  if (s->o_sport != sport || s->o_dport != dport)
    return 0;
  if (family == 6) {
    u8 a[16], b[16];
    if (inet_pton (AF_INET6, src, a) != 1 || inet_pton (AF_INET6, dst, b) != 1)
      return 0;
    return memcmp (s->o_src6, a, 16) == 0 && memcmp (s->o_dst6, b, 16) == 0;
  }
  struct in_addr a, b;
  if (inet_pton (AF_INET, src, &a) != 1 || inet_pton (AF_INET, dst, &b) != 1)
    return 0;
  return s->o_src == ntohl (a.s_addr) && s->o_dst == ntohl (b.s_addr);
}

static int
sync_sessions_file (vlib_main_t *vm, const char *path)
{
  FILE *f = fopen (path, "r");
  if (!f) {
    vlib_cli_output (vm, "ERR open %s failed", path);
    return -1;
  }
  lock_all_shards ();
  u32 now = arca_now ();
  char line[4096];
  while (fgets (line, sizeof (line), f)) {
    char *toks[32];
    int nt = 0;
    char *save = NULL;
    for (char *t = strtok_r (line, " \t\r\n", &save); t && nt < 32; t = strtok_r (NULL, " \t\r\n", &save))
      toks[nt++] = t;
    if (nt == 0)
      continue;
    if (strcmp (toks[0], "DEL") == 0 && nt == 7) {
      int proto = parse_proto_name (toks[1]);
      if (proto < 0)
        continue;
      int family = strchr (toks[2], ':') ? 6 : 4;
      u16 osp = strcmp (toks[3], "-") ? (u16) atoi (toks[3]) : 0;
      u16 odp = strcmp (toks[5], "-") ? (u16) atoi (toks[5]) : 0;
      u16 vrf = (u16) strtoul (toks[6], NULL, 10);
      for (int sh = 0; sh < ARCA_NUM_SHARDS; sh++) {
        arca_shard_t *shd = &fw_main.shards[sh];
        int done = 0;
        for (int i = 0; i < shd->max_sessions; i++) {
          if (session_matches_orig (&shd->sessions[i], family, proto, toks[2], toks[4], osp, odp, vrf)) {
            fw_session_free_reason (sh, i, "ha-sync");
            done = 1;
            break;
          }
        }
        if (done)
          break;
      }
      continue;
    }
    if (strcmp (toks[0], "SYNC") != 0 || (nt != 13 && nt != 15 && nt != 16 && nt != 17))
      continue;
    int proto = parse_proto_name (toks[1]);
    int app = nt == 17 ? app_id_by_name (toks[16]) : 0;
    if (proto < 0 || app < 0)
      continue;
    u8 src6[16], dst6[16], tsrc6[16], tdst6[16];
    memset (src6, 0, sizeof (src6));
    memset (dst6, 0, sizeof (dst6));
    memset (tsrc6, 0, sizeof (tsrc6));
    memset (tdst6, 0, sizeof (tdst6));
    int family = strchr (toks[2], ':') ? 6 : 4;
    int ok = 1;
    if (family == 6) {
      if (inet_pton (AF_INET6, toks[2], src6) != 1 || inet_pton (AF_INET6, toks[4], dst6) != 1 ||
          inet_pton (AF_INET6, toks[6], tsrc6) != 1 || inet_pton (AF_INET6, toks[8], tdst6) != 1)
        ok = 0;
    } else {
      if (inet_pton (AF_INET, toks[2], src6) != 1 || inet_pton (AF_INET, toks[4], dst6) != 1 ||
          inet_pton (AF_INET, toks[6], tsrc6) != 1 || inet_pton (AF_INET, toks[8], tdst6) != 1)
        ok = 0;
    }
    if (!ok)
      continue;
    u16 osp = strcmp (toks[3], "-") ? (u16) atoi (toks[3]) : 0;
    u16 odp = strcmp (toks[5], "-") ? (u16) atoi (toks[5]) : 0;
    u16 tsp = strcmp (toks[7], "-") ? (u16) atoi (toks[7]) : 0;
    u16 tdp = strcmp (toks[9], "-") ? (u16) atoi (toks[9]) : 0;
    u32 rem = (u32) strtoul (toks[11], NULL, 10);
    if (rem == 0)
      rem = 1;
    u16 from_vrf = nt >= 15 ? (u16) strtoul (toks[13], NULL, 10) : 0;
    u16 to_vrf = nt >= 15 ? (u16) strtoul (toks[14], NULL, 10) : 0;
    u16 pbr_table = nt >= 16 ? (u16) strtoul (toks[15], NULL, 10) : 0;
    int shard = -1, idx = -1;
    for (int sh = 0; sh < ARCA_NUM_SHARDS && idx < 0; sh++) {
      arca_shard_t *shd = &fw_main.shards[sh];
      for (int i = 0; i < shd->max_sessions; i++) {
        if (session_matches_orig (&shd->sessions[i], family, proto, toks[2], toks[4], osp, odp, from_vrf)) {
          shard = sh;
          idx = i;
          break;
        }
      }
    }
    int is_new = 0;
    if (idx < 0) {
      idx = alloc_import_session ((u8) family, (u8) proto, src6, dst6, osp, odp, &shard);
      if (idx < 0)
        break;
      is_new = 1;
    }
    arca_shard_t *sh = &fw_main.shards[shard];
    arca_session_t *s = &sh->sessions[idx];
    u64 keep_packets = 0, keep_bytes = 0;
    u8 keep_zone = 0, keep_lsys = 0;
    if (!is_new) {
      if (s->nat_port_claimed) {
        nat_port_release (s->t_src, s->proto, s->t_sport, s->from_vrf);
        s->nat_port_claimed = 0;
      }
      session_policy_index (sh, idx, s, 0);
      fw_session_del_keys (s);
      if (s->app_state == ARCA_APP_STATE_PENDING && sh->app_pending)
        sh->app_pending--;
      keep_packets = s->packets;
      keep_bytes = s->bytes;
      keep_zone = s->from_zone;
      keep_lsys = s->lsys;
      memset (s, 0, sizeof (*s));
    }
    s->used = 1;
    s->gen = ++sh->next_gen;
    s->family = (u8) family;
    s->proto = (u8) proto;
    s->packets = keep_packets;
    s->bytes = keep_bytes;
    s->from_zone = keep_zone;
    s->lsys = keep_lsys;
    if (family == 6) {
      memcpy (s->o_src6, src6, 16);
      memcpy (s->o_dst6, dst6, 16);
      memcpy (s->t_src6, tsrc6, 16);
      memcpy (s->t_dst6, tdst6, 16);
    } else {
      memcpy (&s->o_src, src6, 4);
      memcpy (&s->o_dst, dst6, 4);
      memcpy (&s->t_src, tsrc6, 4);
      memcpy (&s->t_dst, tdst6, 4);
      s->o_src = ntohl (s->o_src);
      s->o_dst = ntohl (s->o_dst);
      s->t_src = ntohl (s->t_src);
      s->t_dst = ntohl (s->t_dst);
    }
    s->o_sport = osp;
    s->o_dport = odp;
    s->t_sport = tsp;
    s->t_dport = tdp;
    s->last_seen = now;
    s->timeout = rem;
    s->seen_reply = (u8) atoi (toks[12]);
    s->from_vrf = from_vrf;
    s->to_vrf = to_vrf;
    s->pbr_table = pbr_table;
    s->app = (u8) app;
    s->app_state = app ? ARCA_APP_STATE_FINAL : 0;
    snprintf (s->rule_key, sizeof (s->rule_key), "%s", toks[10]);
    if (family == 4 && (s->o_src != s->t_src || s->o_sport != s->t_sport))
      s->nat_flags = 1;
    if (s->nat_flags && family == 4 && (s->proto == 6 || s->proto == 17) &&
        nat_port_claim (s->t_src, s->proto, s->t_sport, s->from_vrf))
      s->nat_port_claimed = 1;
    if (is_new)
      fw_session_mark_active (shard, s, 0, fw_rule_lsys (s->rule_key));
    fw_session_add_keys (shard, idx, s);
  }
  fclose (f);
  unlock_all_shards ();
  vlib_cli_output (vm, "OK");
  return 0;
}

static int
fw_event_cmp_seq (const void *a, const void *b)
{
  u64 sa = ((const arca_event_t *) a)->seq;
  u64 sb = ((const arca_event_t *) b)->seq;
  return (sa > sb) - (sa < sb);
}

static void
show_events (vlib_main_t *vm, int drain)
{
  int cap = ARCA_MAX_EVENTS + (fw_main.worker_events ? ARCA_MAX_WORKERS * ARCA_WORKER_MAX_EVENTS : 0);
  arca_event_t *snap = clib_mem_alloc (sizeof (arca_event_t) * (size_t) cap);
  int total = 0;
  if (fw_main.worker_events) {
    for (int wi = 0; wi < ARCA_MAX_WORKERS; wi++) {
      arca_worker_events_t *we = &fw_main.worker_events[wi];
      clib_spinlock_lock (&we->lock);
      for (int i = 0; i < we->count && total < cap; i++)
        snap[total++] = we->events[(we->head + i) % ARCA_WORKER_MAX_EVENTS];
      if (drain) {
        we->head = 0;
        we->count = 0;
      }
      clib_spinlock_unlock (&we->lock);
    }
  }
  clib_spinlock_lock (&fw_main.event_lock);
  for (int i = 0; i < fw_main.event_count && total < cap; i++)
    snap[total++] = fw_main.events[(fw_main.event_head + i) % ARCA_MAX_EVENTS];
  if (drain) {
    fw_main.event_head = 0;
    fw_main.event_count = 0;
  }
  clib_spinlock_unlock (&fw_main.event_lock);
  if (total > 1)
    qsort (snap, (size_t) total, sizeof (arca_event_t), fw_event_cmp_seq);
  for (int i = 0; i < total; i++) {
    arca_event_t *ev = &snap[i];
    char os[INET6_ADDRSTRLEN], od[INET6_ADDRSTRLEN], ts[INET6_ADDRSTRLEN], td[INET6_ADDRSTRLEN];
    if (ev->family == 6) {
      inet_ntop (AF_INET6, ev->o_src6, os, sizeof (os));
      inet_ntop (AF_INET6, ev->o_dst6, od, sizeof (od));
      inet_ntop (AF_INET6, ev->t_src6, ts, sizeof (ts));
      inet_ntop (AF_INET6, ev->t_dst6, td, sizeof (td));
    } else {
      struct in_addr a;
      a.s_addr = htonl (ev->o_src); inet_ntop (AF_INET, &a, os, sizeof (os));
      a.s_addr = htonl (ev->o_dst); inet_ntop (AF_INET, &a, od, sizeof (od));
      a.s_addr = htonl (ev->t_src); inet_ntop (AF_INET, &a, ts, sizeof (ts));
      a.s_addr = htonl (ev->t_dst); inet_ntop (AF_INET, &a, td, sizeof (td));
    }
    char osp[8] = "-", odp[8] = "-", tsp[8] = "-", tdp[8] = "-";
    if (ev->proto == 6 || ev->proto == 17) {
      snprintf (osp, sizeof (osp), "%u", ev->o_sport);
      snprintf (odp, sizeof (odp), "%u", ev->o_dport);
      snprintf (tsp, sizeof (tsp), "%u", ev->t_sport);
      snprintf (tdp, sizeof (tdp), "%u", ev->t_dport);
    }
    vlib_cli_output (vm, "EVENT %llu %s %s %s %s %s %s %s %s %s %s %s %s %u%s%s",
                     ev->seq, ev->kind == 1 ? "START" : "CLOSE",
                     proto_name (ev->proto), os, osp, od, odp, ts, tsp, td, tdp,
                     ev->rule_key, ev->reason[0] ? ev->reason : "-", ev->timestamp,
                     ev->app ? " " : "", ev->app ? arca_app_names[ev->app] : "");
  }
  clib_mem_free (snap);
  vlib_cli_output (vm, "END");
}

static clib_error_t *
arca_fw_cli (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  unformat_input_t _line_input, *line_input = &_line_input;
  char *path = 0;
  int secs = 0;
  char *proto_text = 0, *src_text = 0, *dst_text = 0;
  u32 sport = 0, dport = 0;
  if (unformat (input, "load %s", &path)) {
    char err[256] = {0};
    if (load_config_file (path, err, sizeof (err), 0) != 0) {
      vlib_cli_output (vm, "ERR %s", err);
    } else {
      vlib_cli_output (vm, "OK");
    }
    return 0;
  }
  if (unformat (input, "update %s", &path)) {
    char err[256] = {0};
    if (load_config_file (path, err, sizeof (err), 1) != 0) {
      vlib_cli_output (vm, "ERR %s", err);
    } else {
      vlib_cli_output (vm, "OK");
    }
    return 0;
  }
  if (unformat (input, "lease off")) {
    arca_fw_set_lease (-1, NULL, NULL);
    vlib_cli_output (vm, "OK");
    return 0;
  }
  if (unformat (input, "lease %d", &secs)) {
    arca_fw_set_lease (secs > 0 ? secs : 0, NULL, NULL);
    vlib_cli_output (vm, "OK");
    return 0;
  }
  if (unformat (input, "export sessions")) {
    export_sessions (vm);
    return 0;
  }
  if (unformat (input, "import sessions %s", &path)) {
    import_sessions_file (vm, path);
    return 0;
  }
  if (unformat (input, "sync sessions %s", &path)) {
    sync_sessions_file (vm, path);
    return 0;
  }
  /* unformat accepts zero whitespace after a literal, so "block %s"
   * would otherwise consume "block-flow" as an address named "-flow". */
  if (unformat (input, "block-flow %s %s %u %s %u", &proto_text, &src_text, &sport, &dst_text, &dport)) {
    int rc = sport > 65535 || dport > 65535 ? -1 :
      flow_block_add (proto_text, src_text, (u16) sport, dst_text, (u16) dport);
    vec_free (proto_text);
    vec_free (src_text);
    vec_free (dst_text);
    if (rc == 0)
      vlib_cli_output (vm, "OK");
    else if (rc == -2)
      vlib_cli_output (vm, "ERR flow block table full");
    else
      vlib_cli_output (vm, "ERR invalid flow block");
    return 0;
  }
  if (unformat (input, "block %s", &path)) {
    int rc = block_add (path);
    if (rc == 0)
      vlib_cli_output (vm, "OK");
    else if (rc == -2)
      vlib_cli_output (vm, "ERR block table full");
    else
      vlib_cli_output (vm, "ERR invalid address");
    return 0;
  }
  if (unformat (input, "unblock %s", &path)) {
    if (block_del (path) != 0)
      vlib_cli_output (vm, "ERR invalid address");
    else
      vlib_cli_output (vm, "OK");
    return 0;
  }
  if (unformat (input, "clear blocks")) {
    block_clear ();
    vlib_cli_output (vm, "OK");
    return 0;
  }
  if (unformat (input, "inspection drop")) {
    lock_all_shards ();
    fw_main.inspection_drop = 1;
    unlock_all_shards ();
    vlib_cli_output (vm, "OK");
    return 0;
  }
  if (unformat (input, "inspection pass")) {
    lock_all_shards ();
    fw_main.inspection_drop = 0;
    unlock_all_shards ();
    vlib_cli_output (vm, "OK");
    return 0;
  }
  if (unformat (input, "clear flow-blocks")) {
    flow_block_clear ();
    vlib_cli_output (vm, "OK");
    return 0;
  }
  if (unformat (input, "drain events")) {
    show_events (vm, 1);
    return 0;
  }
  if (unformat (input, "clear sessions")) {
    clear_all_sessions ();
    vlib_cli_output (vm, "OK");
    return 0;
  }
  if (unformat (input, "ping")) {
    vlib_cli_output (vm, "PONG");
    return 0;
  }
  return clib_error_return (0, "usage: arca-fw load <file> | update <file> | show rules | show sessions | show qos | show datapath | show appid | clear sessions | lease off|<secs> | export sessions | import sessions <file> | block <ip-or-cidr> | unblock <ip-or-cidr> | clear blocks | show blocks | block-flow <proto> <src> <sport> <dst> <dport> | clear flow-blocks | show flow-blocks | inspection drop|pass | show inspection | show inline | ping");
}

/* On-demand diagnostic only. The show command has VPP's implicit worker
 * barrier. Socket verdict consumers are independent and use atomic records.
 * Never repair an index or expire a session while inspecting it. */
static int
count_index_entry (clib_bihash_kv_40_8_t *kv, void *arg)
{
  (*(u32 *) arg)++;
  return BIHASH_WALK_CONTINUE;
}

static u32
audit_session_keys (arca_session_t *s, u64 owner, u32 *expected)
{
  arca_key_t keys[4] = {0};
  if (s->family == 6) {
    make_key6 (s->o_src6, s->o_dst6, s->o_sport, s->o_dport, s->proto, s->from_vrf, keys);
    make_key6 (s->o_dst6, s->o_src6, s->o_dport, s->o_sport, s->proto, s->to_vrf, keys + 1);
    make_key6 (s->t_src6, s->t_dst6, s->t_sport, s->t_dport, s->proto, s->from_vrf, keys + 2);
    make_key6 (s->t_dst6, s->t_src6, s->t_dport, s->t_sport, s->proto, s->to_vrf, keys + 3);
  } else {
    make_key4 (s->o_src, s->o_dst, s->o_sport, s->o_dport, s->proto, s->from_vrf, keys);
    make_key4 (s->o_dst, s->o_src, s->o_dport, s->o_sport, s->proto, s->to_vrf, keys + 1);
    make_key4 (s->t_src, s->t_dst, s->t_sport, s->t_dport, s->proto, s->from_vrf, keys + 2);
    make_key4 (s->t_dst, s->t_src, s->t_dport, s->t_sport, s->proto, s->to_vrf, keys + 3);
  }
  u32 errors = 0;
  for (int i = 0; i < 4; i++) {
    int j = 0;
    while (j < i && memcmp (keys + i, keys + j, sizeof (*keys)))
      j++;
    if (j < i)
      continue;
    u64 found;
    (*expected)++;
    errors += !hash_lookup (keys + i, &found) || found != owner;
  }
  return errors;
}

typedef struct {
  u32 ip;
  u16 vrf, port;
  u8 proto;
} audit_port_t;

static int
audit_port_compare (const void *a, const void *b)
{
  const audit_port_t *x = a, *y = b;
  if (x->ip != y->ip)
    return x->ip < y->ip ? -1 : 1;
  if (x->vrf != y->vrf)
    return x->vrf - y->vrf;
  if (x->proto != y->proto)
    return x->proto - y->proto;
  return x->port - y->port;
}

static u32
audit_lower_bound (audit_port_t *ports, u32 n, audit_port_t key)
{
  u32 lo = 0;
  while (lo < n) {
    u32 mid = lo + (n - lo) / 2;
    if (audit_port_compare (&ports[mid], &key) < 0)
      lo = mid + 1;
    else
      n = mid;
  }
  return lo;
}

/* Measure the busiest port range, including other rules sharing its ports.
 * Claims are scoped to an address, protocol and source VRF. */
static void
audit_range (audit_port_t *ports, u32 n, audit_port_t key, u16 first, u16 last,
             u32 *used, u32 *limit)
{
  if (last < first)
    return;
  key.port = first;
  u32 lo = audit_lower_bound (ports, n, key);
  key.port = last;
  u32 hi = audit_lower_bound (ports, n, key);
  if (hi < n && !audit_port_compare (&ports[hi], &key))
    hi++;
  u32 capacity = last - first + 1;
  if ((u64) (hi - lo) * *limit > (u64) *used * capacity) {
    *used = hi - lo;
    *limit = capacity;
  }
}

static void
show_consistency (vlib_main_t *vm)
{
  u32 sessions = 0, expected = 0, indexed = 0, claims = 0, reserved = 0;
  u32 index_errors = 0, nat_errors = 0, ips_errors = 0;
  u32 nat_used = 0, nat_limit = 65536, buffer_peak = 0, queue_peak = 0;
  audit_port_t *ports = NULL;
  for (int sh = 0; sh < ARCA_NUM_SHARDS; sh++) {
    arca_shard_t *d = &fw_main.shards[sh];
    int count = 0;
    for (int i = 0; i < d->max_sessions; i++) {
      arca_session_t *s = &d->sessions[i];
      index_errors += ((d->occupied[i / 64] >> (i % 64)) & 1) != !!s->used;
      if (!s->used)
        continue;
      count++;
      index_errors += audit_session_keys (s, pack_session_val (sh, i, s->gen), &expected);
      if (!s->nat_port_claimed) {
        /* Imported translations have no rule name; failed reservations
         * must not masquerade as valid replicated bindings. */
        if (s->family == 4 && (s->proto == 6 || s->proto == 17) &&
            (s->nat_flags & 1) && !s->nat_name[0])
          nat_errors++;
        continue;
      }
      arca_nat_port_key_t k = { .ip = s->t_src, .port = s->t_sport,
                                .proto = s->proto, .vrf = s->from_vrf };
      clib_bihash_kv_40_8_t kv;
      nat_port_to_kv (&k, &kv);
      nat_errors += clib_bihash_search_40_8 (&fw_main.nat_port_hash, &kv, &kv) != 0;
      audit_port_t p = { k.ip, k.vrf, k.port, k.proto };
      vec_add1 (ports, p);
      claims++;
    }
    sessions += count;
    index_errors += count != d->active_sessions || count + d->free_top != d->max_sessions;
  }
  clib_bihash_foreach_key_value_pair_40_8 (&fw_main.session_hash, count_index_entry, &indexed);
  clib_bihash_foreach_key_value_pair_40_8 (&fw_main.nat_port_hash, count_index_entry, &reserved);
  index_errors += indexed != expected || sessions != fw_main.active_sessions;
  nat_errors += reserved != claims;
  if (claims)
    qsort (ports, claims, sizeof (*ports), audit_port_compare);
  for (u32 i = 0; i < claims; i++) {
    audit_port_t p = ports[i];
    if (i && !audit_port_compare (&ports[i-1], &p))
      nat_errors++;
    int same = i && ports[i-1].ip == p.ip && ports[i-1].vrf == p.vrf && ports[i-1].proto == p.proto;
    if (!same) {
      audit_range (ports, claims, p, 0, 65535, &nat_used, &nat_limit);
      for (int j = 0; j < fw_main.n_nat; j++) {
        arca_nat_t *r = &fw_main.nat[j];
        if (!r->port_start || (r->proto && r->proto != p.proto) ||
            (r->kind != ARCA_NAT_SNAT && r->kind != ARCA_NAT_TWICE))
          continue;
        int match = r->kind == ARCA_NAT_TWICE ? r->translate_ip2 == p.ip :
                    r->to_iface ? nat_iface_zone_has_ip (r->to_zone, p.ip) :
                    !r->pool_count && r->translate_ip == p.ip;
        for (int k = 0; k < r->pool_count; k++)
          match |= r->pool_ips[k] == p.ip;
        if (match)
          audit_range (ports, claims, p, r->port_start, r->port_end, &nat_used, &nat_limit);
      }
    }
    for (int j = 0; j < fw_main.n_cgnat; j++) {
      arca_cgnat_t *r = &fw_main.cgnat[j];
      if (p.ip < r->outside_start || p.ip > r->outside_end || p.port < 1024 || !r->block_size)
        continue;
      u32 first = 1024 + (p.port - 1024) / r->block_size * r->block_size;
      if ((!same || ports[i-1].port < first) && first + r->block_size <= 65536)
        audit_range (ports, claims, p, first, first + r->block_size - 1, &nat_used, &nat_limit);
    }
  }
  vec_free (ports);
  for (int wi = 0; wi < ARCA_MAX_WORKERS; wi++) {
    arca_ips_worker_t *w = &ips_workers[wi];
    u32 count = 0, bytes = 0;
    for (int j = 0; j < ARCA_IPS_BUFFER_MAX_PACKETS; j++) {
      arca_ips_held_t *h = &w->slots[j];
      if (h->used) {
        count++;
        bytes += h->len;
        ips_errors += h->worker != wi || !h->len || h->len > ARCA_IPS_BUFFER_MAX_PACKET_BYTES;
      }
    }
    ips_errors += count != w->count || bytes != w->bytes || bytes > ARCA_IPS_BUFFER_MAX_BYTES ||
                  count + w->dispatch_count > ARCA_IPS_BUFFER_MAX_PACKETS;
    if (count + w->dispatch_count > buffer_peak)
      buffer_peak = count + w->dispatch_count;
  }
  for (int wi = 0; wi < ARCA_VERDICT_WORKERS; wi++) {
    u32 pending = 0;
    for (int j = 0; j < ARCA_QUEUE_PER_WORKER; j++) {
      arca_verdict_snapshot_t *slot = &fw_main.verdict_queue[wi * ARCA_QUEUE_PER_WORKER + j].record;
      u64 seq = __atomic_load_n (&slot->seq, __ATOMIC_ACQUIRE);
      if (!(seq & 3))
        continue;
      arca_verdict_record_t r;
      if ((seq & 3) != 2) {
        ips_errors++;
        continue;
      }
      if (!verdict_read (slot, seq, &r))
        continue; /* socket worker completed the request */
      pending++;
      u32 bucket = verdict_key_hash (&r.key);
      ips_errors += bucket % ARCA_VERDICT_WORKERS != wi || seq % ARCA_QUEUE_EPOCH / 4 != bucket;
    }
    ips_errors += fw_main.inline_socket[0] && !fw_main.verdict_workers[wi].started;
    if (pending > queue_peak)
      queue_peak = pending;
  }
  vlib_cli_output (vm, "CONSISTENCY %llu %U %u %u %u %u %u %u %u %u %u %u %u %u",
                   (unsigned long long) active_config_generation, format_hex_bytes, active_config_digest, 32,
                   index_errors, nat_errors, ips_errors, claims, sessions, fw_main.session_limit,
                   nat_used, nat_limit, buffer_peak, ARCA_IPS_BUFFER_MAX_PACKETS,
                   queue_peak, ARCA_QUEUE_PER_WORKER);
}

/* VPP resolves the longest registered path. Keep the show parent for
 * siblings of the MP-safe rules command, with their implicit barrier. */
static clib_error_t *
arca_fw_show_cli (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  if (unformat (input, "consistency")) {
    show_consistency (vm);
    return 0;
  }
  if (unformat (input, "config-digest")) {
    vlib_cli_output (vm, "%U", format_hex_bytes, active_config_digest, 32);
    return 0;
  }
  if (unformat (input, "sessions")) {
    show_sessions (vm);
    return 0;
  }
  if (unformat (input, "qos")) {
    show_qos (vm);
    return 0;
  }
  if (unformat (input, "blocks")) {
    show_blocks (vm);
    return 0;
  }
  if (unformat (input, "inspection")) {
    lock_all_shards ();
    u8 drop = fw_main.inspection_drop;
    unlock_all_shards ();
    vlib_cli_output (vm, "INSPECTION %s", drop ? "drop" : "pass");
    return 0;
  }
  if (unformat (input, "datapath")) {
    u32 workers = vlib_num_workers ();
    u64 flow_drops = 0;
    for (int i = 0; i < ARCA_NUM_SHARDS; i++) {
      arca_shard_t *sh = &fw_main.shards[i];
      clib_spinlock_lock (&sh->lock);
      flow_drops += sh->flow_block_drops;
      clib_spinlock_unlock (&sh->lock);
    }
    u64 dp_pkts = 0, lock_acq = 0, lock_waits = 0, lock_wait_us = 0;
    fw_collect_worker_stats (&dp_pkts, &lock_acq, &lock_waits, &lock_wait_us);
    vlib_cli_output (vm, "DATAPATH workers=%u shards=%d packets=%llu lock_acquisitions=%llu lock_waits=%llu lock_wait_us=%llu inline_checks=%llu inline_allows=%llu inline_drops=%llu inline_failures=%llu inline_timeouts=%llu inline_queue_drops=%llu flow_block_drops=%llu",
                     workers, ARCA_NUM_SHARDS,
                     (unsigned long long) dp_pkts,
                     (unsigned long long) lock_acq,
                     (unsigned long long) lock_waits,
                     (unsigned long long) lock_wait_us,
                     (unsigned long long) __atomic_load_n (&fw_main.inline_checks, __ATOMIC_RELAXED),
                     (unsigned long long) __atomic_load_n (&fw_main.inline_allows, __ATOMIC_RELAXED),
                     (unsigned long long) __atomic_load_n (&fw_main.inline_drops, __ATOMIC_RELAXED),
                     (unsigned long long) __atomic_load_n (&fw_main.inline_failures, __ATOMIC_RELAXED),
                     (unsigned long long) __atomic_load_n (&fw_main.inline_timeouts, __ATOMIC_RELAXED),
                     (unsigned long long) __atomic_load_n (&fw_main.inline_queue_drops, __ATOMIC_RELAXED),
                     (unsigned long long) flow_drops);
    for (u32 wi = 0; wi < ARCA_MAX_WORKERS; wi++) {
      u64 wp = __atomic_load_n (&fw_main.worker_packets[wi], __ATOMIC_RELAXED) +
               __atomic_load_n (&fw_main.worker_stats[wi].dp_packets, __ATOMIC_RELAXED);
      if (wp > 0)
        vlib_cli_output (vm, "WORKER %u packets=%llu", wi, (unsigned long long) wp);
    }
    return 0;
  }
  if (unformat (input, "inline")) {
    vlib_cli_output (vm, "INLINE socket=%s timeout_ms=%u failure=%s checks=%llu allows=%llu drops=%llu failures=%llu timeouts=%llu",
                     fw_main.inline_socket[0] ? fw_main.inline_socket : "-",
                     fw_main.inline_timeout_ms ? fw_main.inline_timeout_ms : 1000,
                     fw_main.inline_failure_drop ? "drop" : "pass",
                     (unsigned long long) fw_main.inline_checks,
                     (unsigned long long) fw_main.inline_allows,
                     (unsigned long long) fw_main.inline_drops,
                     (unsigned long long) fw_main.inline_failures,
                     (unsigned long long) fw_main.inline_timeouts);
    int pending = 0;
    for (int i = 0; i < ARCA_VERDICT_QUEUE_MAX; i++)
      pending += (__atomic_load_n (&fw_main.verdict_queue[i].record.seq, __ATOMIC_ACQUIRE) & 3) == 2;
    vlib_cli_output (vm, "INLINE_QUEUE pending=%d queue_drops=%llu",
                     pending,
                     (unsigned long long) fw_main.inline_queue_drops);
    u32 held = 0, bytes = 0;
    for (int wi = 0; wi < ARCA_MAX_WORKERS; wi++) {
      held += ips_workers[wi].count;
      bytes += ips_workers[wi].bytes;
    }
    vlib_cli_output (vm, "IPS_BUFFER held=%u bytes=%u resumed=%llu denied=%llu expired=%llu cleared=%llu drops=%llu",
                     held, bytes, (unsigned long long) fw_main.ips_buffer_resumed,
                     (unsigned long long) fw_main.ips_buffer_denied,
                     (unsigned long long) fw_main.ips_buffer_expired,
                     (unsigned long long) fw_main.ips_buffer_cleared,
                     (unsigned long long) fw_main.ips_buffer_drops);
    return 0;
  }
  if (unformat (input, "flow-blocks")) {
    show_flow_blocks (vm);
    return 0;
  }
  if (unformat (input, "events")) {
    show_events (vm, 0);
    return 0;
  }
  return clib_error_return (0, "usage: arca-fw show config-digest|rules|sessions|qos|blocks|inspection|datapath|inline|flow-blocks|events|nat-interface");
}

VLIB_CLI_COMMAND (arca_fw_show_command, static) = {
  .path = "arca-fw show",
  .short_help = "arca-fw show consistency|config-digest|rules|sessions|qos|blocks|inspection|datapath|inline|flow-blocks|events|nat-interface",
  .function = arca_fw_show_cli,
};

/* General commands retain the implicit barrier. Incremental update
 * synchronizes after parsing; rule counters use per-shard snapshots. */
static clib_error_t *
arca_fw_update_cli (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  char *path = NULL, err[256] = {0};
  if (!unformat (input, "%s", &path))
    return clib_error_return (0, "expected configuration path");
  int rc = load_config_file (path, err, sizeof (err), 1);
  vec_free (path);
  if (rc)
    vlib_cli_output (vm, "ERR %s", err);
  else
    vlib_cli_output (vm, "OK");
  return 0;
}

VLIB_CLI_COMMAND (arca_fw_update_command, static) = {
  .path = "arca-fw update",
  .short_help = "arca-fw update <file>",
  .function = arca_fw_update_cli,
  .is_mp_safe = 1,
};

/* One NATIF line for each interface of a zone that an interface rule
 * translates to, with the address a new session gets there. */
static clib_error_t *
arca_fw_nat_interface_cli (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  vnet_main_t *vnm = vnet_get_main ();
  u64 drops = 0;
  for (u32 i = 0; i < ARCA_MAX_IFACES; i++) {
    u32 zone = fw_main.zone_by_iface[i];
    if (!zone || zone > (u32) fw_main.n_zones || pool_is_free_index (vnm->interface_main.sw_interfaces, i))
      continue;
    int used = 0;
    for (int j = 0; j < fw_main.n_nat && !used; j++)
      used = fw_main.nat[j].to_iface && fw_main.nat[j].to_zone == zone;
    if (!used)
      continue;
    u32 ip = __atomic_load_n (&fw_main.iface_ip4[i], __ATOMIC_RELAXED);
    if (ip) {
      ip4_address_t a = { .as_u32 = clib_host_to_net_u32 (ip) };
      vlib_cli_output (vm, "NATIF %U %s %U", format_vnet_sw_if_index_name, vnm, i,
                       fw_main.zone_names[zone - 1], format_ip4_address, &a);
    } else {
      vlib_cli_output (vm, "NATIF %U %s -", format_vnet_sw_if_index_name, vnm, i,
                       fw_main.zone_names[zone - 1]);
    }
  }
  for (int sh = 0; sh < ARCA_NUM_SHARDS; sh++) {
    arca_shard_t *shd = &fw_main.shards[sh];
    clib_spinlock_lock (&shd->lock);
    drops += shd->nat_no_address;
    clib_spinlock_unlock (&shd->lock);
  }
  vlib_cli_output (vm, "NATIF_DROPS %llu", (unsigned long long) drops);
  return 0;
}

VLIB_CLI_COMMAND (arca_fw_nat_interface_command, static) = {
  .path = "arca-fw show nat-interface",
  .short_help = "arca-fw show nat-interface",
  .function = arca_fw_nat_interface_cli,
  .is_mp_safe = 1,
};

static clib_error_t *
arca_fw_rules_cli (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  show_rules (vm);
  return 0;
}

VLIB_CLI_COMMAND (arca_fw_rules_command, static) = {
  .path = "arca-fw show rules",
  .short_help = "arca-fw show rules",
  .function = arca_fw_rules_cli,
  .is_mp_safe = 1,
};

/* One APP line for each application with the sessions identified as it,
 * then the sessions still being identified, those closed by the policy of
 * their application, and the packets dropped before identification: TCP
 * that did not open a session, data out of place, fragments. */
static clib_error_t *
arca_fw_appid_cli (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  u64 sessions[ARCA_APP_MAX] = {0}, denied = 0, nosyn = 0, ooo = 0, frag = 0;
  u32 pending = 0;
  for (int sh = 0; sh < ARCA_NUM_SHARDS; sh++) {
    arca_shard_t *shd = &fw_main.shards[sh];
    clib_spinlock_lock (&shd->lock);
    for (int i = 1; i < ARCA_APP_MAX; i++)
      sessions[i] += shd->app_sessions[i];
    pending += shd->app_pending;
    denied += shd->appid_denied;
    nosyn += shd->appid_nosyn_drops;
    ooo += shd->appid_ooo_drops;
    frag += shd->appid_frag_drops;
    clib_spinlock_unlock (&shd->lock);
  }
  for (int i = 1; i < ARCA_APP_MAX; i++)
    vlib_cli_output (vm, "APP %s %llu", arca_app_names[i], (unsigned long long) sessions[i]);
  vlib_cli_output (vm, "APPID %u %llu %llu %llu %llu", pending, (unsigned long long) denied,
                   (unsigned long long) nosyn, (unsigned long long) ooo, (unsigned long long) frag);
  vlib_cli_output (vm, "END");
  return 0;
}

VLIB_CLI_COMMAND (arca_fw_appid_command, static) = {
  .path = "arca-fw show appid",
  .short_help = "arca-fw show appid",
  .function = arca_fw_appid_cli,
  .is_mp_safe = 1,
};

VLIB_CLI_COMMAND (arca_fw_cli_command, static) = {
  .path = "arca-fw",
  .short_help = "arca-firewall control (load, show rules/sessions, clear sessions)",
  .function = arca_fw_cli,
};

static clib_error_t *
arca_fw_init (vlib_main_t *vm)
{
  memset (&fw_main, 0, sizeof (fw_main));
  bind_policy_bank (&fw_main, &policy_banks[0]);
  clib_spinlock_init (&fw_main.lock);
  for (int li = 0; li < ARCA_NUM_SHARDS; li++) {
    clib_spinlock_init (&fw_main.hash_locks[li]);
    clib_spinlock_init (&fw_main.nat_port_locks[li]);
  }
  clib_spinlock_init (&fw_main.event_lock);
  clib_rwlock_init (&fw_main.block_lock);
  fw_main.worker_events = clib_mem_alloc (sizeof (arca_worker_events_t) * ARCA_MAX_WORKERS);
  memset (fw_main.worker_events, 0, sizeof (arca_worker_events_t) * ARCA_MAX_WORKERS);
  for (int wei = 0; wei < ARCA_MAX_WORKERS; wei++)
    clib_spinlock_init (&fw_main.worker_events[wei].lock);
  for (int qli = 0; qli < ARCA_MAX_QOS_CLASSES; qli++)
    clib_spinlock_init (&fw_main.qos_class_locks[qli]);
  int verdict_workers_started = 0;
  for (int vi = 0; vi < ARCA_VERDICT_WORKERS; vi++) {
    arca_verdict_worker_t *w = &fw_main.verdict_workers[vi];
    w->index = vi;
    if (sem_init (&w->ready, 0, 0))
      continue;
    if (pthread_create (&fw_main.verdict_threads[vi], NULL, arca_verdict_worker, w) == 0) {
      w->started = 1;
      verdict_workers_started++;
    }
  }
  if (verdict_workers_started > 0)
    fw_main.verdict_thread_started = 1;
  fw_main.vm = vm;
  fw_main.session_limit = 100000;
  fw_main.timeout_tcp_established = 3600;
  fw_main.timeout_tcp_unreplied = 30;
  fw_main.timeout_udp = 30;
  fw_main.timeout_icmp = 30;
  fw_main.shards = clib_mem_alloc (sizeof (arca_shard_t) * ARCA_NUM_SHARDS);
  memset (fw_main.shards, 0, sizeof (arca_shard_t) * ARCA_NUM_SHARDS);
  int base = ARCA_MAX_SESSIONS / ARCA_NUM_SHARDS;
  int rem = ARCA_MAX_SESSIONS % ARCA_NUM_SHARDS;
  for (int i = 0; i < ARCA_NUM_SHARDS; i++) {
    arca_shard_t *sh = &fw_main.shards[i];
    clib_spinlock_init (&sh->lock);
    sh->max_sessions = base + (i < rem ? 1 : 0) + 256;
    size_t occupied_bytes = sizeof (u64) * ((sh->max_sessions + 63) / 64);
    sh->occupied = clib_mem_alloc (occupied_bytes);
    memset (sh->occupied, 0, occupied_bytes);
    sh->slot_words = (sh->max_sessions + 63) / 64;
    sh->policy_slots = clib_mem_alloc (occupied_bytes * (ARCA_POLICY_BUCKETS + 1));
    memset (sh->policy_slots, 0, occupied_bytes * (ARCA_POLICY_BUCKETS + 1));
    sh->sessions = clib_mem_alloc (sizeof (arca_session_t) * sh->max_sessions);
    memset (sh->sessions, 0, sizeof (arca_session_t) * sh->max_sessions);
    sh->free_list = clib_mem_alloc (sizeof (int) * sh->max_sessions);
    sh->free_top = 0;
    for (int j = 0; j < sh->max_sessions; j++)
      sh->free_list[sh->free_top++] = sh->max_sessions - 1 - j;
  }
  clib_bihash_init_40_8 (&fw_main.session_hash, "arca-fw-sessions", 65536, 64 << 20);
  fw_main.hash_inited = 1;
  clib_bihash_init_40_8 (&fw_main.nat_port_hash, "arca-fw-nat-ports", 16384, 8 << 20);
  fw_main.nat_port_inited = 1;
  ip4_add_del_interface_address_callback_t cb = { .function = nat_iface_address_change };
  vec_add1 (ip4_main.add_del_interface_address_callbacks, cb);
  return 0;
}

VLIB_INIT_FUNCTION (arca_fw_init);
