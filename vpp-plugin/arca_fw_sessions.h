#ifndef ARCA_FW_SESSIONS_H
#define ARCA_FW_SESSIONS_H
/* Module: sessions (packet-processing core / session shards)
 * Owner: VPP worker context; per-shard sessions, free list and counters.
 * Locks: shard lock (64 shards); striped hash_locks for session index;
 *        all shard locks in fixed order during configuration reload.
 * Buffers: session arrays owned per shard; no cross-module buffer ownership.
 */
#define ARCA_FW_MODULE_SESSIONS "sessions"
#endif
