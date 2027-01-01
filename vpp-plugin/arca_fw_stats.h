#ifndef ARCA_FW_STATS_H
#define ARCA_FW_STATS_H
/* Module: statistics/monitoring
 * Owner: per-shard counters read via snapshots; global datapath counters use
 *        atomics (packets, lock acquisitions, lock waits, IPS verdict counters).
 * Locks: show rules snapshots one shard at a time; show qos locks each class;
 *        show datapath uses atomic loads.
 * Buffers: no packet buffer ownership.
 */
#define ARCA_FW_MODULE_STATS "stats"
#endif
