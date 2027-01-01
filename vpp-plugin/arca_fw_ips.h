#ifndef ARCA_FW_IPS_H
#define ARCA_FW_IPS_H
/* Module: IPS (inline verdict queue/cache/workers and first-packet buffer)
 * Owner: forwarding workers submit/check; dedicated verdict pthread workers
 *        perform external socket I/O.
 * Locks: each verdict worker protects its own queue and cache buckets.
 *        Socket I/O runs unlocked. Forwarding workers own retained buffers.
 * Buffers: bounded first-packet buffer (64 packets / 256 KiB) and bounded
 *          verdict queue/cache; cleared on reload with verdict_gen increment.
 */
#define ARCA_FW_MODULE_IPS "ips"
#endif
