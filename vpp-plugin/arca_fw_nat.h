#ifndef ARCA_FW_NAT_H
#define ARCA_FW_NAT_H
/* Module: NAT (SNAT/DNAT/static/CGNAT)
 * Owner: packet worker under owner shard lock; NAT config immutable while shard
 *        locks are held.
 * Locks: striped nat_port_locks keyed by translated IP/protocol/VRF for port
 *        ownership; rotating atomic nat_port_hint for allocation starts.
 * Buffers: no packet buffer ownership; rewrites in place in worker buffers.
 */
#define ARCA_FW_MODULE_NAT "nat"
#endif
