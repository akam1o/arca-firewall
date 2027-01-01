#ifndef ARCA_FW_API_H
#define ARCA_FW_API_H
/* Module: read-only binary API (arca_fw.api + generated handlers)
 * Owner: VPP API/CLI main thread; reads snapshots only and never mutates
 *        forwarding state.
 * Locks: follows the same snapshot/lock rules as CLI (per-shard / per-class);
 *        bulk reads are serialized by the GoVPP adapter monitor.
 * Buffers: API reply messages only; no forwarding buffer ownership.
 */
#define ARCA_FW_MODULE_API "api"
#endif
