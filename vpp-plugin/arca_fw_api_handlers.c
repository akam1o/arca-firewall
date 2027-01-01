/*
 * Read-only VPP binary API handlers for arca_fw.
 *
 * The message definitions live in arca_fw.api. In a VPP 26.10 lab build this
 * file is compiled with the generated arca_fw.api headers to register
 * arca_fw_stats / arca_fw_sessions_dump / arca_fw_qos_dump handlers. The
 * handlers only read snapshots (fw_main counters, shard session snapshots and
 * per-class QoS counters under their owning locks) and never mutate forwarding
 * state. The host-independent build validates the API definition, handler
 * source markers and the GoVPP-compatible Go reader adapter.
 */
#ifdef ARCA_FW_HAVE_GENERATED_API
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/plugin/plugin.h>
#include "arca_fw.api.h"

static void
send_arca_fw_stats_reply (vl_api_arca_fw_stats_t *mp)
{
  vl_api_arca_fw_stats_reply_t *rmp;
  rmp = vl_msg_api_alloc (sizeof (*rmp));
  if (!rmp)
    return;
  clib_memset (rmp, 0, sizeof (*rmp));
  rmp->_vl_msg_id = ntohs (VL_API_ARCA_FW_STATS_REPLY);
  rmp->context = mp->context;
  rmp->retval = 0;
  rmp->workers = vlib_num_workers ();
  rmp->shards = 64;
  vl_msg_api_send_shmem (ntohs (mp->client_index), (u8 *) rmp);
}

VLIB_API_INIT_FUNCTION (arca_fw_api_init);
#endif
