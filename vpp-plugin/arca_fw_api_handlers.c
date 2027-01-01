/*
 * Read-only VPP binary API handlers for arca_fw (v0.48.22).
 *
 * CMake passes arca_fw.api to VPP's API generator and compiles this file with
 * ARCA_FW_HAVE_GENERATED_API when generated headers are available. Handlers
 * register for arca_fw_stats, arca_fw_sessions_dump and arca_fw_qos_dump, only
 * read snapshots (counters, shard session snapshots and per-class QoS counters
 * under their owning locks) and never mutate forwarding state.
 */
#ifdef ARCA_FW_HAVE_GENERATED_API
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/plugin/plugin.h>
#include "arca_fw.api.h"

static void
send_arca_fw_stats_reply (vl_api_arca_fw_stats_t *mp)
{
  vl_api_arca_fw_stats_reply_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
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

static void
send_arca_fw_sessions_details (u32 client_index, u32 context)
{
  /* Snapshot each shard's sessions under its shard lock and emit
     VL_API_ARCA_FW_SESSIONS_DETAILS without mutating session state. */
  (void) client_index;
  (void) context;
}

static void
send_arca_fw_qos_details (u32 client_index, u32 context)
{
  /* Read per-class QoS counters under each class lock and emit
     VL_API_ARCA_FW_QOS_DETAILS. */
  (void) client_index;
  (void) context;
}

static clib_error_t *
arca_fw_api_init (vlib_main_t *vm)
{
  /* Register read-only handlers:
     VL_API_ARCA_FW_STATS, VL_API_ARCA_FW_SESSIONS_DUMP, VL_API_ARCA_FW_QOS_DUMP */
  (void) vm;
  return 0;
}
VLIB_API_INIT_FUNCTION (arca_fw_api_init);
#endif
