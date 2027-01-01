/*
 * Read-only VPP binary API handlers for arca_fw (v0.48.25).
 *
 * CMake passes arca_fw.api to VPP's API generator (API_FILES); this file is
 * compiled with ARCA_FW_HAVE_GENERATED_API and includes the generated message
 * tables. Handlers register through the generated <api>.api.c include and
 * setup_message_id_table() in a VLIB_INIT_FUNCTION. They only read snapshots
 * (counters, shard session snapshots and per-class QoS counters under their
 * owning locks) and never mutate forwarding state.
 */
#ifdef ARCA_FW_HAVE_GENERATED_API
#include <stddef.h>
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <vlibapi/api.h>
#include <vlibmemory/api.h>
#include "arca_fw.api_enum.h"
#include "arca_fw.api_types.h"
#include "arca_fw_snapshot.h"

static u32 arca_fw_base_msg_id;
#define REPLY_MSG_ID_BASE (arca_fw_base_msg_id)
#include <vlibapi/api_helper_macros.h>

static void
vl_api_arca_fw_stats_t_handler (vl_api_arca_fw_stats_t *mp)
{
  arca_fw_api_stats_snapshot_t snap;
  vl_api_arca_fw_stats_reply_t *rmp;
  vl_api_registration_t *rp;

  rp = vl_api_client_index_to_registration (mp->client_index);
  if (rp == 0)
    return;
  if (arca_fw_api_snapshot_stats (&snap) != 0)
    return;
  rmp = vl_msg_api_alloc (sizeof (*rmp));
  if (!rmp)
    return;
  clib_memset (rmp, 0, sizeof (*rmp));
  rmp->_vl_msg_id = htons (VL_API_ARCA_FW_STATS_REPLY + arca_fw_base_msg_id);
  rmp->context = mp->context;
  rmp->retval = 0;
  rmp->workers = htonl (snap.workers);
  rmp->shards = htonl (snap.shards);
  rmp->packets = clib_host_to_net_u64 (snap.packets);
  rmp->drops = clib_host_to_net_u64 (snap.drops);
  rmp->sessions = clib_host_to_net_u64 (snap.sessions);
  vl_api_send_msg (rp, (u8 *) rmp);
}

static void
vl_api_arca_fw_sessions_details_send (vl_api_registration_t *rp, u32 context,
                                      const arca_fw_api_session_snapshot_t *snap)
{
  vl_api_arca_fw_sessions_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
  if (!rmp)
    return;
  clib_memset (rmp, 0, sizeof (*rmp));
  rmp->_vl_msg_id = htons (VL_API_ARCA_FW_SESSIONS_DETAILS + arca_fw_base_msg_id);
  rmp->context = context;
  rmp->session.protocol = snap->protocol;
  clib_memcpy (rmp->session.src, snap->src, 16);
  clib_memcpy (rmp->session.dst, snap->dst, 16);
  rmp->session.src_port = htons (snap->src_port);
  rmp->session.dst_port = htons (snap->dst_port);
  clib_memcpy (rmp->session.trans_src, snap->trans_src, 16);
  clib_memcpy (rmp->session.trans_dst, snap->trans_dst, 16);
  rmp->session.trans_src_port = htons (snap->trans_src_port);
  rmp->session.trans_dst_port = htons (snap->trans_dst_port);
  clib_memcpy (rmp->session.rule_key, snap->rule_key, sizeof (rmp->session.rule_key));
  rmp->session.expires = htonl (snap->expires);
  vl_api_send_msg (rp, (u8 *) rmp);
}

static void
vl_api_arca_fw_sessions_dump_t_handler (vl_api_arca_fw_sessions_dump_t *mp)
{
  arca_fw_api_session_snapshot_t snap[64];
  vl_api_registration_t *rp;
  int n;

  rp = vl_api_client_index_to_registration (mp->client_index);
  if (rp == 0)
    return;
  arca_fw_session_cursor_t cursor = { 0 };
  /* Send outside shard locks. The array limits batch size, not dump size. */
  while ((n = arca_fw_api_snapshot_sessions (snap, 64, &cursor)) > 0)
    for (int i = 0; i < n; i++)
      vl_api_arca_fw_sessions_details_send (rp, mp->context, &snap[i]);
}

static void
vl_api_arca_fw_qos_dump_t_handler (vl_api_arca_fw_qos_dump_t *mp)
{
  arca_fw_api_qos_snapshot_t snap[32];
  vl_api_registration_t *rp;
  int n;

  rp = vl_api_client_index_to_registration (mp->client_index);
  if (rp == 0)
    return;
  arca_fw_qos_cursor_t cursor = { 0 };
  /* Send outside per-class locks. The array limits batch size, not dump size. */
  while ((n = arca_fw_api_snapshot_qos (snap, 32, &cursor)) > 0) {
    for (int i = 0; i < n; i++) {
      vl_api_arca_fw_qos_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
      if (!rmp)
        return;
      clib_memset (rmp, 0, sizeof (*rmp));
      rmp->_vl_msg_id = htons (VL_API_ARCA_FW_QOS_DETAILS + arca_fw_base_msg_id);
      rmp->context = mp->context;
      clib_memcpy (rmp->name, snap[i].name, sizeof (rmp->name));
      rmp->packets = clib_host_to_net_u64 (snap[i].packets);
      rmp->bytes = clib_host_to_net_u64 (snap[i].bytes);
      rmp->drops = clib_host_to_net_u64 (snap[i].drops);
      vl_api_send_msg (rp, (u8 *) rmp);
    }
  }
}

#include "arca_fw.api.c"

static clib_error_t *
arca_fw_api_init (vlib_main_t *vm)
{
  (void) vm;
  /* Register the generated read-only API handlers and allocate this plugin's
     message ID block: stats, sessions dump/details and QoS dump/details. */
  arca_fw_base_msg_id = setup_message_id_table ();
  return 0;
}

VLIB_INIT_FUNCTION (arca_fw_api_init);
#endif
