/*
 * VPP binary API handlers for arca_fw (v0.48.25 and later).
 *
 * CMake passes arca_fw.api to VPP's API generator (API_FILES); this file is
 * compiled with ARCA_FW_HAVE_GENERATED_API and includes the generated message
 * tables. Handlers register through the generated <api>.api.c include and
 * setup_message_id_table() in a VLIB_INIT_FUNCTION. Lease writes share the
 * CLI implementation; snapshot handlers only read forwarding state.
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
vl_api_arca_fw_sync_sessions_t_handler (vl_api_arca_fw_sync_sessions_t *mp)
{
  vl_api_registration_t *rp = vl_api_client_index_to_registration (mp->client_index);
  if (!rp)
    return;
  vl_api_arca_fw_sync_sessions_reply_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
  if (!rmp)
    return;
  clib_memset (rmp, 0, sizeof (*rmp));
  rmp->_vl_msg_id = htons (VL_API_ARCA_FW_SYNC_SESSIONS_REPLY + arca_fw_base_msg_id);
  rmp->context = mp->context;
  u32 count = ntohl (mp->count);
  arca_fw_delta_t *rows = NULL;
  if (count == 0 || count > ARCA_FW_DELTA_BATCH)
    goto invalid;
  vec_validate (rows, count - 1);
  for (u32 i = 0; i < count; i++) {
    const vl_api_arca_fw_delta_t *in = &mp->deltas[i];
    arca_fw_delta_t *d = &rows[i];
    if ((in->family != 4 && in->family != 6) || in->remove > 1 || in->seen_reply > 1 ||
        in->application >= ARCA_FW_APPLICATIONS ||
        (!in->remove && (!in->rule_key[0] || in->rule_key[127] || !in->expires)))
      goto invalid;
    switch (in->protocol) {
    case 0: case 1: case 6: case 17: case 50: case 58: break;
    default: goto invalid;
    }
    d->remove = in->remove;
    d->family = in->family;
    d->protocol = in->protocol;
    d->seen_reply = in->seen_reply;
    d->application = in->application;
    clib_memcpy (d->src, in->src, 16);
    clib_memcpy (d->dst, in->dst, 16);
    clib_memcpy (d->trans_src, in->trans_src, 16);
    clib_memcpy (d->trans_dst, in->trans_dst, 16);
    d->src_port = ntohs (in->src_port);
    d->dst_port = ntohs (in->dst_port);
    d->trans_src_port = ntohs (in->trans_src_port);
    d->trans_dst_port = ntohs (in->trans_dst_port);
    d->from_vrf = ntohs (in->from_vrf);
    d->to_vrf = ntohs (in->to_vrf);
    d->pbr_table = ntohs (in->pbr_table);
    d->expires = ntohl (in->expires);
    clib_memcpy (d->rule_key, in->rule_key, sizeof (d->rule_key));
    for (int j = 0; j < sizeof (d->rule_key) && d->rule_key[j]; j++)
      if ((u8) d->rule_key[j] <= 32 || d->rule_key[j] == 127)
        goto invalid;
  }
  u32 applied = arca_fw_apply_deltas (rows, count);
  rmp->applied = htonl (applied);
  if (applied != count)
    rmp->retval = htonl (VNET_API_ERROR_INVALID_VALUE);
  goto done;
invalid:
  rmp->retval = htonl (VNET_API_ERROR_INVALID_VALUE);
done:
  vec_free (rows);
  vl_api_send_msg (rp, (u8 *) rmp);
}

_Static_assert (sizeof (vl_api_arca_fw_flow_block_t) == 38, "unexpected flow layout");

static void
vl_api_arca_fw_replace_flows_t_handler (vl_api_arca_fw_replace_flows_t *mp)
{
  vl_api_registration_t *rp = vl_api_client_index_to_registration (mp->client_index);
  if (!rp)
    return;
  vl_api_arca_fw_replace_flows_reply_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
  if (!rmp)
    return;
  clib_memset (rmp, 0, sizeof (*rmp));
  rmp->_vl_msg_id = htons (VL_API_ARCA_FW_REPLACE_FLOWS_REPLY + arca_fw_base_msg_id);
  rmp->context = mp->context;
  u32 count = ntohl (mp->count);
  if (arca_fw_replace_flows ((const u8 *) mp->flows, count) != 0)
    rmp->retval = htonl (VNET_API_ERROR_INVALID_VALUE);
  else
    rmp->applied = htonl (count);
  vl_api_send_msg (rp, (u8 *) rmp);
}

_Static_assert (sizeof (vl_api_arca_fw_block_t) == 18, "unexpected block layout");

static void
vl_api_arca_fw_replace_blocks_t_handler (vl_api_arca_fw_replace_blocks_t *mp)
{
  vl_api_registration_t *rp = vl_api_client_index_to_registration (mp->client_index);
  if (!rp)
    return;
  vl_api_arca_fw_replace_blocks_reply_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
  if (!rmp)
    return;
  clib_memset (rmp, 0, sizeof (*rmp));
  rmp->_vl_msg_id = htons (VL_API_ARCA_FW_REPLACE_BLOCKS_REPLY + arca_fw_base_msg_id);
  rmp->context = mp->context;
  u32 count = ntohl (mp->count);
  if (arca_fw_replace_blocks ((const u8 *) mp->blocks, count) != 0)
    rmp->retval = htonl (VNET_API_ERROR_INVALID_VALUE);
  else
    rmp->applied = htonl (count);
  vl_api_send_msg (rp, (u8 *) rmp);
}

static void
vl_api_arca_fw_set_lease_t_handler (vl_api_arca_fw_set_lease_t *mp)
{
  vl_api_registration_t *rp = vl_api_client_index_to_registration (mp->client_index);
  if (!rp)
    return;
  vl_api_arca_fw_set_lease_reply_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
  if (!rmp)
    return;
  clib_memset (rmp, 0, sizeof (*rmp));
  rmp->_vl_msg_id = htons (VL_API_ARCA_FW_SET_LEASE_REPLY + arca_fw_base_msg_id);
  rmp->context = mp->context;
  i32 seconds = (i32) ntohl (mp->seconds);
  if (seconds < -1)
    rmp->retval = htonl (VNET_API_ERROR_INVALID_VALUE);
  else {
    u32 remaining;
    arca_fw_set_lease (seconds, &rmp->active, &remaining);
    rmp->remaining = htonl (remaining);
  }
  vl_api_send_msg (rp, (u8 *) rmp);
}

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
  rmp->session_limit = htonl (snap.session_limit);
  rmp->session_limit_drops = clib_host_to_net_u64 (snap.session_limit_drops);
  rmp->nat_failures = clib_host_to_net_u64 (snap.nat_failures);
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
  rmp->session.family = snap->family;
  rmp->session.application = snap->application;
  rmp->session.packets = clib_host_to_net_u64 (snap->packets);
  rmp->session.bytes = clib_host_to_net_u64 (snap->bytes);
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
  /* Register generated handlers and allocate the plugin's message ID block. */
  arca_fw_base_msg_id = setup_message_id_table ();
  return 0;
}

VLIB_INIT_FUNCTION (arca_fw_api_init);
#endif
