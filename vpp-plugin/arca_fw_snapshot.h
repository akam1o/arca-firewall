#ifndef ARCA_FW_SNAPSHOT_H
#define ARCA_FW_SNAPSHOT_H
#define ARCA_FW_DELTA_BATCH 128
/* Applications are numbered from 1; 0 means the session has none. */
#define ARCA_FW_APPLICATIONS 8
#define ARCA_FW_APPLICATION_PENDING 255
typedef struct {
  unsigned char remove, family, protocol, seen_reply, application;
  unsigned char src[16], dst[16], trans_src[16], trans_dst[16];
  unsigned short src_port, dst_port, trans_src_port, trans_dst_port;
  unsigned short from_vrf, to_vrf, pbr_table;
  unsigned int expires;
  char rule_key[128];
} arca_fw_delta_t;
unsigned int arca_fw_apply_deltas (const arca_fw_delta_t *rows, unsigned int count);
int arca_fw_replace_blocks (const unsigned char *entries, unsigned int count);
int arca_fw_replace_flows (const unsigned char *entries, unsigned int count);
void arca_fw_set_lease (int seconds, unsigned char *active, unsigned int *remaining);
/* Read-only snapshot helpers shared by CLI/API handlers (v0.48.25).
 * Callers receive copies only; forwarding state is never mutated. */
typedef struct {
  unsigned int workers;
  unsigned int shards;
  unsigned long long packets;
  unsigned long long drops;
  unsigned long long sessions;
  unsigned int session_limit;
  unsigned long long session_limit_drops;
  unsigned long long nat_failures;
} arca_fw_api_stats_snapshot_t;

typedef struct {
  unsigned char protocol;
  unsigned char src[16];
  unsigned char dst[16];
  unsigned short src_port;
  unsigned short dst_port;
  unsigned char trans_src[16];
  unsigned char trans_dst[16];
  unsigned short trans_src_port;
  unsigned short trans_dst_port;
  char rule_key[128];
  unsigned int expires;
  unsigned char family;
  unsigned char application;
  unsigned long long packets;
  unsigned long long bytes;
} arca_fw_api_session_snapshot_t;

typedef struct {
  char name[32];
  unsigned long long packets;
  unsigned long long bytes;
  unsigned long long drops;
} arca_fw_api_qos_snapshot_t;

int arca_fw_api_snapshot_stats (arca_fw_api_stats_snapshot_t *out);
typedef struct {
  int shard, slot;
} arca_fw_session_cursor_t;
int arca_fw_api_snapshot_sessions (arca_fw_api_session_snapshot_t *out, int max,
                                   arca_fw_session_cursor_t *cursor);
typedef struct {
  int index;
} arca_fw_qos_cursor_t;
int arca_fw_api_snapshot_qos (arca_fw_api_qos_snapshot_t *out, int max,
                              arca_fw_qos_cursor_t *cursor);
#endif
