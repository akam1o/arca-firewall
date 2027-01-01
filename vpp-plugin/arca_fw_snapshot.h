#ifndef ARCA_FW_SNAPSHOT_H
#define ARCA_FW_SNAPSHOT_H
/* Read-only snapshot helpers shared by CLI/API handlers (v0.48.25).
 * Callers receive copies only; forwarding state is never mutated. */
typedef struct {
  unsigned int workers;
  unsigned int shards;
  unsigned long long packets;
  unsigned long long drops;
  unsigned long long sessions;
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
