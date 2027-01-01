#ifndef ARCA_FW_MODULES_H
#define ARCA_FW_MODULES_H
/* Modular ownership map for the arca_fw VPP plugin.
 * Modules are split incrementally while preserving the single compiled
 * translation unit: sessions, NAT, QoS, IPS, statistics and read-only API.
 */
#include "arca_fw_sessions.h"
#include "arca_fw_nat.h"
#include "arca_fw_qos.h"
#include "arca_fw_ips.h"
#include "arca_fw_stats.h"
#include "arca_fw_api.h"
#endif
