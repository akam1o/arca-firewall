#ifndef ARCA_FW_QOS_H
#define ARCA_FW_QOS_H
/* Module: QoS (classification, DSCP marking, policing/rate limiting)
 * Owner: packet worker; QoS config arrays immutable during packet processing.
 * Locks: classification lock-free; per-class qos_class_locks protect shared
 *        token buckets/counters to preserve aggregate class rates across workers.
 * Buffers: no packet buffer ownership; DSCP rewrite in place.
 */
#define ARCA_FW_MODULE_QOS "qos"
#endif
