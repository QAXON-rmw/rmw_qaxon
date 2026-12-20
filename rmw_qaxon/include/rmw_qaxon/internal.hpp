#ifndef RMW_QAXON__INTERNAL_HPP_
#define RMW_QAXON__INTERNAL_HPP_

#include "rmw_qaxon/rmw_qaxon.h"

#include "rmw/allocators.h"
#if __has_include("rmw/dynamic_message_type_support.h")
#include "rmw/dynamic_message_type_support.h"
#endif
#include "rmw/error_handling.h"
#include "rmw/features.h"
#include "rmw/get_network_flow_endpoints.h"
#include "rmw/get_node_info_and_types.h"
#include "rmw/get_service_names_and_types.h"
#if __has_include("rmw/get_service_endpoint_info.h")
#include "rmw/get_service_endpoint_info.h"
#define RMW_QAXON_HAS_SERVICE_ENDPOINT_INFO 1
#else
#define RMW_QAXON_HAS_SERVICE_ENDPOINT_INFO 0
#endif
#include "rmw/get_topic_endpoint_info.h"
#include "rmw/get_topic_names_and_types.h"
#include "rmw/rmw.h"
#include "rmw/serialized_message.h"

// ROS 2 Humble compatibility: define MANUAL_BY_PARTICIPANT if not available
#ifndef RMW_QOS_POLICY_LIVELINESS_MANUAL_BY_PARTICIPANT
#define RMW_QOS_POLICY_LIVELINESS_MANUAL_BY_PARTICIPANT                        \
  (rmw_qos_liveliness_policy_t)2
#endif
#include "rmw/topic_endpoint_info_array.h"
#include "rmw/types.h"

#include "rosidl_runtime_c/message_type_support_struct.h"
#include "rosidl_runtime_c/service_type_support_struct.h"
#include "rosidl_typesupport_c/identifier.h"
#include "rosidl_typesupport_c/message_type_support_dispatch.h"
#include "rosidl_typesupport_c/service_type_support_dispatch.h"
#include "rosidl_typesupport_cpp/identifier.hpp"
#include "rosidl_typesupport_cpp/message_type_support_dispatch.hpp"
#include "rosidl_typesupport_cpp/service_type_support_dispatch.hpp"
#include "rosidl_typesupport_fastrtps_c/identifier.h"
#include "rosidl_typesupport_fastrtps_cpp/identifier.hpp"
#include "rosidl_typesupport_fastrtps_cpp/message_type_support.h"
#include "rosidl_typesupport_fastrtps_cpp/service_type_support.h"

#include "fastcdr/Cdr.h"
#include "fastcdr/FastBuffer.h"
#include "fastcdr/config.h"

// ─── FastCDR version compatibility
// ────────────────────────────────────────────
#if FASTCDR_VERSION_MAJOR >= 2
#define QAXON_FASTCDR_CDR_TYPE eprosima::fastcdr::DDS_CDR
#define QAXON_FASTCDR_GET_LENGTH(cdr) (cdr).get_serialized_data_length()
#else
#define QAXON_FASTCDR_CDR_TYPE eprosima::fastcdr::Cdr::DDS_CDR
#define QAXON_FASTCDR_GET_LENGTH(cdr) (cdr).getSerializedDataLength()
#endif

#include "rosidl_runtime_cpp/message_initialization.hpp"
#include "rosidl_typesupport_introspection_c/field_types.h"
#include "rosidl_typesupport_introspection_c/identifier.h"
#include "rosidl_typesupport_introspection_c/message_introspection.h"
#include "rosidl_typesupport_introspection_cpp/field_types.hpp"
#include "rosidl_typesupport_introspection_cpp/identifier.hpp"
#include "rosidl_typesupport_introspection_cpp/message_introspection.hpp"

#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <limits>
#include <memory>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <sys/eventfd.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <vector>

struct qaxon_qos_duration_wire_t {
  uint64_t sec;
  uint32_t nsec;
};

static inline bool qaxon_qos_duration_is_unbounded(const rmw_time_t &time) {
  // RMW_DURATION_UNSPECIFIED is {0, 0}. RMW_DURATION_INFINITE is INT64_MAX
  // nanoseconds split as seconds/nanoseconds in rmw_time_t.
  const uint64_t infinite_sec = 9223372036ULL;
  const uint64_t infinite_nsec = 854775807ULL;
  return (time.sec == 0 && time.nsec == 0) || time.sec > infinite_sec ||
         (time.sec == infinite_sec && time.nsec >= infinite_nsec);
}

static inline qaxon_qos_duration_wire_t
qaxon_qos_duration_to_wire(const rmw_time_t &time) {
  if (qaxon_qos_duration_is_unbounded(time)) {
    return {0, 0};
  }
  uint64_t sec = time.sec + (time.nsec / 1000000000ULL);
  uint64_t nsec = time.nsec % 1000000000ULL;
  rmw_time_t normalized{sec, nsec};
  if (qaxon_qos_duration_is_unbounded(normalized)) {
    return {0, 0};
  }
  return {sec, static_cast<uint32_t>(nsec)};
}

static inline uint64_t
qaxon_qos_duration_total_ns_or_zero(const rmw_time_t &time) {
  qaxon_qos_duration_wire_t duration = qaxon_qos_duration_to_wire(time);
  if (duration.sec == 0 && duration.nsec == 0) {
    return 0;
  }
  return duration.sec * 1000000000ULL + duration.nsec;
}

static inline int32_t
qaxon_qos_liveliness_to_wire(rmw_qos_liveliness_policy_t liveliness) {
  if (liveliness == RMW_QOS_POLICY_LIVELINESS_MANUAL_BY_TOPIC) {
    return 1;
  }
  if (liveliness == RMW_QOS_POLICY_LIVELINESS_MANUAL_BY_PARTICIPANT) {
    return 2;
  }
  return 0;
}

// ─── Logging ─────────────────────────────────────────────────────────────────

static inline long qaxon_usec() {
  struct timeval tv;
  gettimeofday(&tv, NULL);
  return tv.tv_sec * 1000000L + tv.tv_usec;
}

#define QAXON_LOG(fmt, ...)                                                    \
  do {                                                                         \
    fprintf(stderr, "QAXON [%ld] %s: " fmt "\n", qaxon_usec(), __func__,       \
            ##__VA_ARGS__);                                                    \
  } while (0)

static inline bool qaxon_trace_fds_enabled() {
  static int enabled = []() {
    const char *value = getenv("QAXON_TRACE_FDS");
    return (value && value[0] != '\0' && strcmp(value, "0") != 0) ? 1 : 0;
  }();
  return enabled != 0;
}

static inline void qaxon_trace_fd_event(const char *action, const char *kind,
                                        int fd, const char *name) {
  if (!qaxon_trace_fds_enabled()) {
    return;
  }
  fprintf(stderr, "[rmw_qaxon_fd] %s kind=%s fd=%d name=%s\n", action, kind, fd,
          name ? name : "");
}

static inline bool qaxon_trace_ros_enabled() {
  static int enabled = []() {
    const char *value = getenv("QAXON_TRACE");
    return (value && value[0] != '\0' && strcmp(value, "0") != 0) ? 1 : 0;
  }();
  return enabled != 0;
}

#define QAXON_TRACE_ROS(fmt, ...)                                              \
  do {                                                                         \
    if (qaxon_trace_ros_enabled()) {                                           \
      fprintf(stderr, "[qaxon_trace_ros] ts_us=%ld pid=%d fn=%s " fmt "\n",    \
              qaxon_usec(), static_cast<int>(getpid()), __func__,              \
              ##__VA_ARGS__);                                                  \
    }                                                                          \
  } while (0)

// ─── FFI: Rust qaxon_core (multi-session API) ────────────────────────────────

// Serialize into a reserved ring slot / deserialize directly from one.
using qaxon_serialize_callback_t = int (*)(void *ctx, uint8_t *buffer,
                                           uint32_t capacity,
                                           uint32_t *written);
using qaxon_deserialize_callback_t = int (*)(void *ctx, const uint8_t *buffer,
                                             uint32_t len);

extern "C" {
extern int64_t qaxon_session_create(int32_t domain_id);
extern int32_t qaxon_session_shutdown(uint64_t session_id);
extern int32_t qaxon_session_destroy(uint64_t session_id);
extern int32_t qaxon_session_set_node_name(uint64_t session_id,
                                           const char *name,
                                           const char *namespace_);
extern int32_t qaxon_session_set_enclave(uint64_t session_id,
                                         const char *enclave);
extern int32_t qaxon_session_register_node(uint64_t session_id,
                                           const char *name,
                                           const char *namespace_);
extern int32_t qaxon_session_unregister_node(uint64_t session_id,
                                             const char *name,
                                             const char *namespace_);
extern int32_t qaxon_session_register_graph_event_fd(uint64_t session_id,
                                                     int event_fd);
extern int32_t qaxon_session_unregister_graph_event_fd(uint64_t session_id,
                                                       int event_fd);
extern int32_t
qaxon_session_create_publisher(uint64_t session_id, const char *topic,
                               const char *topic_type, int32_t reliability,
                               int32_t history_kind, int32_t depth);
extern int32_t qaxon_session_create_publisher_with_qos(
    uint64_t session_id, const char *topic, const char *topic_type,
    int32_t reliability, int32_t durability, int32_t history_kind,
    int32_t depth, uint64_t deadline_s, uint32_t deadline_ns,
    uint64_t lifespan_s, uint32_t lifespan_ns, int32_t liveliness,
    uint64_t liveliness_lease_s, uint32_t liveliness_lease_ns);
extern int32_t qaxon_session_create_publisher_with_qos_and_gid(
    uint64_t session_id, const char *topic, const char *topic_type,
    int32_t reliability, int32_t durability, int32_t history_kind,
    int32_t depth, uint64_t deadline_s, uint32_t deadline_ns,
    uint64_t lifespan_s, uint32_t lifespan_ns, int32_t liveliness,
    uint64_t liveliness_lease_s, uint32_t liveliness_lease_ns,
    uint8_t *gid_out);
extern int32_t qaxon_session_destroy_publisher(uint64_t session_id,
                                               const char *topic);
extern int64_t
qaxon_session_create_subscription(uint64_t session_id, const char *topic,
                                  const char *topic_type, int32_t reliability,
                                  int32_t history_kind, int32_t depth,
                                  uint64_t *initial_seq);
extern int64_t qaxon_session_create_subscription_with_qos(
    uint64_t session_id, const char *topic, const char *topic_type,
    int32_t reliability, int32_t durability, int32_t history_kind,
    int32_t depth, uint64_t deadline_s, uint32_t deadline_ns,
    uint64_t lifespan_s, uint32_t lifespan_ns, int32_t liveliness,
    uint64_t liveliness_lease_s, uint32_t liveliness_lease_ns,
    uint64_t *initial_seq);
extern int64_t qaxon_session_create_subscription_with_qos_reader(
    uint64_t session_id, const char *topic, const char *topic_type,
    int32_t reliability, int32_t durability, int32_t history_kind,
    int32_t depth, uint64_t deadline_s, uint32_t deadline_ns,
    uint64_t lifespan_s, uint32_t lifespan_ns, int32_t liveliness,
    uint64_t liveliness_lease_s, uint32_t liveliness_lease_ns,
    uint64_t *initial_seq, uint64_t *reader_token_out);
extern int32_t qaxon_session_destroy_subscription(uint64_t session_id,
                                                  const char *topic);
extern char *qaxon_session_get_topic_type(uint64_t session_id,
                                          const char *topic_name);
extern int32_t qaxon_session_get_topic_names_and_types(uint64_t session_id,
                                                       uint8_t *out,
                                                       uint32_t out_len,
                                                       uint32_t *count_out);
extern int64_t qaxon_session_publish(uint64_t session_id, const char *topic,
                                     const uint8_t *data, uint32_t len);
extern int64_t qaxon_session_publish_with_gid(uint64_t session_id,
                                              const char *topic,
                                              const uint8_t *publisher_gid,
                                              const uint8_t *data,
                                              uint32_t len);
/* QAXON Rust/C-ABI DDS extensions (not part of standard ROS 2 QoS). */
extern int64_t qaxon_session_publish_with_tags(uint64_t session_id,
                                               const char *topic,
                                               const uint8_t *publisher_gid,
                                               const uint8_t *data,
                                               uint32_t len, const char *tags);
extern char *qaxon_session_sample_data_tags(uint64_t session_id,
                                            const char *topic_name,
                                            uint64_t seq);
extern int32_t qaxon_session_set_dds_partition_qos(uint64_t session_id,
                                                   const char *partitions);
extern int32_t qaxon_session_set_dds_data_tags_qos(uint64_t session_id,
                                                   const char *tags);
extern char *qaxon_session_get_dds_partition_qos(uint64_t session_id);
extern char *qaxon_session_get_dds_data_tags_qos(uint64_t session_id);
extern int32_t qaxon_session_set_publisher_dds_partition_qos(
    uint64_t session_id, const char *topic_name, const uint8_t *publisher_gid,
    const char *partitions);
extern int32_t qaxon_session_set_publisher_dds_data_tags_qos(
    uint64_t session_id, const char *topic_name, const uint8_t *publisher_gid,
    const char *tags);
extern int32_t qaxon_session_set_subscription_dds_partition_qos(
    uint64_t session_id, const char *topic_name,
    const uint8_t *subscription_gid, const char *partitions);
extern int32_t qaxon_session_set_subscription_dds_data_tags_qos(
    uint64_t session_id, const char *topic_name,
    const uint8_t *subscription_gid, const char *tags);
extern char *qaxon_session_get_publisher_dds_partition_qos(
    uint64_t session_id, const char *topic_name, const uint8_t *publisher_gid);
extern char *qaxon_session_get_publisher_dds_data_tags_qos(
    uint64_t session_id, const char *topic_name, const uint8_t *publisher_gid);
extern char *qaxon_session_get_subscription_dds_partition_qos(
    uint64_t session_id, const char *topic_name,
    const uint8_t *subscription_gid);
extern char *qaxon_session_get_subscription_dds_data_tags_qos(
    uint64_t session_id, const char *topic_name,
    const uint8_t *subscription_gid);
extern int32_t qaxon_session_recreate_topic_ring_qos(uint64_t session_id,
                                                     const char *topic_name);
extern int32_t qaxon_session_recreate_service_ring_qos(uint64_t session_id,
                                                       uint64_t service_id);
extern int32_t
qaxon_session_publish_direct(uint64_t session_id, const char *topic,
                             const uint8_t *publisher_gid, uint32_t max_len,
                             qaxon_serialize_callback_t serialize, void *ctx,
                             int64_t *seq_out);
extern int32_t qaxon_session_publisher_gid_for_seq(uint64_t session_id,
                                                   const char *topic,
                                                   uint64_t seq,
                                                   uint8_t *gid_out);
extern int32_t qaxon_session_publish_timestamp(uint64_t session_id,
                                               const char *topic, uint64_t seq,
                                               int64_t *ts_out);
extern int32_t qaxon_session_message_metadata(uint64_t session_id,
                                              const char *topic, uint64_t seq,
                                              int64_t *ts_out,
                                              uint8_t *gid_out);
extern int32_t qaxon_session_take(uint64_t session_id, const char *topic,
                                  uint64_t seq, uint8_t *out,
                                  uint32_t *out_len);
extern int32_t qaxon_session_take_next(uint64_t session_id, const char *topic,
                                       uint64_t *seq_inout,
                                       uint64_t *start_seq_out, uint8_t *out,
                                       uint32_t *out_len);
extern int32_t qaxon_session_take_next_reader(uint64_t session_id,
                                              const char *topic,
                                              uint64_t *seq_inout,
                                              uint64_t *start_seq_out,
                                              uint8_t *out, uint32_t *out_len,
                                              uint64_t reader_token);
extern int32_t
qaxon_session_take_direct(uint64_t session_id, const char *topic,
                          uint64_t *seq_inout, uint64_t *start_seq_out,
                          uint32_t *size_out,
                          qaxon_deserialize_callback_t deserialize, void *ctx);
extern int32_t qaxon_session_take_direct_reader(
    uint64_t session_id, const char *topic, uint64_t *seq_inout,
    uint64_t *start_seq_out, uint32_t *size_out,
    qaxon_deserialize_callback_t deserialize, void *ctx, uint64_t reader_token);
extern uint64_t qaxon_session_register_reader(uint64_t session_id,
                                              const char *topic,
                                              uint64_t initial_seq);
extern int32_t qaxon_session_unregister_reader(uint64_t session_id,
                                               const char *topic,
                                               uint64_t reader_token);
extern int32_t qaxon_session_create_service(uint64_t session_id,
                                            const char *service_name,
                                            const char *service_type,
                                            int32_t reliability);
extern int32_t qaxon_session_create_service_with_qos(
    uint64_t session_id, const char *service_name, const char *service_type,
    int32_t reliability, int32_t durability, int32_t history_kind,
    int32_t depth, uint64_t deadline_s, uint32_t deadline_ns,
    uint64_t lifespan_s, uint32_t lifespan_ns, int32_t liveliness,
    uint64_t liveliness_lease_s, uint32_t liveliness_lease_ns);
extern int32_t qaxon_session_create_service_with_qos_token(
    uint64_t session_id, const char *service_name, const char *service_type,
    int32_t reliability, int32_t durability, int32_t history_kind,
    int32_t depth, uint64_t deadline_s, uint32_t deadline_ns,
    uint64_t lifespan_s, uint32_t lifespan_ns, int32_t liveliness,
    uint64_t liveliness_lease_s, uint32_t liveliness_lease_ns,
    uint64_t *server_token_out, uint64_t *initial_seq_out);
extern int32_t qaxon_session_destroy_service(uint64_t session_id,
                                             const char *service_name);
extern int32_t qaxon_session_destroy_service_token(uint64_t session_id,
                                                   const char *service_name,
                                                   uint64_t server_token);
extern int32_t qaxon_session_create_client(uint64_t session_id,
                                           const char *service_name,
                                           const char *service_type,
                                           int32_t reliability);
extern int32_t qaxon_session_create_client_with_qos(
    uint64_t session_id, const char *service_name, const char *service_type,
    int32_t reliability, int32_t durability, int32_t history_kind,
    int32_t depth, uint64_t deadline_s, uint32_t deadline_ns,
    uint64_t lifespan_s, uint32_t lifespan_ns, int32_t liveliness,
    uint64_t liveliness_lease_s, uint32_t liveliness_lease_ns);
extern int32_t qaxon_session_destroy_client(uint64_t session_id,
                                            const char *service_name);
extern int64_t qaxon_session_send_request(uint64_t session_id,
                                          const char *service_name,
                                          const uint8_t *data, uint32_t len);
extern int64_t qaxon_session_send_request_with_gid(uint64_t session_id,
                                                   const char *service_name,
                                                   const uint8_t *client_gid,
                                                   const uint8_t *data,
                                                   uint32_t len);
extern int32_t qaxon_session_take_request(uint64_t session_id,
                                          const char *service_name,
                                          uint64_t seq, uint8_t *out,
                                          uint32_t *out_len);
extern int32_t qaxon_session_take_request_with_info(
    uint64_t session_id, const char *service_name, uint64_t *next_seq_inout,
    uint8_t *out, uint32_t *out_len, uint8_t *client_gid_out,
    int64_t *request_sequence_out);
extern int32_t qaxon_session_take_request_with_info_token(
    uint64_t session_id, const char *service_name, uint64_t *next_seq_inout,
    uint8_t *out, uint32_t *out_len, uint8_t *client_gid_out,
    int64_t *request_sequence_out, uint64_t server_token);
extern int64_t qaxon_session_send_response(uint64_t session_id,
                                           const char *service_name,
                                           const uint8_t *data, uint32_t len);
extern int64_t qaxon_session_send_response_with_info(
    uint64_t session_id, const char *service_name, const uint8_t *client_gid,
    int64_t request_sequence, const uint8_t *data, uint32_t len);
extern int64_t qaxon_session_send_response_with_info_token(
    uint64_t session_id, const char *service_name, const uint8_t *client_gid,
    int64_t request_sequence, const uint8_t *data, uint32_t len,
    uint64_t server_token);
extern int32_t qaxon_session_take_response(uint64_t session_id,
                                           const char *service_name,
                                           uint64_t seq, uint8_t *out,
                                           uint32_t *out_len);
extern int32_t qaxon_session_take_response_for_client(
    uint64_t session_id, const char *service_name, uint64_t *next_seq_inout,
    const uint8_t *client_gid, uint8_t *out, uint32_t *out_len,
    int64_t *request_sequence_out);
extern int64_t qaxon_session_service_initial_seq(uint64_t session_id,
                                                 const char *service_name);
extern int64_t
qaxon_session_service_initial_seq_at_create(uint64_t session_id,
                                            const char *service_name);
extern int64_t qaxon_session_client_initial_seq(uint64_t session_id,
                                                const char *service_name);
extern uint64_t qaxon_session_graph_generation(uint64_t session_id);
bool qaxon_graph_cached_count(uint64_t session_id, const char *topic_name,
                              bool publishers, uint32_t *count);
void qaxon_graph_snapshot_release(uint64_t session_id);
extern int32_t qaxon_session_get_node_names(uint64_t session_id, uint8_t *out,
                                            uint32_t out_len,
                                            uint32_t *count_out);
extern int32_t qaxon_session_get_node_names_with_namespaces(
    uint64_t session_id, uint8_t *out, uint32_t out_len, uint32_t *count_out);
extern int32_t qaxon_session_get_topic_names(uint64_t session_id, uint8_t *out,
                                             uint32_t out_len,
                                             uint32_t *count_out);
extern int32_t qaxon_session_get_service_names_and_types(uint64_t session_id,
                                                         size_t *count,
                                                         char ***names,
                                                         char ***types);
extern int64_t qaxon_session_create_waitset(uint64_t session_id);
extern int32_t qaxon_session_destroy_waitset(uint64_t session_id,
                                             uint64_t ws_handle);
extern int64_t qaxon_session_service_request_eventfd(uint64_t session_id,
                                                     const char *service_name);
extern int64_t qaxon_session_service_response_eventfd(uint64_t session_id,
                                                      const char *service_name);
extern int32_t qaxon_session_count_publishers(uint64_t session_id,
                                              const char *topic_name,
                                              uint32_t *count_out);
extern int32_t qaxon_session_count_subscribers(uint64_t session_id,
                                               const char *topic_name,
                                               uint32_t *count_out);
extern int32_t qaxon_session_count_services(uint64_t session_id,
                                            const char *service_name,
                                            uint32_t *count_out);
extern int32_t qaxon_session_count_clients(uint64_t session_id,
                                           const char *service_name,
                                           uint32_t *count_out);
extern int32_t qaxon_session_count_matched_subs(uint64_t session_id,
                                                const char *topic_name,
                                                uint32_t *count_out);
extern int32_t qaxon_session_count_matched_pubs(uint64_t session_id,
                                                const char *topic_name,
                                                uint32_t *count_out);
extern int32_t qaxon_session_service_available(uint64_t session_id,
                                               const char *service_name,
                                               int32_t *available_out);
extern int32_t qaxon_session_data_available(uint64_t session_id,
                                            const char *topic_name,
                                            uint64_t next_seq);
extern int32_t qaxon_session_sync_routes(uint64_t session_id);
extern int32_t qaxon_session_service_request_data_available(
    uint64_t session_id, const char *service_name, uint64_t next_seq);
extern int32_t qaxon_session_service_response_data_available(
    uint64_t session_id, const char *service_name, uint64_t next_seq);
extern int32_t qaxon_session_get_serialized_message_size(uint64_t session_id,
                                                         const char *type_name,
                                                         size_t *size_out);
extern int32_t qaxon_session_get_node_names_with_enclaves(uint64_t session_id,
                                                          uint8_t *out,
                                                          uint32_t out_len,
                                                          uint32_t *count_out);
extern int32_t qaxon_session_take_serialized_message_with_info(
    uint64_t session_id, const char *topic, uint64_t seq, uint8_t *out,
    uint32_t *out_len, int64_t *source_timestamp, int64_t *received_timestamp,
    int64_t *sequence_number);
extern int32_t qaxon_session_take_serialized_message_with_info_next(
    uint64_t session_id, const char *topic, uint64_t *seq_inout, uint8_t *out,
    uint32_t *out_len, int64_t *source_timestamp, int64_t *received_timestamp,
    int64_t *sequence_number);
extern int32_t
qaxon_session_get_publishers_by_node(uint64_t session_id, const char *node_name,
                                     const char *node_ns, size_t *count,
                                     char ***names, char ***types);
extern int32_t qaxon_session_get_subscribers_by_node(
    uint64_t session_id, const char *node_name, const char *node_ns,
    size_t *count, char ***names, char ***types);
extern int32_t qaxon_session_get_services_by_node(uint64_t session_id,
                                                  const char *node_name,
                                                  const char *node_ns,
                                                  size_t *count, char ***names,
                                                  char ***types);
extern int32_t qaxon_session_get_clients_by_node(uint64_t session_id,
                                                 const char *node_name,
                                                 const char *node_ns,
                                                 size_t *count, char ***names,
                                                 char ***types);
extern int32_t qaxon_session_publisher_actual_qos(uint64_t session_id,
                                                  const char *topic_name,
                                                  int32_t *reliability_out,
                                                  int32_t *durability_out);
extern int32_t qaxon_session_publisher_actual_qos_full(
    uint64_t session_id, const char *topic_name, int32_t *reliability_out,
    int32_t *durability_out, int32_t *history_out, size_t *depth_out,
    int32_t *liveliness_out, uint64_t *liveliness_lease_s_out,
    uint32_t *liveliness_lease_ns_out, uint64_t *deadline_s_out,
    uint32_t *deadline_ns_out, uint64_t *lifespan_s_out,
    uint32_t *lifespan_ns_out);
extern int32_t qaxon_session_subscription_actual_qos(uint64_t session_id,
                                                     const char *topic_name,
                                                     int32_t *reliability_out,
                                                     int32_t *durability_out);
extern int32_t qaxon_session_subscription_actual_qos_full(
    uint64_t session_id, const char *topic_name, int32_t *reliability_out,
    int32_t *durability_out, int32_t *history_out, size_t *depth_out,
    int32_t *liveliness_out, uint64_t *liveliness_lease_s_out,
    uint32_t *liveliness_lease_ns_out, uint64_t *deadline_s_out,
    uint32_t *deadline_ns_out, uint64_t *lifespan_s_out,
    uint32_t *lifespan_ns_out);
extern int32_t qaxon_session_assert_liveliness(uint64_t session_id);
extern int32_t qaxon_session_publisher_flow_endpoints(uint64_t session_id,
                                                      const char *topic_name,
                                                      size_t *count,
                                                      char ***addrs);
extern int32_t qaxon_session_subscription_flow_endpoints(uint64_t session_id,
                                                         const char *topic_name,
                                                         size_t *count,
                                                         char ***addrs);
extern uint8_t *qaxon_session_borrow_loaned(uint64_t session_id,
                                            const char *topic, size_t max_size);
extern int32_t qaxon_session_publish_loaned(uint64_t session_id,
                                            const char *topic,
                                            const uint8_t *ptr, size_t size);
extern const uint8_t *qaxon_session_take_loaned(uint64_t session_id,
                                                const char *topic, uint64_t seq,
                                                size_t *size_out);
extern int32_t qaxon_session_return_loaned(uint64_t session_id,
                                           const char *topic,
                                           const uint8_t *ptr, size_t size);
extern int32_t qaxon_session_set_content_filter(
    uint64_t session_id, const char *topic, const char *name,
    const char *expression, const char **params_keys,
    const char **params_values, size_t params_count);
extern int32_t qaxon_session_get_content_filter(
    uint64_t session_id, const char *topic, uint8_t *name_out,
    uint32_t name_len, uint8_t *expression_out, uint32_t expression_len);
extern uint64_t qaxon_session_create_event(uint64_t session_id,
                                           uint64_t entity_handle,
                                           uint32_t event_kind);
extern int32_t qaxon_session_take_event(uint64_t session_id,
                                        uint64_t event_handle,
                                        int64_t *count_out,
                                        int64_t *timestamp_out,
                                        int64_t *alive_count_out,
                                        int64_t *not_alive_count_out);
extern int64_t qaxon_session_event_count(uint64_t session_id,
                                         uint64_t event_handle);
extern uint64_t qaxon_session_publisher_event_handle(uint64_t session_id,
                                                     const char *topic_name,
                                                     uint32_t event_kind);
extern uint64_t qaxon_session_subscription_event_handle(uint64_t session_id,
                                                        const char *topic_name,
                                                        uint32_t event_kind);
void qaxon_event_callback_remove(uint64_t session_id, uint64_t event_handle);
extern int32_t qaxon_session_destroy_event(uint64_t session_id,
                                           uint64_t event_handle);
extern int64_t qaxon_session_event_monitor_fd(uint64_t session_id);
extern void qaxon_session_free_string(char *s);

// ─── Endpoint info introspection ──────────────────────────────────────────

extern char *qaxon_session_get_node_name(uint64_t session_id);
extern char *qaxon_session_get_node_namespace(uint64_t session_id);
extern int32_t qaxon_session_publisher_gid(uint64_t session_id,
                                           const char *topic_name,
                                           uint8_t *gid_out);
extern int32_t qaxon_session_subscription_gid(uint64_t session_id,
                                              const char *topic_name,
                                              uint8_t *gid_out);
extern int32_t qaxon_session_subscription_gid_for_reader(uint64_t session_id,
                                                         const char *topic_name,
                                                         uint64_t reader_token,
                                                         uint8_t *gid_out);
extern int32_t qaxon_session_client_gid(uint64_t session_id,
                                        const char *service_name,
                                        uint8_t *gid_out);
extern int32_t qaxon_session_get_publishers_info(uint64_t session_id,
                                                 const char *topic_name,
                                                 uint32_t *count_out,
                                                 uint8_t *info_buf,
                                                 uint32_t info_buf_len);
extern int32_t qaxon_session_get_subscriptions_info(uint64_t session_id,
                                                    const char *topic_name,
                                                    uint32_t *count_out,
                                                    uint8_t *info_buf,
                                                    uint32_t info_buf_len);
extern int32_t
qaxon_session_service_qos(uint64_t session_id, const char *service_name,
                          int32_t role, int32_t *rel, int32_t *dur,
                          int32_t *history, size_t *depth, int32_t *liveliness,
                          uint64_t *ll_s, uint32_t *ll_ns, uint64_t *dl_s,
                          uint32_t *dl_ns, uint64_t *ls_s, uint32_t *ls_ns);
}

// ─── Data types ──────────────────────────────────────────────────────────────

typedef struct qaxon_context_impl_t {
  uint64_t session_id;
  bool shutdown_called;
} qaxon_context_impl_t;

typedef struct qaxon_node_data {
  uint64_t session_id;
  rmw_guard_condition_t *graph_gc;
} qaxon_node_data_t;

typedef struct qaxon_publisher_data {
  uint64_t session_id;
  char *topic_name;
  char *topic_type;
  const rosidl_message_type_support_t *type_support;
  /// FastRTPS serialization callbacks resolved once at creation. Dispatching
  /// the typesupport on every publish cost a library lookup and error-state
  /// churn in the per-message path.
  const message_type_support_callbacks_t *callbacks;
  /// Unique GID of this publisher endpoint.
  uint8_t gid[16];
} qaxon_publisher_data_t;

/// Shared state between an endpoint and the on-new-data callback dispatcher.
/// The dispatcher holds a weak reference, so a destroyed endpoint cannot leave
/// a dangling session/name pointer.
struct qaxon_callback_state {
  std::atomic<uint64_t> taken_seq{0};
  /// `taken_seq` value at the last on-new-data notification. Both `rmw_wait`
  /// and the fallback polling thread claim through this word, so a fast
  /// consumer cannot miss a notification and a burst cannot notify twice.
  std::atomic<uint64_t> last_notified_taken{UINT64_MAX};
};

typedef struct qaxon_subscription_data {
  uint64_t session_id;
  char *topic_name;
  char *topic_type;
  uint64_t next_seq;
  /// Sequence of the first slot of the message most recently taken.
  uint64_t last_start_seq;
  /// Per-subscription reader cursor token (0 when unavailable).
  uint64_t reader_token;
  int eventfd;
  const rosidl_message_type_support_t *type_support;
  /// FastRTPS serialization callbacks resolved once at creation.
  const message_type_support_callbacks_t *callbacks;
  /// Cached content filter expression (nullptr if none).
  char *content_filter_expression;
  /// Expression parameters supplied with the current content filter.
  std::vector<std::string> content_filter_parameters;
  /// Parsed content filter, built when the filter is set instead of on every
  /// take. Opaque here to keep the subscription struct independent of the
  /// filter helper definition below.
  void *filter_cache;
  /// Serialized type maximum, resolved once at subscription creation. Avoids
  /// an FFI lookup on every take.
  size_t serialized_type_size;
  std::shared_ptr<qaxon_callback_state> callback_state;
  std::atomic<rmw_event_callback_t> on_new_callback{nullptr};
  std::atomic<const void *> on_new_user_data{nullptr};
} qaxon_subscription_data_t;

typedef struct qaxon_service_data {
  uint64_t session_id;
  char *service_name;
  uint64_t next_seq;
  /// Per-server token used to claim requests exactly once.
  uint64_t server_token;
  int request_eventfd;
  const rosidl_service_type_support_t *type_support;
  /// Serialization callbacks resolved once at creation. Re-dispatching the
  /// typesupport on every request logs rcutils error-state churn and costs a
  /// library lookup in the hot path.
  const message_type_support_callbacks_t *request_callbacks;
  const message_type_support_callbacks_t *response_callbacks;
  std::shared_ptr<qaxon_callback_state> callback_state;
  std::atomic<rmw_event_callback_t> on_new_callback{nullptr};
  std::atomic<const void *> on_new_user_data{nullptr};
} qaxon_service_data_t;

typedef struct qaxon_client_data {
  uint64_t session_id;
  char *service_name;
  uint64_t next_seq;
  int response_eventfd;
  /// Unique endpoint identity used to correlate multiplexed service responses.
  uint8_t client_gid[16];
  const rosidl_service_type_support_t *type_support;
  const message_type_support_callbacks_t *request_callbacks;
  const message_type_support_callbacks_t *response_callbacks;
  std::shared_ptr<qaxon_callback_state> callback_state;
  std::atomic<rmw_event_callback_t> on_new_callback{nullptr};
  std::atomic<const void *> on_new_user_data{nullptr};
} qaxon_client_data_t;

/// Claim one on-new-data notification for the endpoint's current take cursor.
///
/// `last_notified_taken` is shared with the fallback polling thread. Only the
/// thread that observes a new cursor value invokes the user callback, so a
/// fast executor that consumes before the next poll still gets exactly one
/// notification per burst.
static inline void
qaxon_notify_on_new(rmw_event_callback_t callback, const void *user_data,
                    const std::shared_ptr<qaxon_callback_state> &state) {
  if (!callback || !state) {
    return;
  }
  const uint64_t taken = state->taken_seq.load(std::memory_order_relaxed);
  if (state->last_notified_taken.exchange(taken, std::memory_order_acq_rel) !=
      taken) {
    callback(user_data, 1);
  }
}

#define QAXON_MAX_WAIT_FDS 1024

typedef struct qaxon_waitset_data {
  uint64_t session_id;
  int64_t ws_handle;
  // Process-local epoll registration reused across rmw_wait calls. Creating
  // and closing an epoll set on every wait added several syscalls to the
  // executor's idle and wake paths.
  int epfd;
  int event_monitor_fd;
  int registered_fds[QAXON_MAX_WAIT_FDS];
  uintptr_t registered_owners[QAXON_MAX_WAIT_FDS];
  size_t registered_count;
} qaxon_waitset_data_t;

typedef struct qaxon_guard_condition_data {
  int event_fd;
  bool owns_event_fd;
  std::atomic_bool triggered;
} qaxon_guard_condition_data_t;

bool qaxon_guard_condition_use_dedicated_eventfd(
    rmw_guard_condition_t *guard_condition);

typedef struct qaxon_event_data {
  uint64_t session_id;
  uint64_t event_handle;
  int64_t last_count;
  int64_t last_alive_count;
  int64_t last_not_alive_count;
  bool owns_handle = true;
  std::atomic<rmw_event_callback_t> on_event_callback{nullptr};
  std::atomic<const void *> on_event_user_data{nullptr};
  std::atomic<int64_t> last_notified_count{-1};
} qaxon_event_data_t;

typedef struct qaxon_loaned_header {
  uint64_t session_id;
  char *topic_name;
  size_t buffer_size;
} qaxon_loaned_header_t;

// ─── Shared helpers ─────────────────────────────────────────────────────────

static inline uint64_t get_session_id(rmw_context_t *context) {
  if (!context || !context->impl)
    return 0;
  return ((qaxon_context_impl_t *)context->impl)->session_id;
}

/// Dispatch a message type support through the library that owns its handle.
///
/// The generic `rosidl_typesupport_cpp` dispatch only understands C++ handles
/// and `rosidl_typesupport_c` only understands C handles. Calling the wrong
/// one logs a noisy "typesupport identifier is not supported by this library"
/// error (which rcutils then reports as an overwritten error state) before the
/// correct fallback succeeds. Select the dispatcher from the handle's own
/// identifier instead.
static inline const rosidl_message_type_support_t *
dispatch_message_typesupport(const rosidl_message_type_support_t *type_support,
                             const char *identifier) {
  if (!type_support || !type_support->typesupport_identifier || !identifier) {
    return NULL;
  }
  if (strcmp(type_support->typesupport_identifier, identifier) == 0) {
    return type_support;
  }
  if (strcmp(type_support->typesupport_identifier,
             rosidl_typesupport_c__typesupport_identifier) == 0) {
    return rosidl_typesupport_c__get_message_typesupport_handle_function(
        type_support, identifier);
  }
  if (strcmp(type_support->typesupport_identifier,
             rosidl_typesupport_cpp::typesupport_identifier) == 0) {
    return rosidl_typesupport_cpp::get_message_typesupport_handle_function(
        type_support, identifier);
  }
  return NULL;
}

static inline const rosidl_service_type_support_t *
dispatch_service_typesupport(const rosidl_service_type_support_t *type_support,
                             const char *identifier) {
  if (!type_support || !type_support->typesupport_identifier || !identifier) {
    return NULL;
  }
  if (strcmp(type_support->typesupport_identifier, identifier) == 0) {
    return type_support;
  }
  if (strcmp(type_support->typesupport_identifier,
             rosidl_typesupport_c__typesupport_identifier) == 0) {
    return rosidl_typesupport_c__get_service_typesupport_handle_function(
        type_support, identifier);
  }
  if (strcmp(type_support->typesupport_identifier,
             rosidl_typesupport_cpp::typesupport_identifier) == 0) {
    return rosidl_typesupport_cpp::get_service_typesupport_handle_function(
        type_support, identifier);
  }
  return NULL;
}

static inline bool is_c_typesupport(const char *identifier) {
  return identifier &&
         strcmp(identifier, rosidl_typesupport_c__typesupport_identifier) == 0;
}

static inline const message_type_support_callbacks_t *
get_fastrtps_callbacks(const rosidl_message_type_support_t *type_support) {
  // Try the dispatcher that matches the handle language first. Asking the C++
  // dispatcher about a C handle (or vice versa) logs a typesupport error even
  // when the next target would succeed.
  const bool c_handle =
      type_support && is_c_typesupport(type_support->typesupport_identifier);
  const char *first =
      c_handle ? rosidl_typesupport_fastrtps_c__identifier
               : rosidl_typesupport_fastrtps_cpp::typesupport_identifier;
  const char *second =
      c_handle ? rosidl_typesupport_fastrtps_cpp::typesupport_identifier
               : rosidl_typesupport_fastrtps_c__identifier;
  const rosidl_message_type_support_t *ts =
      dispatch_message_typesupport(type_support, first);
  if (ts) {
    return static_cast<const message_type_support_callbacks_t *>(ts->data);
  }
  ts = dispatch_message_typesupport(type_support, second);
  if (ts) {
    return static_cast<const message_type_support_callbacks_t *>(ts->data);
  }
  rcutils_reset_error();
  return NULL;
}

static inline std::string
get_message_type_name(const rosidl_message_type_support_t *type_support) {
  if (!type_support) {
    return "unknown";
  }
  const message_type_support_callbacks_t *callbacks = nullptr;
  const bool c_handle = is_c_typesupport(type_support->typesupport_identifier);
  const char *first =
      c_handle ? rosidl_typesupport_fastrtps_c__identifier
               : rosidl_typesupport_fastrtps_cpp::typesupport_identifier;
  const char *second =
      c_handle ? rosidl_typesupport_fastrtps_cpp::typesupport_identifier
               : rosidl_typesupport_fastrtps_c__identifier;
  const rosidl_message_type_support_t *ts =
      dispatch_message_typesupport(type_support, first);
  if (ts) {
    callbacks = static_cast<const message_type_support_callbacks_t *>(ts->data);
  }
  if (!callbacks) {
    ts = dispatch_message_typesupport(type_support, second);
    if (ts) {
      callbacks =
          static_cast<const message_type_support_callbacks_t *>(ts->data);
    }
  }
  rcutils_reset_error();
  if (!callbacks || !callbacks->message_name_ ||
      !callbacks->message_namespace_) {
    return "unknown";
  }
  std::string ns = callbacks->message_namespace_;
  for (size_t pos = ns.find("::"); pos != std::string::npos;
       pos = ns.find("::", pos)) {
    ns.replace(pos, 2, "/");
  }
  return ns + "/" + callbacks->message_name_;
}

static inline std::string
get_service_type_name(const rosidl_service_type_support_t *type_support) {
  if (!type_support) {
    return "unknown";
  }
  const service_type_support_callbacks_t *callbacks = nullptr;
  const bool c_handle = is_c_typesupport(type_support->typesupport_identifier);
  const char *first =
      c_handle ? rosidl_typesupport_fastrtps_c__identifier
               : rosidl_typesupport_fastrtps_cpp::typesupport_identifier;
  const char *second =
      c_handle ? rosidl_typesupport_fastrtps_cpp::typesupport_identifier
               : rosidl_typesupport_fastrtps_c__identifier;
  const rosidl_service_type_support_t *ts =
      dispatch_service_typesupport(type_support, first);
  if (ts) {
    callbacks = static_cast<const service_type_support_callbacks_t *>(ts->data);
  }
  if (!callbacks) {
    ts = dispatch_service_typesupport(type_support, second);
    if (ts) {
      callbacks =
          static_cast<const service_type_support_callbacks_t *>(ts->data);
    }
  }
  rcutils_reset_error();
  if (!callbacks || !callbacks->service_name_ ||
      !callbacks->service_namespace_) {
    return "unknown";
  }
  std::string ns = callbacks->service_namespace_;
  for (size_t pos = ns.find("::"); pos != std::string::npos;
       pos = ns.find("::", pos)) {
    ns.replace(pos, 2, "/");
  }
  return ns + "/" + callbacks->service_name_;
}

static inline bool
serialize_message(const message_type_support_callbacks_t *callbacks,
                  const void *ros_message, uint8_t *buffer, uint32_t *size) {
  try {
    eprosima::fastcdr::FastBuffer fast_buffer(reinterpret_cast<char *>(buffer),
                                              *size);
    eprosima::fastcdr::Cdr cdr(fast_buffer,
                               eprosima::fastcdr::Cdr::DEFAULT_ENDIAN,
                               QAXON_FASTCDR_CDR_TYPE);
    if (!callbacks->cdr_serialize(ros_message, cdr)) {
      return false;
    }
    *size = static_cast<uint32_t>(QAXON_FASTCDR_GET_LENGTH(cdr));
    return true;
  } catch (...) {
    return false;
  }
}

static inline size_t qaxon_serialized_size_for_message(
    const message_type_support_callbacks_t *callbacks, const void *ros_message,
    size_t fallback_size) {
  if (callbacks && callbacks->get_serialized_size && ros_message) {
    try {
      size_t exact_size = callbacks->get_serialized_size(ros_message);
      if (exact_size > 0) {
        return exact_size;
      }
    } catch (...) {
    }
  }

  if (callbacks && callbacks->max_serialized_size) {
    try {
      char bounds_info = 0;
      size_t max_size = callbacks->max_serialized_size(bounds_info);
      if (max_size > 0) {
        return max_size;
      }
    } catch (...) {
    }
  }

  return fallback_size;
}

static inline bool qaxon_grow_serialization_buffer(uint8_t **buffer,
                                                   uint32_t *capacity,
                                                   uint32_t min_capacity) {
  uint32_t next = *capacity;
  if (next == 0) {
    next = 4096;
  }
  while (next < min_capacity) {
    if (next > std::numeric_limits<uint32_t>::max() / 2) {
      return false;
    }
    next *= 2;
  }
  if (next == *capacity) {
    if (next > std::numeric_limits<uint32_t>::max() / 2) {
      return false;
    }
    next *= 2;
  }
  uint8_t *new_buffer = static_cast<uint8_t *>(realloc(*buffer, next));
  if (!new_buffer) {
    return false;
  }
  *buffer = new_buffer;
  *capacity = next;
  return true;
}

static inline rmw_ret_t
qaxon_ensure_serialized_message_capacity(rmw_serialized_message_t *message,
                                         size_t min_capacity) {
  if (!message) {
    return RMW_RET_INVALID_ARGUMENT;
  }
  if (min_capacity == 0) {
    min_capacity = 1;
  }

  rcutils_allocator_t alloc = rcutils_get_default_allocator();
  if (message->buffer == nullptr || message->buffer_capacity == 0) {
    return rmw_serialized_message_init(message, min_capacity, &alloc);
  }
  if (message->buffer_capacity < min_capacity) {
    return rmw_serialized_message_resize(message, min_capacity);
  }
  return RMW_RET_OK;
}

static inline bool
deserialize_message(const message_type_support_callbacks_t *callbacks,
                    const uint8_t *buffer, uint32_t size, void *ros_message) {
  try {
    eprosima::fastcdr::FastBuffer fast_buffer(
        const_cast<char *>(reinterpret_cast<const char *>(buffer)), size);
    eprosima::fastcdr::Cdr cdr(fast_buffer,
                               eprosima::fastcdr::Cdr::DEFAULT_ENDIAN,
                               QAXON_FASTCDR_CDR_TYPE);
    return callbacks->cdr_deserialize(cdr, ros_message);
  } catch (...) {
    return false;
  }
}

static inline bool deserialize_serialized_message(
    const message_type_support_callbacks_t *callbacks, const uint8_t *buffer,
    uint32_t size, void *ros_message) {
  try {
    eprosima::fastcdr::FastBuffer fast_buffer(
        const_cast<char *>(reinterpret_cast<const char *>(buffer)), size);
    eprosima::fastcdr::Cdr cdr(fast_buffer,
                               eprosima::fastcdr::Cdr::DEFAULT_ENDIAN,
                               QAXON_FASTCDR_CDR_TYPE);
    cdr.read_encapsulation();
    return callbacks->cdr_deserialize(cdr, ros_message);
  } catch (...) {
    return false;
  }
}

static inline bool
serialize_serialized_message(const message_type_support_callbacks_t *callbacks,
                             const void *ros_message, uint8_t *buffer,
                             uint32_t *size) {
  try {
    eprosima::fastcdr::FastBuffer fast_buffer(reinterpret_cast<char *>(buffer),
                                              *size);
    eprosima::fastcdr::Cdr cdr(fast_buffer,
                               eprosima::fastcdr::Cdr::DEFAULT_ENDIAN,
                               QAXON_FASTCDR_CDR_TYPE);
    cdr.serialize_encapsulation();
    if (!callbacks->cdr_serialize(ros_message, cdr)) {
      return false;
    }
    *size = static_cast<uint32_t>(QAXON_FASTCDR_GET_LENGTH(cdr));
    return true;
  } catch (...) {
    return false;
  }
}

static inline const message_type_support_callbacks_t *
get_service_msg_callbacks(const rosidl_service_type_support_t *service_ts,
                          bool is_request) {
  const bool c_handle =
      service_ts && is_c_typesupport(service_ts->typesupport_identifier);
  const char *first =
      c_handle ? rosidl_typesupport_fastrtps_c__identifier
               : rosidl_typesupport_fastrtps_cpp::typesupport_identifier;
  const char *second =
      c_handle ? rosidl_typesupport_fastrtps_cpp::typesupport_identifier
               : rosidl_typesupport_fastrtps_c__identifier;
  const rosidl_service_type_support_t *ts =
      dispatch_service_typesupport(service_ts, first);
  if (ts) {
    const service_type_support_callbacks_t *cb =
        static_cast<const service_type_support_callbacks_t *>(ts->data);
    if (cb) {
      return get_fastrtps_callbacks(is_request ? cb->request_members_
                                               : cb->response_members_);
    }
  }
  rcutils_reset_error();
  ts = dispatch_service_typesupport(service_ts, second);
  if (ts) {
    const service_type_support_callbacks_t *cb =
        static_cast<const service_type_support_callbacks_t *>(ts->data);
    if (cb) {
      return get_fastrtps_callbacks(is_request ? cb->request_members_
                                               : cb->response_members_);
    }
  }
  rcutils_reset_error();
  return NULL;
}

// ─── Content filter helpers ──────────────────────────────────────────────────

/// Numeric/string comparison operators for filter expressions.
enum class FilterOp { EQ, NE, LT, GT, LE, GE };

/// One parsed path segment, e.g. `pose` or `ranges[2]`.
struct FilterPathToken {
  std::string name;
  bool has_index = false;
  size_t index = 0;
};

/// A single constraint parsed from a filter expression (e.g. "pose.x > 5").
struct FilterConstraint {
  std::string field_name;
  std::vector<FilterPathToken> path;
  FilterOp op = FilterOp::EQ;
  enum ValueType { INT64, DOUBLE, STRING } value_type = INT64;
  int64_t int_val = 0;
  double float_val = 0.0;
  std::string str_val;
};

static inline std::string qaxon_trim(const std::string &value) {
  size_t begin = 0;
  while (begin < value.size() &&
         std::isspace(static_cast<unsigned char>(value[begin]))) {
    ++begin;
  }
  size_t end = value.size();
  while (end > begin &&
         std::isspace(static_cast<unsigned char>(value[end - 1]))) {
    --end;
  }
  return value.substr(begin, end - begin);
}

/// Parse a dotted field path with optional array/sequence indexes.
/// Examples: `x`, `pose.position.x`, `data[0]`, `nodes[2].id`.
static inline bool parse_filter_path(const std::string &text,
                                     std::vector<FilterPathToken> &out) {
  out.clear();
  const std::string trimmed = qaxon_trim(text);
  if (trimmed.empty())
    return false;
  size_t i = 0;
  while (i < trimmed.size()) {
    if (!(std::isalpha(static_cast<unsigned char>(trimmed[i])) ||
          trimmed[i] == '_'))
      return false;
    size_t start = i++;
    while (i < trimmed.size() &&
           (std::isalnum(static_cast<unsigned char>(trimmed[i])) ||
            trimmed[i] == '_')) {
      ++i;
    }
    FilterPathToken token;
    token.name = trimmed.substr(start, i - start);
    while (i < trimmed.size() &&
           std::isspace(static_cast<unsigned char>(trimmed[i]))) {
      ++i;
    }
    if (i < trimmed.size() && trimmed[i] == '[') {
      ++i;
      while (i < trimmed.size() &&
             std::isspace(static_cast<unsigned char>(trimmed[i]))) {
        ++i;
      }
      size_t digits_start = i;
      while (i < trimmed.size() &&
             std::isdigit(static_cast<unsigned char>(trimmed[i]))) {
        ++i;
      }
      if (i == digits_start)
        return false;
      unsigned long long index = 0;
      for (size_t k = digits_start; k < i; ++k) {
        index = index * 10 + static_cast<unsigned long long>(trimmed[k] - '0');
        if (index > 1000000ULL)
          return false;
      }
      token.has_index = true;
      token.index = static_cast<size_t>(index);
      while (i < trimmed.size() &&
             std::isspace(static_cast<unsigned char>(trimmed[i]))) {
        ++i;
      }
      if (i >= trimmed.size() || trimmed[i] != ']')
        return false;
      ++i;
    }
    out.push_back(token);
    if (i == trimmed.size())
      return true;
    if (trimmed[i] != '.')
      return false;
    ++i;
    if (i == trimmed.size())
      return false;
  }
  return !out.empty();
}

static inline bool qaxon_parse_quoted(const std::string &text,
                                      std::string &out) {
  if (text.size() < 2)
    return false;
  const char quote = text.front();
  if ((quote != '"' && quote != '\'') || text.back() != quote)
    return false;
  out.clear();
  for (size_t i = 1; i + 1 < text.size(); ++i) {
    char ch = text[i];
    if (ch == '\\' && i + 2 < text.size()) {
      char next = text[++i];
      switch (next) {
      case 'n':
        out.push_back('\n');
        break;
      case 't':
        out.push_back('\t');
        break;
      case 'r':
        out.push_back('\r');
        break;
      default:
        out.push_back(next);
        break;
      }
    } else {
      out.push_back(ch);
    }
  }
  return true;
}

static inline bool qaxon_is_number_literal(const std::string &value) {
  const std::string v = qaxon_trim(value);
  if (v.empty())
    return false;
  char *end = nullptr;
  errno = 0;
  (void)strtod(v.c_str(), &end);
  return end && *end == '\0' && end != v.c_str();
}

/// Parse a single constraint expression like "field OP value".
/// Returns true on success.
static inline bool parse_single_constraint(const std::string &expr,
                                           FilterConstraint &c) {
  const std::string input = qaxon_trim(expr);
  if (input.empty())
    return false;
  size_t op_pos = std::string::npos;
  size_t op_len = 0;
  FilterOp op = FilterOp::EQ;
  bool in_single = false;
  bool in_double = false;
  for (size_t i = 0; i < input.size(); ++i) {
    char ch = input[i];
    if (ch == '\'' && !in_double) {
      in_single = !in_single;
      continue;
    }
    if (ch == '"' && !in_single) {
      in_double = !in_double;
      continue;
    }
    if (in_single || in_double)
      continue;
    if (i + 1 < input.size()) {
      char next = input[i + 1];
      if ((ch == '>' && next == '=') || (ch == '<' && next == '=') ||
          (ch == '!' && next == '=')) {
        op_pos = i;
        op_len = 2;
        op = (ch == '>')   ? FilterOp::GE
             : (ch == '<') ? FilterOp::LE
                           : FilterOp::NE;
        break;
      }
    }
    if (ch == '=' || ch == '>' || ch == '<') {
      op_pos = i;
      op_len = 1;
      op = (ch == '=')   ? FilterOp::EQ
           : (ch == '>') ? FilterOp::GT
                         : FilterOp::LT;
      break;
    }
  }
  if (op_pos == std::string::npos)
    return false;
  c.op = op;
  c.field_name = qaxon_trim(input.substr(0, op_pos));
  if (!parse_filter_path(c.field_name, c.path))
    return false;
  std::string val_str = qaxon_trim(input.substr(op_pos + op_len));
  if (val_str.empty())
    return false;
  if (val_str.front() == '"' || val_str.front() == '\'') {
    c.value_type = FilterConstraint::STRING;
    if (!qaxon_parse_quoted(val_str, c.str_val))
      return false;
  } else if (val_str == "true" || val_str == "TRUE") {
    c.value_type = FilterConstraint::INT64;
    c.int_val = 1;
  } else if (val_str == "false" || val_str == "FALSE") {
    c.value_type = FilterConstraint::INT64;
    c.int_val = 0;
  } else {
    if (!qaxon_is_number_literal(val_str))
      return false;
    try {
      if (val_str.find('.') != std::string::npos ||
          val_str.find('e') != std::string::npos ||
          val_str.find('E') != std::string::npos) {
        c.value_type = FilterConstraint::DOUBLE;
        size_t used = 0;
        c.float_val = std::stod(val_str, &used);
        if (used != val_str.size())
          return false;
      } else {
        c.value_type = FilterConstraint::INT64;
        size_t used = 0;
        long long parsed = std::stoll(val_str, &used);
        if (used != val_str.size())
          return false;
        c.int_val = static_cast<int64_t>(parsed);
      }
    } catch (const std::exception &) {
      return false;
    }
  }
  return true;
}

/// Replace standard `%N` expression parameters with typed SQL literals.
static inline bool
qaxon_expand_filter_parameters(const std::string &expression,
                               const std::vector<std::string> &parameters,
                               std::string &expanded) {
  expanded.clear();
  expanded.reserve(expression.size() + 32);
  bool in_single = false;
  bool in_double = false;
  for (size_t i = 0; i < expression.size(); ++i) {
    char ch = expression[i];
    if (ch == '\'' && !in_double) {
      in_single = !in_single;
      expanded.push_back(ch);
      continue;
    }
    if (ch == '"' && !in_single) {
      in_double = !in_double;
      expanded.push_back(ch);
      continue;
    }
    if (!in_single && !in_double && ch == '%' && i + 1 < expression.size() &&
        std::isdigit(static_cast<unsigned char>(expression[i + 1]))) {
      size_t j = i + 1;
      size_t index = 0;
      while (j < expression.size() &&
             std::isdigit(static_cast<unsigned char>(expression[j]))) {
        index = index * 10 + static_cast<size_t>(expression[j] - '0');
        if (index > 1000)
          return false;
        ++j;
      }
      if (index >= parameters.size())
        return false;
      const std::string parameter = qaxon_trim(parameters[index]);
      if (parameter.empty())
        return false;
      if (!((parameter.size() >= 2 &&
             ((parameter.front() == '"' && parameter.back() == '"') ||
              (parameter.front() == '\'' && parameter.back() == '\''))) ||
            parameter == "true" || parameter == "false" ||
            parameter == "TRUE" || parameter == "FALSE" ||
            qaxon_is_number_literal(parameter))) {
        expanded.push_back('"');
        for (char pch : parameter) {
          if (pch == '"' || pch == '\\')
            expanded.push_back('\\');
          expanded.push_back(pch);
        }
        expanded.push_back('"');
      } else {
        expanded += parameter;
      }
      i = j - 1;
      continue;
    }
    expanded.push_back(ch);
  }
  if (in_single || in_double)
    return false;
  return true;
}

/// Find ` AND ` or ` OR ` outside quoted string literals (case-insensitive).
/// Returns the index of the leading space, or std::string::npos.
static inline size_t qaxon_find_keyword_outside_quotes(const std::string &text,
                                                       const char *keyword,
                                                       size_t start) {
  const size_t length = strlen(keyword);
  bool in_single = false;
  bool in_double = false;
  for (size_t i = 0; i + length + 1 < text.size(); ++i) {
    const char ch = text[i];
    if (ch == '\'' && !in_double) {
      in_single = !in_single;
      continue;
    }
    if (ch == '"' && !in_single) {
      in_double = !in_double;
      continue;
    }
    if (in_single || in_double || i < start || ch != ' ' ||
        text[i + length + 1] != ' ')
      continue;
    bool match = true;
    for (size_t k = 0; k < length; ++k) {
      const unsigned char left = static_cast<unsigned char>(text[i + 1 + k]);
      const unsigned char right = static_cast<unsigned char>(keyword[k]);
      if (std::tolower(left) != std::tolower(right)) {
        match = false;
        break;
      }
    }
    if (match)
      return i;
  }
  return std::string::npos;
}

/// Parse a full filter expression (e.g. "x > 5 AND y < 10") into clauses.
/// Returns true if parsing succeeds, false on syntax error.
/// The result is in disjunctive normal form: the outer vector is an OR of
/// clauses and each inner vector is an AND of constraints.
static inline bool
parse_filter_expression(const std::string &expression,
                        std::vector<std::vector<FilterConstraint>> &clauses) {
  clauses.clear();
  if (expression.empty())
    return true;
  std::string norm;
  bool in_space = false;
  bool in_single = false;
  bool in_double = false;
  for (char ch : expression) {
    if (ch == '\'' && !in_double) {
      in_single = !in_single;
      norm += ch;
      in_space = false;
      continue;
    }
    if (ch == '"' && !in_single) {
      in_double = !in_double;
      norm += ch;
      in_space = false;
      continue;
    }
    if (!in_single && !in_double &&
        std::isspace(static_cast<unsigned char>(ch))) {
      if (!in_space) {
        norm += ' ';
        in_space = true;
      }
    } else {
      norm += ch;
      in_space = false;
    }
  }
  if (in_single || in_double)
    return false;
  norm = qaxon_trim(norm);
  if (norm.empty())
    return true;

  size_t start = 0;
  while (true) {
    size_t or_end = qaxon_find_keyword_outside_quotes(norm, "OR", start);
    std::string or_part = (or_end == std::string::npos)
                              ? norm.substr(start)
                              : norm.substr(start, or_end - start);
    std::vector<FilterConstraint> clause;
    size_t and_start = 0;
    while (true) {
      size_t and_end =
          qaxon_find_keyword_outside_quotes(or_part, "AND", and_start);
      FilterConstraint c;
      if (!parse_single_constraint(
              (and_end == std::string::npos)
                  ? or_part.substr(and_start)
                  : or_part.substr(and_start, and_end - and_start),
              c))
        return false;
      clause.push_back(c);
      if (and_end == std::string::npos)
        break;
      and_start = and_end + 5;
    }
    clauses.push_back(std::move(clause));
    if (or_end == std::string::npos)
      break;
    start = or_end + 4;
  }
  return true;
}

/// Get C introspection members for a type support, or NULL if unavailable.
static inline const rosidl_typesupport_introspection_c__MessageMembers *
get_introspection_members(const rosidl_message_type_support_t *type_support) {
  if (!type_support)
    return NULL;
  const rosidl_message_type_support_t *ts = dispatch_message_typesupport(
      type_support, rosidl_typesupport_introspection_c__identifier);
  if (ts && ts->data) {
    return static_cast<
        const rosidl_typesupport_introspection_c__MessageMembers *>(ts->data);
  }
  rcutils_reset_error();
  return NULL;
}

/// Get C++ introspection members for a type support, or NULL if unavailable.
static inline const rosidl_typesupport_introspection_cpp::MessageMembers *
get_introspection_members_cpp(
    const rosidl_message_type_support_t *type_support) {
  if (!type_support)
    return NULL;
  const rosidl_message_type_support_t *ts = dispatch_message_typesupport(
      type_support,
      rosidl_typesupport_introspection_cpp::typesupport_identifier);
  if (ts && ts->data) {
    return static_cast<
        const rosidl_typesupport_introspection_cpp::MessageMembers *>(ts->data);
  }
  rcutils_reset_error();
  return NULL;
}

/// Storage layout of a scalar field read by a content filter. C and C++
/// introspection share type ids and offsets; C++ strings are `std::string`
/// objects while C strings are `char *` pointers.
enum class QaxonFilterFieldStorage : uint8_t {
  BOOL,
  UINT8,
  INT8,
  UINT16,
  INT16,
  UINT32,
  INT32,
  UINT64,
  INT64,
  FLOAT32,
  FLOAT64,
  C_STRING,
  CPP_STRING,
};

/// Neutral view of one introspection member used by the resolver below.
struct QaxonMemberInfo {
  uint8_t type_id = 0;
  bool is_array = false;
  size_t array_size = 0;
  uint32_t offset = 0;
  const rosidl_message_type_support_t *nested_ts = nullptr;
  size_t (*size_function)(const void *) = nullptr;
  const void *(*get_const_function)(const void *, size_t) = nullptr;
};

/// Parsed filter cache stored in `qaxon_subscription_data_t`.
struct QaxonFilterCache {
  std::vector<std::vector<FilterConstraint>> clauses;
  bool use_cpp = false;
  size_t message_size = 0;
  const void *root_members = nullptr;
  const rosidl_typesupport_introspection_c__MessageMembers *c_members = nullptr;
  const rosidl_typesupport_introspection_cpp::MessageMembers *cpp_members =
      nullptr;
};

/// Map a scalar introspection type id to storage.
static inline bool qaxon_filter_scalar_storage(uint8_t type_id, bool cpp_string,
                                               QaxonFilterFieldStorage &out) {
  switch (type_id) {
  case rosidl_typesupport_introspection_c__ROS_TYPE_BOOL:
    out = QaxonFilterFieldStorage::BOOL;
    return true;
  case rosidl_typesupport_introspection_c__ROS_TYPE_OCTET:
  case rosidl_typesupport_introspection_c__ROS_TYPE_UINT8:
    out = QaxonFilterFieldStorage::UINT8;
    return true;
  case rosidl_typesupport_introspection_c__ROS_TYPE_INT8:
  case rosidl_typesupport_introspection_c__ROS_TYPE_CHAR:
    out = QaxonFilterFieldStorage::INT8;
    return true;
  case rosidl_typesupport_introspection_c__ROS_TYPE_UINT16:
    out = QaxonFilterFieldStorage::UINT16;
    return true;
  case rosidl_typesupport_introspection_c__ROS_TYPE_INT16:
    out = QaxonFilterFieldStorage::INT16;
    return true;
  case rosidl_typesupport_introspection_c__ROS_TYPE_UINT32:
    out = QaxonFilterFieldStorage::UINT32;
    return true;
  case rosidl_typesupport_introspection_c__ROS_TYPE_INT32:
    out = QaxonFilterFieldStorage::INT32;
    return true;
  case rosidl_typesupport_introspection_c__ROS_TYPE_UINT64:
    out = QaxonFilterFieldStorage::UINT64;
    return true;
  case rosidl_typesupport_introspection_c__ROS_TYPE_INT64:
    out = QaxonFilterFieldStorage::INT64;
    return true;
  case rosidl_typesupport_introspection_c__ROS_TYPE_FLOAT:
    out = QaxonFilterFieldStorage::FLOAT32;
    return true;
  case rosidl_typesupport_introspection_c__ROS_TYPE_DOUBLE:
    out = QaxonFilterFieldStorage::FLOAT64;
    return true;
  case rosidl_typesupport_introspection_c__ROS_TYPE_STRING:
    out = cpp_string ? QaxonFilterFieldStorage::CPP_STRING
                     : QaxonFilterFieldStorage::C_STRING;
    return true;
  default:
    return false;
  }
}

static inline bool qaxon_select_member(const QaxonFilterCache &cache,
                                       const void *members,
                                       const std::string &name,
                                       QaxonMemberInfo &out) {
  if (!members)
    return false;
  if (cache.use_cpp) {
    const auto *cpp_members = static_cast<
        const rosidl_typesupport_introspection_cpp::MessageMembers *>(members);
    for (uint32_t i = 0; i < cpp_members->member_count_; ++i) {
      const auto &member = cpp_members->members_[i];
      if (member.name_ && name == member.name_) {
        out.type_id = member.type_id_;
        out.is_array = member.is_array_;
        out.array_size = member.array_size_;
        out.offset = member.offset_;
        out.nested_ts = member.members_;
        out.size_function = member.size_function;
        out.get_const_function = member.get_const_function;
        return true;
      }
    }
  } else {
    const auto *c_members =
        static_cast<const rosidl_typesupport_introspection_c__MessageMembers *>(
            members);
    for (uint32_t i = 0; i < c_members->member_count_; ++i) {
      const auto &member = c_members->members_[i];
      if (member.name_ && name == member.name_) {
        out.type_id = member.type_id_;
        out.is_array = member.is_array_;
        out.array_size = member.array_size_;
        out.offset = member.offset_;
        out.nested_ts = member.members_;
        out.size_function = member.size_function;
        out.get_const_function = member.get_const_function;
        return true;
      }
    }
  }
  return false;
}

static inline const void *qaxon_nested_members(const QaxonFilterCache &cache,
                                               const QaxonMemberInfo &member) {
  if (!member.nested_ts)
    return nullptr;
  if (cache.use_cpp)
    return get_introspection_members_cpp(member.nested_ts);
  return get_introspection_members(member.nested_ts);
}

static inline bool
qaxon_validate_path(const QaxonFilterCache &cache,
                    const std::vector<FilterPathToken> &path) {
  const void *members = cache.root_members;
  if (!members || path.empty())
    return false;
  for (size_t index = 0; index < path.size(); ++index) {
    const FilterPathToken &token = path[index];
    QaxonMemberInfo member;
    if (!qaxon_select_member(cache, members, token.name, member))
      return false;
    if (member.is_array) {
      if (!token.has_index ||
          (member.array_size == 0 && !member.size_function) ||
          !member.get_const_function)
        return false;
    } else if (token.has_index) {
      return false;
    }
    if (member.type_id ==
        rosidl_typesupport_introspection_c__ROS_TYPE_MESSAGE) {
      const bool array_ok =
          !member.is_array || (member.size_function || member.array_size > 0);
      if (!array_ok)
        return false;
      members = qaxon_nested_members(cache, member);
      if (!members)
        return false;
      if (index + 1 >= path.size())
        return false;
      continue;
    }
    if (index + 1 != path.size())
      return false;
    QaxonFilterFieldStorage storage;
    return qaxon_filter_scalar_storage(member.type_id, cache.use_cpp, storage);
  }
  return false;
}

/// Validate every parsed constraint path against the introspection metadata.
static inline bool qaxon_validate_filter_cache(const QaxonFilterCache &cache) {
  if (!cache.root_members)
    return false;
  for (const auto &clause : cache.clauses) {
    for (const auto &constraint : clause) {
      if (!qaxon_validate_path(cache, constraint.path))
        return false;
    }
  }
  return true;
}

/// Populate a filter cache from C or C++ introspection metadata. Prefer the
/// layout that matches the type-support handle, then fall back to the other.
static inline bool
qaxon_init_filter_cache(const rosidl_message_type_support_t *type_support,
                        QaxonFilterCache &cache) {
  if (!type_support)
    return false;
  const bool prefer_c = is_c_typesupport(type_support->typesupport_identifier);
  for (int attempt = 0; attempt < 2; ++attempt) {
    const bool use_c = (attempt == 0) ? prefer_c : !prefer_c;
    if (use_c) {
      const auto *members = get_introspection_members(type_support);
      if (!members)
        continue;
      cache.use_cpp = false;
      cache.c_members = members;
      cache.cpp_members = nullptr;
      cache.root_members = members;
      cache.message_size = members->size_of_;
      return members->size_of_ > 0;
    }
    const auto *members = get_introspection_members_cpp(type_support);
    if (!members)
      continue;
    cache.use_cpp = true;
    cache.cpp_members = members;
    cache.c_members = nullptr;
    cache.root_members = members;
    cache.message_size = members->size_of_;
    return members->size_of_ > 0;
  }
  return false;
}

static inline bool qaxon_read_scalar(const uint8_t *base,
                                     QaxonFilterFieldStorage storage,
                                     FilterConstraint::ValueType &out_type,
                                     int64_t &out_int, double &out_double,
                                     std::string &out_str) {
  switch (storage) {
  case QaxonFilterFieldStorage::BOOL:
    out_type = FilterConstraint::INT64;
    out_int = *reinterpret_cast<const bool *>(base) ? 1 : 0;
    return true;
  case QaxonFilterFieldStorage::UINT8:
    out_type = FilterConstraint::INT64;
    out_int = *reinterpret_cast<const uint8_t *>(base);
    return true;
  case QaxonFilterFieldStorage::INT8:
    out_type = FilterConstraint::INT64;
    out_int = *reinterpret_cast<const int8_t *>(base);
    return true;
  case QaxonFilterFieldStorage::UINT16:
    out_type = FilterConstraint::INT64;
    out_int = *reinterpret_cast<const uint16_t *>(base);
    return true;
  case QaxonFilterFieldStorage::INT16:
    out_type = FilterConstraint::INT64;
    out_int = *reinterpret_cast<const int16_t *>(base);
    return true;
  case QaxonFilterFieldStorage::UINT32:
    out_type = FilterConstraint::INT64;
    out_int = *reinterpret_cast<const uint32_t *>(base);
    return true;
  case QaxonFilterFieldStorage::INT32:
    out_type = FilterConstraint::INT64;
    out_int = *reinterpret_cast<const int32_t *>(base);
    return true;
  case QaxonFilterFieldStorage::UINT64:
    out_type = FilterConstraint::INT64;
    out_int = static_cast<int64_t>(*reinterpret_cast<const uint64_t *>(base));
    return true;
  case QaxonFilterFieldStorage::INT64:
    out_type = FilterConstraint::INT64;
    out_int = *reinterpret_cast<const int64_t *>(base);
    return true;
  case QaxonFilterFieldStorage::FLOAT32: {
    float f = 0.0f;
    memcpy(&f, base, sizeof(f));
    out_type = FilterConstraint::DOUBLE;
    out_double = f;
    return true;
  }
  case QaxonFilterFieldStorage::FLOAT64: {
    double d = 0.0;
    memcpy(&d, base, sizeof(d));
    out_type = FilterConstraint::DOUBLE;
    out_double = d;
    return true;
  }
  case QaxonFilterFieldStorage::C_STRING: {
    const char *str = *reinterpret_cast<const char *const *>(base);
    out_type = FilterConstraint::STRING;
    out_str = str ? str : "";
    return true;
  }
  case QaxonFilterFieldStorage::CPP_STRING: {
    const auto *str = reinterpret_cast<const std::string *>(base);
    out_type = FilterConstraint::STRING;
    out_str = *str;
    return true;
  }
  }
  return false;
}

/// Resolve one field path and read its scalar value.
static inline bool qaxon_resolve_field_value(
    const void *ros_message, const QaxonFilterCache &cache,
    const FilterConstraint &constraint, FilterConstraint::ValueType &out_type,
    int64_t &out_int, double &out_double, std::string &out_str) {
  const void *members = cache.root_members;
  const uint8_t *base = static_cast<const uint8_t *>(ros_message);
  if (!members || constraint.path.empty())
    return false;
  for (size_t index = 0; index < constraint.path.size(); ++index) {
    const FilterPathToken &token = constraint.path[index];
    QaxonMemberInfo member;
    if (!qaxon_select_member(cache, members, token.name, member))
      return false;
    const uint8_t *member_ptr = base + member.offset;
    if (member.is_array) {
      if (!token.has_index || !member.get_const_function)
        return false;
      size_t count = member.size_function ? member.size_function(member_ptr)
                                          : member.array_size;
      if (token.index >= count)
        return false;
      const uint8_t *element = static_cast<const uint8_t *>(
          member.get_const_function(member_ptr, token.index));
      if (!element)
        return false;
      if (member.type_id ==
          rosidl_typesupport_introspection_c__ROS_TYPE_MESSAGE) {
        members = qaxon_nested_members(cache, member);
        if (!members)
          return false;
        base = element;
        continue;
      }
      if (index + 1 != constraint.path.size())
        return false;
      QaxonFilterFieldStorage storage;
      if (!qaxon_filter_scalar_storage(member.type_id, cache.use_cpp, storage))
        return false;
      return qaxon_read_scalar(element, storage, out_type, out_int, out_double,
                               out_str);
    }
    if (token.has_index)
      return false;
    if (member.type_id ==
        rosidl_typesupport_introspection_c__ROS_TYPE_MESSAGE) {
      members = qaxon_nested_members(cache, member);
      if (!members)
        return false;
      base = member_ptr;
      continue;
    }
    if (index + 1 != constraint.path.size())
      return false;
    QaxonFilterFieldStorage storage;
    if (!qaxon_filter_scalar_storage(member.type_id, cache.use_cpp, storage))
      return false;
    return qaxon_read_scalar(member_ptr, storage, out_type, out_int, out_double,
                             out_str);
  }
  return false;
}

/// Evaluate a single constraint against a ROS message.
static inline bool evaluate_constraint(const void *ros_message,
                                       const QaxonFilterCache &cache,
                                       const FilterConstraint &c) {
  FilterConstraint::ValueType field_type;
  int64_t field_int = 0;
  double field_double = 0.0;
  std::string field_str;
  if (!qaxon_resolve_field_value(ros_message, cache, c, field_type, field_int,
                                 field_double, field_str))
    return false;
  if (c.value_type == FilterConstraint::STRING ||
      field_type == FilterConstraint::STRING) {
    if (c.value_type != FilterConstraint::STRING ||
        field_type != FilterConstraint::STRING)
      return false;
    int cmp = field_str.compare(c.str_val);
    switch (c.op) {
    case FilterOp::EQ:
      return cmp == 0;
    case FilterOp::NE:
      return cmp != 0;
    case FilterOp::LT:
      return cmp < 0;
    case FilterOp::GT:
      return cmp > 0;
    case FilterOp::LE:
      return cmp <= 0;
    case FilterOp::GE:
      return cmp >= 0;
    }
  } else if (c.value_type == FilterConstraint::DOUBLE ||
             field_type == FilterConstraint::DOUBLE) {
    double fv = (field_type == FilterConstraint::DOUBLE)
                    ? field_double
                    : static_cast<double>(field_int);
    double cv = (c.value_type == FilterConstraint::DOUBLE)
                    ? c.float_val
                    : static_cast<double>(c.int_val);
    switch (c.op) {
    case FilterOp::EQ:
      return fv == cv;
    case FilterOp::NE:
      return fv != cv;
    case FilterOp::LT:
      return fv < cv;
    case FilterOp::GT:
      return fv > cv;
    case FilterOp::LE:
      return fv <= cv;
    case FilterOp::GE:
      return fv >= cv;
    }
  } else {
    switch (c.op) {
    case FilterOp::EQ:
      return field_int == c.int_val;
    case FilterOp::NE:
      return field_int != c.int_val;
    case FilterOp::LT:
      return field_int < c.int_val;
    case FilterOp::GT:
      return field_int > c.int_val;
    case FilterOp::LE:
      return field_int <= c.int_val;
    case FilterOp::GE:
      return field_int >= c.int_val;
    }
  }
  return false;
}

/// Evaluate a parsed filter expression against a deserialized ROS message.
/// Returns true if the message passes the filter (or no filter is set).
static inline bool evaluate_filter(const void *ros_message,
                                   const QaxonFilterCache &cache) {
  if (cache.clauses.empty())
    return true;
  for (const auto &clause : cache.clauses) {
    bool all_match = true;
    for (const auto &c : clause) {
      if (!evaluate_constraint(ros_message, cache, c)) {
        all_match = false;
        break;
      }
    }
    if (all_match)
      return true;
  }
  return false;
}

/// Evaluate a content filter on a serialized CDR sample. Deserializes into a
/// temporary message initialized from the introspection metadata so serialized
/// and dynamic take paths honor the same filters as typed rmw_take.
static inline bool qaxon_filter_accepts_serialized(
    const QaxonFilterCache *cache,
    const message_type_support_callbacks_t *callbacks, const uint8_t *buffer,
    uint32_t length) {
  if (!cache || cache->clauses.empty())
    return true;
  if (!callbacks || cache->message_size == 0)
    return false;
  void *message = malloc(cache->message_size);
  if (!message)
    return false;
  bool initialized = false;
  if (cache->c_members && cache->c_members->init_function) {
    cache->c_members->init_function(message, ROSIDL_RUNTIME_C_MSG_INIT_ALL);
    initialized = true;
  } else if (cache->cpp_members && cache->cpp_members->init_function) {
    cache->cpp_members->init_function(
        message, rosidl_runtime_cpp::MessageInitialization::ALL);
    initialized = true;
  }
  bool accepted = false;
  if (initialized && deserialize_message(callbacks, buffer, length, message)) {
    accepted = evaluate_filter(message, *cache);
  }
  if (initialized) {
    if (cache->c_members && cache->c_members->fini_function) {
      cache->c_members->fini_function(message);
    } else if (cache->cpp_members && cache->cpp_members->fini_function) {
      cache->cpp_members->fini_function(message);
    }
  }
  free(message);
  return accepted;
}

#endif // RMW_QAXON__INTERNAL_HPP_
