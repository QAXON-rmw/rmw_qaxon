#include "rmw_qaxon/internal.hpp"

#include <new>

#include <random>

namespace {
std::atomic<uint64_t> g_client_gid_counter{1};
// Service calls are serialized into the request/response rings immediately.
// Reuse one buffer per calling thread instead of malloc/free for every 64 KiB
// service sample.
thread_local std::vector<uint8_t> g_service_serialize_buffer;
thread_local std::vector<uint8_t> g_service_take_buffer(65536);

// Containerized processes routinely share a PID (usually 1) and session
// handles restart from one, so a PID/session/counter tuple is not unique across
// hosts. Mix a random per-process nonce into the client GID.
uint64_t process_nonce() {
  static const uint64_t nonce = []() {
    std::random_device rd;
    const uint64_t a = (static_cast<uint64_t>(rd()) << 32) ^ rd();
    const uint64_t b = static_cast<uint64_t>(
        std::chrono::steady_clock::now().time_since_epoch().count());
    return a ^ (b + 0x9e3779b97f4a7c15ULL + (a << 6) + (a >> 2));
  }();
  return nonce;
}

void qaxon_make_client_gid(uint64_t session_id, const char *service_name,
                           uint8_t out[16]) {
  const uint64_t counter =
      g_client_gid_counter.fetch_add(1, std::memory_order_relaxed);
  // Session handles restart from one in every process. Include the PID so
  // clients in different ROS processes cannot accidentally share a GID.
  const uint64_t process_session =
      (static_cast<uint64_t>(::getpid()) << 32) ^ session_id;
  uint64_t hash = 1469598103934665603ULL ^ process_session ^ process_nonce();
  if (service_name) {
    for (const unsigned char *p =
             reinterpret_cast<const unsigned char *>(service_name);
         *p != '\0'; ++p) {
      hash ^= *p;
      hash *= 1099511628211ULL;
    }
  }
  hash ^= counter + 0x9e3779b97f4a7c15ULL + (hash << 6) + (hash >> 2);
  const uint64_t low = hash ^ (counter * 0x9e3779b97f4a7c15ULL);
  memcpy(out, &low, sizeof(low));
  memcpy(out + sizeof(low), &hash, sizeof(hash));
}
} // namespace

rmw_service_t *rmw_create_service(
    const rmw_node_t *node, const rosidl_service_type_support_t *type_support,
    const char *service_name, const rmw_qos_profile_t *qos_profile) {
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(node, NULL);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(type_support, NULL);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(service_name, NULL);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(qos_profile, NULL);

  int reliability =
      (qos_profile->reliability == RMW_QOS_POLICY_RELIABILITY_BEST_EFFORT) ? 0
                                                                           : 1;
  int durability =
      (qos_profile->durability == RMW_QOS_POLICY_DURABILITY_TRANSIENT_LOCAL)
          ? 1
          : 0;
  int history_kind =
      (qos_profile->history == RMW_QOS_POLICY_HISTORY_KEEP_ALL) ? 0 : 1;
  int32_t depth = static_cast<int32_t>(qos_profile->depth);
  if (history_kind != 0 && depth <= 0)
    depth = 10;
  qaxon_qos_duration_wire_t deadline =
      qaxon_qos_duration_to_wire(qos_profile->deadline);
  qaxon_qos_duration_wire_t lifespan =
      qaxon_qos_duration_to_wire(qos_profile->lifespan);
  int liveliness = qaxon_qos_liveliness_to_wire(qos_profile->liveliness);
  qaxon_qos_duration_wire_t liveliness_lease =
      qaxon_qos_duration_to_wire(qos_profile->liveliness_lease_duration);

  uint64_t sid = node->data ? ((qaxon_node_data_t *)node->data)->session_id : 0;

  if (sid == 0) {
    RMW_SET_ERROR_MSG("invalid session id in node");
    return NULL;
  }

  std::string type_name = get_service_type_name(type_support);
  qaxon_session_set_node_name(sid, node->name, node->namespace_);
  uint64_t server_token = 0;
  uint64_t initial_seq = 0;
  if (qaxon_session_create_service_with_qos_token(
          sid, service_name, type_name.c_str(), reliability, durability,
          history_kind, depth, deadline.sec, deadline.nsec, lifespan.sec,
          lifespan.nsec, liveliness, liveliness_lease.sec,
          liveliness_lease.nsec, &server_token, &initial_seq) != 0) {
    RMW_SET_ERROR_MSG("qaxon_session_create_service failed");
    return NULL;
  }

  rmw_service_t *svc = rmw_service_allocate();
  if (!svc) {
    qaxon_session_destroy_service_token(sid, service_name, server_token);
    RMW_SET_ERROR_MSG("failed to allocate service");
    return NULL;
  }

  void *service_data_memory = rmw_allocate(sizeof(qaxon_service_data_t));
  if (!service_data_memory) {
    qaxon_session_destroy_service_token(sid, service_name, server_token);
    rmw_service_free(svc);
    RMW_SET_ERROR_MSG("failed to allocate service data");
    return NULL;
  }
  qaxon_service_data_t *data = new (service_data_memory) qaxon_service_data_t();
  data->session_id = sid;
  data->service_name = strdup(service_name);
  if (!data->service_name) {
    data->~qaxon_service_data_t();
    rmw_free(data);
    rmw_service_free(svc);
    qaxon_session_destroy_service_token(sid, service_name, server_token);
    RMW_SET_ERROR_MSG("failed to allocate service name");
    return NULL;
  }
  data->next_seq = initial_seq;
  data->server_token = server_token;
  data->type_support = type_support;
  data->request_callbacks = get_service_msg_callbacks(type_support, true);
  data->response_callbacks = get_service_msg_callbacks(type_support, false);
  data->callback_state = std::make_shared<qaxon_callback_state>();

  int64_t req_efd = qaxon_session_service_request_eventfd(sid, service_name);
  if (req_efd < 0) {
    RMW_SET_ERROR_MSG("failed to get service request eventfd");
    free(data->service_name);
    data->~qaxon_service_data_t();
    rmw_free(data);
    rmw_service_free(svc);
    qaxon_session_destroy_service_token(sid, service_name, server_token);
    return NULL;
  }
  data->request_eventfd = (int)req_efd;
  qaxon_trace_fd_event("create", "service", data->request_eventfd,
                       data->service_name);

  svc->implementation_identifier = "rmw_qaxon";
  svc->service_name = data->service_name;
  svc->data = data;
  return svc;
}

rmw_ret_t rmw_destroy_service(rmw_node_t *node, rmw_service_t *service) {
  (void)node;
  if (service) {
    if (service->data) {
      qaxon_service_data_t *data = (qaxon_service_data_t *)service->data;
      const rmw_ret_t unregister_ret =
          rmw_service_set_on_new_request_callback(service, nullptr, nullptr);
      (void)unregister_ret;
      qaxon_trace_fd_event("destroy", "service", data->request_eventfd,
                           data->service_name);
      qaxon_session_destroy_service_token(data->session_id,
                                          data->service_name,
                                          data->server_token);
      if (data->service_name)
        free(data->service_name);
      data->~qaxon_service_data_t();
      rmw_free(data);
    }
    rmw_service_free(service);
  }
  return RMW_RET_OK;
}

rmw_ret_t rmw_take_request(const rmw_service_t *service,
                           rmw_service_info_t *request_header,
                           void *ros_request, bool *taken) {
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(service, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(request_header, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(ros_request, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(taken, RMW_RET_INVALID_ARGUMENT);

  qaxon_service_data_t *data = (qaxon_service_data_t *)service->data;
  *taken = false;

  const message_type_support_callbacks_t *callbacks = data->request_callbacks;
  if (!callbacks) {
    RMW_SET_ERROR_MSG("failed to get request callbacks");
    return RMW_RET_ERROR;
  }

  if (g_service_take_buffer.size() < 65536)
    g_service_take_buffer.resize(65536);
  uint8_t *buf = g_service_take_buffer.data();
  uint32_t buf_capacity = static_cast<uint32_t>(g_service_take_buffer.size());

  // Retry up to 2 times: handle buffer-too-small and slot-overwritten
  for (int attempt = 0; attempt < 2; attempt++) {
    uint32_t out_len = buf_capacity;
    uint8_t client_gid[16] = {0};
    int64_t request_sequence = 0;
    int ret = qaxon_session_take_request_with_info_token(
        data->session_id, data->service_name, &data->next_seq, buf, &out_len,
        client_gid, &request_sequence, data->server_token);

    if (ret == 0) {
      memset(request_header, 0, sizeof(*request_header));
      memcpy(request_header->request_id.writer_guid, client_gid,
             sizeof(request_header->request_id.writer_guid));
      request_header->request_id.sequence_number = request_sequence;
      if (!deserialize_message(callbacks, buf, out_len, ros_request)) {
        RMW_SET_ERROR_MSG("CDR deserialize request failed");
        *taken = false;
        return RMW_RET_ERROR;
      }
      *taken = true;
      if (data->callback_state) {
        data->callback_state->taken_seq.store(data->next_seq,
                                              std::memory_order_relaxed);
      }
      QAXON_TRACE_ROS(
          "event=service_request service=%s bytes=%u request_seq=%ld",
          data->service_name, out_len, static_cast<long>(request_sequence));
      return RMW_RET_OK;
    }

    if (ret == -2) {
      // Buffer too small — grow the thread-local buffer and retry.
      g_service_take_buffer.resize(out_len);
      buf = g_service_take_buffer.data();
      buf_capacity = out_len;
      continue;
    }

    if (ret == -3) {
      // The writer advanced write_index but has not published the slot length
      // yet. Keep next_seq unchanged so the request is not skipped.
      break;
    }

    if (ret == -1) {
      RMW_SET_ERROR_MSG("qaxon_session_take_request_with_info failed");
      return RMW_RET_ERROR;
    }

    break;
  }

  return RMW_RET_OK;
}

rmw_ret_t rmw_send_response(const rmw_service_t *service,
                            rmw_request_id_t *request_id, void *ros_response) {
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(service, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(request_id, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(ros_response, RMW_RET_INVALID_ARGUMENT);

  qaxon_service_data_t *data = (qaxon_service_data_t *)service->data;

  const message_type_support_callbacks_t *callbacks = data->response_callbacks;
  if (!callbacks) {
    RMW_SET_ERROR_MSG("failed to get response callbacks");
    return RMW_RET_ERROR;
  }

  size_t max_size =
      qaxon_serialized_size_for_message(callbacks, ros_response, 4096);
  if (max_size < 4096)
    max_size = 4096;
  if (max_size >
      static_cast<size_t>(std::numeric_limits<uint32_t>::max()) - 128) {
    RMW_SET_ERROR_MSG("serialized response too large");
    return RMW_RET_ERROR;
  }

  uint32_t buffer_capacity = static_cast<uint32_t>(max_size + 128);
  g_service_serialize_buffer.resize(buffer_capacity);
  uint8_t *buffer = g_service_serialize_buffer.data();

  bool serialized = false;
  uint32_t buffer_length = 0;
  for (int attempts = 0; attempts < 20; attempts++) {
    uint32_t attempt_len = buffer_capacity;
    if (serialize_message(callbacks, ros_response, buffer, &attempt_len)) {
      buffer_length = attempt_len;
      serialized = true;
      break;
    }

    if (buffer_capacity > std::numeric_limits<uint32_t>::max() / 2) {
      RMW_SET_ERROR_MSG("failed to grow response buffer");
      return RMW_RET_BAD_ALLOC;
    }
    buffer_capacity *= 2;
    g_service_serialize_buffer.resize(buffer_capacity);
    buffer = g_service_serialize_buffer.data();
  }
  if (!serialized) {
    RMW_SET_ERROR_MSG("CDR response serialization failed");
    return RMW_RET_ERROR;
  }

  int64_t seq = qaxon_session_send_response_with_info_token(
      data->session_id, data->service_name,
      reinterpret_cast<const uint8_t *>(request_id->writer_guid),
      request_id->sequence_number, buffer, buffer_length, data->server_token);

  if (seq < 0) {
    RMW_SET_ERROR_MSG("qaxon_session_send_response failed");
    return RMW_RET_ERROR;
  }

  QAXON_TRACE_ROS("event=service_response service=%s bytes=%u seq=%ld",
                  data->service_name, buffer_length, static_cast<long>(seq));

  return RMW_RET_OK;
}

rmw_client_t *rmw_create_client(
    const rmw_node_t *node, const rosidl_service_type_support_t *type_support,
    const char *service_name, const rmw_qos_profile_t *qos_profile) {
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(node, NULL);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(type_support, NULL);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(service_name, NULL);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(qos_profile, NULL);

  int reliability =
      (qos_profile->reliability == RMW_QOS_POLICY_RELIABILITY_BEST_EFFORT) ? 0
                                                                           : 1;
  int durability =
      (qos_profile->durability == RMW_QOS_POLICY_DURABILITY_TRANSIENT_LOCAL)
          ? 1
          : 0;
  int history_kind =
      (qos_profile->history == RMW_QOS_POLICY_HISTORY_KEEP_ALL) ? 0 : 1;
  int32_t depth = static_cast<int32_t>(qos_profile->depth);
  if (history_kind != 0 && depth <= 0)
    depth = 10;
  qaxon_qos_duration_wire_t deadline =
      qaxon_qos_duration_to_wire(qos_profile->deadline);
  qaxon_qos_duration_wire_t lifespan =
      qaxon_qos_duration_to_wire(qos_profile->lifespan);
  int liveliness = qaxon_qos_liveliness_to_wire(qos_profile->liveliness);
  qaxon_qos_duration_wire_t liveliness_lease =
      qaxon_qos_duration_to_wire(qos_profile->liveliness_lease_duration);

  uint64_t sid = node->data ? ((qaxon_node_data_t *)node->data)->session_id : 0;
  if (sid == 0) {
    RMW_SET_ERROR_MSG("invalid session id in node");
    return NULL;
  }
  std::string type_name = get_service_type_name(type_support);
  qaxon_session_set_node_name(sid, node->name, node->namespace_);
  if (qaxon_session_create_client_with_qos(
          sid, service_name, type_name.c_str(), reliability, durability,
          history_kind, depth, deadline.sec, deadline.nsec, lifespan.sec,
          lifespan.nsec, liveliness, liveliness_lease.sec,
          liveliness_lease.nsec) != 0) {
    RMW_SET_ERROR_MSG("qaxon_session_create_client failed");
    return NULL;
  }

  rmw_client_t *client = rmw_client_allocate();
  if (!client) {
    qaxon_session_destroy_client(sid, service_name);
    RMW_SET_ERROR_MSG("failed to allocate client");
    return NULL;
  }

  void *client_data_memory = rmw_allocate(sizeof(qaxon_client_data_t));
  if (!client_data_memory) {
    qaxon_session_destroy_client(sid, service_name);
    rmw_client_free(client);
    RMW_SET_ERROR_MSG("failed to allocate client data");
    return NULL;
  }
  qaxon_client_data_t *data = new (client_data_memory) qaxon_client_data_t();
  data->session_id = sid;
  data->service_name = strdup(service_name);
  if (!data->service_name) {
    data->~qaxon_client_data_t();
    rmw_free(data);
    rmw_client_free(client);
    qaxon_session_destroy_client(sid, service_name);
    RMW_SET_ERROR_MSG("failed to allocate service name");
    return NULL;
  }
  data->next_seq = static_cast<uint64_t>(
      qaxon_session_client_initial_seq(sid, service_name));
  data->type_support = type_support;
  data->request_callbacks = get_service_msg_callbacks(type_support, true);
  data->response_callbacks = get_service_msg_callbacks(type_support, false);
  data->callback_state = std::make_shared<qaxon_callback_state>();
  qaxon_make_client_gid(sid, service_name, data->client_gid);

  int64_t res_efd = qaxon_session_service_response_eventfd(sid, service_name);
  if (res_efd < 0) {
    RMW_SET_ERROR_MSG("failed to get client response eventfd");
    free(data->service_name);
    data->~qaxon_client_data_t();
    rmw_free(data);
    rmw_client_free(client);
    qaxon_session_destroy_client(sid, service_name);
    return NULL;
  }
  data->response_eventfd = (int)res_efd;
  qaxon_trace_fd_event("create", "client", data->response_eventfd,
                       data->service_name);

  client->implementation_identifier = "rmw_qaxon";
  client->service_name = data->service_name;
  client->data = data;
  return client;
}

rmw_ret_t rmw_destroy_client(rmw_node_t *node, rmw_client_t *client) {
  (void)node;
  if (client) {
    if (client->data) {
      qaxon_client_data_t *data = (qaxon_client_data_t *)client->data;
      const rmw_ret_t unregister_ret =
          rmw_client_set_on_new_response_callback(client, nullptr, nullptr);
      (void)unregister_ret;
      qaxon_trace_fd_event("destroy", "client", data->response_eventfd,
                           data->service_name);
      qaxon_session_destroy_client(data->session_id, data->service_name);
      if (data->service_name)
        free(data->service_name);
      data->~qaxon_client_data_t();
      rmw_free(data);
    }
    rmw_client_free(client);
  }
  return RMW_RET_OK;
}

rmw_ret_t rmw_send_request(const rmw_client_t *client, const void *ros_request,
                           int64_t *sequence_id) {
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(client, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(ros_request, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(sequence_id, RMW_RET_INVALID_ARGUMENT);

  qaxon_client_data_t *data = (qaxon_client_data_t *)client->data;

  const message_type_support_callbacks_t *callbacks = data->request_callbacks;
  if (!callbacks) {
    RMW_SET_ERROR_MSG("failed to get request callbacks");
    return RMW_RET_ERROR;
  }

  size_t max_size =
      qaxon_serialized_size_for_message(callbacks, ros_request, 4096);
  if (max_size < 4096)
    max_size = 4096;
  if (max_size >
      static_cast<size_t>(std::numeric_limits<uint32_t>::max()) - 128) {
    RMW_SET_ERROR_MSG("serialized request too large");
    return RMW_RET_ERROR;
  }

  uint32_t buffer_capacity = static_cast<uint32_t>(max_size + 128);
  g_service_serialize_buffer.resize(buffer_capacity);
  uint8_t *buffer = g_service_serialize_buffer.data();

  bool serialized = false;
  uint32_t buffer_length = 0;
  for (int attempts = 0; attempts < 20; attempts++) {
    uint32_t attempt_len = buffer_capacity;
    if (serialize_message(callbacks, ros_request, buffer, &attempt_len)) {
      buffer_length = attempt_len;
      serialized = true;
      break;
    }

    if (buffer_capacity > std::numeric_limits<uint32_t>::max() / 2) {
      RMW_SET_ERROR_MSG("failed to grow request buffer");
      return RMW_RET_BAD_ALLOC;
    }
    buffer_capacity *= 2;
    g_service_serialize_buffer.resize(buffer_capacity);
    buffer = g_service_serialize_buffer.data();
  }
  if (!serialized) {
    RMW_SET_ERROR_MSG("CDR request serialization failed");
    return RMW_RET_ERROR;
  }

  int64_t seq = qaxon_session_send_request_with_gid(
      data->session_id, data->service_name, data->client_gid, buffer,
      buffer_length);

  if (seq < 0) {
    RMW_SET_ERROR_MSG("qaxon_session_send_request failed");
    return RMW_RET_ERROR;
  }

  *sequence_id = seq;
  QAXON_TRACE_ROS("event=service_call service=%s bytes=%u seq=%ld",
                  data->service_name, buffer_length, static_cast<long>(seq));
  return RMW_RET_OK;
}

rmw_ret_t rmw_take_response(const rmw_client_t *client,
                            rmw_service_info_t *request_header,
                            void *ros_response, bool *taken) {
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(client, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(request_header, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(ros_response, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(taken, RMW_RET_INVALID_ARGUMENT);

  qaxon_client_data_t *data = (qaxon_client_data_t *)client->data;
  *taken = false;

  const message_type_support_callbacks_t *callbacks = data->response_callbacks;
  if (!callbacks) {
    RMW_SET_ERROR_MSG("failed to get response callbacks");
    return RMW_RET_ERROR;
  }

  if (g_service_take_buffer.size() < 65536)
    g_service_take_buffer.resize(65536);
  uint8_t *buf = g_service_take_buffer.data();
  uint32_t buf_capacity = static_cast<uint32_t>(g_service_take_buffer.size());

  // Retry up to 2 times to handle buffer-too-small without consuming data.
  for (int attempt = 0; attempt < 2; attempt++) {
    uint32_t out_len = buf_capacity;
    int64_t request_sequence = 0;
    int ret = qaxon_session_take_response_for_client(
        data->session_id, data->service_name, &data->next_seq, data->client_gid,
        buf, &out_len, &request_sequence);

    if (ret == 0) {
      memset(request_header, 0, sizeof(*request_header));
      memcpy(request_header->request_id.writer_guid, data->client_gid,
             sizeof(request_header->request_id.writer_guid));
      request_header->request_id.sequence_number = request_sequence;
      if (!deserialize_message(callbacks, buf, out_len, ros_response)) {
        RMW_SET_ERROR_MSG("CDR deserialize response failed");
        *taken = false;
        return RMW_RET_ERROR;
      }
      *taken = true;
      if (data->callback_state) {
        data->callback_state->taken_seq.store(data->next_seq,
                                              std::memory_order_relaxed);
      }
      QAXON_TRACE_ROS(
          "event=service_result service=%s bytes=%u request_seq=%ld",
          data->service_name, out_len, static_cast<long>(request_sequence));
      return RMW_RET_OK;
    }

    if (ret == -2) {
      // Buffer too small — grow the thread-local buffer and retry.
      g_service_take_buffer.resize(out_len);
      buf = g_service_take_buffer.data();
      buf_capacity = out_len;
      continue;
    }

    if (ret == -1) {
      RMW_SET_ERROR_MSG("qaxon_session_take_response_for_client failed");
      return RMW_RET_ERROR;
    }

    if (ret == -3) {
      break;
    }

    break;
  }

  return RMW_RET_OK;
}
