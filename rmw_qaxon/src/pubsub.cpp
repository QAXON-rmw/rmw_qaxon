#include "rmw_qaxon/internal.hpp"

#include <new>

#include <rosidl_runtime_cpp/message_initialization.hpp>
#include <rosidl_typesupport_introspection_cpp/identifier.hpp>
#include <rosidl_typesupport_introspection_cpp/message_introspection.hpp>

namespace {

struct QaxonSerializeCtx {
  const message_type_support_callbacks_t *callbacks;
  const void *message;
};

int qaxon_serialize_into_ring(void *ctx, uint8_t *buffer, uint32_t capacity,
                              uint32_t *written) {
  auto *state = static_cast<QaxonSerializeCtx *>(ctx);
  if (!state || !state->callbacks || !state->message || !written) {
    return -1;
  }
  uint32_t len = capacity;
  if (!serialize_message(state->callbacks, state->message, buffer, &len)) {
    return -1;
  }
  *written = len;
  return 0;
}

struct QaxonDeserializeCtx {
  const message_type_support_callbacks_t *callbacks;
  void *message;
};

int qaxon_deserialize_from_ring(void *ctx, const uint8_t *buffer,
                                uint32_t len) {
  auto *state = static_cast<QaxonDeserializeCtx *>(ctx);
  if (!state || !state->callbacks || !state->message) {
    return 1;
  }
  return deserialize_message(state->callbacks, buffer, len, state->message) ? 0
                                                                            : 1;
}

} // namespace

static const rosidl_typesupport_introspection_cpp::MessageMembers *
loaned_message_members(const rosidl_message_type_support_t *type_support) {
  if (!type_support) {
    return nullptr;
  }
  const rosidl_message_type_support_t *handle = dispatch_message_typesupport(
      type_support,
      rosidl_typesupport_introspection_cpp::typesupport_identifier);
  if (!handle || !handle->data) {
    return nullptr;
  }
  return static_cast<
      const rosidl_typesupport_introspection_cpp::MessageMembers *>(
      handle->data);
}

rmw_publisher_t *rmw_create_publisher(
    const rmw_node_t *node, const rosidl_message_type_support_t *type_support,
    const char *topic_name, const rmw_qos_profile_t *qos_profile,
    const rmw_publisher_options_t *publisher_options) {
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(node, NULL);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(type_support, NULL);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(topic_name, NULL);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(qos_profile, NULL);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(publisher_options, NULL);

  int reliability =
      (qos_profile->reliability == RMW_QOS_POLICY_RELIABILITY_BEST_EFFORT) ? 0
                                                                           : 1;
  int durability =
      (qos_profile->durability == RMW_QOS_POLICY_DURABILITY_TRANSIENT_LOCAL)
          ? 1
          : 0;
  int history_kind =
      (qos_profile->history == RMW_QOS_POLICY_HISTORY_KEEP_ALL) ? 0 : 1;
  int depth = static_cast<int>(qos_profile->depth);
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

  std::string type_name = get_message_type_name(type_support);

  qaxon_session_set_node_name(sid, node->name, node->namespace_);
  uint8_t publisher_gid[16] = {0};
  if (qaxon_session_create_publisher_with_qos_and_gid(
          sid, topic_name, type_name.c_str(), reliability, durability,
          history_kind, depth, deadline.sec, deadline.nsec, lifespan.sec,
          lifespan.nsec, liveliness, liveliness_lease.sec,
          liveliness_lease.nsec, publisher_gid) != 0) {
    RMW_SET_ERROR_MSG("qaxon_session_create_publisher failed");
    return NULL;
  }

  rmw_publisher_t *pub = rmw_publisher_allocate();
  if (!pub) {
    qaxon_session_destroy_publisher(sid, topic_name);
    RMW_SET_ERROR_MSG("failed to allocate publisher");
    return NULL;
  }

  qaxon_publisher_data_t *data =
      (qaxon_publisher_data_t *)rmw_allocate(sizeof(qaxon_publisher_data_t));
  if (!data) {
    qaxon_session_destroy_publisher(sid, topic_name);
    rmw_publisher_free(pub);
    RMW_SET_ERROR_MSG("failed to allocate publisher data");
    return NULL;
  }
  data->session_id = sid;
  data->topic_name = strdup(topic_name);
  data->topic_type = strdup(type_name.c_str());
  if (!data->topic_name || !data->topic_type) {
    if (data->topic_name)
      free(data->topic_name);
    if (data->topic_type)
      free(data->topic_type);
    rmw_free(data);
    rmw_publisher_free(pub);
    qaxon_session_destroy_publisher(sid, topic_name);
    RMW_SET_ERROR_MSG("failed to allocate topic strings");
    return NULL;
  }
  data->type_support = type_support;
  data->callbacks = get_fastrtps_callbacks(type_support);
  memcpy(data->gid, publisher_gid, sizeof(data->gid));

  pub->implementation_identifier = "rmw_qaxon";
  pub->topic_name = data->topic_name;
  pub->data = data;
  pub->options = *publisher_options;
  // Advertise typed loans when the message has an introspection type support.
  // The application writes directly into an initialized message object; the
  // adapter still serializes it on publish (the shared-memory slot transfer is
  // a separate byte loan in the core).
  pub->can_loan_messages = loaned_message_members(type_support) != nullptr;
  return pub;
}

rmw_ret_t
rmw_borrow_loaned_message(const rmw_publisher_t *publisher,
                          const rosidl_message_type_support_t *type_support,
                          void **ros_message) {
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(publisher, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(type_support, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(ros_message, RMW_RET_INVALID_ARGUMENT);
  if (*ros_message != nullptr) {
    RMW_SET_ERROR_MSG("loaned message output must be NULL");
    return RMW_RET_INVALID_ARGUMENT;
  }
  if (!publisher->can_loan_messages) {
    return RMW_RET_UNSUPPORTED;
  }
  const auto *members = loaned_message_members(type_support);
  if (!members || !members->init_function || members->size_of_ == 0) {
    return RMW_RET_UNSUPPORTED;
  }
  void *message = rmw_allocate(members->size_of_);
  if (!message) {
    return RMW_RET_BAD_ALLOC;
  }
  members->init_function(message,
                         rosidl_runtime_cpp::MessageInitialization::ALL);
  *ros_message = message;
  return RMW_RET_OK;
}

rmw_ret_t rmw_publish_loaned_message(const rmw_publisher_t *publisher,
                                     void *ros_message,
                                     rmw_publisher_allocation_t *allocation) {
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(publisher, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(ros_message, RMW_RET_INVALID_ARGUMENT);
  if (!publisher->can_loan_messages) {
    return RMW_RET_UNSUPPORTED;
  }
  return rmw_publish(publisher, ros_message, allocation);
}

rmw_ret_t
rmw_return_loaned_message_from_publisher(const rmw_publisher_t *publisher,
                                         void *loaned_message) {
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(publisher, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(loaned_message, RMW_RET_INVALID_ARGUMENT);
  auto *data = static_cast<qaxon_publisher_data_t *>(publisher->data);
  const auto *members =
      data ? loaned_message_members(data->type_support) : nullptr;
  if (!members || !members->fini_function) {
    return RMW_RET_UNSUPPORTED;
  }
  members->fini_function(loaned_message);
  rmw_free(loaned_message);
  return RMW_RET_OK;
}

rmw_ret_t rmw_take_loaned_message(const rmw_subscription_t *subscription,
                                  void **loaned_message, bool *taken,
                                  rmw_subscription_allocation_t *allocation) {
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(subscription, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(loaned_message, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(taken, RMW_RET_INVALID_ARGUMENT);
  *taken = false;
  if (!subscription->can_loan_messages) {
    return RMW_RET_UNSUPPORTED;
  }
  auto *data = static_cast<qaxon_subscription_data_t *>(subscription->data);
  const auto *members =
      data ? loaned_message_members(data->type_support) : nullptr;
  if (!members || !members->init_function || members->size_of_ == 0) {
    return RMW_RET_UNSUPPORTED;
  }
  void *message = rmw_allocate(members->size_of_);
  if (!message) {
    return RMW_RET_BAD_ALLOC;
  }
  members->init_function(message,
                         rosidl_runtime_cpp::MessageInitialization::ALL);
  bool got = false;
  const rmw_ret_t ret = rmw_take(subscription, message, &got, allocation);
  if (ret != RMW_RET_OK || !got) {
    members->fini_function(message);
    rmw_free(message);
    return ret;
  }
  *loaned_message = message;
  *taken = true;
  return RMW_RET_OK;
}

rmw_ret_t
rmw_take_loaned_message_with_info(const rmw_subscription_t *subscription,
                                  void **loaned_message, bool *taken,
                                  rmw_message_info_t *message_info,
                                  rmw_subscription_allocation_t *allocation) {
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(subscription, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(loaned_message, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(taken, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(message_info, RMW_RET_INVALID_ARGUMENT);
  *taken = false;
  if (!subscription->can_loan_messages) {
    return RMW_RET_UNSUPPORTED;
  }
  auto *data = static_cast<qaxon_subscription_data_t *>(subscription->data);
  const auto *members =
      data ? loaned_message_members(data->type_support) : nullptr;
  if (!members || !members->init_function || members->size_of_ == 0) {
    return RMW_RET_UNSUPPORTED;
  }
  void *message = rmw_allocate(members->size_of_);
  if (!message) {
    return RMW_RET_BAD_ALLOC;
  }
  members->init_function(message,
                         rosidl_runtime_cpp::MessageInitialization::ALL);
  bool got = false;
  const rmw_ret_t ret =
      rmw_take_with_info(subscription, message, &got, message_info, allocation);
  if (ret != RMW_RET_OK || !got) {
    members->fini_function(message);
    rmw_free(message);
    return ret;
  }
  *loaned_message = message;
  *taken = true;
  return RMW_RET_OK;
}

rmw_ret_t rmw_return_loaned_message_from_subscription(
    const rmw_subscription_t *subscription, void *loaned_message) {
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(subscription, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(loaned_message, RMW_RET_INVALID_ARGUMENT);
  auto *data = static_cast<qaxon_subscription_data_t *>(subscription->data);
  const auto *members =
      data ? loaned_message_members(data->type_support) : nullptr;
  if (!members || !members->fini_function) {
    return RMW_RET_UNSUPPORTED;
  }
  members->fini_function(loaned_message);
  rmw_free(loaned_message);
  return RMW_RET_OK;
}

rmw_ret_t rmw_destroy_publisher(rmw_node_t *node, rmw_publisher_t *publisher) {
  (void)node;
  if (publisher) {
    if (publisher->data) {
      qaxon_publisher_data_t *data = (qaxon_publisher_data_t *)publisher->data;
      qaxon_session_destroy_publisher(data->session_id, data->topic_name);
      if (data->topic_name)
        free(data->topic_name);
      if (data->topic_type)
        free(data->topic_type);
      rmw_free(data);
    }
    rmw_publisher_free(publisher);
  }
  return RMW_RET_OK;
}

rmw_subscription_t *rmw_create_subscription(
    const rmw_node_t *node, const rosidl_message_type_support_t *type_support,
    const char *topic_name, const rmw_qos_profile_t *qos_profile,
    const rmw_subscription_options_t *subscription_options) {
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(node, NULL);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(type_support, NULL);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(topic_name, NULL);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(qos_profile, NULL);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(subscription_options, NULL);

  int reliability =
      (qos_profile->reliability == RMW_QOS_POLICY_RELIABILITY_BEST_EFFORT) ? 0
                                                                           : 1;
  int durability =
      (qos_profile->durability == RMW_QOS_POLICY_DURABILITY_TRANSIENT_LOCAL)
          ? 1
          : 0;
  int history_kind =
      (qos_profile->history == RMW_QOS_POLICY_HISTORY_KEEP_ALL) ? 0 : 1;
  int depth = static_cast<int>(qos_profile->depth);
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

  std::string type_name = get_message_type_name(type_support);

  uint64_t initial_seq = 0;
  uint64_t reader_token = 0;
  qaxon_session_set_node_name(sid, node->name, node->namespace_);
  int64_t efd = qaxon_session_create_subscription_with_qos_reader(
      sid, topic_name, type_name.c_str(), reliability, durability, history_kind,
      depth, deadline.sec, deadline.nsec, lifespan.sec, lifespan.nsec,
      liveliness, liveliness_lease.sec, liveliness_lease.nsec, &initial_seq,
      &reader_token);
  if (efd < 0) {
    RMW_SET_ERROR_MSG("qaxon_session_create_subscription failed");
    return NULL;
  }
  rmw_subscription_t *sub = rmw_subscription_allocate();
  if (!sub) {
    qaxon_session_destroy_subscription(sid, topic_name);
    RMW_SET_ERROR_MSG("failed to allocate subscription");
    return NULL;
  }

  void *sub_data_memory = rmw_allocate(sizeof(qaxon_subscription_data_t));
  if (!sub_data_memory) {
    qaxon_session_destroy_subscription(sid, topic_name);
    rmw_subscription_free(sub);
    RMW_SET_ERROR_MSG("failed to allocate subscription data");
    return NULL;
  }
  qaxon_subscription_data_t *data =
      new (sub_data_memory) qaxon_subscription_data_t();
  data->session_id = sid;
  data->topic_name = strdup(topic_name);
  data->topic_type = strdup(type_name.c_str());
  data->content_filter_expression = nullptr;
  data->filter_cache = nullptr;
  data->serialized_type_size = 65536;
  {
    size_t type_size = 0;
    if (data->topic_type &&
        qaxon_session_get_serialized_message_size(sid, data->topic_type,
                                                  &type_size) == 0 &&
        type_size > data->serialized_type_size) {
      data->serialized_type_size = type_size;
    }
  }
  data->callback_state = std::make_shared<qaxon_callback_state>();
  if (!data->topic_name || !data->topic_type) {
    if (data->topic_name)
      free(data->topic_name);
    if (data->topic_type)
      free(data->topic_type);
    data->~qaxon_subscription_data_t();
    rmw_free(data);
    rmw_subscription_free(sub);
    qaxon_session_destroy_subscription(sid, topic_name);
    RMW_SET_ERROR_MSG("failed to allocate topic strings");
    return NULL;
  }
  data->next_seq = initial_seq;
  data->last_start_seq = 0;
  data->reader_token = reader_token;
  data->eventfd = (int)efd;
  data->type_support = type_support;
  data->callbacks = get_fastrtps_callbacks(type_support);
  qaxon_trace_fd_event("create", "subscription", data->eventfd,
                       data->topic_name);

  sub->implementation_identifier = "rmw_qaxon";
  sub->topic_name = data->topic_name;
  sub->data = data;
  sub->options = *subscription_options;
  sub->can_loan_messages = loaned_message_members(type_support) != nullptr;
  return sub;
}

rmw_ret_t rmw_destroy_subscription(rmw_node_t *node,
                                   rmw_subscription_t *subscription) {
  (void)node;
  if (subscription) {
    if (subscription->data) {
      qaxon_subscription_data_t *data =
          (qaxon_subscription_data_t *)subscription->data;
      const rmw_ret_t unregister_ret =
          rmw_subscription_set_on_new_message_callback(subscription, nullptr,
                                                       nullptr);
      (void)unregister_ret;
      qaxon_trace_fd_event("destroy", "subscription", data->eventfd,
                           data->topic_name);
      if (data->reader_token != 0) {
        const int32_t unregister_reader_ret = qaxon_session_unregister_reader(
            data->session_id, data->topic_name, data->reader_token);
        (void)unregister_reader_ret;
      }
      qaxon_session_destroy_subscription(data->session_id, data->topic_name);
      if (data->topic_name)
        free(data->topic_name);
      if (data->topic_type)
        free(data->topic_type);
      if (data->content_filter_expression)
        free(data->content_filter_expression);
      delete static_cast<QaxonFilterCache *>(data->filter_cache);
      data->~qaxon_subscription_data_t();
      rmw_free(data);
    }
    rmw_subscription_free(subscription);
  }
  return RMW_RET_OK;
}

rmw_ret_t rmw_publish(const rmw_publisher_t *publisher, const void *ros_message,
                      rmw_publisher_allocation_t *allocation) {
  (void)allocation;
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(publisher, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(ros_message, RMW_RET_INVALID_ARGUMENT);

  qaxon_publisher_data_t *data = (qaxon_publisher_data_t *)publisher->data;

  const message_type_support_callbacks_t *callbacks = data->callbacks;
  if (!callbacks) {
    RMW_SET_ERROR_MSG("publisher has no FastRTPS callbacks");
    return RMW_RET_ERROR;
  }

  // Serialize straight into a reserved ring slot when the exact size fits one
  // slot. This avoids the thread-local buffer plus its copy into shared
  // memory. The core falls back for multi-slot, remote, or transient-local
  // topics; this call then repeats below with the normal path.
  if (callbacks->get_serialized_size) {
    size_t exact_size = 0;
    try {
      exact_size = callbacks->get_serialized_size(ros_message);
    } catch (...) {
      exact_size = 0;
    }
    if (exact_size > 0 &&
        exact_size + 128 <=
            static_cast<size_t>(std::numeric_limits<uint32_t>::max())) {
      const uint32_t direct_capacity = static_cast<uint32_t>(exact_size + 128);
      QaxonSerializeCtx direct_ctx{callbacks, ros_message};
      int64_t direct_seq = 0;
      if (qaxon_session_publish_direct(
              data->session_id, data->topic_name, data->gid, direct_capacity,
              qaxon_serialize_into_ring, &direct_ctx, &direct_seq) == 0) {
        QAXON_TRACE_ROS("event=publish_direct topic=%s bytes=%u seq=%ld",
                        data->topic_name, static_cast<unsigned>(exact_size),
                        static_cast<long>(direct_seq));
        return RMW_RET_OK;
      }
    }
  }

  // The type-support callback is exact when available and falls back to the
  // type maximum. The previous extra FFI lookup ran on every publish even
  // though the value is type-constant.
  size_t max_size =
      qaxon_serialized_size_for_message(callbacks, ros_message, 65536);
  if (max_size < 65536) {
    max_size = 65536;
  }
  if (max_size >
      static_cast<size_t>(std::numeric_limits<uint32_t>::max()) - 128) {
    RMW_SET_ERROR_MSG("serialized message too large");
    return RMW_RET_ERROR;
  }

  // Reuse one buffer per publishing thread. Allocating and zeroing a fresh
  // buffer for every sample is visible in latency at high publish rates.
  thread_local std::vector<uint8_t> serialization_buffer;
  try {
    serialization_buffer.resize(static_cast<size_t>(max_size) + 128);
  } catch (const std::bad_alloc &) {
    RMW_SET_ERROR_MSG("failed to allocate serialization buffer");
    return RMW_RET_BAD_ALLOC;
  }

  bool serialized = false;
  uint32_t buffer_length = 0;
  for (int attempts = 0; attempts < 20; attempts++) {
    uint32_t attempt_len = static_cast<uint32_t>(serialization_buffer.size());
    if (serialize_message(callbacks, ros_message, serialization_buffer.data(),
                          &attempt_len)) {
      buffer_length = attempt_len;
      serialized = true;
      break;
    }

    const size_t next_capacity =
        static_cast<size_t>(serialization_buffer.size()) * 2;
    if (next_capacity <= serialization_buffer.size() ||
        next_capacity >
            static_cast<size_t>(std::numeric_limits<uint32_t>::max())) {
      RMW_SET_ERROR_MSG("serialized message too large");
      return RMW_RET_BAD_ALLOC;
    }
    try {
      serialization_buffer.resize(next_capacity);
    } catch (const std::bad_alloc &) {
      RMW_SET_ERROR_MSG("failed to grow serialization buffer");
      return RMW_RET_BAD_ALLOC;
    }
  }
  if (!serialized) {
    RMW_SET_ERROR_MSG("CDR serialization failed");
    return RMW_RET_ERROR;
  }

  int64_t seq = qaxon_session_publish_with_gid(
      data->session_id, data->topic_name, data->gid,
      serialization_buffer.data(), buffer_length);

  if (seq < 0) {
    RMW_SET_ERROR_MSG("qaxon_session_publish failed");
    return RMW_RET_ERROR;
  }

  QAXON_TRACE_ROS("event=publish topic=%s bytes=%u seq=%ld", data->topic_name,
                  buffer_length, static_cast<long>(seq));

  return RMW_RET_OK;
}

rmw_ret_t rmw_publish_serialized_message(
    const rmw_publisher_t *publisher,
    const rmw_serialized_message_t *serialized_message,
    rmw_publisher_allocation_t *allocation) {
  (void)allocation;
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(publisher, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(serialized_message, RMW_RET_INVALID_ARGUMENT);

  qaxon_publisher_data_t *data = (qaxon_publisher_data_t *)publisher->data;

  int64_t seq = qaxon_session_publish_with_gid(
      data->session_id, data->topic_name, data->gid,
      serialized_message->buffer, serialized_message->buffer_length);

  if (seq < 0) {
    RMW_SET_ERROR_MSG("qaxon_session_publish failed");
    return RMW_RET_ERROR;
  }

  return RMW_RET_OK;
}

rmw_ret_t rmw_take(const rmw_subscription_t *subscription, void *ros_message,
                   bool *taken, rmw_subscription_allocation_t *allocation) {
  (void)allocation;
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(subscription, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(ros_message, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(taken, RMW_RET_INVALID_ARGUMENT);

  qaxon_subscription_data_t *data =
      (qaxon_subscription_data_t *)subscription->data;
  *taken = false;

  const message_type_support_callbacks_t *callbacks = data->callbacks;
  if (!callbacks) {
    RMW_SET_ERROR_MSG("subscription has no FastRTPS callbacks");
    return RMW_RET_ERROR;
  }

  // The filter is parsed when it is installed, not on every take. The
  // serialized type maximum is also resolved once at subscription creation.
  auto *filter_cache = static_cast<QaxonFilterCache *>(data->filter_cache);
  const bool has_filter =
      filter_cache != nullptr && !filter_cache->clauses.empty();

  // Try deserializing directly from a single-slot ring view. Content filters
  // still use the copying path because they need the deserialized message
  // after a successful take.
  if (!has_filter) {
    uint64_t direct_seq = data->next_seq;
    uint64_t direct_start = 0;
    uint32_t direct_size = 0;
    QaxonDeserializeCtx direct_ctx{callbacks, ros_message};
    const int direct_ret =
        data->reader_token != 0
            ? qaxon_session_take_direct_reader(
                  data->session_id, data->topic_name, &direct_seq,
                  &direct_start, &direct_size, qaxon_deserialize_from_ring,
                  &direct_ctx, data->reader_token)
            : qaxon_session_take_direct(
                  data->session_id, data->topic_name, &direct_seq,
                  &direct_start, &direct_size, qaxon_deserialize_from_ring,
                  &direct_ctx);
    if (direct_ret == 0) {
      data->next_seq = direct_seq;
      data->last_start_seq = direct_start;
      *taken = true;
      if (data->callback_state) {
        data->callback_state->taken_seq.store(data->next_seq,
                                              std::memory_order_relaxed);
      }
      QAXON_TRACE_ROS("event=take_direct topic=%s bytes=%u next_seq=%lu",
                      data->topic_name, static_cast<unsigned>(direct_size),
                      static_cast<unsigned long>(data->next_seq));
      return RMW_RET_OK;
    }
    if (direct_ret == 1) {
      return RMW_RET_OK;
    }
    if (direct_ret == 2) {
      // The core may have skipped an undeliverable sample and advanced the
      // cursor; a multi-slot fallback leaves it unchanged.
      data->next_seq = direct_seq;
      if (direct_start != 0) {
        data->last_start_seq = direct_start;
      }
    }
  }

  // Reuse one receive buffer per taking thread; a fresh 64 KiB+ allocation per
  // take is avoidable overhead in the hot receive path. Start from the largest
  // capacity this thread has already needed: large images otherwise retry the
  // size probe on every single take.
  thread_local std::vector<uint8_t> receive_buffer;
  size_t expected_size =
      data->serialized_type_size > 65536 ? data->serialized_type_size : 65536;
  if (receive_buffer.size() > expected_size) {
    expected_size = receive_buffer.size();
  }
  try {
    receive_buffer.resize(expected_size);
  } catch (const std::bad_alloc &) {
    RMW_SET_ERROR_MSG("failed to allocate receive buffer");
    return RMW_RET_BAD_ALLOC;
  }
  uint32_t out_len = static_cast<uint32_t>(expected_size);
  uint8_t *buf = receive_buffer.data();

  // Retry loop: take messages until one passes the content filter. The take
  // call itself reports empty (-3); the old data_available pre-check doubled
  // the session lookups on every received sample.
  for (int attempts = 0; attempts < 1024; attempts++) {
    int ret = -1;
    for (int resize_attempt = 0; resize_attempt < 8; ++resize_attempt) {
      out_len = static_cast<uint32_t>(expected_size);
      ret = data->reader_token != 0
                ? qaxon_session_take_next_reader(
                      data->session_id, data->topic_name, &data->next_seq,
                      &data->last_start_seq, buf, &out_len, data->reader_token)
                : qaxon_session_take_next(data->session_id, data->topic_name,
                                          &data->next_seq,
                                          &data->last_start_seq, buf, &out_len);
      if (ret == 0) {
        break;
      }
      if (out_len <= expected_size) {
        break;
      }

      expected_size = out_len;
      try {
        receive_buffer.resize(expected_size);
      } catch (const std::bad_alloc &) {
        RMW_SET_ERROR_MSG("failed to grow receive buffer");
        return RMW_RET_BAD_ALLOC;
      }
      // Remember the size per subscription too; another thread may take this
      // subscription next with its own smaller thread-local buffer.
      data->serialized_type_size = expected_size;
      buf = receive_buffer.data();
    }
    if (ret == -1) {
      RMW_SET_ERROR_MSG("qaxon_session_take_next failed");
      return RMW_RET_ERROR;
    }
    if (ret == -2) {
      RMW_SET_ERROR_MSG(
          "serialized message larger than maximum supported buffer");
      return RMW_RET_ERROR;
    }
    if (ret == -4) {
      continue; // skipped an expired/incompatible/corrupt sample
    }
    if (ret == -3) {
      break; // no data or slot still being written
    }

    // Deserialize
    if (!deserialize_message(callbacks, buf, out_len, ros_message)) {
      // Deserialization failed — skip this message
      continue;
    }

    // Evaluate content filter
    if (has_filter && !evaluate_filter(ros_message, *filter_cache)) {
      // Filter failed — try next message
      continue;
    }

    // Message accepted
    *taken = true;
    if (data->callback_state) {
      data->callback_state->taken_seq.store(data->next_seq,
                                            std::memory_order_relaxed);
    }
    QAXON_TRACE_ROS("event=take topic=%s bytes=%u next_seq=%lu",
                    data->topic_name, out_len,
                    static_cast<unsigned long>(data->next_seq));
    break;
  }

  return RMW_RET_OK; // No data is not an error
}

rmw_ret_t
rmw_take_serialized_message(const rmw_subscription_t *subscription,
                            rmw_serialized_message_t *serialized_message,
                            bool *taken,
                            rmw_subscription_allocation_t *allocation) {
  (void)allocation;
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(subscription, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(serialized_message, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(taken, RMW_RET_INVALID_ARGUMENT);

  qaxon_subscription_data_t *data =
      (qaxon_subscription_data_t *)subscription->data;
  *taken = false;

  size_t expected_size =
      data->serialized_type_size > 65536 ? data->serialized_type_size : 65536;
  if (serialized_message->buffer_capacity > expected_size) {
    expected_size = serialized_message->buffer_capacity;
  }

  rmw_ret_t r = qaxon_ensure_serialized_message_capacity(serialized_message,
                                                         expected_size);
  if (r != RMW_RET_OK)
    return r;
  serialized_message->buffer_length = 0;

  auto *filter_cache = static_cast<QaxonFilterCache *>(data->filter_cache);
  const bool has_filter =
      filter_cache != nullptr && !filter_cache->clauses.empty();
  for (int attempts = 0; attempts < 1024; ++attempts) {
    int ret = -1;
    uint32_t actual_len = 0;
    for (int resize_attempt = 0; resize_attempt < 8; ++resize_attempt) {
      actual_len = static_cast<uint32_t>(expected_size);
      ret =
          data->reader_token != 0
              ? qaxon_session_take_next_reader(
                    data->session_id, data->topic_name, &data->next_seq,
                    &data->last_start_seq, serialized_message->buffer,
                    &actual_len, data->reader_token)
              : qaxon_session_take_next(data->session_id, data->topic_name,
                                        &data->next_seq, &data->last_start_seq,
                                        serialized_message->buffer,
                                        &actual_len);
      if (ret == 0) {
        break;
      }
      if (actual_len <= expected_size) {
        break;
      }
      expected_size = actual_len;
      r = qaxon_ensure_serialized_message_capacity(serialized_message,
                                                   expected_size);
      if (r != RMW_RET_OK)
        return r;
      data->serialized_type_size = expected_size;
    }

    if (ret == -1) {
      serialized_message->buffer_length = 0;
      RMW_SET_ERROR_MSG("qaxon_session_take_next failed");
      return RMW_RET_ERROR;
    }
    if (ret == -2) {
      serialized_message->buffer_length = 0;
      RMW_SET_ERROR_MSG(
          "serialized message larger than maximum supported buffer");
      return RMW_RET_ERROR;
    }
    if (ret == -4) {
      continue; // skipped an expired/incompatible/corrupt sample
    }
    if (ret == -3) {
      break; // no data or slot still being written
    }
    if (has_filter &&
        !qaxon_filter_accepts_serialized(filter_cache, data->callbacks,
                                         serialized_message->buffer,
                                         actual_len)) {
      continue; // filtered out — try the next queued sample
    }
    serialized_message->buffer_length = actual_len;
    *taken = true;
    if (data->callback_state) {
      data->callback_state->taken_seq.store(data->next_seq,
                                            std::memory_order_relaxed);
    }
    return RMW_RET_OK;
  }

  serialized_message->buffer_length = 0;
  *taken = false;
  return RMW_RET_OK;
}

rmw_ret_t rmw_take_with_info(const rmw_subscription_t *subscription,
                             void *ros_message, bool *taken,
                             rmw_message_info_t *message_info,
                             rmw_subscription_allocation_t *allocation) {
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(message_info, RMW_RET_INVALID_ARGUMENT);
  memset(message_info, 0, sizeof(*message_info));
  rmw_ret_t ret = rmw_take(subscription, ros_message, taken, allocation);
  if (ret == RMW_RET_OK && *taken) {
    auto now = std::chrono::system_clock::now();
    auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                  now.time_since_epoch())
                  .count();
    message_info->received_timestamp = ns;
    message_info->from_intra_process = false;
    qaxon_subscription_data_t *data =
        (qaxon_subscription_data_t *)subscription->data;
    // The per-sequence publisher GID and wall-clock publish timestamp are the
    // real values recorded by the producing session (falling back to the
    // topic-level GID / receive time when unavailable, e.g. for remote
    // samples that do not carry them on the wire).
    int64_t source_ts = 0;
    uint8_t gid[16] = {};
    if (qaxon_session_message_metadata(data->session_id, data->topic_name,
                                       data->last_start_seq, &source_ts,
                                       gid) == 0 &&
        source_ts > 0) {
      message_info->source_timestamp = source_ts;
    } else {
      message_info->source_timestamp = ns;
    }
    message_info->publication_sequence_number = data->last_start_seq;
    message_info->reception_sequence_number = data->last_start_seq;
    message_info->publisher_gid.implementation_identifier = "rmw_qaxon";
    memcpy(message_info->publisher_gid.data, gid,
           std::min(sizeof(gid), sizeof(message_info->publisher_gid.data)));
  }
  return ret;
}

rmw_ret_t rmw_take_sequence(const rmw_subscription_t *subscription,
                            size_t count,
                            rmw_message_sequence_t *message_sequence,
                            rmw_message_info_sequence_t *message_info_sequence,
                            size_t *taken,
                            rmw_subscription_allocation_t *allocation) {
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(subscription, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(message_sequence, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(message_info_sequence,
                                  RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(taken, RMW_RET_INVALID_ARGUMENT);

  if (count == 0 || message_sequence->capacity < count ||
      message_info_sequence->capacity < count || !message_sequence->data ||
      !message_info_sequence->data) {
    return RMW_RET_INVALID_ARGUMENT;
  }

  *taken = 0;
  message_sequence->size = 0;
  message_info_sequence->size = 0;

  for (size_t i = 0; i < count; ++i) {
    if (!message_sequence->data[i]) {
      return RMW_RET_INVALID_ARGUMENT;
    }

    bool one_taken = false;
    rmw_ret_t ret =
        rmw_take_with_info(subscription, message_sequence->data[i], &one_taken,
                           &message_info_sequence->data[i], allocation);
    if (ret != RMW_RET_OK) {
      return ret;
    }
    if (!one_taken) {
      break;
    }

    ++(*taken);
    message_sequence->size = *taken;
    message_info_sequence->size = *taken;
  }

  return RMW_RET_OK;
}
