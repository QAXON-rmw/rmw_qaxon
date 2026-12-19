#include "rmw_qaxon/internal.hpp"

#include <cerrno>
#include <new>

rmw_guard_condition_t *rmw_create_guard_condition(rmw_context_t *context) {
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(context, NULL);

  rmw_guard_condition_t *gc = rmw_guard_condition_allocate();
  if (!gc) {
    RMW_SET_ERROR_MSG("failed to allocate guard condition");
    return NULL;
  }

  qaxon_guard_condition_data_t *data =
      (qaxon_guard_condition_data_t *)rmw_allocate(
          sizeof(qaxon_guard_condition_data_t));
  if (!data) {
    rmw_guard_condition_free(gc);
    RMW_SET_ERROR_MSG("failed to allocate guard condition data");
    return NULL;
  }

  data->event_fd = -1;
  data->owns_event_fd = true;
  new (&data->triggered) std::atomic_bool(false);

  data->event_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  if (data->event_fd < 0) {
    const int saved_errno = errno;
    rmw_free(data);
    rmw_guard_condition_free(gc);
    RMW_SET_ERROR_MSG_WITH_FORMAT_STRING(
        "eventfd creation failed: %s (errno %d)", strerror(saved_errno),
        saved_errno);
    return NULL;
  }

  gc->implementation_identifier = "rmw_qaxon";
  gc->data = data;
  gc->context = context;
  qaxon_trace_fd_event("create", "guard_condition", data->event_fd, nullptr);
  return gc;
}

bool qaxon_guard_condition_use_dedicated_eventfd(
    rmw_guard_condition_t *guard_condition) {
  if (!guard_condition || !guard_condition->data) {
    return false;
  }
  qaxon_guard_condition_data_t *data =
      (qaxon_guard_condition_data_t *)guard_condition->data;
  if (data->owns_event_fd) {
    return true;
  }

  int fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  if (fd < 0) {
    const int saved_errno = errno;
    RMW_SET_ERROR_MSG_WITH_FORMAT_STRING(
        "dedicated guard eventfd creation failed: %s (errno %d)",
        strerror(saved_errno), saved_errno);
    return false;
  }
  data->event_fd = fd;
  data->owns_event_fd = true;
  data->triggered.store(false, std::memory_order_release);
  qaxon_trace_fd_event("create", "guard_condition_dedicated", data->event_fd,
                       nullptr);
  return true;
}

rmw_ret_t rmw_destroy_guard_condition(rmw_guard_condition_t *guard_condition) {
  if (guard_condition) {
    if (guard_condition->data) {
      qaxon_guard_condition_data_t *data =
          (qaxon_guard_condition_data_t *)guard_condition->data;
      if (data->owns_event_fd && data->event_fd >= 0) {
        qaxon_trace_fd_event("destroy", "guard_condition", data->event_fd,
                             nullptr);
        close(data->event_fd);
      }
      rmw_free(data);
    }
    rmw_guard_condition_free(guard_condition);
  }
  return RMW_RET_OK;
}

rmw_ret_t
rmw_trigger_guard_condition(const rmw_guard_condition_t *guard_condition) {
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(guard_condition, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(guard_condition->data,
                                  RMW_RET_INVALID_ARGUMENT);

  qaxon_guard_condition_data_t *data =
      (qaxon_guard_condition_data_t *)guard_condition->data;
  data->triggered.store(true, std::memory_order_release);
  uint64_t val = 1;
  ssize_t ret = write(data->event_fd, &val, sizeof(val));
  if (ret != (ssize_t)sizeof(val)) {
    const int saved_errno = errno;
    if (saved_errno == EAGAIN) {
      return RMW_RET_OK;
    }
    RMW_SET_ERROR_MSG_WITH_FORMAT_STRING("eventfd signal failed: %s (errno %d)",
                                         strerror(saved_errno), saved_errno);
    return RMW_RET_ERROR;
  }
  return RMW_RET_OK;
}

rmw_ret_t rmw_publisher_event_init(rmw_event_t *rmw_event,
                                   const rmw_publisher_t *publisher,
                                   rmw_event_type_t event_type) {
  if (!rmw_event || !publisher)
    return RMW_RET_INVALID_ARGUMENT;
  qaxon_publisher_data_t *data = (qaxon_publisher_data_t *)publisher->data;
  if (!data)
    return RMW_RET_INVALID_ARGUMENT;

  uint32_t kind = 0;
  switch (event_type) {
  case RMW_EVENT_LIVELINESS_LOST:
    kind = 0;
    break;
  case RMW_EVENT_OFFERED_DEADLINE_MISSED:
    kind = 2;
    break;
  case RMW_EVENT_OFFERED_QOS_INCOMPATIBLE:
    kind = 4;
    break;
  default:
    return RMW_RET_UNSUPPORTED;
  }

  uint64_t handle = qaxon_session_publisher_event_handle(
      data->session_id, data->topic_name, kind);
  bool owns_handle = false;
  if (handle == 0) {
    handle = qaxon_session_create_event(data->session_id, 0, kind);
    owns_handle = true;
  }
  if (handle == 0)
    return RMW_RET_ERROR;

  qaxon_event_data_t *ev =
      (qaxon_event_data_t *)rmw_allocate(sizeof(qaxon_event_data_t));
  if (!ev) {
    if (owns_handle)
      qaxon_session_destroy_event(data->session_id, handle);
    return RMW_RET_BAD_ALLOC;
  }
  ev->session_id = data->session_id;
  ev->event_handle = handle;
  ev->last_count = 0;
  ev->last_alive_count = 0;
  ev->last_not_alive_count = 0;
  ev->owns_handle = owns_handle;

  rmw_event->data = ev;
  rmw_event->event_type = event_type;
  rmw_event->implementation_identifier = rmw_get_implementation_identifier();
  return RMW_RET_OK;
}

rmw_ret_t rmw_subscription_event_init(rmw_event_t *rmw_event,
                                      const rmw_subscription_t *subscription,
                                      rmw_event_type_t event_type) {
  if (!rmw_event || !subscription)
    return RMW_RET_INVALID_ARGUMENT;
  qaxon_subscription_data_t *data =
      (qaxon_subscription_data_t *)subscription->data;
  if (!data)
    return RMW_RET_INVALID_ARGUMENT;

  uint32_t kind = 0;
  switch (event_type) {
  case RMW_EVENT_LIVELINESS_CHANGED:
    kind = 1;
    break;
  case RMW_EVENT_REQUESTED_DEADLINE_MISSED:
    kind = 2;
    break;
  case RMW_EVENT_MESSAGE_LOST:
    kind = 3;
    break;
  case RMW_EVENT_REQUESTED_QOS_INCOMPATIBLE:
    kind = 4;
    break;
  default:
    return RMW_RET_UNSUPPORTED;
  }

  uint64_t handle = qaxon_session_subscription_event_handle(
      data->session_id, data->topic_name, kind);
  bool owns_handle = false;
  if (handle == 0) {
    handle = qaxon_session_create_event(data->session_id, 0, kind);
    owns_handle = true;
  }
  if (handle == 0)
    return RMW_RET_ERROR;

  qaxon_event_data_t *ev =
      (qaxon_event_data_t *)rmw_allocate(sizeof(qaxon_event_data_t));
  if (!ev) {
    if (owns_handle)
      qaxon_session_destroy_event(data->session_id, handle);
    return RMW_RET_BAD_ALLOC;
  }
  ev->session_id = data->session_id;
  ev->event_handle = handle;
  ev->last_count = 0;
  ev->last_alive_count = 0;
  ev->last_not_alive_count = 0;
  ev->owns_handle = owns_handle;

  rmw_event->data = ev;
  rmw_event->event_type = event_type;
  rmw_event->implementation_identifier = rmw_get_implementation_identifier();
  return RMW_RET_OK;
}

rmw_ret_t rmw_subscription_set_content_filter(
    rmw_subscription_t *subscription,
    const rmw_subscription_content_filter_options_t *options) {
  if (!subscription || !options)
    return RMW_RET_INVALID_ARGUMENT;
  auto *sub_data = static_cast<qaxon_subscription_data_t *>(subscription->data);
  uint64_t sid = sub_data->session_id;

  const char *expr =
      options->filter_expression ? options->filter_expression : "";
  const size_t param_count = options->expression_parameters.size;
  if (param_count > 100 ||
      (param_count > 0 && !options->expression_parameters.data))
    return RMW_RET_INVALID_ARGUMENT;
  std::vector<std::string> new_params;
  new_params.reserve(param_count);
  for (size_t i = 0; i < param_count; ++i) {
    const char *value = options->expression_parameters.data[i];
    if (!value)
      return RMW_RET_INVALID_ARGUMENT;
    new_params.emplace_back(value);
  }

  char *new_expression = nullptr;
  if (expr[0] != '\0') {
    new_expression = strdup(expr);
    if (!new_expression)
      return RMW_RET_BAD_ALLOC;
  }

  // Validate and compile the filter before touching the previous local/core
  // state. A malformed expression, unknown field path, or type without
  // introspection is rejected instead of silently delivering unfiltered data.
  QaxonFilterCache *new_cache = nullptr;
  if (new_expression && new_expression[0]) {
    std::string expanded;
    if (!qaxon_expand_filter_parameters(new_expression, new_params, expanded)) {
      free(new_expression);
      return RMW_RET_INVALID_ARGUMENT;
    }
    new_cache = new (std::nothrow) QaxonFilterCache();
    if (!new_cache) {
      free(new_expression);
      return RMW_RET_BAD_ALLOC;
    }
    if (!qaxon_init_filter_cache(sub_data->type_support, *new_cache)) {
      delete new_cache;
      free(new_expression);
      RMW_SET_ERROR_MSG(
          "content filters require introspection type support");
      return RMW_RET_UNSUPPORTED;
    }
    if (!parse_filter_expression(expanded, new_cache->clauses) ||
        !qaxon_validate_filter_cache(*new_cache)) {
      delete new_cache;
      free(new_expression);
      RMW_SET_ERROR_MSG("invalid content filter expression or field path");
      return RMW_RET_INVALID_ARGUMENT;
    }
  }

  std::vector<const char *> param_keys;
  std::vector<const char *> param_values;
  std::vector<std::string> key_storage;
  param_keys.reserve(new_params.size());
  param_values.reserve(new_params.size());
  key_storage.reserve(new_params.size());
  for (size_t i = 0; i < new_params.size(); ++i) {
    key_storage.push_back(std::to_string(i));
    param_keys.push_back(key_storage.back().c_str());
    param_values.push_back(new_params[i].c_str());
  }

  const char *name = "";
  if (qaxon_session_set_content_filter(
          sid, sub_data->topic_name, name, expr,
          param_keys.empty() ? nullptr : param_keys.data(),
          param_values.empty() ? nullptr : param_values.data(),
          new_params.size()) != 0) {
    delete new_cache;
    free(new_expression);
    return RMW_RET_ERROR;
  }

  if (sub_data->content_filter_expression)
    free(sub_data->content_filter_expression);
  sub_data->content_filter_expression = new_expression;
  sub_data->content_filter_parameters = new_params;
  delete static_cast<QaxonFilterCache *>(sub_data->filter_cache);
  sub_data->filter_cache = new_cache;
  return RMW_RET_OK;
}

rmw_ret_t rmw_subscription_get_content_filter(
    const rmw_subscription_t *subscription, rcutils_allocator_t *allocator,
    rmw_subscription_content_filter_options_t *options) {
  if (!subscription || !allocator || !options)
    return RMW_RET_INVALID_ARGUMENT;
  auto *sub_data = static_cast<qaxon_subscription_data_t *>(subscription->data);
  uint64_t sid = sub_data->session_id;
  std::string expression;
  if (sub_data->content_filter_expression) {
    expression = sub_data->content_filter_expression;
  } else {
    uint8_t name_buf[256] = {0};
    uint8_t expr_buf[1024] = {0};
    if (qaxon_session_get_content_filter(sid, sub_data->topic_name, name_buf,
                                         sizeof(name_buf), expr_buf,
                                         sizeof(expr_buf)) != 0)
      return RMW_RET_ERROR;
    expression = reinterpret_cast<const char *>(expr_buf);
  }
  const size_t param_count = sub_data->content_filter_parameters.size();
  if (rcutils_string_array_init(&options->expression_parameters, param_count,
                                allocator) != RCUTILS_RET_OK)
    return RMW_RET_BAD_ALLOC;
  options->filter_expression = static_cast<char *>(
      allocator->allocate(expression.size() + 1, allocator->state));
  if (!options->filter_expression) {
    rcutils_ret_t _rc1 =
        rcutils_string_array_fini(&options->expression_parameters);
    (void)_rc1;
    return RMW_RET_BAD_ALLOC;
  }
  memcpy(options->filter_expression, expression.c_str(), expression.size() + 1);
  for (size_t i = 0; i < param_count; ++i) {
    const std::string &param = sub_data->content_filter_parameters[i];
    char *copy = static_cast<char *>(
        allocator->allocate(param.size() + 1, allocator->state));
    if (!copy) {
      rcutils_ret_t _rc1 =
          rcutils_string_array_fini(&options->expression_parameters);
      allocator->deallocate(options->filter_expression, allocator->state);
      options->filter_expression = nullptr;
      (void)_rc1;
      return RMW_RET_BAD_ALLOC;
    }
    memcpy(copy, param.c_str(), param.size() + 1);
    options->expression_parameters.data[i] = copy;
  }
  return RMW_RET_OK;
}

bool rmw_event_type_is_supported(rmw_event_type_t rmw_event_type) {
  switch (rmw_event_type) {
  case RMW_EVENT_LIVELINESS_LOST:
  case RMW_EVENT_LIVELINESS_CHANGED:
  case RMW_EVENT_REQUESTED_DEADLINE_MISSED:
  case RMW_EVENT_OFFERED_DEADLINE_MISSED:
  case RMW_EVENT_MESSAGE_LOST:
  case RMW_EVENT_OFFERED_QOS_INCOMPATIBLE:
  case RMW_EVENT_REQUESTED_QOS_INCOMPATIBLE:
    return true;
  default:
    return false;
  }
}

rmw_ret_t rmw_event_fini(rmw_event_t *event) {
  if (!event)
    return RMW_RET_INVALID_ARGUMENT;
  if (event->data) {
    qaxon_event_data_t *ev = static_cast<qaxon_event_data_t *>(event->data);
    ev->on_event_callback.store(nullptr, std::memory_order_relaxed);
    qaxon_event_callback_remove(ev->session_id, ev->event_handle);
    if (ev->event_handle != 0 && ev->owns_handle) {
      qaxon_session_destroy_event(ev->session_id, ev->event_handle);
    }
    rmw_free(ev);
  }
  event->data = nullptr;
  event->implementation_identifier = nullptr;
  return RMW_RET_OK;
}

bool rmw_feature_supported(rmw_feature_t feature) {
  switch (feature) {
  case RMW_FEATURE_MESSAGE_INFO_PUBLICATION_SEQUENCE_NUMBER:
  case RMW_FEATURE_MESSAGE_INFO_RECEPTION_SEQUENCE_NUMBER:
    return false;
#ifdef RMW_MIDDLEWARE_SUPPORTS_TYPE_DISCOVERY
  case RMW_MIDDLEWARE_SUPPORTS_TYPE_DISCOVERY:
    return false;
#endif
#ifdef RMW_MIDDLEWARE_CAN_TAKE_DYNAMIC_MESSAGE
  case RMW_MIDDLEWARE_CAN_TAKE_DYNAMIC_MESSAGE:
    return false;
#endif
  default:
    return false;
  }
}
