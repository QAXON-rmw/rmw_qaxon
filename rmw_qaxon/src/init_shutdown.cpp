#include "rmw_qaxon/internal.hpp"

#include <type_traits>

namespace {
template <typename...> struct make_void {
  using type = void;
};
template <typename... Ts> using void_t = typename make_void<Ts...>::type;

template <typename T, typename = void>
struct has_actual_domain_id : std::false_type {};
template <typename T>
struct has_actual_domain_id<
    T, void_t<decltype(std::declval<T &>().actual_domain_id)>>
    : std::true_type {};

template <typename T>
typename std::enable_if<has_actual_domain_id<T>::value>::type
set_actual_domain_id(T &context, size_t domain_id) {
  context.actual_domain_id = domain_id;
}
template <typename T>
typename std::enable_if<!has_actual_domain_id<T>::value>::type
set_actual_domain_id(T &, size_t) {}
} // namespace

rmw_ret_t rmw_init(const rmw_init_options_t *options, rmw_context_t *context) {
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(options, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(context, RMW_RET_INVALID_ARGUMENT);
  if (options->implementation_identifier &&
      strcmp(options->implementation_identifier, "rmw_qaxon") != 0) {
    RMW_SET_ERROR_MSG("implementation identifier mismatch");
    return RMW_RET_INCORRECT_RMW_IMPLEMENTATION;
  }

  int32_t domain_id = 0;
  if (options->domain_id != RMW_DEFAULT_DOMAIN_ID) {
    domain_id = options->domain_id;
  }
  const char *enclave = (options->enclave && options->enclave[0] != '\0')
                            ? options->enclave
                            : "/";
  // ROS_SECURITY_ENCLAVE_OVERRIDE is the standard way for tools that do not
  // pass --enclave to select an enclave explicitly.
  const char *enclave_override = getenv("ROS_SECURITY_ENCLAVE_OVERRIDE");
  if (enclave_override && enclave_override[0] != '\0') {
    enclave = enclave_override;
  }
  // In a SROS2 keystore deployment, use this enclave's certificate/key for
  // transport TLS unless the operator explicitly selected another identity.
  if (getenv("ROS_SECURITY_KEYSTORE") && !getenv("QAXON_TLS_ENCLAVE")) {
    setenv("QAXON_TLS_ENCLAVE", enclave, 0);
  }
  int64_t sid = qaxon_session_create(domain_id);
  if (sid < 0) {
    RMW_SET_ERROR_MSG("qaxon_session_create failed");
    return RMW_RET_ERROR;
  }
  if (qaxon_session_set_enclave((uint64_t)sid, enclave) != 0) {
    qaxon_session_destroy((uint64_t)sid);
    RMW_SET_ERROR_MSG("qaxon_session_set_enclave failed");
    return RMW_RET_ERROR;
  }

  qaxon_context_impl_t *impl =
      (qaxon_context_impl_t *)malloc(sizeof(qaxon_context_impl_t));
  if (!impl) {
    qaxon_session_destroy((uint64_t)sid);
    RMW_SET_ERROR_MSG("failed to allocate context impl");
    return RMW_RET_BAD_ALLOC;
  }
  impl->session_id = (uint64_t)sid;
  impl->shutdown_called = false;
  context->impl = (rmw_context_impl_t *)impl;
  context->implementation_identifier = "rmw_qaxon";
  set_actual_domain_id(*context, static_cast<size_t>(domain_id));
  return RMW_RET_OK;
}

rmw_ret_t rmw_shutdown(rmw_context_t *context) {
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(context, RMW_RET_INVALID_ARGUMENT);
  if (context->impl) {
    auto *impl = (qaxon_context_impl_t *)context->impl;
    if (!impl->shutdown_called &&
        qaxon_session_shutdown(impl->session_id) != 0) {
      RMW_SET_ERROR_MSG("qaxon_session_shutdown failed");
      return RMW_RET_ERROR;
    }
    impl->shutdown_called = true;
  }
  return RMW_RET_OK;
}

rmw_ret_t rmw_context_fini(rmw_context_t *context) {
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(context, RMW_RET_INVALID_ARGUMENT);
  if (!context->impl) {
    return RMW_RET_OK;
  }
  uint64_t sid = get_session_id(context);
  if (sid != 0) {
    qaxon_graph_snapshot_release(sid);
    qaxon_session_destroy(sid);
  }
  free(context->impl);
  *context = rmw_get_zero_initialized_context();
  return RMW_RET_OK;
}

rmw_ret_t rmw_init_options_init(rmw_init_options_t *init_options,
                                rcutils_allocator_t allocator) {
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(init_options, RMW_RET_INVALID_ARGUMENT);
  if (NULL != allocator.allocate) {
    init_options->allocator = allocator;
  }
  init_options->implementation_identifier = "rmw_qaxon";
  init_options->domain_id = RMW_DEFAULT_DOMAIN_ID;
  init_options->enclave = const_cast<char *>("/");
  return RMW_RET_OK;
}

rmw_ret_t rmw_init_options_copy(const rmw_init_options_t *src,
                                rmw_init_options_t *dst) {
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(src, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(dst, RMW_RET_INVALID_ARGUMENT);
  if (dst->implementation_identifier) {
    RMW_SET_ERROR_MSG("dst must be zero-initialized");
    return RMW_RET_INVALID_ARGUMENT;
  }
  *dst = *src;
  if (src->enclave && strcmp(src->enclave, "/") != 0) {
    dst->enclave = strdup(src->enclave);
    if (!dst->enclave) {
      *dst = rmw_get_zero_initialized_init_options();
      return RMW_RET_BAD_ALLOC;
    }
  }
  return RMW_RET_OK;
}

const char *rmw_get_serialization_format(void) { return "cdr"; }

rmw_ret_t rmw_init_options_fini(rmw_init_options_t *init_options) {
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(init_options, RMW_RET_INVALID_ARGUMENT);
  if (init_options->enclave && strcmp(init_options->enclave, "/") != 0) {
    free(init_options->enclave);
    init_options->enclave = NULL;
  }
  return RMW_RET_OK;
}
