#include "rmw_qaxon/internal.hpp"

#if __has_include("rmw/dynamic_message_type_support.h")

#include <dlfcn.h>

#include <cstring>
#include <string>

namespace {

using SupportInitFn = rcutils_ret_t (*)(
    rosidl_dynamic_typesupport_serialization_support_impl_t *,
    rosidl_dynamic_typesupport_serialization_support_interface_t *,
    rcutils_allocator_t *,
    rosidl_dynamic_typesupport_serialization_support_t *);
using ZeroSupportFn = rosidl_dynamic_typesupport_serialization_support_t (*)();
using DynamicDeserializeFn = rcutils_ret_t (*)(
    rosidl_dynamic_typesupport_dynamic_data_t *, rcutils_uint8_array_t *);
using FastrtpsImplFn = rcutils_ret_t (*)(
    rcutils_allocator_t *,
    rosidl_dynamic_typesupport_serialization_support_impl_t *);
using FastrtpsInterfaceFn = rcutils_ret_t (*)(
    rcutils_allocator_t *,
    rosidl_dynamic_typesupport_serialization_support_interface_t *);

struct DynamicApi {
  SupportInitFn support_init = nullptr;
  ZeroSupportFn zero_support = nullptr;
  DynamicDeserializeFn deserialize = nullptr;
};

template <typename T> T load_symbol(void *handle, const char *name) {
  return reinterpret_cast<T>(dlsym(handle, name));
}

DynamicApi &dynamic_api() {
  static DynamicApi api = [] {
    DynamicApi loaded;
    void *core =
        dlopen("librosidl_dynamic_typesupport.so", RTLD_NOW | RTLD_LOCAL);
    if (!core) {
      return loaded;
    }
    loaded.support_init = load_symbol<SupportInitFn>(
        core, "rosidl_dynamic_typesupport_serialization_support_init");
    loaded.zero_support =
        load_symbol<ZeroSupportFn>(core, "rosidl_dynamic_typesupport_get_zero_"
                                         "initialized_serialization_support");
    loaded.deserialize = load_symbol<DynamicDeserializeFn>(
        core, "rosidl_dynamic_typesupport_dynamic_data_deserialize");
    return loaded;
  }();
  return api;
}

std::string library_path(const char *name) {
  std::string value(name ? name : "");
  if (value.empty()) {
    return value;
  }
  if (value.find('/') != std::string::npos || value.rfind("lib", 0) == 0 ||
      value.find(".so") != std::string::npos) {
    return value;
  }
  return "lib" + value + ".so";
}

std::string symbol_prefix(const char *name) {
  std::string value(name ? name : "");
  const auto slash = value.find_last_of('/');
  if (slash != std::string::npos) {
    value = value.substr(slash + 1);
  }
  if (value.rfind("lib", 0) == 0) {
    value = value.substr(3);
  }
  const auto suffix = value.find(".so");
  if (suffix != std::string::npos) {
    value = value.substr(0, suffix);
  }
  return value;
}

} // namespace

rmw_ret_t rmw_serialization_support_init(
    const char *serialization_lib_name, rcutils_allocator_t *allocator,
    rosidl_dynamic_typesupport_serialization_support_t *serialization_support) {
  if (!serialization_lib_name || !allocator || !serialization_support) {
    return RMW_RET_INVALID_ARGUMENT;
  }
  DynamicApi &api = dynamic_api();
  if (!api.support_init || !api.zero_support) {
    RMW_SET_ERROR_MSG("rosidl dynamic typesupport core library is unavailable");
    return RMW_RET_UNSUPPORTED;
  }
  const std::string path = library_path(serialization_lib_name);
  void *library = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
  if (!library && path != serialization_lib_name) {
    library = dlopen(serialization_lib_name, RTLD_NOW | RTLD_LOCAL);
  }
  if (!library) {
    RMW_SET_ERROR_MSG("failed to load dynamic serialization library");
    return RMW_RET_ERROR;
  }
  const std::string prefix = symbol_prefix(serialization_lib_name);
  auto impl_fn = load_symbol<FastrtpsImplFn>(
      library, (prefix + "_init_serialization_support_impl").c_str());
  auto interface_fn = load_symbol<FastrtpsInterfaceFn>(
      library, (prefix + "_init_serialization_support_interface").c_str());
  if (!impl_fn || !interface_fn) {
    RMW_SET_ERROR_MSG("dynamic serialization library is missing init symbols");
    return RMW_RET_ERROR;
  }

  auto support = api.zero_support();
  if (impl_fn(allocator, &support.impl) != RCUTILS_RET_OK ||
      interface_fn(allocator, &support.methods) != RCUTILS_RET_OK ||
      api.support_init(&support.impl, &support.methods, allocator, &support) !=
          RCUTILS_RET_OK) {
    RMW_SET_ERROR_MSG("failed to initialize dynamic serialization support");
    return RMW_RET_ERROR;
  }
  *serialization_support = support;
  return RMW_RET_OK;
}

namespace {

rmw_ret_t
take_dynamic(const rmw_subscription_t *subscription,
             rosidl_dynamic_typesupport_dynamic_data_t *dynamic_message,
             bool *taken, rmw_message_info_t *message_info,
             rmw_subscription_allocation_t *allocation) {
  if (!subscription || !dynamic_message || !taken) {
    return RMW_RET_INVALID_ARGUMENT;
  }
  *taken = false;
  DynamicApi &api = dynamic_api();
  if (!api.deserialize) {
    return RMW_RET_UNSUPPORTED;
  }
  rmw_serialized_message_t serialized =
      rmw_get_zero_initialized_serialized_message();
  rcutils_allocator_t allocator = rcutils_get_default_allocator();
  rmw_ret_t ret = rmw_serialized_message_init(&serialized, 65536, &allocator);
  if (ret != RMW_RET_OK) {
    return ret;
  }
  ret = message_info
            ? rmw_take_serialized_message_with_info(
                  subscription, &serialized, taken, message_info, allocation)
            : rmw_take_serialized_message(subscription, &serialized, taken,
                                          allocation);
  if (ret == RMW_RET_OK && *taken) {
    if (api.deserialize(dynamic_message, &serialized) != RCUTILS_RET_OK) {
      *taken = false;
      ret = RMW_RET_ERROR;
      RMW_SET_ERROR_MSG("dynamic message deserialization failed");
    }
  }
  rmw_serialized_message_fini(&serialized);
  return ret;
}

} // namespace

rmw_ret_t rmw_take_dynamic_message(
    const rmw_subscription_t *subscription,
    rosidl_dynamic_typesupport_dynamic_data_t *dynamic_message, bool *taken,
    rmw_subscription_allocation_t *allocation) {
  return take_dynamic(subscription, dynamic_message, taken, nullptr,
                      allocation);
}

rmw_ret_t rmw_take_dynamic_message_with_info(
    const rmw_subscription_t *subscription,
    rosidl_dynamic_typesupport_dynamic_data_t *dynamic_message, bool *taken,
    rmw_message_info_t *message_info,
    rmw_subscription_allocation_t *allocation) {
  return take_dynamic(subscription, dynamic_message, taken, message_info,
                      allocation);
}

#endif
