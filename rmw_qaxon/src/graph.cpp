#include "rmw_qaxon/internal.hpp"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

namespace {

struct GraphSnapshot {
  uint64_t generation = 0;
  bool topics_loaded = false;
  bool services_loaded = false;
  bool nodes_loaded = false;
  std::vector<std::pair<std::string, std::string>> topics;
  std::vector<std::pair<std::string, std::string>> services;
  std::vector<std::tuple<std::string, std::string, std::string>> nodes;
  std::unordered_map<std::string, uint32_t> publisher_counts;
  std::unordered_map<std::string, uint32_t> subscriber_counts;
};

std::mutex g_graph_mutex;
std::unordered_map<uint64_t, GraphSnapshot> g_graph_snapshots;

GraphSnapshot &graph_snapshot_locked(uint64_t session_id) {
  const uint64_t generation = qaxon_session_graph_generation(session_id);
  GraphSnapshot &snapshot = g_graph_snapshots[session_id];
  if (snapshot.generation != generation) {
    snapshot = GraphSnapshot{};
    snapshot.generation = generation;
  }
  return snapshot;
}

} // namespace

static rmw_ret_t qaxon_fetch_graph_buffer(
    int32_t (*query_fn)(uint64_t, uint8_t *, uint32_t, uint32_t *),
    uint64_t session_id, std::vector<uint8_t> &buf, uint32_t *count) {
  size_t capacity = 65536;
  constexpr size_t kMaxGraphBuffer = 16 * 1024 * 1024;
  while (capacity <= kMaxGraphBuffer) {
    buf.assign(capacity, 0);
    *count = 0;
    int32_t ret = query_fn(session_id, buf.data(),
                           static_cast<uint32_t>(buf.size()), count);
    if (ret == 0)
      return RMW_RET_OK;
    if (ret != -2)
      return RMW_RET_ERROR;
    capacity *= 2;
  }
  return RMW_RET_ERROR;
}

static bool qaxon_next_c_string(const uint8_t *&p, const uint8_t *end,
                                const char *&value, size_t &len) {
  if (p >= end)
    return false;
  const void *nul = memchr(p, 0, static_cast<size_t>(end - p));
  if (!nul)
    return false;
  value = reinterpret_cast<const char *>(p);
  len = static_cast<const uint8_t *>(nul) - p;
  p = static_cast<const uint8_t *>(nul) + 1;
  return true;
}

static void ensure_topics_locked(uint64_t session_id, GraphSnapshot &snapshot) {
  if (snapshot.topics_loaded)
    return;
  snapshot.topics.clear();
  std::vector<uint8_t> names_buf;
  uint32_t names_count = 0;
  if (qaxon_fetch_graph_buffer(qaxon_session_get_topic_names_and_types,
                               session_id, names_buf,
                               &names_count) == RMW_RET_OK) {
    const uint8_t *p = names_buf.data();
    const uint8_t *end = names_buf.data() + names_buf.size();
    for (uint32_t i = 0; i < names_count; ++i) {
      const char *topic_name = nullptr;
      const char *topic_type = nullptr;
      size_t name_len = 0;
      size_t type_len = 0;
      if (!qaxon_next_c_string(p, end, topic_name, name_len) ||
          !qaxon_next_c_string(p, end, topic_type, type_len)) {
        break;
      }
      snapshot.topics.emplace_back(std::string(topic_name, name_len),
                                   std::string(topic_type, type_len));
    }
    std::sort(snapshot.topics.begin(), snapshot.topics.end());
    snapshot.topics_loaded = true;
    return;
  }
  // Fallback for a core that predates the paired query.
  if (qaxon_fetch_graph_buffer(qaxon_session_get_topic_names, session_id,
                               names_buf, &names_count) != RMW_RET_OK)
    return;
  const uint8_t *p = names_buf.data();
  const uint8_t *end = names_buf.data() + names_buf.size();
  for (uint32_t i = 0; i < names_count; ++i) {
    const char *topic_name = nullptr;
    size_t len = 0;
    if (!qaxon_next_c_string(p, end, topic_name, len))
      break;
    std::string name(topic_name, len);
    char *topic_type = qaxon_session_get_topic_type(session_id, name.c_str());
    snapshot.topics.emplace_back(name, topic_type ? topic_type : "unknown");
    if (topic_type)
      free(topic_type);
  }
  std::sort(snapshot.topics.begin(), snapshot.topics.end());
  snapshot.topics_loaded = true;
}

static void ensure_services_locked(uint64_t session_id,
                                   GraphSnapshot &snapshot) {
  if (snapshot.services_loaded)
    return;
  snapshot.services.clear();
  size_t count = 0;
  char **names = nullptr;
  char **types = nullptr;
  if (qaxon_session_get_service_names_and_types(session_id, &count, &names,
                                                &types) != 0)
    return;
  for (size_t i = 0; i < count; ++i) {
    snapshot.services.emplace_back(names[i] ? names[i] : "",
                                   types[i] ? types[i] : "unknown");
  }
  for (size_t i = 0; i < count; ++i) {
    std::free(names[i]);
    std::free(types[i]);
  }
  std::free(names);
  std::free(types);
  std::sort(snapshot.services.begin(), snapshot.services.end());
  snapshot.services_loaded = true;
}

static void ensure_nodes_locked(uint64_t session_id, GraphSnapshot &snapshot) {
  if (snapshot.nodes_loaded)
    return;
  snapshot.nodes.clear();
  std::vector<uint8_t> buf;
  uint32_t count = 0;
  if (qaxon_fetch_graph_buffer(qaxon_session_get_node_names_with_enclaves,
                               session_id, buf, &count) != RMW_RET_OK)
    return;
  const uint8_t *p = buf.data();
  const uint8_t *end = buf.data() + buf.size();
  for (uint32_t i = 0; i < count; ++i) {
    const char *name = nullptr;
    const char *node_namespace = nullptr;
    const char *enclave = nullptr;
    size_t name_len = 0;
    size_t namespace_len = 0;
    size_t enclave_len = 0;
    if (!qaxon_next_c_string(p, end, name, name_len) ||
        !qaxon_next_c_string(p, end, node_namespace, namespace_len) ||
        !qaxon_next_c_string(p, end, enclave, enclave_len))
      break;
    snapshot.nodes.emplace_back(std::string(name, name_len),
                                std::string(node_namespace, namespace_len),
                                std::string(enclave, enclave_len));
  }
  snapshot.nodes_loaded = true;
}

rmw_ret_t rmw_get_node_names(const rmw_node_t *node,
                             rcutils_string_array_t *node_names,
                             rcutils_string_array_t *node_namespaces) {
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(node, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(node_names, RMW_RET_INVALID_ARGUMENT);

  uint64_t session_id =
      node->data ? ((qaxon_node_data_t *)node->data)->session_id : 0;

  std::vector<std::tuple<std::string, std::string, std::string>> nodes;
  {
    std::lock_guard<std::mutex> lock(g_graph_mutex);
    GraphSnapshot &snapshot = graph_snapshot_locked(session_id);
    ensure_nodes_locked(session_id, snapshot);
    nodes = snapshot.nodes;
  }

  const uint32_t count = static_cast<uint32_t>(nodes.size());
  rcutils_allocator_t alloc = rcutils_get_default_allocator();
  if (rcutils_string_array_init(node_names, count, &alloc) != RCUTILS_RET_OK) {
    return RMW_RET_BAD_ALLOC;
  }
  if (node_namespaces) {
    if (rcutils_string_array_init(node_namespaces, count, &alloc) !=
        RCUTILS_RET_OK) {
      rcutils_ret_t _rc = rcutils_string_array_fini(node_names);
      (void)_rc;
      return RMW_RET_BAD_ALLOC;
    }
  }

  for (uint32_t i = 0; i < count; ++i) {
    node_names->data[i] = strdup(std::get<0>(nodes[i]).c_str());
    if (node_namespaces) {
      node_namespaces->data[i] = strdup(std::get<1>(nodes[i]).c_str());
    }
    if (!node_names->data[i] ||
        (node_namespaces && !node_namespaces->data[i])) {
      if (node_namespaces) {
        rcutils_ret_t _rc1 = rcutils_string_array_fini(node_namespaces);
        (void)_rc1;
      }
      rcutils_ret_t _rc2 = rcutils_string_array_fini(node_names);
      (void)_rc2;
      return RMW_RET_BAD_ALLOC;
    }
  }
  return RMW_RET_OK;
}

rmw_ret_t rmw_get_node_names_with_enclaves(
    const rmw_node_t *node, rcutils_string_array_t *node_names,
    rcutils_string_array_t *node_namespaces, rcutils_string_array_t *enclaves) {
  if (!node || !node_names || !node_namespaces || !enclaves)
    return RMW_RET_INVALID_ARGUMENT;
  uint64_t sid = node->data ? ((qaxon_node_data_t *)node->data)->session_id : 0;

  std::vector<std::tuple<std::string, std::string, std::string>> nodes;
  {
    std::lock_guard<std::mutex> lock(g_graph_mutex);
    GraphSnapshot &snapshot = graph_snapshot_locked(sid);
    ensure_nodes_locked(sid, snapshot);
    nodes = snapshot.nodes;
  }

  const uint32_t count = static_cast<uint32_t>(nodes.size());
  rcutils_allocator_t alloc = rcutils_get_default_allocator();
  if (rcutils_string_array_init(node_names, count, &alloc) != RCUTILS_RET_OK)
    return RMW_RET_BAD_ALLOC;
  if (rcutils_string_array_init(node_namespaces, count, &alloc) !=
      RCUTILS_RET_OK) {
    rcutils_ret_t _rc = rcutils_string_array_fini(node_names);
    (void)_rc;
    return RMW_RET_BAD_ALLOC;
  }
  if (rcutils_string_array_init(enclaves, count, &alloc) != RCUTILS_RET_OK) {
    rcutils_ret_t _rc1 = rcutils_string_array_fini(node_namespaces);
    rcutils_ret_t _rc2 = rcutils_string_array_fini(node_names);
    (void)_rc1;
    (void)_rc2;
    return RMW_RET_BAD_ALLOC;
  }
  for (uint32_t i = 0; i < count; ++i) {
    node_names->data[i] = strdup(std::get<0>(nodes[i]).c_str());
    node_namespaces->data[i] = strdup(std::get<1>(nodes[i]).c_str());
    enclaves->data[i] = strdup(std::get<2>(nodes[i]).c_str());
    if (!node_names->data[i] || !node_namespaces->data[i] ||
        !enclaves->data[i]) {
      rcutils_ret_t _rc1 = rcutils_string_array_fini(enclaves);
      rcutils_ret_t _rc2 = rcutils_string_array_fini(node_namespaces);
      rcutils_ret_t _rc3 = rcutils_string_array_fini(node_names);
      (void)_rc1;
      (void)_rc2;
      (void)_rc3;
      return RMW_RET_BAD_ALLOC;
    }
  }
  return RMW_RET_OK;
}

rmw_ret_t rmw_get_topic_names_and_types(
    const rmw_node_t *node, rcutils_allocator_t *allocator,
    bool /*no_demangle*/, rmw_names_and_types_t *topic_names_and_types) {
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(node, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(allocator, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(topic_names_and_types,
                                  RMW_RET_INVALID_ARGUMENT);

  uint64_t session_id =
      node->data ? ((qaxon_node_data_t *)node->data)->session_id : 0;

  std::vector<std::pair<std::string, std::string>> topics;
  {
    std::lock_guard<std::mutex> lock(g_graph_mutex);
    GraphSnapshot &snapshot = graph_snapshot_locked(session_id);
    ensure_topics_locked(session_id, snapshot);
    topics = snapshot.topics;
  }

  const uint32_t count = static_cast<uint32_t>(topics.size());
  if (count == 0) {
    topic_names_and_types->names.size = 0;
    topic_names_and_types->names.data = NULL;
    topic_names_and_types->types = NULL;
    return RMW_RET_OK;
  }

  if (rmw_names_and_types_init(topic_names_and_types, count, allocator) !=
      RMW_RET_OK)
    return RMW_RET_BAD_ALLOC;

  for (uint32_t i = 0; i < count; ++i) {
    const std::string &name = topics[i].first;
    const std::string &type = topics[i].second;
    char *dup = static_cast<char *>(
        allocator->allocate(name.size() + 1, allocator->state));
    if (!dup) {
      rmw_ret_t _ret = rmw_names_and_types_fini(topic_names_and_types);
      (void)_ret;
      return RMW_RET_BAD_ALLOC;
    }
    memcpy(dup, name.c_str(), name.size() + 1);
    topic_names_and_types->names.data[i] = dup;

    if (rcutils_string_array_init(&topic_names_and_types->types[i], 1,
                                  allocator) != RCUTILS_RET_OK) {
      rmw_ret_t _ret = rmw_names_and_types_fini(topic_names_and_types);
      (void)_ret;
      return RMW_RET_BAD_ALLOC;
    }
    char *dup_type = static_cast<char *>(
        allocator->allocate(type.size() + 1, allocator->state));
    if (!dup_type) {
      rmw_ret_t _ret = rmw_names_and_types_fini(topic_names_and_types);
      (void)_ret;
      return RMW_RET_BAD_ALLOC;
    }
    memcpy(dup_type, type.c_str(), type.size() + 1);
    topic_names_and_types->types[i].data[0] = dup_type;
  }

  return RMW_RET_OK;
}

rmw_ret_t rmw_get_service_names_and_types(
    const rmw_node_t *node, rcutils_allocator_t *allocator,
    rmw_names_and_types_t *service_names_and_types) {
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(node, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(allocator, RMW_RET_INVALID_ARGUMENT);
  RCUTILS_CHECK_ARGUMENT_FOR_NULL(service_names_and_types,
                                  RMW_RET_INVALID_ARGUMENT);

  uint64_t session_id =
      node->data ? ((qaxon_node_data_t *)node->data)->session_id : 0;

  std::vector<std::pair<std::string, std::string>> services;
  {
    std::lock_guard<std::mutex> lock(g_graph_mutex);
    GraphSnapshot &snapshot = graph_snapshot_locked(session_id);
    ensure_services_locked(session_id, snapshot);
    services = snapshot.services;
  }

  const uint32_t count = static_cast<uint32_t>(services.size());
  if (count == 0) {
    service_names_and_types->names.size = 0;
    service_names_and_types->names.data = NULL;
    service_names_and_types->types = NULL;
    return RMW_RET_OK;
  }

  if (rmw_names_and_types_init(service_names_and_types, count, allocator) !=
      RMW_RET_OK)
    return RMW_RET_BAD_ALLOC;

  for (uint32_t i = 0; i < count; ++i) {
    const std::string &name = services[i].first;
    const std::string &type = services[i].second;
    char *dup = static_cast<char *>(
        allocator->allocate(name.size() + 1, allocator->state));
    if (!dup) {
      rmw_ret_t _ret = rmw_names_and_types_fini(service_names_and_types);
      (void)_ret;
      return RMW_RET_BAD_ALLOC;
    }
    memcpy(dup, name.c_str(), name.size() + 1);
    service_names_and_types->names.data[i] = dup;

    if (rcutils_string_array_init(&service_names_and_types->types[i], 1,
                                  allocator) != RCUTILS_RET_OK) {
      rmw_ret_t _ret = rmw_names_and_types_fini(service_names_and_types);
      (void)_ret;
      return RMW_RET_BAD_ALLOC;
    }
    char *dup_type = static_cast<char *>(
        allocator->allocate(type.size() + 1, allocator->state));
    if (!dup_type) {
      rmw_ret_t _ret = rmw_names_and_types_fini(service_names_and_types);
      (void)_ret;
      return RMW_RET_BAD_ALLOC;
    }
    memcpy(dup_type, type.c_str(), type.size() + 1);
    service_names_and_types->types[i].data[0] = dup_type;
  }

  return RMW_RET_OK;
}

void qaxon_graph_snapshot_release(uint64_t session_id) {
  std::lock_guard<std::mutex> lock(g_graph_mutex);
  g_graph_snapshots.erase(session_id);
}

bool qaxon_graph_cached_count(uint64_t session_id, const char *topic_name,
                              bool publishers, uint32_t *count) {
  if (!topic_name || !count)
    return false;
  std::lock_guard<std::mutex> lock(g_graph_mutex);
  GraphSnapshot &snapshot = graph_snapshot_locked(session_id);
  auto &cache =
      publishers ? snapshot.publisher_counts : snapshot.subscriber_counts;
  const auto it = cache.find(topic_name);
  if (it != cache.end()) {
    *count = it->second;
    return true;
  }
  uint32_t value = 0;
  const int ret =
      publishers
          ? qaxon_session_count_publishers(session_id, topic_name, &value)
          : qaxon_session_count_subscribers(session_id, topic_name, &value);
  if (ret != 0)
    return false;
  cache.emplace(topic_name, value);
  *count = value;
  return true;
}

rmw_ret_t rmw_service_server_is_available(const rmw_node_t *node,
                                          const rmw_client_t *client,
                                          bool *is_available) {
  if (!node || !client || !is_available)
    return RMW_RET_INVALID_ARGUMENT;
  uint64_t sid = node->data ? ((qaxon_node_data_t *)node->data)->session_id : 0;
  qaxon_client_data_t *data = (qaxon_client_data_t *)client->data;
  int32_t avail = 0;
  if (qaxon_session_service_available(sid, data->service_name, &avail) != 0)
    return RMW_RET_ERROR;
  *is_available = avail != 0;
  return RMW_RET_OK;
}
