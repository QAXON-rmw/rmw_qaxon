#include "rmw_qaxon/internal.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

enum class CallbackKind { Topic, ServiceRequest, ServiceResponse, QosEvent };

struct CallbackEntry {
  CallbackKind kind;
  uint64_t session_id;
  std::string name;
  std::weak_ptr<qaxon_callback_state> state;
  rmw_event_callback_t callback;
  const void *user_data;
  uint64_t event_handle;
  std::atomic<int64_t> *event_notified;
};

bool data_available(const CallbackEntry &entry, uint64_t taken_seq) {
  switch (entry.kind) {
  case CallbackKind::Topic:
    return qaxon_session_data_available(entry.session_id, entry.name.c_str(),
                                        taken_seq) > 0;
  case CallbackKind::ServiceRequest:
    return qaxon_session_service_request_data_available(
               entry.session_id, entry.name.c_str(), taken_seq) > 0;
  case CallbackKind::ServiceResponse:
    return qaxon_session_service_response_data_available(
               entry.session_id, entry.name.c_str(), taken_seq) > 0;
  case CallbackKind::QosEvent:
    return qaxon_session_event_count(entry.session_id, entry.event_handle) > 0;
  }
  return false;
}

int poll_interval_us() {
  const char *env = std::getenv("QAXON_EVENT_CALLBACK_POLL_US");
  if (env && env[0] != '\0') {
    char *end = nullptr;
    long parsed = std::strtol(env, &end, 10);
    if (end != env && parsed >= 50 && parsed <= 1000000) {
      return static_cast<int>(parsed);
    }
  }
  return 1000;
}

/// One process-wide thread turns ring availability into RMW on-new-data
/// callbacks. It deliberately polls the existing availability FFI instead of
/// sharing the topic eventfd: draining that eventfd here would starve
/// `rmw_wait`. A one-millisecond slice is enough for event-driven executors and
/// costs one wakeup per process while callbacks are registered.
class CallbackDispatcher {
public:
  static CallbackDispatcher &instance() {
    // Leak the dispatcher so the detached thread never races static teardown.
    static CallbackDispatcher *dispatcher = new CallbackDispatcher();
    return *dispatcher;
  }

  rmw_ret_t set(CallbackKind kind, uint64_t session_id, const char *name,
                const std::shared_ptr<qaxon_callback_state> &state,
                rmw_event_callback_t callback, const void *user_data) {
    if (!name || !state) {
      return RMW_RET_INVALID_ARGUMENT;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto it = entries_.begin(); it != entries_.end(); ++it) {
      if (it->kind == kind && it->session_id == session_id) {
        auto existing_state = it->state.lock();
        if (existing_state.get() != state.get()) {
          // Another endpoint on the same topic/service in this session has
          // its own callback state; keep both registrations independent.
          continue;
        }
        if (it->name == name) {
          if (!callback) {
            entries_.erase(it);
          } else {
            it->state = state;
            it->callback = callback;
            it->user_data = user_data;
          }
          return RMW_RET_OK;
        }
      }
    }
    if (!callback) {
      return RMW_RET_OK;
    }
    entries_.push_back(CallbackEntry{
        kind,
        session_id,
        name,
        state,
        callback,
        user_data,
        0,
        nullptr,
    });
    ensure_thread();
    return RMW_RET_OK;
  }

  rmw_ret_t set_event(uint64_t session_id, uint64_t event_handle,
                      rmw_event_callback_t callback, const void *user_data,
                      std::atomic<int64_t> *event_notified) {
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto it = entries_.begin(); it != entries_.end(); ++it) {
      if (it->kind == CallbackKind::QosEvent && it->session_id == session_id &&
          it->event_handle == event_handle) {
        if (!callback) {
          entries_.erase(it);
        } else {
          it->callback = callback;
          it->user_data = user_data;
          it->event_notified = event_notified;
          if (event_notified) {
            event_notified->store(-1, std::memory_order_relaxed);
          }
        }
        return RMW_RET_OK;
      }
    }
    if (!callback) {
      return RMW_RET_OK;
    }
    entries_.push_back(CallbackEntry{
        CallbackKind::QosEvent,
        session_id,
        std::string(),
        std::weak_ptr<qaxon_callback_state>(),
        callback,
        user_data,
        event_handle,
        event_notified,
    });
    ensure_thread();
    return RMW_RET_OK;
  }

  void remove_event(uint64_t session_id, uint64_t event_handle) {
    std::lock_guard<std::mutex> lock(mutex_);
    entries_.erase(std::remove_if(entries_.begin(), entries_.end(),
                                  [&](const CallbackEntry &entry) {
                                    return entry.kind ==
                                               CallbackKind::QosEvent &&
                                           entry.session_id == session_id &&
                                           entry.event_handle == event_handle;
                                  }),
                   entries_.end());
  }

private:
  CallbackDispatcher() {
    poll_interval_ = std::chrono::microseconds(poll_interval_us());
  }

  /// Start the polling thread only when a real callback is registered.
  /// Destroying a subscription calls the setter with a null callback; the old
  /// constructor started a 5 kHz thread even when no callback ever existed.
  void ensure_thread() {
    if (!thread_started_.exchange(true, std::memory_order_acq_rel)) {
      std::thread([this]() { this->run(); }).detach();
    }
  }

  void run() {
    std::vector<std::pair<rmw_event_callback_t, const void *>> calls;
    for (;;) {
      calls.clear();
      bool idle = false;
      {
        std::lock_guard<std::mutex> lock(mutex_);
        idle = entries_.empty();
        for (auto it = entries_.begin(); it != entries_.end();) {
          if (it->kind == CallbackKind::QosEvent) {
            const int64_t count =
                qaxon_session_event_count(it->session_id, it->event_handle);
            if (count > 0 && it->event_notified &&
                it->event_notified->exchange(
                    count, std::memory_order_acq_rel) != count) {
              calls.emplace_back(it->callback, it->user_data);
            }
            ++it;
            continue;
          }
          auto state = it->state.lock();
          if (!state) {
            it = entries_.erase(it);
            continue;
          }
          const uint64_t taken =
              state->taken_seq.load(std::memory_order_relaxed);
          if (data_available(*it, taken) &&
              state->last_notified_taken.exchange(
                  taken, std::memory_order_acq_rel) != taken) {
            calls.emplace_back(it->callback, it->user_data);
          }
          ++it;
        }
      }
      for (const auto &call : calls) {
        call.first(call.second, 1);
      }
      if (idle) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
      } else {
        std::this_thread::sleep_for(poll_interval_);
      }
    }
  }

  std::atomic_bool thread_started_{false};
  std::mutex mutex_;
  std::vector<CallbackEntry> entries_;
  std::chrono::microseconds poll_interval_{200};
};

} // namespace

rmw_ret_t
rmw_subscription_set_on_new_message_callback(rmw_subscription_t *subscription,
                                             rmw_event_callback_t callback,
                                             const void *user_data) {
  if (!subscription || !subscription->data) {
    return RMW_RET_INVALID_ARGUMENT;
  }
  auto *data = static_cast<qaxon_subscription_data_t *>(subscription->data);
  rmw_ret_t ret = CallbackDispatcher::instance().set(
      CallbackKind::Topic, data->session_id, data->topic_name,
      data->callback_state, callback, user_data);
  if (ret == RMW_RET_OK) {
    data->on_new_callback.store(callback, std::memory_order_relaxed);
    data->on_new_user_data.store(user_data, std::memory_order_relaxed);
  }
  return ret;
}

rmw_ret_t rmw_service_set_on_new_request_callback(rmw_service_t *service,
                                                  rmw_event_callback_t callback,
                                                  const void *user_data) {
  if (!service || !service->data) {
    return RMW_RET_INVALID_ARGUMENT;
  }
  auto *data = static_cast<qaxon_service_data_t *>(service->data);
  rmw_ret_t ret = CallbackDispatcher::instance().set(
      CallbackKind::ServiceRequest, data->session_id, data->service_name,
      data->callback_state, callback, user_data);
  if (ret == RMW_RET_OK) {
    data->on_new_callback.store(callback, std::memory_order_relaxed);
    data->on_new_user_data.store(user_data, std::memory_order_relaxed);
  }
  return ret;
}

rmw_ret_t rmw_client_set_on_new_response_callback(rmw_client_t *client,
                                                  rmw_event_callback_t callback,
                                                  const void *user_data) {
  if (!client || !client->data) {
    return RMW_RET_INVALID_ARGUMENT;
  }
  auto *data = static_cast<qaxon_client_data_t *>(client->data);
  rmw_ret_t ret = CallbackDispatcher::instance().set(
      CallbackKind::ServiceResponse, data->session_id, data->service_name,
      data->callback_state, callback, user_data);
  if (ret == RMW_RET_OK) {
    data->on_new_callback.store(callback, std::memory_order_relaxed);
    data->on_new_user_data.store(user_data, std::memory_order_relaxed);
  }
  return ret;
}

void qaxon_event_callback_remove(uint64_t session_id, uint64_t event_handle) {
  CallbackDispatcher::instance().remove_event(session_id, event_handle);
}

rmw_ret_t rmw_event_set_callback(rmw_event_t *event,
                                 rmw_event_callback_t callback,
                                 const void *user_data) {
  if (!event || !event->data) {
    return RMW_RET_INVALID_ARGUMENT;
  }
  auto *ev = static_cast<qaxon_event_data_t *>(event->data);
  ev->on_event_callback.store(callback, std::memory_order_relaxed);
  ev->on_event_user_data.store(user_data, std::memory_order_relaxed);
  CallbackDispatcher::instance().set_event(ev->session_id, ev->event_handle,
                                           callback, user_data,
                                           &ev->last_notified_count);
  if (!callback) {
    ev->last_notified_count.store(-1, std::memory_order_relaxed);
    return RMW_RET_OK;
  }
  const int64_t count =
      qaxon_session_event_count(ev->session_id, ev->event_handle);
  if (count > 0 && ev->last_notified_count.exchange(
                       count, std::memory_order_acq_rel) != count) {
    callback(user_data, static_cast<size_t>(count));
  }
  return RMW_RET_OK;
}
