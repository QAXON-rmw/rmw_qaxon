#include "rmw_qaxon/internal.hpp"
#include <cerrno>
#include <sys/epoll.h>
#include <unordered_set>

#define MAX_FDS QAXON_MAX_WAIT_FDS

rmw_wait_set_t *rmw_create_wait_set(rmw_context_t *context,
                                    size_t max_conditions) {
  (void)max_conditions;
  uint64_t sid = get_session_id(context);
  if (sid == 0) {
    RMW_SET_ERROR_MSG("invalid session id in context");
    return NULL;
  }

  int64_t ws_handle = qaxon_session_create_waitset(sid);
  if (ws_handle < 0) {
    RMW_SET_ERROR_MSG("qaxon_session_create_waitset failed");
    return NULL;
  }

  qaxon_waitset_data_t *ws_data =
      (qaxon_waitset_data_t *)rmw_allocate(sizeof(qaxon_waitset_data_t));
  if (!ws_data) {
    qaxon_session_destroy_waitset(sid, (uint64_t)ws_handle);
    RMW_SET_ERROR_MSG("failed to allocate waitset data");
    return NULL;
  }
  ws_data->session_id = sid;
  ws_data->ws_handle = ws_handle;
  ws_data->epfd = -1;
  ws_data->event_monitor_fd = -1;
  ws_data->registered_count = 0;

  rmw_wait_set_t *wait_set = rmw_wait_set_allocate();
  if (!wait_set) {
    qaxon_session_destroy_waitset(sid, (uint64_t)ws_handle);
    rmw_free(ws_data);
    RMW_SET_ERROR_MSG("failed to allocate wait set");
    return NULL;
  }
  wait_set->implementation_identifier = "rmw_qaxon";
  wait_set->data = ws_data;
  return wait_set;
}

rmw_ret_t rmw_destroy_wait_set(rmw_wait_set_t *wait_set) {
  if (wait_set) {
    if (wait_set->data) {
      qaxon_waitset_data_t *ws_data = (qaxon_waitset_data_t *)wait_set->data;
      if (ws_data->epfd >= 0) {
        close(ws_data->epfd);
      }
      qaxon_session_destroy_waitset(ws_data->session_id,
                                    (uint64_t)ws_data->ws_handle);
      rmw_free(ws_data);
    }
    rmw_wait_set_free(wait_set);
  }
  return RMW_RET_OK;
}

static bool is_fd_ready(int fd, struct epoll_event *events, int nfds) {
  for (int i = 0; i < nfds; ++i) {
    if ((events[i].events & EPOLLIN) && events[i].data.fd == fd)
      return true;
  }
  return false;
}

static bool wait_fd_registered(const qaxon_waitset_data_t *ws, int fd) {
  for (size_t i = 0; i < ws->registered_count; ++i) {
    if (ws->registered_fds[i] == fd) {
      return true;
    }
  }
  return false;
}

static bool add_epoll_fd_once(qaxon_waitset_data_t *ws, int fd, uintptr_t owner,
                              struct epoll_event *ev, const int *old_fds,
                              const uintptr_t *old_owners, size_t old_count,
                              int *nfds) {
  if (fd < 0 || ws->registered_count >= MAX_FDS) {
    return false;
  }
  for (size_t i = 0; i < ws->registered_count; ++i) {
    if (ws->registered_fds[i] == fd && ws->registered_owners[i] == owner) {
      return true;
    }
  }
  bool already_registered = false;
  for (size_t i = 0; i < old_count; ++i) {
    if (old_fds[i] == fd && old_owners[i] == owner) {
      already_registered = true;
      break;
    }
  }
  if (!already_registered) {
    if (ws->epfd < 0) {
      ws->epfd = epoll_create1(0);
      if (ws->epfd < 0) {
        return false;
      }
    }
    if (epoll_ctl(ws->epfd, EPOLL_CTL_ADD, fd, ev) < 0 && errno != EEXIST) {
      return false;
    }
  }
  ws->registered_fds[ws->registered_count] = fd;
  ws->registered_owners[ws->registered_count] = owner;
  ++ws->registered_count;
  ++(*nfds);
  return true;
}

static int qaxon_wait_poll_cap_ms(bool has_services_or_clients) {
  static const int cached = [] {
    const char *env = getenv("QAXON_WAIT_POLL_MS");
    if (env && env[0] != '\0') {
      char *end = nullptr;
      long parsed = strtol(env, &end, 10);
      if (end != env && parsed >= 0 && parsed <= 1000) {
        return static_cast<int>(parsed);
      }
    }
    // The eventfd hub returns a dup of the owner eventfd for multiple
    // same-process handles, so service/client bursts wake correctly. Keep the
    // same bounded fallback as topics for the rare missed-wakeup case.
    return 100;
  }();
  (void)has_services_or_clients;
  return cached;
}

rmw_ret_t rmw_wait(rmw_subscriptions_t *subscriptions,
                   rmw_guard_conditions_t *guard_conditions,
                   rmw_services_t *services, rmw_clients_t *clients,
                   rmw_events_t *events, rmw_wait_set_t *wait_set,
                   const rmw_time_t *wait_timeout) {
  if (!wait_set) {
    RMW_SET_ERROR_MSG("wait_set is null");
    return RMW_RET_INVALID_ARGUMENT;
  }
  if (events) {
    for (size_t i = 0; i < events->event_count; ++i) {
      events->events[i] = nullptr;
    }
  }
  qaxon_waitset_data_t *ws_data =
      static_cast<qaxon_waitset_data_t *>(wait_set->data);
  if (!ws_data) {
    RMW_SET_ERROR_MSG("wait set data is null");
    return RMW_RET_INVALID_ARGUMENT;
  }
  uint64_t wait_session_id = ws_data->session_id;
  (void)qaxon_session_sync_routes(wait_session_id);

  struct epoll_event ev;
  struct epoll_event events_buf[MAX_FDS];
  int nfds = 0;

  size_t sub_count = subscriptions ? subscriptions->subscriber_count : 0;
  size_t gc_count =
      guard_conditions ? guard_conditions->guard_condition_count : 0;
  size_t svc_count = services ? services->service_count : 0;
  size_t cli_count = clients ? clients->client_count : 0;

  bool subs_ready = false;
  bool svcs_ready = false;
  bool clis_ready = false;
  bool events_ready = false;
  if (events) {
    for (size_t i = 0; i < events->event_count; ++i) {
      auto *event = static_cast<rmw_event_t *>(events->events[i]);
      if (!event || !event->data) {
        continue;
      }
      auto *ev = static_cast<qaxon_event_data_t *>(event->data);
      if (qaxon_session_event_count(ev->session_id, ev->event_handle) > 0) {
        events_ready = true;
        break;
      }
    }
  }

  // Detect ready data without touching epoll. The registration pass below
  // only runs when this wait has to block.
  for (size_t i = 0; i < sub_count; ++i) {
    if (subscriptions->subscribers[i]) {
      qaxon_subscription_data_t *ax_data =
          static_cast<qaxon_subscription_data_t *>(
              subscriptions->subscribers[i]);
      if (ax_data && ax_data->eventfd >= 0) {
        int avail = qaxon_session_data_available(
            ax_data->session_id, ax_data->topic_name, ax_data->next_seq);
        if (avail > 0) {
          subs_ready = true;
        }
      }
    }
  }

  for (size_t i = 0; i < svc_count; ++i) {
    if (services->services[i]) {
      qaxon_service_data_t *ax_data =
          static_cast<qaxon_service_data_t *>(services->services[i]);
      if (ax_data && ax_data->request_eventfd >= 0) {
        int avail = qaxon_session_service_request_data_available(
            ax_data->session_id, ax_data->service_name, ax_data->next_seq);
        if (avail > 0) {
          svcs_ready = true;
        }
      }
    }
  }

  for (size_t i = 0; i < cli_count; ++i) {
    if (clients->clients[i]) {
      qaxon_client_data_t *ax_data =
          static_cast<qaxon_client_data_t *>(clients->clients[i]);
      if (ax_data && ax_data->response_eventfd >= 0) {
        int avail = qaxon_session_service_response_data_available(
            ax_data->session_id, ax_data->service_name, ax_data->next_seq);
        if (avail > 0) {
          clis_ready = true;
        }
      }
    }
  }

  bool data_already_ready =
      subs_ready || svcs_ready || clis_ready || events_ready;

  if (!data_already_ready) {
    // Keep the epoll registration across rmw_wait calls. Only the delta is
    // sent to epoll_ctl, so a steady executor wait set costs one epoll_wait.
    int old_fds[MAX_FDS];
    uintptr_t old_owners[MAX_FDS];
    size_t old_count = ws_data->registered_count;
    for (size_t i = 0; i < old_count; ++i) {
      old_fds[i] = ws_data->registered_fds[i];
      old_owners[i] = ws_data->registered_owners[i];
    }
    ws_data->registered_count = 0;

    for (size_t i = 0; i < sub_count; ++i) {
      if (subscriptions->subscribers[i]) {
        auto *ax_data = static_cast<qaxon_subscription_data_t *>(
            subscriptions->subscribers[i]);
        if (ax_data && ax_data->eventfd >= 0) {
          ev.events = EPOLLIN;
          ev.data.fd = ax_data->eventfd;
          add_epoll_fd_once(ws_data, ax_data->eventfd,
                            reinterpret_cast<uintptr_t>(ax_data), &ev, old_fds,
                            old_owners, old_count, &nfds);
        }
      }
    }
    for (size_t i = 0; i < gc_count; ++i) {
      if (guard_conditions->guard_conditions[i]) {
        auto *gc_data = static_cast<qaxon_guard_condition_data_t *>(
            guard_conditions->guard_conditions[i]);
        if (gc_data && gc_data->event_fd >= 0) {
          ev.events = EPOLLIN;
          ev.data.fd = gc_data->event_fd;
          add_epoll_fd_once(ws_data, gc_data->event_fd,
                            reinterpret_cast<uintptr_t>(gc_data), &ev, old_fds,
                            old_owners, old_count, &nfds);
        }
      }
    }
    for (size_t i = 0; i < svc_count; ++i) {
      if (services->services[i]) {
        auto *ax_data =
            static_cast<qaxon_service_data_t *>(services->services[i]);
        if (ax_data && ax_data->request_eventfd >= 0) {
          ev.events = EPOLLIN;
          ev.data.fd = ax_data->request_eventfd;
          add_epoll_fd_once(ws_data, ax_data->request_eventfd,
                            reinterpret_cast<uintptr_t>(ax_data), &ev, old_fds,
                            old_owners, old_count, &nfds);
        }
      }
    }
    for (size_t i = 0; i < cli_count; ++i) {
      if (clients->clients[i]) {
        auto *ax_data = static_cast<qaxon_client_data_t *>(clients->clients[i]);
        if (ax_data && ax_data->response_eventfd >= 0) {
          ev.events = EPOLLIN;
          ev.data.fd = ax_data->response_eventfd;
          add_epoll_fd_once(ws_data, ax_data->response_eventfd,
                            reinterpret_cast<uintptr_t>(ax_data), &ev, old_fds,
                            old_owners, old_count, &nfds);
        }
      }
    }
    if (events && events->event_count > 0) {
      if (ws_data->event_monitor_fd < 0) {
        ws_data->event_monitor_fd =
            static_cast<int>(qaxon_session_event_monitor_fd(wait_session_id));
      }
      int event_fd = ws_data->event_monitor_fd;
      if (event_fd >= 0) {
        ev.events = EPOLLIN;
        ev.data.fd = event_fd;
        add_epoll_fd_once(ws_data, event_fd,
                          reinterpret_cast<uintptr_t>(ws_data), &ev, old_fds,
                          old_owners, old_count, &nfds);
      }
    }
    nfds = static_cast<int>(ws_data->registered_count);

    if (ws_data->epfd >= 0) {
      for (size_t i = 0; i < old_count; ++i) {
        if (!wait_fd_registered(ws_data, old_fds[i])) {
          (void)epoll_ctl(ws_data->epfd, EPOLL_CTL_DEL, old_fds[i], nullptr);
        }
      }
    }

    if (nfds == 0) {
      for (size_t i = 0; i < sub_count; ++i) {
        if (subscriptions->subscribers[i]) {
          qaxon_subscription_data_t *ax_data =
              static_cast<qaxon_subscription_data_t *>(
                  subscriptions->subscribers[i]);
          int avail = qaxon_session_data_available(
              ax_data->session_id, ax_data->topic_name, ax_data->next_seq);
          if (avail <= 0)
            subscriptions->subscribers[i] = NULL;
        }
      }
      for (size_t i = 0; i < svc_count; ++i) {
        if (services->services[i]) {
          qaxon_service_data_t *ax_data =
              static_cast<qaxon_service_data_t *>(services->services[i]);
          int avail = qaxon_session_service_request_data_available(
              ax_data->session_id, ax_data->service_name, ax_data->next_seq);
          if (avail <= 0)
            services->services[i] = NULL;
        }
      }
      for (size_t i = 0; i < cli_count; ++i) {
        if (clients->clients[i]) {
          qaxon_client_data_t *ax_data =
              static_cast<qaxon_client_data_t *>(clients->clients[i]);
          int avail = qaxon_session_service_response_data_available(
              ax_data->session_id, ax_data->service_name, ax_data->next_seq);
          if (avail <= 0)
            clients->clients[i] = NULL;
        }
      }
      if (!wait_timeout) {
        for (;;) {
          struct timespec req = {1, 0};
          nanosleep(&req, nullptr);
          if (wait_session_id != 0)
            (void)qaxon_session_sync_routes(wait_session_id);
        }
      }
      int64_t remaining_ms = wait_timeout->sec * 1000LL +
                             (int64_t)(wait_timeout->nsec / 1000000LL);
      if (remaining_ms < 0)
        remaining_ms = 0;
      while (remaining_ms > 0) {
        int slice_ms = remaining_ms < 10 ? static_cast<int>(remaining_ms) : 10;
        struct timespec req = {slice_ms / 1000, (slice_ms % 1000) * 1000000L};
        nanosleep(&req, nullptr);
        remaining_ms -= slice_ms;
      }
      return RMW_RET_TIMEOUT;
    }
  }

  // Cap polling to ensure periodic data_available checks catch
  // responses even when cross-process eventfd signaling has silently failed
  // (SCM_RIGHTS receive failure). Service/client waits use a lower default
  // cap than topic-only waits: lifecycle managers often have short service
  // timeouts, and adding 100ms per request/response hop is enough to cause
  // false bringup failures under Gazebo/Nav2 load.
  // We do NOT return RMW_RET_TIMEOUT for INFINITE waits (wait_timeout == NULL)
  // — that would crash rcl_wait's graph listener which calls rmw_wait(INFINITE)
  // and treats any timeout as fatal.
  int poll_cap_ms = qaxon_wait_poll_cap_ms(svc_count > 0 || cli_count > 0);

  // Non-destructive SHM readiness probe used between poll slices.
  auto any_shm_data_ready = [&]() -> bool {
    for (size_t i = 0; i < sub_count; ++i) {
      if (subscriptions->subscribers[i]) {
        qaxon_subscription_data_t *ax_data =
            static_cast<qaxon_subscription_data_t *>(
                subscriptions->subscribers[i]);
        if (ax_data && qaxon_session_data_available(ax_data->session_id,
                                                    ax_data->topic_name,
                                                    ax_data->next_seq) > 0)
          return true;
      }
    }
    for (size_t i = 0; i < svc_count; ++i) {
      if (services->services[i]) {
        qaxon_service_data_t *ax_data =
            static_cast<qaxon_service_data_t *>(services->services[i]);
        if (ax_data && qaxon_session_service_request_data_available(
                           ax_data->session_id, ax_data->service_name,
                           ax_data->next_seq) > 0)
          return true;
      }
    }
    for (size_t i = 0; i < cli_count; ++i) {
      if (clients->clients[i]) {
        qaxon_client_data_t *ax_data =
            static_cast<qaxon_client_data_t *>(clients->clients[i]);
        if (ax_data && qaxon_session_service_response_data_available(
                           ax_data->session_id, ax_data->service_name,
                           ax_data->next_seq) > 0)
          return true;
      }
    }
    return false;
  };

  // Honor the caller's full timeout instead of returning RMW_RET_TIMEOUT
  // after a single capped slice: wait in poll_cap_ms slices, probing SHM
  // readiness between slices (cross-process eventfd wakeups can silently
  // fail, see comment above). Finite waits loop until the user deadline;
  // INFINITE waits keep polling until an entity is actually ready. Returning
  // OK with an all-null wait set causes spurious executor wakeups and violates
  // the blocking semantics expected by rcl and rclcpp.
  int64_t remaining_ms = -1;
  if (wait_timeout) {
    int64_t user_ms =
        wait_timeout->sec * 1000LL + (int64_t)(wait_timeout->nsec / 1000000LL);
    remaining_ms = user_ms < 0 ? 0 : user_ms;
  }

  int ret = 0;
  while (!data_already_ready) {
    int slice_ms = poll_cap_ms;
    if (remaining_ms >= 0 && remaining_ms < (int64_t)slice_ms)
      slice_ms = (int)remaining_ms;
    ret = epoll_wait(ws_data->epfd, events_buf, MAX_FDS, slice_ms);
    if (ret < 0) {
      // A signal interrupted the wait. Retry instead of surfacing a
      // spurious RMW_RET_TIMEOUT, which rcl treats as fatal for INFINITE
      // waits. errno is consumed here, before any later syscall can clobber it.
      if (errno == EINTR)
        continue;
      break; // real error
    }
    if (ret > 0)
      break; // fds ready
    if (wait_session_id != 0)
      (void)qaxon_session_sync_routes(wait_session_id);
    if (any_shm_data_ready()) {
      data_already_ready = true;
      break;
    }
    if (remaining_ms < 0)
      continue; // infinite wait: keep probing until data or an fd is ready
    remaining_ms -= slice_ms;
    if (remaining_ms <= 0)
      break; // user timeout elapsed
  }

  if (!data_already_ready && ret < 0) {
    return RMW_RET_ERROR;
  }

  // Several subscriptions can share the same topic eventfd (fan-out).  The
  // eventfd is only a wake-up hint, not proof that every subscription has a
  // sample at its own cursor, and with EFD_SEMAPHORE another process can
  // consume the single token before this process reads it. Any wake therefore
  // probes every entity in the wait set, and the tokens are drained on a
  // best-effort basis. Relying only on `is_fd_ready` here made the process
  // that lost the token sleep until the 100 ms poll fallback even though its
  // ring already had data.
  const bool wake_hint = ret > 0;
  std::unordered_set<int> drained_fds;
  auto drain_ready_fd_once = [&drained_fds](int fd) {
    if (fd < 0 || !drained_fds.insert(fd).second) {
      return;
    }
    // Drain the whole semaphore counter, not just one token. A publish burst
    // can leave many tokens; stopping at one makes the next rmw_wait return on
    // a stale token with no data at any cursor.
    for (;;) {
      uint64_t val;
      ssize_t n = read(fd, &val, sizeof(val));
      if (n != static_cast<ssize_t>(sizeof(val))) {
        break;
      }
    }
  };

  for (size_t i = 0; i < sub_count; ++i) {
    if (subscriptions->subscribers[i]) {
      qaxon_subscription_data_t *ax_data =
          static_cast<qaxon_subscription_data_t *>(
              subscriptions->subscribers[i]);
      if (!ax_data) {
        subscriptions->subscribers[i] = NULL;
        continue;
      }
      if (wake_hint) {
        drain_ready_fd_once(ax_data->eventfd);
      }
      int avail = qaxon_session_data_available(
          ax_data->session_id, ax_data->topic_name, ax_data->next_seq);
      if (avail <= 0) {
        subscriptions->subscribers[i] = NULL;
      } else if (ax_data->on_new_callback) {
        qaxon_notify_on_new(ax_data->on_new_callback, ax_data->on_new_user_data,
                            ax_data->callback_state);
      }
    }
  }

  for (size_t i = 0; i < gc_count; ++i) {
    if (guard_conditions->guard_conditions[i]) {
      bool ready = false;
      qaxon_guard_condition_data_t *gc_data =
          static_cast<qaxon_guard_condition_data_t *>(
              guard_conditions->guard_conditions[i]);
      if (gc_data &&
          gc_data->triggered.exchange(false, std::memory_order_acq_rel)) {
        ready = true;
        uint64_t val;
        ssize_t _r = read(gc_data->event_fd, &val, sizeof(val));
        (void)_r;
      } else if (gc_data && gc_data->owns_event_fd &&
                 is_fd_ready(gc_data->event_fd, events_buf, ret)) {
        ready = true;
        uint64_t val;
        ssize_t _r = read(gc_data->event_fd, &val, sizeof(val));
        (void)_r;
      }
      if (!ready)
        guard_conditions->guard_conditions[i] = NULL;
    }
  }

  for (size_t i = 0; i < svc_count; ++i) {
    if (services->services[i]) {
      qaxon_service_data_t *ax_data =
          static_cast<qaxon_service_data_t *>(services->services[i]);
      if (!ax_data) {
        services->services[i] = NULL;
        continue;
      }
      if (wake_hint) {
        drain_ready_fd_once(ax_data->request_eventfd);
      }
      int avail = qaxon_session_service_request_data_available(
          ax_data->session_id, ax_data->service_name, ax_data->next_seq);
      if (avail <= 0) {
        services->services[i] = NULL;
      } else if (ax_data->on_new_callback) {
        qaxon_notify_on_new(ax_data->on_new_callback, ax_data->on_new_user_data,
                            ax_data->callback_state);
      }
    }
  }

  for (size_t i = 0; i < cli_count; ++i) {
    if (clients->clients[i]) {
      qaxon_client_data_t *ax_data =
          static_cast<qaxon_client_data_t *>(clients->clients[i]);
      if (!ax_data) {
        clients->clients[i] = NULL;
        continue;
      }
      if (wake_hint) {
        drain_ready_fd_once(ax_data->response_eventfd);
      }
      int avail = qaxon_session_service_response_data_available(
          ax_data->session_id, ax_data->service_name, ax_data->next_seq);
      if (avail <= 0) {
        clients->clients[i] = NULL;
      } else if (ax_data->on_new_callback) {
        qaxon_notify_on_new(ax_data->on_new_callback, ax_data->on_new_user_data,
                            ax_data->callback_state);
      }
    }
  }

  if (events) {
    for (size_t i = 0; i < events->event_count; ++i) {
      auto *event = static_cast<rmw_event_t *>(events->events[i]);
      if (!event || !event->data) {
        events->events[i] = nullptr;
        continue;
      }
      auto *ev = static_cast<qaxon_event_data_t *>(event->data);
      const int64_t count =
          qaxon_session_event_count(ev->session_id, ev->event_handle);
      if (count <= 0) {
        events->events[i] = nullptr;
        continue;
      }
      auto callback = ev->on_event_callback.load(std::memory_order_relaxed);
      if (callback && ev->last_notified_count.exchange(
                          count, std::memory_order_acq_rel) != count) {
        callback(ev->on_event_user_data.load(std::memory_order_relaxed),
                 static_cast<size_t>(count));
      }
    }
  }

  // When epoll_wait timed out (ret == 0) and no entity is ready after the
  // data_available() fallback, the finite user timeout has elapsed. Infinite
  // waits cannot reach this point without a ready entity because the loop
  // above keeps polling.
  if (!data_already_ready && ret == 0) {
    bool any_ready = false;
    if (subscriptions) {
      for (size_t i = 0; i < sub_count; ++i)
        if (subscriptions->subscribers[i]) {
          any_ready = true;
          break;
        }
    }
    if (!any_ready && services) {
      for (size_t i = 0; i < svc_count; ++i)
        if (services->services[i]) {
          any_ready = true;
          break;
        }
    }
    if (!any_ready && clients) {
      for (size_t i = 0; i < cli_count; ++i)
        if (clients->clients[i]) {
          any_ready = true;
          break;
        }
    }
    // Guard conditions are consumed by the loop above; if one was triggered
    // it is left non-NULL there and must count as ready, otherwise a finite
    // wait can report RMW_RET_TIMEOUT while a guard condition is signalled.
    if (!any_ready && guard_conditions) {
      for (size_t i = 0; i < gc_count; ++i)
        if (guard_conditions->guard_conditions[i]) {
          any_ready = true;
          break;
        }
    }
    if (!any_ready) {
      if (wait_timeout)
        return RMW_RET_TIMEOUT;
      return RMW_RET_OK;
    }
  }

  return RMW_RET_OK;
}
