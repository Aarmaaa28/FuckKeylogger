#include "FuckKeyloggerConnection.h"
#include "FuckKeylogger.h"

#include <algorithm>
#include <atomic>
#include <mutex>
#include <string_view>
#include <unordered_map>
#include <utility>

namespace {

constexpr std::size_t kMaxCaptureBytes = 16u * 1024u;
constexpr std::size_t kMaxHostBytes = 2048;
constexpr std::size_t kMaxConnections = 2048;
constexpr std::size_t kMaxPendingRequests = 1024;

struct connection_state {
  std::string host;
  std::string pending_http;
};

std::mutex g_connections_mutex;
std::unordered_map<std::uintptr_t, connection_state> g_connections;
std::size_t g_pending_count = 0;
std::atomic<bool> g_has_pending_http { false };

bool has_complete_headers(std::string_view payload)
{
  return payload.find("\r\n\r\n") != std::string_view::npos
      || payload.find("\n\n") != std::string_view::npos;
}

void update_pending_flag_locked()
{
  g_has_pending_http.store(g_pending_count != 0, std::memory_order_release);
}

void set_pending_locked(connection_state& state, std::string payload)
{
  if (state.pending_http.empty() && !payload.empty()) ++g_pending_count;
  state.pending_http = std::move(payload);
  update_pending_flag_locked();
}

std::string take_pending_locked(connection_state& state)
{
  if (!state.pending_http.empty()) --g_pending_count;
  std::string payload = std::exchange(state.pending_http, {});
  update_pending_flag_locked();
  return payload;
}

void clear_pending_locked(connection_state& state)
{
  if (!state.pending_http.empty()) --g_pending_count;
  state.pending_http.clear();
  update_pending_flag_locked();
}

void erase_connection_locked(std::unordered_map<std::uintptr_t, connection_state>::iterator it)
{
  if (!it->second.pending_http.empty()) --g_pending_count;
  g_connections.erase(it);
  update_pending_flag_locked();
}

connection_state* get_connection_locked(std::uintptr_t key)
{
  if (key == 0) return nullptr;
  const auto found = g_connections.find(key);
  if (found != g_connections.end()) return &found->second;
  if (g_connections.size() >= kMaxConnections) return nullptr;
  return &g_connections[key];
}

bool make_pending_room_locked()
{
  if (g_pending_count < kMaxPendingRequests) return true;
  for (auto it = g_connections.begin(); it != g_connections.end(); ++it) {
    if (!it->second.pending_http.empty()) {
      erase_connection_locked(it);
      return g_pending_count < kMaxPendingRequests;
    }
  }
  return false;
}

} // namespace

namespace fuckkeylogger::hooks::detail {

void set_connection_host(std::uintptr_t key, std::string_view host)
{
  if (key == 0 || host.empty()) return;
  std::lock_guard<std::mutex> lock(g_connections_mutex);
  auto* state = get_connection_locked(key);
  if (!state) return;
  if (host.size() > kMaxHostBytes) {
    state->host.clear();
    return;
  }
  state->host.assign(host);
}

void clear_connection_state(std::uintptr_t key)
{
  if (key == 0) return;
  std::lock_guard<std::mutex> lock(g_connections_mutex);
  const auto found = g_connections.find(key);
  if (found != g_connections.end()) erase_connection_locked(found);
}

void clear_all_connection_state()
{
  std::lock_guard<std::mutex> lock(g_connections_mutex);
  g_connections.clear();
  g_pending_count = 0;
  update_pending_flag_locked();
}

std::optional<http_capture> capture_http_request(
    std::uintptr_t key, const void* data, std::size_t size)
{
  if (!data || size == 0) return std::nullopt;
  const std::string_view input(static_cast<const char*>(data),
      std::min<std::size_t>(size, kMaxCaptureBytes));
  const bool starts_request = fuckkeylogger::core::is_http_request_line_candidate(input);

  std::lock_guard<std::mutex> lock(g_connections_mutex);
  if (key == 0) {
    if (!starts_request || !has_complete_headers(input)) return std::nullopt;
    return http_capture { std::string(input), {} };
  }

  const auto existing = g_connections.find(key);
  if (existing == g_connections.end()) {
    if (!starts_request) return std::nullopt;
    if (has_complete_headers(input)) return http_capture { std::string(input), {} };
    if (input.size() >= kMaxCaptureBytes || !make_pending_room_locked()) return std::nullopt;
    auto* state = get_connection_locked(key);
    if (!state) return std::nullopt;
    set_pending_locked(*state, std::string(input));
    return std::nullopt;
  }

  connection_state& state = existing->second;
  http_capture capture;
  capture.host = state.host;

  // A fresh request means the previous fragmented request can never complete.
  // Drop that stale fragment instead of merging two request lines together.
  if (starts_request && !state.pending_http.empty()) clear_pending_locked(state);

  if (!state.pending_http.empty()) {
    const std::size_t remaining = kMaxCaptureBytes - state.pending_http.size();
    state.pending_http.append(input.data(), std::min(input.size(), remaining));
    if (state.pending_http.size() >= kMaxCaptureBytes && !has_complete_headers(state.pending_http)) {
      clear_pending_locked(state);
      return std::nullopt;
    }
    if (!fuckkeylogger::core::is_http_request_line_candidate(state.pending_http)) {
      clear_pending_locked(state);
      return std::nullopt;
    }
    capture.payload = take_pending_locked(state);
    if (!has_complete_headers(capture.payload)) {
      set_pending_locked(state, std::move(capture.payload));
      return std::nullopt;
    }
    return capture;
  }

  if (!starts_request) return std::nullopt;
  capture.payload.assign(input);
  if (!has_complete_headers(capture.payload)) {
    if (capture.payload.size() >= kMaxCaptureBytes || !make_pending_room_locked()) return std::nullopt;
    set_pending_locked(state, std::move(capture.payload));
    return std::nullopt;
  }
  return capture;
}

} // namespace fuckkeylogger::hooks::detail
