#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace fuckkeylogger::hooks::detail {

struct http_capture {
  std::string payload;
  std::string host;
};

void set_connection_host(std::uintptr_t key, std::string_view host);
void block_connection(std::uintptr_t key);
bool is_connection_blocked(std::uintptr_t key);
void clear_connection_state(std::uintptr_t key);
void clear_all_connection_state();

std::optional<http_capture> capture_http_request(
    std::uintptr_t key, const void* data, std::size_t size);

} // namespace fuckkeylogger::hooks::detail
