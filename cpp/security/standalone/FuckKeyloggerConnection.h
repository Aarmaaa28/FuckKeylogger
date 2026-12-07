#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

namespace fuckkeylogger::hooks::detail {

struct http_capture {
  std::string payload;
  std::string host;
};

void set_connection_host(std::uintptr_t key, std::string_view host);
void clear_connection_state(std::uintptr_t key);
void clear_all_connection_state();

std::optional<http_capture> capture_http_request(
    std::uintptr_t key, const void* data, std::size_t size);

} // namespace fuckkeylogger::hooks::detail
