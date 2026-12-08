#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace fuckkeylogger::hooks::win {

using http_buffer_inspector = bool (*)(std::uintptr_t conn_key, const void* buf,
    std::size_t len, bool is_tls, std::string_view layer, std::string_view context);

void monitor_native_network(http_buffer_inspector inspect_http);
bool restore_native_network_hooks();
bool try_send_samp_chat_message(std::string_view text, std::uint32_t color);

}
