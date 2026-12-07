#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace fuckkeylogger {

struct detected_url {
  std::string url;
  std::string layer;
};

struct inspection_result {
  bool flagged { false };
  std::string reason;
  std::string sha256_hex;
  std::vector<detected_url> urls;
};

struct config {
  bool enabled { true };
  bool scan_scripts { true };
  bool auto_unload { true };
  bool block_urls { true };
  bool monitor_native_network { true };
  std::vector<std::string> trusted_scripts;
  std::vector<std::string> trusted_domains { "wearedevs.net", "luaobfuscator.com" };
};

namespace core {

void set_aml_paths(const std::string& data_path, const std::string& data_root_path, const std::string& config_path);
void set_toast_callback(void (*fn)(bool long_duration, const char* msg));
void set_samp_chat_message_callback(void (*fn)(std::string_view text, std::uint32_t color));
void samp_add_chat_message(std::string_view text, std::uint32_t color);

void init();
void reload_config();
void set_enabled(bool enabled);
void set_scan_scripts(bool enabled);
void set_auto_unload(bool enabled);
void set_block_urls(bool enabled);
void set_monitor_native_network(bool enabled);
void set_trusted_scripts(std::vector<std::string> values);
void set_trusted_domains(std::vector<std::string> values);

void log_info(const char* fmt, ...);
void log_warn(const char* fmt, ...);
void log_error(const char* fmt, ...);
void show_toast(bool long_duration, const char* msg);

bool is_enabled();
bool scan_scripts();
bool auto_unload();
bool block_urls();
bool monitor_native_network();
std::vector<std::string> trusted_scripts();
std::vector<std::string> trusted_domains();

void request_script_unload(std::string_view script_path);
std::string take_script_unload_request();
int take_script_unload_request(char* path_out, std::size_t path_cap);

std::string compute_sha256_bytes(const void* data, std::size_t len);
std::string compute_sha256_file(const std::filesystem::path& path);
bool is_lib_path(std::string_view path);
bool is_chunk_trusted(std::string_view chunk_name, std::string_view sha256_hex);
bool is_path_trusted(const std::filesystem::path& path, std::string_view sha256_hex);
std::vector<detected_url> extract_urls(std::string_view text, std::string_view layer);
bool is_http_request_line_candidate(std::string_view data) noexcept;
std::vector<detected_url> analyze_http_payload(std::string_view payload, std::string_view fallback_host,
    bool is_tls, std::string_view layer);
bool should_block_url(const detected_url& url);

inspection_result inspect_buffer(const char* data, std::size_t len, std::string_view label);
inspection_result inspect_file(const std::filesystem::path& path);
void scan_disk_scripts();

void record_detected_url(const detected_url& url, std::string_view context, bool blocked);
std::uint64_t blocked_count();
std::uint64_t scanned_scripts_count();
std::uint64_t flagged_scripts_count();
std::uint64_t detected_urls_count();
std::string last_detected_url();

} // namespace core

namespace hooks {

void start_watcher();
void stop_watcher();

} // namespace hooks
} // namespace fuckkeylogger
