#include "FuckKeylogger.h"
#include "FuckKeyloggerInternal.h"
#include "SHA256.h"

#include "rapidjson/document.h"
#include "rapidjson/error/en.h"
#include "rapidjson/istreamwrapper.h"
#include "rapidjson/prettywriter.h"
#include "rapidjson/stringbuffer.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <deque>
#include <fstream>
#include <mutex>
#include <string>
#include <system_error>
#include <unordered_set>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#ifdef __ANDROID__
#include <android/log.h>
#endif

namespace {

constexpr std::size_t kMaxStaticScanBytes = 1024 * 1024;

std::mutex g_state_mutex;
std::mutex g_config_io_mutex;
std::mutex g_init_mutex;
std::mutex g_log_mutex;
std::atomic<bool> g_runtime_enabled { true };
std::atomic<bool> g_runtime_block_urls { true };
std::atomic<bool> g_runtime_native_network { true };

fuckkeylogger::config g_config {};
std::atomic<std::uint64_t> g_blocked_count { 0 };
std::atomic<std::uint64_t> g_scanned_count { 0 };
std::atomic<std::uint64_t> g_flagged_count { 0 };
std::atomic<std::uint64_t> g_detected_urls_count { 0 };

std::string g_aml_data_path, g_aml_data_root_path, g_aml_config_path;
void (*g_toast_cb)(bool, const char*) = nullptr;
void (*g_samp_chat_message_cb)(std::string_view, std::uint32_t) = nullptr;

std::vector<std::filesystem::path> g_storage_roots;
std::filesystem::path g_config_path, g_log_path;
std::ofstream g_log_file;
std::string g_last_detected_url;
std::unordered_set<std::string> g_seen_urls;
std::deque<std::string> g_pending_unloads;
std::unordered_set<std::string> g_queued_unloads;
bool g_initialized = false;

constexpr std::size_t kSampChatMessageLimit = 144;
constexpr std::size_t kSampChatBodyColorTagLength = 8;
constexpr std::string_view kSampChatPrefix = "{FFFFFF}[FuckKeylogger] ";
constexpr std::size_t kSampChatBodyLimit = kSampChatMessageLimit
    - kSampChatPrefix.size() - kSampChatBodyColorTagLength;
constexpr std::uint32_t kSampChatBlockedColor = 0xFF6B6B;
constexpr std::uint32_t kSampChatWarningColor = 0xF1C40F;
constexpr std::uint32_t kSampChatSuccessColor = 0x2ECC71;

std::string samp_chat_color_tag(std::uint32_t color)
{
  static constexpr char hex[] = "0123456789ABCDEF";
  std::string tag(kSampChatBodyColorTagLength, '0');
  tag.front() = '{';
  tag.back() = '}';
  for (std::size_t i = 0; i < 6; ++i) {
    const unsigned shift = static_cast<unsigned>((5 - i) * 4);
    tag[i + 1] = hex[(color >> shift) & 0xF];
  }
  return tag;
}

std::string filesystem_object_identity(const std::filesystem::path& path)
{
#ifdef _WIN32
  const HANDLE file = CreateFileW(path.c_str(), 0,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
      nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
  if (file != INVALID_HANDLE_VALUE) {
    BY_HANDLE_FILE_INFORMATION info {};
    const BOOL ok = GetFileInformationByHandle(file, &info);
    CloseHandle(file);
    if (ok) {
      const unsigned long long index = (static_cast<unsigned long long>(info.nFileIndexHigh) << 32)
          | static_cast<unsigned long long>(info.nFileIndexLow);
      return "winid:" + std::to_string(info.dwVolumeSerialNumber) + ":" + std::to_string(index);
    }
  }
  std::error_code ec;
  const std::filesystem::path canonical = std::filesystem::weakly_canonical(path, ec);
  return "path:" + fuckkeylogger::detail::to_lower_ascii(
      fuckkeylogger::detail::path_to_utf8(ec ? path.lexically_normal() : canonical));
#else
  struct stat info {};
  if (::stat(path.c_str(), &info) == 0 && info.st_ino != 0) {
    return "inode:" + std::to_string(static_cast<unsigned long long>(info.st_dev)) + ":"
        + std::to_string(static_cast<unsigned long long>(info.st_ino));
  }

  std::error_code ec;
  const std::filesystem::path canonical = std::filesystem::weakly_canonical(path, ec);
  return "path:" + (ec ? path.lexically_normal() : canonical).generic_string();
#endif
}

std::string script_name_from_context(std::string_view context)
{
  context.remove_prefix(std::min(context.size(), context.find_first_not_of("@=")));
  std::string path(context);
  std::replace(path.begin(), path.end(), '\\', '/');
  std::string name = std::filesystem::path(path).filename().string();
  if (!name.empty() && (name.front() == '<'
      || (name.front() == '[' && name.back() == ']'))) name.clear();
  return name;
}

std::string network_layer_label(std::string_view layer)
{
  if (layer == "lua_http") return "Lua HTTP";
  if (layer == "lua_sock_send") return "Lua socket";
  if (layer == "lua_ssl_send") return "Lua TLS";
  if (layer == "runtime_tls") return "native TLS";
  if (layer == "runtime_http") return "native HTTP";
  if (layer == "wininet") return "WinINet";
  if (layer == "winhttp") return "WinHTTP";
  if (layer == "urlmon") return "URLMon";
  if (layer == "schannel") return "Schannel TLS";
  if (layer == "libcurl") return "libcurl";
  if (layer == "script") return "the script scan";
  return layer.empty() ? "an unknown source" : std::string(layer);
}

bool is_native_network_layer(std::string_view layer)
{
  return layer == "runtime_tls" || layer == "runtime_http"
      || layer == "wininet" || layer == "winhttp"
      || layer == "urlmon" || layer == "schannel" || layer == "libcurl";
}

std::string url_alert_location(std::string_view layer, std::string_view script_name)
{
  if (!script_name.empty() && script_name != "unknown script" && is_native_network_layer(layer)) {
    return "module '" + std::string(script_name) + "'";
  }
  if (layer == "runtime_tls" || layer == "schannel") return "native TLS traffic";
  if (layer == "runtime_http") return "native HTTP traffic";
  if (layer == "wininet") return "WinINet traffic";
  if (layer == "winhttp") return "WinHTTP traffic";
  if (layer == "urlmon") return "URLMon traffic";
  if (layer == "libcurl") return "libcurl traffic";
  if (script_name.empty() || script_name == "unknown script") {
    if (layer == "lua_http") return "Lua HTTP traffic";
    if (layer == "lua_sock_send") return "Lua socket traffic";
    if (layer == "lua_ssl_send") return "Lua TLS traffic";
    return "an unknown source";
  }
  return "script '" + std::string(script_name) + "'";
}

void send_url_alert(const std::string& script_name, const fuckkeylogger::detected_url& url, bool blocked)
{
  const std::string location = url_alert_location(url.layer, script_name);
  constexpr std::string_view log_hint = ". The full URL is in the log.";
  std::string message = blocked ? "Blocked" : "URL found";
  message.append(location == "an unknown source" ? " from "
      : script_name.empty() || script_name == "unknown script" ? " in " : " from ");
  message.append(location);

  if (message.size() + url.url.size() + 2 <= kSampChatBodyLimit) {
    message.append(": ");
    message.append(url.url);
  } else {
    const std::string_view host = fuckkeylogger::detail::url_host(url.url);
    if (!host.empty() && message.size() + host.size() + 4 + log_hint.size() <= kSampChatBodyLimit) {
      message.append(blocked ? " to " : " at ");
      message.append(host);
    }
    message.append(log_hint);
  }

  if (message.size() > kSampChatBodyLimit) {
    message = blocked ? "Blocked an untrusted request. See the log for details."
                      : "Found an untrusted URL. See the log for details.";
  }
  fuckkeylogger::core::samp_add_chat_message(message, blocked ? kSampChatBlockedColor : kSampChatWarningColor);
}

bool save_config_file(const std::filesystem::path& path, const fuckkeylogger::config& cfg)
{
  std::error_code ec;
  if (!path.parent_path().empty()) std::filesystem::create_directories(path.parent_path(), ec);
  if (ec) return false;

  rapidjson::Document doc(rapidjson::kObjectType);
  auto& alloc = doc.GetAllocator();
  doc.AddMember("enabled", cfg.enabled, alloc);
  doc.AddMember("scan_scripts", cfg.scan_scripts, alloc);
  doc.AddMember("auto_unload", cfg.auto_unload, alloc);
  doc.AddMember("block_urls", cfg.block_urls, alloc);
  doc.AddMember("monitor_native_network", cfg.monitor_native_network, alloc);

  auto add_str_array = [&](const char* key, const std::vector<std::string>& items) {
    rapidjson::Value array(rapidjson::kArrayType);
    for (const auto& item : items) array.PushBack(rapidjson::Value(item.c_str(), alloc), alloc);
    doc.AddMember(rapidjson::Value(key, alloc), array, alloc);
  };
  add_str_array("trusted_scripts", cfg.trusted_scripts);
  add_str_array("trusted_domains", cfg.trusted_domains);

  rapidjson::StringBuffer buffer;
  rapidjson::PrettyWriter<rapidjson::StringBuffer> writer(buffer);
  if (!doc.Accept(writer)) return false;

#ifdef _WIN32
  static std::atomic<unsigned long long> temp_seq { 0 };
  const std::filesystem::path directory = path.has_parent_path() ? path.parent_path() : std::filesystem::path(".");
  HANDLE handle = INVALID_HANDLE_VALUE;
  std::filesystem::path temp_path;
  for (int attempt = 0; attempt < 32; ++attempt) {
    temp_path = directory / fuckkeylogger::detail::utf8_to_path(
        "." + fuckkeylogger::detail::path_to_utf8(path.filename())
        + ".tmp." + std::to_string(GetCurrentProcessId())
        + "." + std::to_string(temp_seq.fetch_add(1, std::memory_order_relaxed)));
    handle = CreateFileW(temp_path.c_str(), GENERIC_WRITE, 0, nullptr,
        CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle != INVALID_HANDLE_VALUE) break;
    if (GetLastError() != ERROR_FILE_EXISTS) return false;
  }
  if (handle == INVALID_HANDLE_VALUE) return false;

  const char* data = buffer.GetString();
  const std::size_t size = buffer.GetSize();
  std::size_t written = 0;
  bool ok = true;
  while (written < size) {
    const DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(size - written, 1024u * 1024u));
    DWORD just_written = 0;
    if (!WriteFile(handle, data + written, chunk, &just_written, nullptr) || just_written == 0) {
      ok = false;
      break;
    }
    written += static_cast<std::size_t>(just_written);
  }
  if (ok && !FlushFileBuffers(handle)) ok = false;
  if (!CloseHandle(handle)) ok = false;
  if (ok && !MoveFileExW(temp_path.c_str(), path.c_str(),
          MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
    ok = false;
  }
  if (!ok) {
    DeleteFileW(temp_path.c_str());
    return false;
  }
  return true;
#else
  const std::filesystem::path directory = path.has_parent_path() ? path.parent_path() : std::filesystem::path(".");
  const std::string temporary_pattern = (directory / ("." + path.filename().string() + ".tmp.XXXXXX")).string();
  std::vector<char> temporary_name(temporary_pattern.begin(), temporary_pattern.end());
  temporary_name.push_back('\0');

  const int fd = ::mkstemp(temporary_name.data());
  if (fd < 0) return false;
  if (::fchmod(fd, S_IRUSR | S_IWUSR) != 0) {
    ::close(fd);
    ::unlink(temporary_name.data());
    return false;
  }

  const char* data = buffer.GetString();
  const std::size_t size = buffer.GetSize();
  std::size_t written = 0;
  bool ok = true;
  while (written < size) {
    const ssize_t result = ::write(fd, data + written, size - written);
    if (result < 0 && errno == EINTR) continue;
    if (result <= 0) {
      ok = false;
      break;
    }
    written += static_cast<std::size_t>(result);
  }
  if (ok && ::fsync(fd) != 0) ok = false;
  if (::close(fd) != 0) ok = false;
  if (ok && ::rename(temporary_name.data(), path.c_str()) != 0) ok = false;
  if (!ok) {
    ::unlink(temporary_name.data());
    return false;
  }

  const int directory_fd = ::open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (directory_fd >= 0) {
    (void)::fsync(directory_fd);
    (void)::close(directory_fd);
  }
  return true;
#endif
}

std::string_view trim_ascii(std::string_view value)
{
  while (!value.empty() && (value.front() == ' ' || value.front() == '\t'
      || value.front() == '\r' || value.front() == '\n')) value.remove_prefix(1);
  while (!value.empty() && (value.back() == ' ' || value.back() == '\t'
      || value.back() == '\r' || value.back() == '\n')) value.remove_suffix(1);
  return value;
}

std::string normalize_trusted_domain(std::string_view value)
{
  value = trim_ascii(value);
  if (fuckkeylogger::detail::starts_with_ascii_case_insensitive(value, "*.")) value.remove_prefix(2);
  while (!value.empty() && value.front() == '.') value.remove_prefix(1);
  while (!value.empty() && value.back() == '.') value.remove_suffix(1);

  std::string domain = fuckkeylogger::detail::to_lower_ascii(value);
  if (domain.empty() || domain.size() > 253) return {};
  for (const char character : domain) {
    const auto ch = static_cast<unsigned char>(character);
    if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '.')) return {};
  }
  if (domain.front() == '.' || domain.back() == '.' || domain.find("..") != std::string::npos) return {};
  for (std::size_t begin = 0; begin <= domain.size();) {
    const std::size_t end = domain.find('.', begin);
    const std::string_view label = std::string_view(domain).substr(begin,
        end == std::string::npos ? std::string_view::npos : end - begin);
    if (label.empty() || label.front() == '-' || label.back() == '-') return {};
    if (end == std::string::npos) break;
    begin = end + 1;
  }
  return domain;
}

void apply_config_document(const rapidjson::Document& doc, fuckkeylogger::config& cfg)
{
  if (!doc.IsObject()) return;
  auto read_bool = [&](const char* key, const char* old_key, bool& value) {
    if (doc.HasMember(key)) {
      if (doc[key].IsBool()) value = doc[key].GetBool();
    } else if (old_key && doc.HasMember(old_key) && doc[old_key].IsBool()) {
      value = doc[old_key].GetBool();
    }
  };
  auto read_str_array = [&](const char* key, std::vector<std::string>& values) {
    if (!doc.HasMember(key) || !doc[key].IsArray()) return;
    values.clear();
    for (const auto& entry : doc[key].GetArray()) {
      if (entry.IsString() && entry.GetStringLength() > 0) values.emplace_back(entry.GetString(), entry.GetStringLength());
    }
  };

  read_bool("enabled", nullptr, cfg.enabled);
  read_bool("scan_scripts", "scan_suspicious_scripts", cfg.scan_scripts);
  read_bool("auto_unload", "automatically_unload_detected_scripts", cfg.auto_unload);
  read_bool("block_urls", "block_detected_urls", cfg.block_urls);
  read_bool("monitor_native_network", "hook_native_net", cfg.monitor_native_network);
  read_str_array("trusted_scripts", cfg.trusted_scripts);
  read_str_array("trusted_domains", cfg.trusted_domains);

  std::vector<std::string> domains;
  for (const auto& entry : cfg.trusted_domains) {
    std::string domain = normalize_trusted_domain(entry);
    if (!domain.empty() && std::find(domains.begin(), domains.end(), domain) == domains.end()) {
      domains.push_back(std::move(domain));
    }
  }
  cfg.trusted_domains = std::move(domains);
}

template <typename Change>
bool update_config_and_save(Change&& change, bool clear_pending_unloads = false)
{
  std::lock_guard<std::mutex> io_lock(g_config_io_mutex);
  fuckkeylogger::config next;
  std::filesystem::path path;
  {
    std::lock_guard<std::mutex> state_lock(g_state_mutex);
    change(g_config);
    if (clear_pending_unloads) {
      g_pending_unloads.clear();
      g_queued_unloads.clear();
    }
    next = g_config;
    path = g_config_path;
    g_runtime_enabled.store(g_config.enabled, std::memory_order_release);
    g_runtime_block_urls.store(g_config.block_urls, std::memory_order_release);
    g_runtime_native_network.store(g_config.monitor_native_network, std::memory_order_release);
  }
  if (!path.empty() && !save_config_file(path, next)) {
    fuckkeylogger::core::log_error("Could not save settings to '%s'.",
        fuckkeylogger::detail::path_to_utf8(path).c_str());
    fuckkeylogger::core::samp_add_chat_message(
        "Settings applied for this session, but could not be saved to disk.", kSampChatWarningColor);
    return false;
  }
  return true;
}

std::string trusted_list_message(std::string_view list_name, std::size_t count)
{
  return std::string(list_name) + " updated: " + std::to_string(count)
      + (count == 1 ? " entry." : " entries.");
}

void add_unique_path(std::vector<std::filesystem::path>& out, const std::filesystem::path& p)
{
  if (p.empty()) return;
  std::filesystem::path norm = p.lexically_normal();
  if (std::find(out.begin(), out.end(), norm) == out.end()) {
    out.push_back(std::move(norm));
  }
}

void discover_storage_paths()
{
  g_storage_roots.clear();
  auto add_root = [&](const std::filesystem::path& p) {
    if (p.empty()) return;
    if (p.filename() == "files" && p.has_parent_path()) add_unique_path(g_storage_roots, p.parent_path());
    add_unique_path(g_storage_roots, p);
  };

  add_root(fuckkeylogger::detail::utf8_to_path(g_aml_data_root_path));
  add_root(fuckkeylogger::detail::utf8_to_path(g_aml_data_path));

#ifdef _WIN32
  wchar_t exe_path[MAX_PATH * 4] {};
  const DWORD len = GetModuleFileNameW(nullptr, exe_path, static_cast<DWORD>(sizeof(exe_path) / sizeof(exe_path[0])));
  if (len > 0 && len < sizeof(exe_path) / sizeof(exe_path[0])) {
    add_unique_path(g_storage_roots, std::filesystem::path(std::wstring_view(exe_path, len)).parent_path());
  }
#else
  std::string pkg;
  if (std::ifstream ifs("/proc/self/cmdline", std::ios::binary); ifs) {
    std::getline(ifs, pkg, '\0');
    if (auto colon = pkg.find(':'); colon != std::string::npos) pkg.resize(colon);
  }
  if (!pkg.empty()) {
    add_unique_path(g_storage_roots, std::filesystem::path("/storage/emulated/0/Android/media") / pkg);
    add_unique_path(g_storage_roots, std::filesystem::path("/storage/emulated/0/Android/data") / pkg / "files");
    add_unique_path(g_storage_roots, std::filesystem::path("/storage/emulated/0/Android/data") / pkg);
    add_unique_path(g_storage_roots, std::filesystem::path("/sdcard/Android/media") / pkg);
    add_unique_path(g_storage_roots, std::filesystem::path("/sdcard/Android/data") / pkg / "files");
  }
#endif

  std::error_code ec;
  std::filesystem::path chosen_root;
  std::string loader_subdir;
  for (const auto& root : g_storage_roots) {
    for (const char* sub : { "monetloader", "moonloader" }) {
      if (std::filesystem::exists(root / sub, ec) && std::filesystem::is_directory(root / sub, ec)) {
        chosen_root = root;
        loader_subdir = sub;
        break;
      }
    }
    if (!chosen_root.empty()) break;
  }
  if (chosen_root.empty()) {
    for (const auto& root : g_storage_roots) {
      if (std::filesystem::exists(root, ec) && std::filesystem::is_directory(root, ec)) {
        chosen_root = root;
        break;
      }
    }
  }

  const std::filesystem::path custom_config_dir = fuckkeylogger::detail::utf8_to_path(g_aml_config_path);
  if (!chosen_root.empty()) {
    std::filesystem::path base = !loader_subdir.empty() ? (chosen_root / loader_subdir) : (chosen_root / "FuckKeylogger");
    g_config_path = !loader_subdir.empty() ? (base / "security" / "FuckKeylogger.json")
        : (!custom_config_dir.empty() ? (custom_config_dir / "FuckKeylogger.json") : (base / "FuckKeylogger.json"));
    g_log_path = !loader_subdir.empty() ? (base / "logs" / "FuckKeylogger.log") : (base / "FuckKeylogger.log");
  } else if (!custom_config_dir.empty()) {
    g_config_path = custom_config_dir / "FuckKeylogger.json";
    g_log_path = custom_config_dir / "FuckKeylogger.log";
  }
}

void write_log_line(int prio, const char* level, const char* fmt, std::va_list args)
{
  char buf[1024];
  std::vsnprintf(buf, sizeof(buf), fmt, args);
  buf[sizeof(buf) - 1] = '\0';

#ifdef __ANDROID__
  __android_log_print(prio, "FuckKeylogger", "[%s] %s", level, buf);
#else
  (void)prio;
#endif

  std::lock_guard<std::mutex> lock(g_log_mutex);
  if (g_log_file.is_open()) {
    std::time_t tt = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    std::tm tm_now {};
#ifdef _WIN32
    localtime_s(&tm_now, &tt);
#else
    localtime_r(&tt, &tm_now);
#endif
    char ts[32];
    std::strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm_now);
    g_log_file << "[" << ts << "] (" << level << ") " << buf << '\n';
    g_log_file.flush();
  }
}

}

namespace fuckkeylogger::detail {

std::string path_to_utf8(const std::filesystem::path& path)
{
#ifdef _WIN32
  const std::wstring wide = path.generic_wstring();
  if (wide.empty()) return {};
  const int needed = WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()),
      nullptr, 0, nullptr, nullptr);
  if (needed <= 0) return {};
  std::string out(static_cast<std::size_t>(needed), '\0');
  if (WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()),
          out.data(), needed, nullptr, nullptr) <= 0) {
    return {};
  }
  return out;
#else
  return path.generic_string();
#endif
}

std::filesystem::path utf8_to_path(std::string_view utf8)
{
  if (utf8.empty()) return {};
#ifdef _WIN32
  const int needed = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
  if (needed <= 0) return std::filesystem::path(utf8);
  std::wstring wide(static_cast<std::size_t>(needed), L'\0');
  if (MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), wide.data(), needed) <= 0) {
    return std::filesystem::path(utf8);
  }
  return std::filesystem::path(std::move(wide));
#else
  return std::filesystem::path(utf8);
#endif
}

bool is_host_trusted(std::string_view host)
{
  const std::string normalized = normalize_trusted_domain(host);
  if (normalized.empty()) return false;
  std::lock_guard<std::mutex> lock(g_state_mutex);
  for (const auto& domain : g_config.trusted_domains) {
    if (normalized == domain) return true;
    if (normalized.size() > domain.size() && normalized[normalized.size() - domain.size() - 1] == '.'
        && fuckkeylogger::detail::ascii_case_insensitive_equal(
            normalized.substr(normalized.size() - domain.size()), domain)) return true;
  }
  return false;
}

bool is_url_trusted(std::string_view url)
{
  return is_host_trusted(url_host(url));
}

}

void fuckkeylogger::core::set_aml_paths(const std::string& data_path, const std::string& data_root_path, const std::string& config_path)
{
  std::lock_guard<std::mutex> init_lock(g_init_mutex);
  std::lock_guard<std::mutex> state_lock(g_state_mutex);
  g_aml_data_path = data_path;
  g_aml_data_root_path = data_root_path;
  g_aml_config_path = config_path;
}

void fuckkeylogger::core::set_toast_callback(void (*fn)(bool long_duration, const char* msg))
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  g_toast_cb = fn;
}

void fuckkeylogger::core::set_samp_chat_message_callback(void (*fn)(std::string_view text, std::uint32_t color))
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  g_samp_chat_message_cb = fn;
}

void fuckkeylogger::core::samp_add_chat_message(std::string_view text, std::uint32_t color)
{
  void (*cb)(std::string_view, std::uint32_t) = nullptr;
  {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    cb = g_samp_chat_message_cb;
  }
  if (!cb || text.empty()) return;

  std::string message(kSampChatPrefix);
  message.append(samp_chat_color_tag(color));
  message.append(text.substr(0, kSampChatBodyLimit));
  cb(message, color);
}

void fuckkeylogger::core::log_info(const char* fmt, ...)
{
  std::va_list args;
  va_start(args, fmt);
#ifdef __ANDROID__
  write_log_line(ANDROID_LOG_INFO, "info", fmt, args);
#else
  write_log_line(0, "info", fmt, args);
#endif
  va_end(args);
}

void fuckkeylogger::core::log_warn(const char* fmt, ...)
{
  std::va_list args;
  va_start(args, fmt);
#ifdef __ANDROID__
  write_log_line(ANDROID_LOG_WARN, "warn", fmt, args);
#else
  write_log_line(0, "warn", fmt, args);
#endif
  va_end(args);
}

void fuckkeylogger::core::log_error(const char* fmt, ...)
{
  std::va_list args;
  va_start(args, fmt);
#ifdef __ANDROID__
  write_log_line(ANDROID_LOG_ERROR, "error", fmt, args);
#else
  write_log_line(0, "error", fmt, args);
#endif
  va_end(args);
}

void fuckkeylogger::core::show_toast(bool long_duration, const char* msg)
{
  void (*cb)(bool, const char*) = nullptr;
  {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    cb = g_toast_cb;
  }
  if (cb && msg) cb(long_duration, msg);
}

void fuckkeylogger::core::init()
{
  std::lock_guard<std::mutex> init_lock(g_init_mutex);
  {
    std::lock_guard<std::mutex> state_lock(g_state_mutex);
    if (g_initialized) return;
    g_config = fuckkeylogger::config {};
    discover_storage_paths();
  }

  {
    std::lock_guard<std::mutex> log_lock(g_log_mutex);
    std::error_code ec;
    if (!g_log_file.is_open() && !g_log_path.empty()) {
      if (!g_log_path.parent_path().empty()) std::filesystem::create_directories(g_log_path.parent_path(), ec);
      if (!ec) g_log_file.open(g_log_path, std::ios::app);
    }
  }

  reload_config();
  std::filesystem::path started_config_path;
  {
    std::lock_guard<std::mutex> state_lock(g_state_mutex);
    g_initialized = true;
    started_config_path = g_config_path;
  }
  log_info("FuckKeylogger started. Settings: %s",
      started_config_path.empty() ? "in memory" : fuckkeylogger::detail::path_to_utf8(started_config_path).c_str());
}

void fuckkeylogger::core::reload_config()
{
  std::lock_guard<std::mutex> io_lock(g_config_io_mutex);
  std::filesystem::path cfg_path;
  {
    std::lock_guard<std::mutex> state_lock(g_state_mutex);
    cfg_path = g_config_path;
  }

  config next;
  next = fuckkeylogger::config {};
  if (!cfg_path.empty()) {
    const std::string cfg_utf8 = fuckkeylogger::detail::path_to_utf8(cfg_path);
    std::error_code ec;
    const bool exists = std::filesystem::exists(cfg_path, ec);
    if (!exists && !ec) {
      if (!save_config_file(cfg_path, next)) {
        log_error("Could not create settings at '%s'.", cfg_utf8.c_str());
      } else {
        log_info("Created default settings at '%s'.", cfg_utf8.c_str());
      }
    } else if (std::ifstream ifs(cfg_path); ifs) {
      rapidjson::IStreamWrapper wrapper(ifs);
      rapidjson::Document doc;
      rapidjson::ParseResult pr = doc.ParseStream<rapidjson::kParseCommentsFlag | rapidjson::kParseTrailingCommasFlag>(wrapper);
      if (pr.IsError() || !doc.IsObject()) {
        if (pr.IsError()) {
          log_error("Could not parse FuckKeylogger.json: %s. Using default settings.",
              rapidjson::GetParseError_En(pr.Code()));
        } else {
          log_error("FuckKeylogger.json must contain a JSON object. Using default settings.");
        }
        if (pr.Code() == rapidjson::kParseErrorDocumentEmpty || doc.IsNull()) {
          if (!save_config_file(cfg_path, next)) {
            log_error("Could not write default settings to '%s'.", cfg_utf8.c_str());
          }
        }
      } else {
        apply_config_document(doc, next);
      }
    } else {
      log_error("Could not read settings from '%s'. Using default settings.", cfg_utf8.c_str());
    }
  }

  std::lock_guard<std::mutex> state_lock(g_state_mutex);
  g_config = std::move(next);
  g_runtime_enabled.store(g_config.enabled, std::memory_order_release);
  g_runtime_block_urls.store(g_config.block_urls, std::memory_order_release);
  g_runtime_native_network.store(g_config.monitor_native_network, std::memory_order_release);
  if (!g_config.enabled || !g_config.auto_unload) {
    g_pending_unloads.clear();
    g_queued_unloads.clear();
  }
}

bool fuckkeylogger::core::is_enabled() { return g_runtime_enabled.load(std::memory_order_acquire); }
bool fuckkeylogger::core::scan_scripts() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.scan_scripts; }
bool fuckkeylogger::core::auto_unload() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.auto_unload; }
bool fuckkeylogger::core::block_urls() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.block_urls; }
bool fuckkeylogger::core::monitor_native_network() { return g_runtime_native_network.load(std::memory_order_acquire); }

std::vector<std::string> fuckkeylogger::core::trusted_scripts()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  return g_config.trusted_scripts;
}

std::vector<std::string> fuckkeylogger::core::trusted_domains()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  return g_config.trusted_domains;
}

void fuckkeylogger::core::set_enabled(bool enabled)
{
  init();
  if (!update_config_and_save([&](config& cfg) { cfg.enabled = enabled; }, !enabled)) return;
  log_info(enabled ? "Monitoring enabled." : "Monitoring disabled.");
  samp_add_chat_message(enabled ? "Monitoring is on."
      : "Monitoring is paused. Alerts and automatic unloads are off.",
      enabled ? kSampChatSuccessColor : kSampChatWarningColor);
}

void fuckkeylogger::core::set_scan_scripts(bool enabled)
{
  init();
  if (!update_config_and_save([&](config& cfg) { cfg.scan_scripts = enabled; })) return;
  log_info(enabled ? "Startup script scanning enabled." : "Startup script scanning disabled.");
  samp_add_chat_message(enabled ? "Scripts will be scanned at startup."
      : "Scripts will not be scanned at startup.",
      enabled ? kSampChatSuccessColor : kSampChatWarningColor);
}

void fuckkeylogger::core::set_auto_unload(bool enabled)
{
  init();
  if (!update_config_and_save([&](config& cfg) { cfg.auto_unload = enabled; }, !enabled)) return;
  log_info(enabled ? "Automatic script unloading enabled." : "Automatic script unloading disabled.");
  samp_add_chat_message(enabled ? "Flagged scripts will be unloaded automatically."
      : "Automatic unloading is off. Flagged scripts will stay loaded.",
      enabled ? kSampChatSuccessColor : kSampChatWarningColor);
}

void fuckkeylogger::core::set_block_urls(bool enabled)
{
  init();
  if (!update_config_and_save([&](config& cfg) { cfg.block_urls = enabled; })) return;
  log_info(enabled ? "URL blocking enabled." : "URL blocking disabled.");
  samp_add_chat_message(enabled ? "Flagged requests will be blocked."
      : "URL blocking is off. Flagged requests will be allowed.",
      enabled ? kSampChatSuccessColor : kSampChatWarningColor);
}

void fuckkeylogger::core::set_monitor_native_network(bool enabled)
{
  init();
  if (!update_config_and_save([&](config& cfg) { cfg.monitor_native_network = enabled; })) return;
  log_info(enabled ? "Native network monitoring enabled." : "Native network monitoring disabled.");
  samp_add_chat_message(enabled ? "Native network monitoring is on."
      : "Native network monitoring is off. Lua network monitoring is unchanged.",
      enabled ? kSampChatSuccessColor : kSampChatWarningColor);
}

void fuckkeylogger::core::set_trusted_scripts(std::vector<std::string> values)
{
  init();
  std::vector<std::string> cleaned;
  for (const auto& value : values) {
    const std::string_view trimmed = trim_ascii(value);
    if (!trimmed.empty() && std::find(cleaned.begin(), cleaned.end(), trimmed) == cleaned.end()) {
      cleaned.emplace_back(trimmed);
    }
  }
  const std::size_t script_count = cleaned.size();
  log_info("%s", trusted_list_message("Trusted scripts", script_count).c_str());
  if (!update_config_and_save([&](config& cfg) { cfg.trusted_scripts = std::move(cleaned); })) return;
  samp_add_chat_message(trusted_list_message("Trusted scripts", script_count), kSampChatSuccessColor);
}

void fuckkeylogger::core::set_trusted_domains(std::vector<std::string> values)
{
  init();
  std::vector<std::string> cleaned;
  std::size_t ignored = 0;
  for (const auto& value : values) {
    std::string domain = normalize_trusted_domain(value);
    if (domain.empty()) {
      ++ignored;
      continue;
    }
    if (std::find(cleaned.begin(), cleaned.end(), domain) == cleaned.end()) {
      cleaned.push_back(std::move(domain));
    }
  }
  const std::size_t domain_count = cleaned.size();
  log_info("%s", trusted_list_message("Trusted domains", domain_count).c_str());
  if (ignored == 1) log_warn("Ignored one invalid trusted domain entry.");
  else if (ignored > 1) log_warn("Ignored %zu invalid trusted domain entries.", ignored);
  if (!update_config_and_save([&](config& cfg) { cfg.trusted_domains = std::move(cleaned); })) return;
  samp_add_chat_message(trusted_list_message("Trusted domains", domain_count), kSampChatSuccessColor);
}

std::string fuckkeylogger::detail::normalize_script_path(std::string_view script_path)
{
  if (script_path.empty()) return {};
  std::string path(script_path);
  while (!path.empty() && (path.front() == '@' || path.front() == '=')) path.erase(path.begin());
  std::replace(path.begin(), path.end(), '\\', '/');
  std::filesystem::path input = utf8_to_path(path);
  if (input.is_absolute()) {
    std::error_code ec;
    const std::filesystem::path canonical = std::filesystem::weakly_canonical(input, ec);
    path = path_to_utf8(ec ? input.lexically_normal() : canonical);
  } else {
    path = path_to_utf8(input.lexically_normal());
  }
  return path;
}

void fuckkeylogger::core::request_script_unload(std::string_view script_path)
{
  if (script_path.empty()) return;
  std::string path = fuckkeylogger::detail::normalize_script_path(script_path);
  const std::string extension = fuckkeylogger::detail::to_lower_ascii(std::filesystem::path(path).extension().string());
  if (path.empty() || is_lib_path(path) || (extension != ".lua" && extension != ".luac")) return;

  {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    if (!g_config.enabled || !g_config.auto_unload) return;
    if (g_queued_unloads.size() >= 128 || !g_queued_unloads.insert(path).second) return;
    g_pending_unloads.push_back(path);
  }
  log_info("Queued '%s' for automatic unload.", path.c_str());
}

std::string fuckkeylogger::core::take_script_unload_request()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  if (g_pending_unloads.empty()) return {};
  std::string path = std::move(g_pending_unloads.front());
  g_pending_unloads.pop_front();
  g_queued_unloads.erase(path);
  return path;
}

int fuckkeylogger::core::take_script_unload_request(char* path_out, std::size_t path_cap)
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  if (g_pending_unloads.empty()) {
    if (path_out && path_cap > 0) path_out[0] = '\0';
    return 0;
  }
  const std::string& path = g_pending_unloads.front();
  if (!path_out || path_cap <= path.size()) return -1;
  std::memcpy(path_out, path.c_str(), path.size() + 1);
  g_queued_unloads.erase(path);
  g_pending_unloads.pop_front();
  return 1;
}

namespace {

std::string finish_sha256(fuckkeylogger::SHA256& hash)
{
  uint8_t digest[32];
  hash.finish(digest);
  static constexpr char hex[] = "0123456789abcdef";
  std::string out;
  out.reserve(64);
  for (uint8_t byte : digest) {
    out.push_back(hex[byte >> 4]);
    out.push_back(hex[byte & 0x0f]);
  }
  return out;
}

bool is_sha256_digest(std::string_view value) noexcept
{
  if (value.size() == 64) return value.find_first_not_of("0123456789abcdefABCDEF") == std::string_view::npos;
  return value.size() == 71
      && fuckkeylogger::detail::ascii_case_insensitive_equal(value.substr(0, 7), "sha256:")
      && value.substr(7).find_first_not_of("0123456789abcdefABCDEF") == std::string_view::npos;
}

bool has_hash_trust_entry()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  for (const auto& trusted : g_config.trusted_scripts) {
    if (is_sha256_digest(trusted)) return true;
  }
  return false;
}

}

std::string fuckkeylogger::core::compute_sha256_bytes(const void* data, std::size_t len)
{
  if (!data && len != 0) return {};
  SHA256 hash;
  hash.update(data, len);
  return finish_sha256(hash);
}

std::string fuckkeylogger::core::compute_sha256_file(const std::filesystem::path& path)
{
  std::ifstream input(path, std::ios::binary);
  if (!input) return {};
  SHA256 hash;
  std::array<char, 8192> buffer {};
  for (;;) {
    input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
    const std::streamsize count = input.gcount();
    if (count > 0) hash.update(buffer.data(), static_cast<std::size_t>(count));
    if (input.eof()) break;
    if (!input) return {};
  }
  return finish_sha256(hash);
}

bool fuckkeylogger::core::is_lib_path(std::string_view path)
{
  if (path.empty()) return false;
  std::size_t begin = 0;
  while (begin < path.size()) {
    std::size_t end = begin;
    while (end < path.size() && path[end] != '/' && path[end] != '\\') ++end;
    if (end - begin == 3
        && fuckkeylogger::detail::ascii_lower(static_cast<unsigned char>(path[begin])) == 'l'
        && fuckkeylogger::detail::ascii_lower(static_cast<unsigned char>(path[begin + 1])) == 'i'
        && fuckkeylogger::detail::ascii_lower(static_cast<unsigned char>(path[begin + 2])) == 'b') {
      return true;
    }
    begin = end + 1;
  }
  return false;
}

bool fuckkeylogger::core::is_chunk_trusted(std::string_view chunk_name, std::string_view sha256_hex)
{
  while (!chunk_name.empty() && (chunk_name.front() == '@' || chunk_name.front() == '=')) {
    chunk_name.remove_prefix(1);
  }
  std::string_view normalized(chunk_name);
  std::string storage;
  if (normalized.find('\\') != std::string_view::npos) {
    storage.assign(normalized);
    std::replace(storage.begin(), storage.end(), '\\', '/');
    normalized = storage;
  }
  const std::size_t slash = normalized.find_last_of('/');
  const std::string_view base = slash == std::string_view::npos ? normalized : normalized.substr(slash + 1);

  std::lock_guard<std::mutex> lock(g_state_mutex);
  for (std::string_view trusted : g_config.trusted_scripts) {
    while (!trusted.empty() && (trusted.front() == '@' || trusted.front() == '=')) trusted.remove_prefix(1);
    std::string trusted_storage;
    if (trusted.find('\\') != std::string_view::npos) {
      trusted_storage.assign(trusted);
      std::replace(trusted_storage.begin(), trusted_storage.end(), '\\', '/');
      trusted = trusted_storage;
    }
    if (trusted.find('/') == std::string_view::npos
        && trusted.size() == base.size() && fuckkeylogger::detail::ascii_case_insensitive_equal(trusted, base)) return true;
    if (trusted.size() == normalized.size() && fuckkeylogger::detail::ascii_case_insensitive_equal(trusted, normalized)) {
      return true;
    }
    if (!sha256_hex.empty()) {
      if (trusted.size() == sha256_hex.size() && fuckkeylogger::detail::ascii_case_insensitive_equal(trusted, sha256_hex)) return true;
      if (trusted.size() == sha256_hex.size() + 7
          && fuckkeylogger::detail::ascii_case_insensitive_equal(trusted.substr(0, 7), "sha256:")
          && fuckkeylogger::detail::ascii_case_insensitive_equal(trusted.substr(7), sha256_hex)) {
        return true;
      }
    }
  }
  return false;
}

bool fuckkeylogger::core::is_path_trusted(const std::filesystem::path& path, std::string_view sha256_hex)
{
  return is_chunk_trusted(fuckkeylogger::detail::path_to_utf8(path), sha256_hex);
}

bool fuckkeylogger::core::should_block_url(const detected_url& url)
{
  if (fuckkeylogger::detail::is_url_trusted(url.url)) return false;
  return g_runtime_enabled.load(std::memory_order_acquire)
      && g_runtime_block_urls.load(std::memory_order_acquire);
}

namespace {

fuckkeylogger::inspection_result inspect_source(const char* data, std::size_t len,
    std::string_view label, std::string_view known_sha256)
{
  fuckkeylogger::inspection_result result;
  if (!data || len == 0 || fuckkeylogger::core::is_lib_path(label)) return result;

  g_scanned_count.fetch_add(1, std::memory_order_relaxed);
  const bool needs_hash = !known_sha256.empty() || has_hash_trust_entry();
  if (needs_hash) {
    result.sha256_hex = known_sha256.empty()
        ? fuckkeylogger::core::compute_sha256_bytes(data, len) : std::string(known_sha256);
  }
  if (fuckkeylogger::core::is_chunk_trusted(label, result.sha256_hex)) return result;

  const std::string_view source(data, len);
  result.urls = fuckkeylogger::core::extract_urls(source, "script");
  if (!result.urls.empty()) {
    result.flagged = true;
    result.reason = "Contains an HTTP or HTTPS URL.";
  }
  if (result.flagged) g_flagged_count.fetch_add(1, std::memory_order_relaxed);
  return result;
}

}

fuckkeylogger::inspection_result fuckkeylogger::core::inspect_buffer(
    const char* data, std::size_t len, std::string_view label)
{
  return inspect_source(data, len, label, {});
}

fuckkeylogger::inspection_result fuckkeylogger::core::inspect_file(const std::filesystem::path& path)
{
  const std::string path_utf8 = fuckkeylogger::detail::path_to_utf8(path);
  if (is_lib_path(path_utf8)) return {};
  std::error_code ec;
  if (!std::filesystem::exists(path, ec) || !std::filesystem::is_regular_file(path, ec)) return {};
  std::ifstream file(path, std::ios::binary);
  if (!file) return {};

  const std::uintmax_t size = std::filesystem::file_size(path, ec);
  if (ec) return {};

  std::string full_hash;
  if (size > kMaxStaticScanBytes && has_hash_trust_entry()) {
    full_hash = compute_sha256_file(path);
    if (full_hash.empty() || is_path_trusted(path, full_hash)) return {};
  }

  std::string content;
  if (size > 0) {
    content.resize(static_cast<std::size_t>(std::min<std::uintmax_t>(size, kMaxStaticScanBytes)));
    file.read(content.data(), static_cast<std::streamsize>(content.size()));
    const std::streamsize bytes_read = file.gcount();
    if (bytes_read < 0 || (!file && !file.eof())) return {};
    content.resize(static_cast<std::size_t>(bytes_read));
  }
  return inspect_source(content.data(), content.size(), path_utf8, full_hash);
}

void fuckkeylogger::core::scan_disk_scripts()
{
  if (!is_enabled() || !scan_scripts()) return;

  std::error_code ec;
  std::size_t total = 0;
  std::size_t flagged = 0;
  // Storage aliases can expose the same directory under multiple paths.
  std::unordered_set<std::string> scanned_directories;
  std::unordered_set<std::string> scanned_files;
  for (const auto& root : g_storage_roots) {
    for (const char* sub : { "monetloader", "moonloader" }) {
      const std::filesystem::path directory = root / sub;
      if (!std::filesystem::exists(directory, ec) || !std::filesystem::is_directory(directory, ec)) continue;
      if (!scanned_directories.insert(filesystem_object_identity(directory)).second) continue;
      for (std::filesystem::recursive_directory_iterator it(directory,
               std::filesystem::directory_options::skip_permission_denied, ec), end;
           it != end; it.increment(ec)) {
        if (ec) { ec.clear(); continue; }
        const auto path = it->path();
        if (it->is_directory(ec)
            && fuckkeylogger::detail::to_lower_ascii(fuckkeylogger::detail::path_to_utf8(path.filename())) == "lib") {
          it.disable_recursion_pending();
          continue;
        }
        if (!it->is_regular_file(ec)) continue;
        const std::string ext = fuckkeylogger::detail::to_lower_ascii(
            fuckkeylogger::detail::path_to_utf8(path.extension()));
        const std::string path_utf8 = fuckkeylogger::detail::path_to_utf8(path);
        if ((ext != ".lua" && ext != ".luac") || is_lib_path(path_utf8)) continue;
        if (!scanned_files.insert(filesystem_object_identity(path)).second) continue;

        ++total;
        const auto result = inspect_file(path);
        if (!result.flagged) continue;
        ++flagged;
        log_warn("Flagged script '%s': %s", path_utf8.c_str(), result.reason.c_str());
        request_script_unload(path_utf8);
        for (const auto& url : result.urls) record_detected_url(url, path_utf8, false);
      }
    }
  }
  if (total == 0) {
    log_info("Startup scan finished: no Lua scripts found.");
    samp_add_chat_message("Startup scan finished: no Lua scripts found.", kSampChatSuccessColor);
  } else {
    log_info("Startup scan finished. Scripts checked: %zu; flagged: %zu.", total, flagged);
    const std::string summary = flagged == 0
        ? "Startup scan finished. Scripts checked: " + std::to_string(total) + "; none flagged."
        : "Startup scan finished. Scripts checked: " + std::to_string(total) + "; flagged: " + std::to_string(flagged) + ".";
    samp_add_chat_message(summary, flagged == 0 ? kSampChatSuccessColor : kSampChatWarningColor);
  }
}

namespace {

// This is a lossy view; the JSONL capture retains the original bytes.
std::string request_display_text(std::string_view encoded)
{
  std::string result;
  const auto hex = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
  };
  for (std::size_t i = 0; i < encoded.size(); ++i) {
    unsigned char c = static_cast<unsigned char>(encoded[i]);
    if (c == '\\' && i + 3 < encoded.size() && encoded[i + 1] == 'x') {
      const int hi = hex(encoded[i + 2]), lo = hex(encoded[i + 3]);
      if (hi >= 0 && lo >= 0) {
        c = static_cast<unsigned char>((hi << 4) | lo);
        i += 3;
      }
    }
    if (c == '\r') {
      if (i + 4 < encoded.size() && encoded.substr(i + 1, 4) == "\\x0a") continue;
      result.push_back('\n');
    } else if (c == '\n' || c == '\t' || (c >= 0x20 && c != 0x7f)) {
      result.push_back(static_cast<char>(c));
    }
  }
  for (std::size_t pos = 0; (pos = result.find("\xc2\xa0", pos)) != std::string::npos; ++pos)
    result.replace(pos, 2, " ");
  return result;
}

void format_request_value(const rapidjson::Value& value, std::string& out, unsigned indent,
    std::string_view name = {})
{
  const std::string pad(indent, ' ');
  if (!name.empty()) { out += pad; out.append(name); out += ": "; }
  if (value.IsObject()) {
    if (!name.empty()) out += "\n";
    for (auto it = value.MemberBegin(); it != value.MemberEnd(); ++it)
      format_request_value(it->value, out, indent + (name.empty() ? 0 : 2),
          std::string_view(it->name.GetString(), it->name.GetStringLength()));
  } else if (value.IsArray()) {
    if (!name.empty()) out += "\n";
    for (const auto& item : value.GetArray()) {
      if (item.IsObject() && item.HasMember("key") && item.HasMember("value") && item["key"].IsString()) {
        const auto& key = item["key"];
        const std::string label = request_display_text(std::string_view(key.GetString(), key.GetStringLength()));
        format_request_value(item["value"], out, indent + 2, label);
      } else {
        if (item.IsObject()) out += std::string(indent + 2, ' ') + "-\n";
        format_request_value(item, out, indent + 2);
      }
    }
  } else if (value.IsString()) {
    std::string text = request_display_text(std::string_view(value.GetString(), value.GetStringLength()));
    if (name == "body" || name == "data" || name == "body_fragment") {
      rapidjson::Document body;
      body.Parse<rapidjson::kParseValidateEncodingFlag>(text.data(), text.size());
      if (!body.HasParseError() && (body.IsObject() || body.IsArray())) {
        rapidjson::StringBuffer buffer;
        rapidjson::PrettyWriter<rapidjson::StringBuffer> pretty(buffer);
        body.Accept(pretty);
        text.assign(buffer.GetString(), buffer.GetSize());
      }
    }
    if (name.empty()) out += pad + "- ";
    out += text;
    out += "\n";
  } else {
    rapidjson::StringBuffer buffer;
    rapidjson::Writer<rapidjson::StringBuffer> writer(buffer);
    value.Accept(writer);
    out.append(buffer.GetString(), buffer.GetSize());
    out += "\n";
  }
}

void append_request_file(const std::filesystem::path& path, std::string_view text)
{
  // Request logs can contain credentials. Do not follow a symlink when opening them.
#ifdef _WIN32
  const HANDLE file = CreateFileW(path.c_str(), FILE_APPEND_DATA | FILE_READ_ATTRIBUTES,
      FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (file == INVALID_HANDLE_VALUE) return;
  BY_HANDLE_FILE_INFORMATION info {};
  if (GetFileInformationByHandle(file, &info)
      && (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) == 0) {
    std::size_t pos = 0;
    while (pos < text.size()) {
      const DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(text.size() - pos, 1024u * 1024u));
      DWORD written = 0;
      if (!WriteFile(file, text.data() + pos, chunk, &written, nullptr) || written == 0) break;
      pos += static_cast<std::size_t>(written);
    }
  }
  CloseHandle(file);
#else
  const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (fd < 0) return;
  struct stat st {};
  if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
    std::size_t pos = 0;
    while (pos < text.size()) {
      const ssize_t count = write(fd, text.data() + pos, text.size() - pos);
      if (count < 0 && errno == EINTR) continue;
      if (count <= 0) break;
      pos += static_cast<std::size_t>(count);
    }
  }
  close(fd);
#endif
}

}

void fuckkeylogger::core::record_request_details(std::string_view json)
{
  if (json.empty()) return;
  std::lock_guard<std::mutex> lock(g_log_mutex);
  if (g_log_path.empty()) return;
  const auto directory = g_log_path.parent_path();
  std::string raw(json);
  raw.push_back('\n');
  append_request_file(directory / "FuckKeylogger-requests.jsonl", raw);

  rapidjson::Document document;
  document.Parse(json.data(), json.size());
  if (document.HasParseError()) return;
  std::string display = "=== Request ===\n";
  format_request_value(document, display, 0);
  display += "\n";
  append_request_file(directory / "FuckKeylogger-requests.log", display);
}

void fuckkeylogger::core::record_detected_url(const detected_url& url, std::string_view context, bool blocked)
{
  if (url.url.empty() || fuckkeylogger::detail::is_url_trusted(url.url)) return;
  if (blocked) g_blocked_count.fetch_add(1, std::memory_order_relaxed);
  const std::string source(context);
  std::string key;
  key.reserve(url.url.size() + source.size() + 9);
  key.append(url.url);
  key.push_back('|');
  key.append(source);
  key.append(blocked ? "|blocked" : "|detected");
  bool is_new = false;
  {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    g_last_detected_url = url.url;
    if (g_seen_urls.size() >= 4096) g_seen_urls.clear();
    is_new = g_seen_urls.insert(std::move(key)).second;
  }
  g_detected_urls_count.fetch_add(1, std::memory_order_relaxed);
  if (!is_new) return;

  const std::string script_name = script_name_from_context(source);
  const std::string layer = network_layer_label(url.layer);
  const bool named_origin = !script_name.empty() && script_name != "unknown script"
      && url.layer != "runtime_tls" && url.layer != "runtime_http";
  if (blocked) {
    if (named_origin) {
      log_warn("Blocked %s request from '%s': %s", layer.c_str(), script_name.c_str(), url.url.c_str());
    } else {
      log_warn("Blocked %s request: %s", layer.c_str(), url.url.c_str());
    }
  } else {
    if (named_origin) {
      log_info("Detected URL in %s from '%s': %s", layer.c_str(), script_name.c_str(), url.url.c_str());
    } else {
      log_info("Detected URL in %s: %s", layer.c_str(), url.url.c_str());
    }
  }

  send_url_alert(script_name, url, blocked);
  if (blocked) show_toast(true, "FuckKeylogger blocked an outgoing request.");
}

std::uint64_t fuckkeylogger::core::blocked_count() { return g_blocked_count.load(std::memory_order_relaxed); }
std::uint64_t fuckkeylogger::core::scanned_scripts_count() { return g_scanned_count.load(std::memory_order_relaxed); }
std::uint64_t fuckkeylogger::core::flagged_scripts_count() { return g_flagged_count.load(std::memory_order_relaxed); }
std::uint64_t fuckkeylogger::core::detected_urls_count() { return g_detected_urls_count.load(std::memory_order_relaxed); }
std::string fuckkeylogger::core::last_detected_url() { std::lock_guard<std::mutex> l(g_state_mutex); return g_last_detected_url; }
