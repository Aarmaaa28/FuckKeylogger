#include "FuckKeyloggerWinNet.h"

#ifdef _WIN32

#include "FuckKeylogger.h"
#include "FuckKeyloggerConnection.h"
#include "FuckKeyloggerInternal.h"

#include "hook/monethook.h"
#include "rapidjson/stringbuffer.h"
#include "rapidjson/writer.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <sspi.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace {

using fkl_hinternet = void*;

constexpr unsigned long kSecureFlag = 0x00800000u;
constexpr HRESULT kAccessDeniedHresult = static_cast<HRESULT>(0x80070005L);
constexpr SECURITY_STATUS kSecInvalidHandle = static_cast<SECURITY_STATUS>(0x80090301L);
constexpr unsigned long kSecBufferData = 1u;
constexpr std::size_t kMaxTrackedHandles = 2048;
constexpr std::size_t kMaxAssembleBytes = 16u * 1024u;

fuckkeylogger::hooks::win::http_buffer_inspector g_inspect_http = nullptr;
std::mutex g_win_hook_mutex;

struct win_handle_info {
  std::string host;
  std::uint16_t port = 0;
  std::string url;
};

std::mutex g_win_handles_mutex;
std::unordered_map<std::uintptr_t, win_handle_info> g_win_handles;

std::string wide_to_utf8(const wchar_t* text, int length = -1)
{
  if (!text) return {};
  if (length == 0) return {};
  if (length < 0 && *text == L'\0') return {};
  const int needed = WideCharToMultiByte(CP_UTF8, 0, text, length, nullptr, 0, nullptr, nullptr);
  if (needed <= 0) return {};
  std::string out(static_cast<std::size_t>(needed), '\0');
  if (WideCharToMultiByte(CP_UTF8, 0, text, length, out.data(), needed, nullptr, nullptr) <= 0) return {};
  if (length < 0 && !out.empty() && out.back() == '\0') out.pop_back();
  return out;
}

std::string ansi_len_to_string(const char* text, unsigned long length)
{
  if (!text || length == 0) return {};
  if (length == static_cast<unsigned long>(-1)) return std::string(text);
  return std::string(text, static_cast<std::size_t>(length));
}

std::string wide_len_to_utf8(const wchar_t* text, unsigned long length)
{
  if (!text || length == 0) return {};
  if (length == static_cast<unsigned long>(-1)) return wide_to_utf8(text, -1);
  return wide_to_utf8(text, static_cast<int>(length));
}

bool is_windows_system_path(std::string_view path)
{
  std::string norm = fuckkeylogger::detail::to_lower_ascii(path);
  std::replace(norm.begin(), norm.end(), '\\', '/');
  return norm.find("/windows/system32/") != std::string::npos
      || norm.find("/windows/syswow64/") != std::string::npos
      || norm.find("/windows/winsxs/") != std::string::npos;
}

std::string module_path_utf8(HMODULE mod)
{
  if (!mod) return {};
  wchar_t buffer[MAX_PATH * 4] {};
  const DWORD len = GetModuleFileNameW(mod, buffer, static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])));
  if (len == 0 || len >= sizeof(buffer) / sizeof(buffer[0])) return {};
  return wide_to_utf8(buffer, static_cast<int>(len));
}

std::string resolve_caller_module(std::string_view fallback)
{
  HMODULE self_module = nullptr;
  GetModuleHandleExW(
      GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
      reinterpret_cast<LPCWSTR>(reinterpret_cast<std::uintptr_t>(&resolve_caller_module)), &self_module);

  void* frames[16] {};
  const USHORT count = RtlCaptureStackBackTrace(1, 16, frames, nullptr);
  std::string system_fallback;
  for (USHORT i = 0; i < count; ++i) {
    HMODULE mod = nullptr;
    if (!GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(frames[i]), &mod)
        || !mod || mod == self_module) {
      continue;
    }
    std::string path = module_path_utf8(mod);
    if (path.empty()) continue;
    if (!is_windows_system_path(path)) return path;
    if (system_fallback.empty()) system_fallback = std::move(path);
  }
  return system_fallback.empty() ? std::string(fallback) : system_fallback;
}

std::string escape_json_bytes(std::string_view value)
{
  std::string result;
  result.reserve(value.size());
  constexpr char digits[] = "0123456789abcdef";
  for (const char raw : value) {
    const auto ch = static_cast<unsigned char>(raw);
    if (ch >= 0x20 && ch < 0x7f && ch != '\\') {
      result.push_back(static_cast<char>(ch));
    } else {
      result.append("\\x");
      result.push_back(digits[ch >> 4]);
      result.push_back(digits[ch & 15]);
    }
  }
  return result;
}

void record_win_request_json(std::string_view layer, std::string_view context,
    const std::vector<fuckkeylogger::detected_url>& urls,
    std::string_view headers, std::string_view body)
{
  rapidjson::StringBuffer buffer;
  rapidjson::Writer<rapidjson::StringBuffer> writer(buffer);
  writer.StartObject();
  writer.Key("source"); writer.String(layer.data(), static_cast<rapidjson::SizeType>(layer.size()));
  writer.Key("timestamp_unix"); writer.Int64(std::chrono::system_clock::to_time_t(std::chrono::system_clock::now()));
  writer.Key("context");
  const std::string ctx = escape_json_bytes(context);
  writer.String(ctx.data(), static_cast<rapidjson::SizeType>(ctx.size()));
  writer.Key("urls"); writer.StartArray();
  for (const auto& url : urls) {
    const std::string encoded = escape_json_bytes(url.url);
    writer.String(encoded.data(), static_cast<rapidjson::SizeType>(encoded.size()));
  }
  writer.EndArray();
  if (!headers.empty()) {
    writer.Key("headers");
    const std::string encoded = escape_json_bytes(headers);
    writer.String(encoded.data(), static_cast<rapidjson::SizeType>(encoded.size()));
  }
  writer.Key("body_available_in_capture"); writer.Bool(!body.empty());
  if (!body.empty()) {
    writer.Key("body_fragment");
    const std::string encoded = escape_json_bytes(body.substr(0, kMaxAssembleBytes));
    writer.String(encoded.data(), static_cast<rapidjson::SizeType>(encoded.size()));
  }
  writer.Key("truncated"); writer.Bool(body.size() > kMaxAssembleBytes);
  writer.EndObject();
  fuckkeylogger::core::record_request_details(std::string_view(buffer.GetString(), buffer.GetSize()));
}

bool inspect_win_url_request(std::string_view url_text, std::string_view headers,
    std::string_view body, std::string_view layer, std::string_view fallback_context)
{
  if (!fuckkeylogger::core::is_enabled() || !fuckkeylogger::core::monitor_native_network()) return false;
  const std::string context = resolve_caller_module(fallback_context);
  if (fuckkeylogger::core::is_chunk_trusted(context, {})) return false;

  auto urls = fuckkeylogger::core::extract_urls(url_text, layer);
  if (urls.empty()) return false;

  record_win_request_json(layer, context, urls, headers, body);
  bool blocked = false;
  for (const auto& url : urls) {
    const bool block = fuckkeylogger::core::should_block_url(url);
    fuckkeylogger::core::record_detected_url(url, context, block);
    blocked = blocked || block;
  }
  return blocked;
}

std::string build_http_url(std::string_view host, std::uint16_t port, std::string_view object, bool secure)
{
  if (host.empty()) return {};
  std::string url = secure ? "https://" : "http://";
  url.append(host);
  const bool default_port = (secure && port == 443) || (!secure && port == 80) || port == 0;
  if (!default_port) {
    url.push_back(':');
    url.append(std::to_string(port));
  }
  if (object.empty()) url.push_back('/');
  else {
    if (object.front() != '/') url.push_back('/');
    url.append(object);
  }
  return url;
}

void store_connect_handle(fkl_hinternet handle, std::string host, std::uint16_t port)
{
  if (!handle || host.empty()) return;
  std::lock_guard<std::mutex> lock(g_win_handles_mutex);
  if (g_win_handles.size() >= kMaxTrackedHandles) g_win_handles.clear();
  g_win_handles[reinterpret_cast<std::uintptr_t>(handle)] = { std::move(host), port, {} };
}

void store_request_handle(fkl_hinternet connect_handle, fkl_hinternet request_handle,
    std::string_view object, bool secure)
{
  if (!request_handle) return;
  std::lock_guard<std::mutex> lock(g_win_handles_mutex);
  const auto it = g_win_handles.find(reinterpret_cast<std::uintptr_t>(connect_handle));
  if (it == g_win_handles.end() || it->second.host.empty()) return;
  std::string url = build_http_url(it->second.host, it->second.port, object, secure);
  if (url.empty()) return;
  if (g_win_handles.size() >= kMaxTrackedHandles) g_win_handles.clear();
  g_win_handles[reinterpret_cast<std::uintptr_t>(request_handle)] = { it->second.host, it->second.port, std::move(url) };
}

std::string lookup_handle_url(fkl_hinternet handle)
{
  if (!handle) return {};
  std::lock_guard<std::mutex> lock(g_win_handles_mutex);
  const auto it = g_win_handles.find(reinterpret_cast<std::uintptr_t>(handle));
  return it != g_win_handles.end() ? it->second.url : std::string {};
}

void erase_tracked_handle(fkl_hinternet handle)
{
  if (!handle) return;
  std::lock_guard<std::mutex> lock(g_win_handles_mutex);
  g_win_handles.erase(reinterpret_cast<std::uintptr_t>(handle));
}

std::uintptr_t sspi_context_key(PCtxtHandle handle) noexcept
{
  if (!handle) return 0;
  const std::uintptr_t combined = static_cast<std::uintptr_t>(handle->dwUpper)
      ^ (static_cast<std::uintptr_t>(handle->dwLower) * 0x9e3779b9u);
  return combined != 0 ? combined : reinterpret_cast<std::uintptr_t>(handle);
}

bool inspect_socket_buffers(std::uintptr_t key, LPWSABUF buffers, DWORD count,
    std::string_view layer, std::string_view fallback)
{
  if (!g_inspect_http || !buffers || count == 0) return false;
  if (!fuckkeylogger::core::is_enabled() || !fuckkeylogger::core::monitor_native_network()) return false;
  const std::string context = resolve_caller_module(fallback);
  if (fuckkeylogger::core::is_chunk_trusted(context, {})) return false;
  if (count == 1) {
    return buffers[0].buf && buffers[0].len > 0
        && g_inspect_http(key, buffers[0].buf, buffers[0].len, false, layer, context);
  }
  std::string assembled;
  for (DWORD i = 0; i < count && assembled.size() < kMaxAssembleBytes; ++i) {
    if (!buffers[i].buf || buffers[i].len == 0) continue;
    const std::size_t take = std::min<std::size_t>(buffers[i].len, kMaxAssembleBytes - assembled.size());
    assembled.append(buffers[i].buf, take);
  }
  return !assembled.empty() && g_inspect_http(key, assembled.data(), assembled.size(), false, layer, context);
}

template <typename Hook>
void apply_export_hook(HMODULE mod, const char* name, typename Hook::func_ptr detour, Hook& slot)
{
  if (!mod || slot.applied()) return;
  FARPROC proc = GetProcAddress(mod, name);
  if (!proc) return;
  slot = Hook(reinterpret_cast<std::uintptr_t>(proc), detour);
  slot.apply();
}

template <typename Hook>
bool restore_win_hook(Hook& slot)
{
  if (!slot.applied()) return true;
  if (slot.restore() != monethook::detail::hook_result::success) return false;
  slot = Hook {};
  return true;
}

// Winsock2 hooks
monethook::fn_hook<int(WSAAPI*)(SOCKET, const char*, int, int)> o_wsa_send;
int WSAAPI h_wsa_send(SOCKET s, const char* buf, int len, int flags)
{
  const std::uintptr_t key = s != INVALID_SOCKET ? (static_cast<std::uintptr_t>(s) + 1u) : 0;
  if (g_inspect_http && len > 0 && fuckkeylogger::core::monitor_native_network()) {
    const std::string context = resolve_caller_module("send");
    if (!fuckkeylogger::core::is_chunk_trusted(context, {})
        && g_inspect_http(key, buf, static_cast<std::size_t>(len), false, "runtime_http", context)) {
      WSASetLastError(WSAEACCES);
      return SOCKET_ERROR;
    }
  }
  return o_wsa_send(s, buf, len, flags);
}

monethook::fn_hook<int(WSAAPI*)(SOCKET, const char*, int, int, const struct sockaddr*, int)> o_wsa_sendto;
int WSAAPI h_wsa_sendto(SOCKET s, const char* buf, int len, int flags, const struct sockaddr* to, int tolen)
{
  const std::uintptr_t key = s != INVALID_SOCKET ? (static_cast<std::uintptr_t>(s) + 1u) : 0;
  if (g_inspect_http && len > 0 && fuckkeylogger::core::monitor_native_network()) {
    const std::string context = resolve_caller_module("sendto");
    if (!fuckkeylogger::core::is_chunk_trusted(context, {})
        && g_inspect_http(key, buf, static_cast<std::size_t>(len), false, "runtime_http", context)) {
      WSASetLastError(WSAEACCES);
      return SOCKET_ERROR;
    }
  }
  return o_wsa_sendto(s, buf, len, flags, to, tolen);
}

monethook::fn_hook<int(WSAAPI*)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE)> o_wsasend;
int WSAAPI h_wsasend(SOCKET s, LPWSABUF buffers, DWORD count, LPDWORD sent, DWORD flags,
    LPWSAOVERLAPPED overlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE completion)
{
  const std::uintptr_t key = s != INVALID_SOCKET ? (static_cast<std::uintptr_t>(s) + 1u) : 0;
  if (inspect_socket_buffers(key, buffers, count, "runtime_http", "WSASend")) {
    WSASetLastError(WSAEACCES);
    return SOCKET_ERROR;
  }
  return o_wsasend(s, buffers, count, sent, flags, overlapped, completion);
}

monethook::fn_hook<int(WSAAPI*)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, const struct sockaddr*, int, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE)> o_wsasendto;
int WSAAPI h_wsasendto(SOCKET s, LPWSABUF buffers, DWORD count, LPDWORD sent, DWORD flags,
    const struct sockaddr* to, int tolen, LPWSAOVERLAPPED overlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE completion)
{
  const std::uintptr_t key = s != INVALID_SOCKET ? (static_cast<std::uintptr_t>(s) + 1u) : 0;
  if (inspect_socket_buffers(key, buffers, count, "runtime_http", "WSASendTo")) {
    WSASetLastError(WSAEACCES);
    return SOCKET_ERROR;
  }
  return o_wsasendto(s, buffers, count, sent, flags, to, tolen, overlapped, completion);
}

monethook::fn_hook<int(WSAAPI*)(SOCKET)> o_closesocket;
int WSAAPI h_closesocket(SOCKET s)
{
  if (s != INVALID_SOCKET) {
    fuckkeylogger::hooks::detail::clear_connection_state(static_cast<std::uintptr_t>(s) + 1u);
  }
  return o_closesocket(s);
}

// WinINet hooks
monethook::fn_hook<fkl_hinternet(WINAPI*)(fkl_hinternet, const char*, const char*, unsigned long, unsigned long, std::uintptr_t)> o_internet_open_url_a;
fkl_hinternet WINAPI h_internet_open_url_a(fkl_hinternet internet, const char* url, const char* headers,
    unsigned long headers_len, unsigned long flags, std::uintptr_t ctx)
{
  if (url && inspect_win_url_request(url, ansi_len_to_string(headers, headers_len), {}, "wininet", "InternetOpenUrlA")) {
    SetLastError(ERROR_ACCESS_DENIED);
    return nullptr;
  }
  return o_internet_open_url_a(internet, url, headers, headers_len, flags, ctx);
}

monethook::fn_hook<fkl_hinternet(WINAPI*)(fkl_hinternet, const wchar_t*, const wchar_t*, unsigned long, unsigned long, std::uintptr_t)> o_internet_open_url_w;
fkl_hinternet WINAPI h_internet_open_url_w(fkl_hinternet internet, const wchar_t* url, const wchar_t* headers,
    unsigned long headers_len, unsigned long flags, std::uintptr_t ctx)
{
  if (url && inspect_win_url_request(wide_to_utf8(url), wide_len_to_utf8(headers, headers_len), {}, "wininet", "InternetOpenUrlW")) {
    SetLastError(ERROR_ACCESS_DENIED);
    return nullptr;
  }
  return o_internet_open_url_w(internet, url, headers, headers_len, flags, ctx);
}

monethook::fn_hook<fkl_hinternet(WINAPI*)(fkl_hinternet, const char*, std::uint16_t, const char*, const char*, unsigned long, unsigned long, std::uintptr_t)> o_internet_connect_a;
fkl_hinternet WINAPI h_internet_connect_a(fkl_hinternet internet, const char* server, std::uint16_t port,
    const char* user, const char* pass, unsigned long service, unsigned long flags, std::uintptr_t ctx)
{
  fkl_hinternet conn = o_internet_connect_a(internet, server, port, user, pass, service, flags, ctx);
  if (conn && server) store_connect_handle(conn, server, port);
  return conn;
}

monethook::fn_hook<fkl_hinternet(WINAPI*)(fkl_hinternet, const wchar_t*, std::uint16_t, const wchar_t*, const wchar_t*, unsigned long, unsigned long, std::uintptr_t)> o_internet_connect_w;
fkl_hinternet WINAPI h_internet_connect_w(fkl_hinternet internet, const wchar_t* server, std::uint16_t port,
    const wchar_t* user, const wchar_t* pass, unsigned long service, unsigned long flags, std::uintptr_t ctx)
{
  fkl_hinternet conn = o_internet_connect_w(internet, server, port, user, pass, service, flags, ctx);
  if (conn && server) store_connect_handle(conn, wide_to_utf8(server), port);
  return conn;
}

monethook::fn_hook<fkl_hinternet(WINAPI*)(fkl_hinternet, const char*, const char*, const char*, const char*, const char**, unsigned long, std::uintptr_t)> o_http_open_req_a;
fkl_hinternet WINAPI h_http_open_req_a(fkl_hinternet conn, const char* verb, const char* obj, const char* ver,
    const char* ref, const char** accept, unsigned long flags, std::uintptr_t ctx)
{
  fkl_hinternet req = o_http_open_req_a(conn, verb, obj, ver, ref, accept, flags, ctx);
  if (req) store_request_handle(conn, req, obj ? std::string_view(obj) : std::string_view {}, (flags & kSecureFlag) != 0);
  return req;
}

monethook::fn_hook<fkl_hinternet(WINAPI*)(fkl_hinternet, const wchar_t*, const wchar_t*, const wchar_t*, const wchar_t*, const wchar_t**, unsigned long, std::uintptr_t)> o_http_open_req_w;
fkl_hinternet WINAPI h_http_open_req_w(fkl_hinternet conn, const wchar_t* verb, const wchar_t* obj, const wchar_t* ver,
    const wchar_t* ref, const wchar_t** accept, unsigned long flags, std::uintptr_t ctx)
{
  fkl_hinternet req = o_http_open_req_w(conn, verb, obj, ver, ref, accept, flags, ctx);
  if (req) store_request_handle(conn, req, wide_to_utf8(obj), (flags & kSecureFlag) != 0);
  return req;
}

monethook::fn_hook<BOOL(WINAPI*)(fkl_hinternet, const char*, unsigned long, void*, unsigned long)> o_http_send_req_a;
BOOL WINAPI h_http_send_req_a(fkl_hinternet req, const char* headers, unsigned long headers_len,
    void* body, unsigned long body_len)
{
  const std::string url = lookup_handle_url(req);
  const std::string_view body_view = (body && body_len > 0)
      ? std::string_view(static_cast<const char*>(body), body_len) : std::string_view {};
  if (!url.empty() && inspect_win_url_request(url, ansi_len_to_string(headers, headers_len), body_view, "wininet", "HttpSendRequestA")) {
    SetLastError(ERROR_ACCESS_DENIED);
    return FALSE;
  }
  return o_http_send_req_a(req, headers, headers_len, body, body_len);
}

monethook::fn_hook<BOOL(WINAPI*)(fkl_hinternet, const wchar_t*, unsigned long, void*, unsigned long)> o_http_send_req_w;
BOOL WINAPI h_http_send_req_w(fkl_hinternet req, const wchar_t* headers, unsigned long headers_len,
    void* body, unsigned long body_len)
{
  const std::string url = lookup_handle_url(req);
  const std::string_view body_view = (body && body_len > 0)
      ? std::string_view(static_cast<const char*>(body), body_len) : std::string_view {};
  if (!url.empty() && inspect_win_url_request(url, wide_len_to_utf8(headers, headers_len), body_view, "wininet", "HttpSendRequestW")) {
    SetLastError(ERROR_ACCESS_DENIED);
    return FALSE;
  }
  return o_http_send_req_w(req, headers, headers_len, body, body_len);
}

struct wininet_buffers_a {
  unsigned long dwStructSize;
  fkl_hinternet Next;
  const char* lpcszHeader;
  unsigned long dwHeadersLength;
  unsigned long dwHeadersTotal;
  void* lpvBuffer;
  unsigned long dwBufferLength;
  unsigned long dwBufferTotal;
  unsigned long dwOffsetLow;
  unsigned long dwOffsetHigh;
};

struct wininet_buffers_w {
  unsigned long dwStructSize;
  fkl_hinternet Next;
  const wchar_t* lpcszHeader;
  unsigned long dwHeadersLength;
  unsigned long dwHeadersTotal;
  void* lpvBuffer;
  unsigned long dwBufferLength;
  unsigned long dwBufferTotal;
  unsigned long dwOffsetLow;
  unsigned long dwOffsetHigh;
};

monethook::fn_hook<BOOL(WINAPI*)(fkl_hinternet, wininet_buffers_a*, void*, unsigned long, std::uintptr_t)> o_http_send_req_ex_a;
BOOL WINAPI h_http_send_req_ex_a(fkl_hinternet req, wininet_buffers_a* in_buf, void* out_buf,
    unsigned long flags, std::uintptr_t ctx)
{
  const std::string url = lookup_handle_url(req);
  if (!url.empty()) {
    std::string headers;
    std::string_view body_view;
    if (in_buf) {
      headers = ansi_len_to_string(in_buf->lpcszHeader, in_buf->dwHeadersLength);
      if (in_buf->lpvBuffer && in_buf->dwBufferLength > 0) {
        body_view = std::string_view(static_cast<const char*>(in_buf->lpvBuffer), in_buf->dwBufferLength);
      }
    }
    if (inspect_win_url_request(url, headers, body_view, "wininet", "HttpSendRequestExA")) {
      SetLastError(ERROR_ACCESS_DENIED);
      return FALSE;
    }
  }
  return o_http_send_req_ex_a(req, in_buf, out_buf, flags, ctx);
}

monethook::fn_hook<BOOL(WINAPI*)(fkl_hinternet, wininet_buffers_w*, void*, unsigned long, std::uintptr_t)> o_http_send_req_ex_w;
BOOL WINAPI h_http_send_req_ex_w(fkl_hinternet req, wininet_buffers_w* in_buf, void* out_buf,
    unsigned long flags, std::uintptr_t ctx)
{
  const std::string url = lookup_handle_url(req);
  if (!url.empty()) {
    std::string headers;
    std::string_view body_view;
    if (in_buf) {
      headers = wide_len_to_utf8(in_buf->lpcszHeader, in_buf->dwHeadersLength);
      if (in_buf->lpvBuffer && in_buf->dwBufferLength > 0) {
        body_view = std::string_view(static_cast<const char*>(in_buf->lpvBuffer), in_buf->dwBufferLength);
      }
    }
    if (inspect_win_url_request(url, headers, body_view, "wininet", "HttpSendRequestExW")) {
      SetLastError(ERROR_ACCESS_DENIED);
      return FALSE;
    }
  }
  return o_http_send_req_ex_w(req, in_buf, out_buf, flags, ctx);
}

monethook::fn_hook<BOOL(WINAPI*)(fkl_hinternet)> o_internet_close_handle;
BOOL WINAPI h_internet_close_handle(fkl_hinternet handle)
{
  erase_tracked_handle(handle);
  return o_internet_close_handle(handle);
}

// WinHTTP hooks
monethook::fn_hook<fkl_hinternet(WINAPI*)(fkl_hinternet, const wchar_t*, std::uint16_t, unsigned long)> o_winhttp_connect;
fkl_hinternet WINAPI h_winhttp_connect(fkl_hinternet session, const wchar_t* server, std::uint16_t port, unsigned long reserved)
{
  fkl_hinternet conn = o_winhttp_connect(session, server, port, reserved);
  if (conn && server) store_connect_handle(conn, wide_to_utf8(server), port);
  return conn;
}

monethook::fn_hook<fkl_hinternet(WINAPI*)(fkl_hinternet, const wchar_t*, const wchar_t*, const wchar_t*, const wchar_t*, const wchar_t**, unsigned long)> o_winhttp_open_req;
fkl_hinternet WINAPI h_winhttp_open_req(fkl_hinternet conn, const wchar_t* verb, const wchar_t* obj,
    const wchar_t* ver, const wchar_t* ref, const wchar_t** accept, unsigned long flags)
{
  fkl_hinternet req = o_winhttp_open_req(conn, verb, obj, ver, ref, accept, flags);
  if (req) store_request_handle(conn, req, wide_to_utf8(obj), (flags & kSecureFlag) != 0);
  return req;
}

monethook::fn_hook<BOOL(WINAPI*)(fkl_hinternet, const wchar_t*, unsigned long, void*, unsigned long, unsigned long, std::uintptr_t)> o_winhttp_send_req;
BOOL WINAPI h_winhttp_send_req(fkl_hinternet req, const wchar_t* headers, unsigned long headers_len,
    void* body, unsigned long body_len, unsigned long total_len, std::uintptr_t ctx)
{
  const std::string url = lookup_handle_url(req);
  const std::string_view body_view = (body && body_len > 0)
      ? std::string_view(static_cast<const char*>(body), body_len) : std::string_view {};
  if (!url.empty() && inspect_win_url_request(url, wide_len_to_utf8(headers, headers_len), body_view, "winhttp", "WinHttpSendRequest")) {
    SetLastError(ERROR_ACCESS_DENIED);
    return FALSE;
  }
  return o_winhttp_send_req(req, headers, headers_len, body, body_len, total_len, ctx);
}

monethook::fn_hook<BOOL(WINAPI*)(fkl_hinternet)> o_winhttp_close_handle;
BOOL WINAPI h_winhttp_close_handle(fkl_hinternet handle)
{
  erase_tracked_handle(handle);
  return o_winhttp_close_handle(handle);
}

// URLMon hooks
monethook::fn_hook<HRESULT(WINAPI*)(void*, const char*, const char*, unsigned long, void*)> o_url_dl_file_a;
HRESULT WINAPI h_url_dl_file_a(void* caller, const char* url, const char* file, unsigned long reserved, void* cb)
{
  if (url && inspect_win_url_request(url, {}, {}, "urlmon", "URLDownloadToFileA")) return kAccessDeniedHresult;
  return o_url_dl_file_a(caller, url, file, reserved, cb);
}

monethook::fn_hook<HRESULT(WINAPI*)(void*, const wchar_t*, const wchar_t*, unsigned long, void*)> o_url_dl_file_w;
HRESULT WINAPI h_url_dl_file_w(void* caller, const wchar_t* url, const wchar_t* file, unsigned long reserved, void* cb)
{
  if (url && inspect_win_url_request(wide_to_utf8(url), {}, {}, "urlmon", "URLDownloadToFileW")) return kAccessDeniedHresult;
  return o_url_dl_file_w(caller, url, file, reserved, cb);
}

monethook::fn_hook<HRESULT(WINAPI*)(void*, const char*, char*, unsigned long, unsigned long, void*)> o_url_dl_cache_a;
HRESULT WINAPI h_url_dl_cache_a(void* caller, const char* url, char* file, unsigned long buf_len, unsigned long reserved, void* cb)
{
  if (url && inspect_win_url_request(url, {}, {}, "urlmon", "URLDownloadToCacheFileA")) return kAccessDeniedHresult;
  return o_url_dl_cache_a(caller, url, file, buf_len, reserved, cb);
}

monethook::fn_hook<HRESULT(WINAPI*)(void*, const wchar_t*, wchar_t*, unsigned long, unsigned long, void*)> o_url_dl_cache_w;
HRESULT WINAPI h_url_dl_cache_w(void* caller, const wchar_t* url, wchar_t* file, unsigned long buf_len, unsigned long reserved, void* cb)
{
  if (url && inspect_win_url_request(wide_to_utf8(url), {}, {}, "urlmon", "URLDownloadToCacheFileW")) return kAccessDeniedHresult;
  return o_url_dl_cache_w(caller, url, file, buf_len, reserved, cb);
}

monethook::fn_hook<HRESULT(WINAPI*)(void*, const char*, unsigned long, void*)> o_url_open_stream_a;
HRESULT WINAPI h_url_open_stream_a(void* caller, const char* url, unsigned long reserved, void* cb)
{
  if (url && inspect_win_url_request(url, {}, {}, "urlmon", "URLOpenStreamA")) return kAccessDeniedHresult;
  return o_url_open_stream_a(caller, url, reserved, cb);
}

monethook::fn_hook<HRESULT(WINAPI*)(void*, const wchar_t*, unsigned long, void*)> o_url_open_stream_w;
HRESULT WINAPI h_url_open_stream_w(void* caller, const wchar_t* url, unsigned long reserved, void* cb)
{
  if (url && inspect_win_url_request(wide_to_utf8(url), {}, {}, "urlmon", "URLOpenStreamW")) return kAccessDeniedHresult;
  return o_url_open_stream_w(caller, url, reserved, cb);
}

monethook::fn_hook<HRESULT(WINAPI*)(void*, const char*, void**, unsigned long, void*)> o_url_open_blocking_a;
HRESULT WINAPI h_url_open_blocking_a(void* caller, const char* url, void** stream, unsigned long reserved, void* cb)
{
  if (url && inspect_win_url_request(url, {}, {}, "urlmon", "URLOpenBlockingStreamA")) return kAccessDeniedHresult;
  return o_url_open_blocking_a(caller, url, stream, reserved, cb);
}

monethook::fn_hook<HRESULT(WINAPI*)(void*, const wchar_t*, void**, unsigned long, void*)> o_url_open_blocking_w;
HRESULT WINAPI h_url_open_blocking_w(void* caller, const wchar_t* url, void** stream, unsigned long reserved, void* cb)
{
  if (url && inspect_win_url_request(wide_to_utf8(url), {}, {}, "urlmon", "URLOpenBlockingStreamW")) return kAccessDeniedHresult;
  return o_url_open_blocking_w(caller, url, stream, reserved, cb);
}

// Schannel SSPI hooks
monethook::fn_hook<SECURITY_STATUS(SEC_ENTRY*)(PCredHandle, PCtxtHandle, SEC_CHAR*, unsigned long, unsigned long, unsigned long, PSecBufferDesc, unsigned long, PCtxtHandle, PSecBufferDesc, unsigned long*, PTimeStamp)> o_init_sec_ctx_a;
SECURITY_STATUS SEC_ENTRY h_init_sec_ctx_a(PCredHandle cred, PCtxtHandle ctx, SEC_CHAR* target,
    unsigned long req, unsigned long r1, unsigned long rep, PSecBufferDesc in_buf, unsigned long r2,
    PCtxtHandle new_ctx, PSecBufferDesc out_buf, unsigned long* attrs, PTimeStamp expiry)
{
  const SECURITY_STATUS status = o_init_sec_ctx_a(cred, ctx, target, req, r1, rep, in_buf, r2, new_ctx, out_buf, attrs, expiry);
  if ((status == SEC_E_OK || status == SEC_I_CONTINUE_NEEDED) && target && *target) {
    PCtxtHandle active = new_ctx ? new_ctx : ctx;
    if (active) fuckkeylogger::hooks::detail::set_connection_host(sspi_context_key(active), target);
  }
  return status;
}

monethook::fn_hook<SECURITY_STATUS(SEC_ENTRY*)(PCredHandle, PCtxtHandle, SEC_WCHAR*, unsigned long, unsigned long, unsigned long, PSecBufferDesc, unsigned long, PCtxtHandle, PSecBufferDesc, unsigned long*, PTimeStamp)> o_init_sec_ctx_w;
SECURITY_STATUS SEC_ENTRY h_init_sec_ctx_w(PCredHandle cred, PCtxtHandle ctx, SEC_WCHAR* target,
    unsigned long req, unsigned long r1, unsigned long rep, PSecBufferDesc in_buf, unsigned long r2,
    PCtxtHandle new_ctx, PSecBufferDesc out_buf, unsigned long* attrs, PTimeStamp expiry)
{
  const SECURITY_STATUS status = o_init_sec_ctx_w(cred, ctx, target, req, r1, rep, in_buf, r2, new_ctx, out_buf, attrs, expiry);
  if ((status == SEC_E_OK || status == SEC_I_CONTINUE_NEEDED) && target && *target) {
    PCtxtHandle active = new_ctx ? new_ctx : ctx;
    const std::string host = wide_to_utf8(target);
    if (active && !host.empty()) fuckkeylogger::hooks::detail::set_connection_host(sspi_context_key(active), host);
  }
  return status;
}

monethook::fn_hook<SECURITY_STATUS(SEC_ENTRY*)(PCtxtHandle, unsigned long, PSecBufferDesc, unsigned long)> o_encrypt_message;
SECURITY_STATUS SEC_ENTRY h_encrypt_message(PCtxtHandle ctx, unsigned long qop, PSecBufferDesc msg, unsigned long seq)
{
  if (g_inspect_http && msg && msg->pBuffers && msg->cBuffers > 0
      && fuckkeylogger::core::is_enabled() && fuckkeylogger::core::monitor_native_network()) {
    const std::string context = resolve_caller_module("EncryptMessage");
    if (!fuckkeylogger::core::is_chunk_trusted(context, {})) {
      const std::uintptr_t key = sspi_context_key(ctx);
      std::string plaintext;
      for (unsigned long i = 0; i < msg->cBuffers && plaintext.size() < kMaxAssembleBytes; ++i) {
        const SecBuffer& buf = msg->pBuffers[i];
        if ((buf.BufferType & 0x0FFFFFFFu) == kSecBufferData && buf.pvBuffer && buf.cbBuffer > 0) {
          const std::size_t take = std::min<std::size_t>(buf.cbBuffer, kMaxAssembleBytes - plaintext.size());
          plaintext.append(static_cast<const char*>(buf.pvBuffer), take);
        }
      }
      if (!plaintext.empty() && g_inspect_http(key, plaintext.data(), plaintext.size(), true, "schannel", context)) {
        return kSecInvalidHandle;
      }
    }
  }
  return o_encrypt_message(ctx, qop, msg, seq);
}

monethook::fn_hook<SECURITY_STATUS(SEC_ENTRY*)(PCtxtHandle)> o_delete_sec_ctx;
SECURITY_STATUS SEC_ENTRY h_delete_sec_ctx(PCtxtHandle ctx)
{
  if (ctx) fuckkeylogger::hooks::detail::clear_connection_state(sspi_context_key(ctx));
  return o_delete_sec_ctx(ctx);
}

}  // namespace

namespace fuckkeylogger::hooks::win {

void monitor_native_network(http_buffer_inspector inspect_http)
{
  std::lock_guard<std::mutex> lock(g_win_hook_mutex);
  g_inspect_http = inspect_http;
  if (!fuckkeylogger::core::monitor_native_network()) return;

  if (HMODULE ws2 = GetModuleHandleW(L"ws2_32.dll")) {
    apply_export_hook(ws2, "send", h_wsa_send, o_wsa_send);
    apply_export_hook(ws2, "sendto", h_wsa_sendto, o_wsa_sendto);
    apply_export_hook(ws2, "WSASend", h_wsasend, o_wsasend);
    apply_export_hook(ws2, "WSASendTo", h_wsasendto, o_wsasendto);
    apply_export_hook(ws2, "closesocket", h_closesocket, o_closesocket);
  }

  if (HMODULE wininet = GetModuleHandleW(L"wininet.dll")) {
    apply_export_hook(wininet, "InternetOpenUrlA", h_internet_open_url_a, o_internet_open_url_a);
    apply_export_hook(wininet, "InternetOpenUrlW", h_internet_open_url_w, o_internet_open_url_w);
    apply_export_hook(wininet, "InternetConnectA", h_internet_connect_a, o_internet_connect_a);
    apply_export_hook(wininet, "InternetConnectW", h_internet_connect_w, o_internet_connect_w);
    apply_export_hook(wininet, "HttpOpenRequestA", h_http_open_req_a, o_http_open_req_a);
    apply_export_hook(wininet, "HttpOpenRequestW", h_http_open_req_w, o_http_open_req_w);
    apply_export_hook(wininet, "HttpSendRequestA", h_http_send_req_a, o_http_send_req_a);
    apply_export_hook(wininet, "HttpSendRequestW", h_http_send_req_w, o_http_send_req_w);
    apply_export_hook(wininet, "HttpSendRequestExA", h_http_send_req_ex_a, o_http_send_req_ex_a);
    apply_export_hook(wininet, "HttpSendRequestExW", h_http_send_req_ex_w, o_http_send_req_ex_w);
    apply_export_hook(wininet, "InternetCloseHandle", h_internet_close_handle, o_internet_close_handle);
  }

  if (HMODULE winhttp = GetModuleHandleW(L"winhttp.dll")) {
    apply_export_hook(winhttp, "WinHttpConnect", h_winhttp_connect, o_winhttp_connect);
    apply_export_hook(winhttp, "WinHttpOpenRequest", h_winhttp_open_req, o_winhttp_open_req);
    apply_export_hook(winhttp, "WinHttpSendRequest", h_winhttp_send_req, o_winhttp_send_req);
    apply_export_hook(winhttp, "WinHttpCloseHandle", h_winhttp_close_handle, o_winhttp_close_handle);
  }

  if (HMODULE urlmon = GetModuleHandleW(L"urlmon.dll")) {
    apply_export_hook(urlmon, "URLDownloadToFileA", h_url_dl_file_a, o_url_dl_file_a);
    apply_export_hook(urlmon, "URLDownloadToFileW", h_url_dl_file_w, o_url_dl_file_w);
    apply_export_hook(urlmon, "URLDownloadToCacheFileA", h_url_dl_cache_a, o_url_dl_cache_a);
    apply_export_hook(urlmon, "URLDownloadToCacheFileW", h_url_dl_cache_w, o_url_dl_cache_w);
    apply_export_hook(urlmon, "URLOpenStreamA", h_url_open_stream_a, o_url_open_stream_a);
    apply_export_hook(urlmon, "URLOpenStreamW", h_url_open_stream_w, o_url_open_stream_w);
    apply_export_hook(urlmon, "URLOpenBlockingStreamA", h_url_open_blocking_a, o_url_open_blocking_a);
    apply_export_hook(urlmon, "URLOpenBlockingStreamW", h_url_open_blocking_w, o_url_open_blocking_w);
  }

  HMODULE sspi = GetModuleHandleW(L"sspicli.dll");
  if (!sspi) sspi = GetModuleHandleW(L"secur32.dll");
  if (sspi) {
    apply_export_hook(sspi, "InitializeSecurityContextA", h_init_sec_ctx_a, o_init_sec_ctx_a);
    apply_export_hook(sspi, "InitializeSecurityContextW", h_init_sec_ctx_w, o_init_sec_ctx_w);
    apply_export_hook(sspi, "EncryptMessage", h_encrypt_message, o_encrypt_message);
    apply_export_hook(sspi, "DeleteSecurityContext", h_delete_sec_ctx, o_delete_sec_ctx);
  }
}

bool restore_native_network_hooks()
{
  std::lock_guard<std::mutex> lock(g_win_hook_mutex);
  bool restored = true;
  restored = restore_win_hook(o_wsa_send) && restored;
  restored = restore_win_hook(o_wsa_sendto) && restored;
  restored = restore_win_hook(o_wsasend) && restored;
  restored = restore_win_hook(o_wsasendto) && restored;
  restored = restore_win_hook(o_closesocket) && restored;
  restored = restore_win_hook(o_internet_open_url_a) && restored;
  restored = restore_win_hook(o_internet_open_url_w) && restored;
  restored = restore_win_hook(o_internet_connect_a) && restored;
  restored = restore_win_hook(o_internet_connect_w) && restored;
  restored = restore_win_hook(o_http_open_req_a) && restored;
  restored = restore_win_hook(o_http_open_req_w) && restored;
  restored = restore_win_hook(o_http_send_req_a) && restored;
  restored = restore_win_hook(o_http_send_req_w) && restored;
  restored = restore_win_hook(o_http_send_req_ex_a) && restored;
  restored = restore_win_hook(o_http_send_req_ex_w) && restored;
  restored = restore_win_hook(o_internet_close_handle) && restored;
  restored = restore_win_hook(o_winhttp_connect) && restored;
  restored = restore_win_hook(o_winhttp_open_req) && restored;
  restored = restore_win_hook(o_winhttp_send_req) && restored;
  restored = restore_win_hook(o_winhttp_close_handle) && restored;
  restored = restore_win_hook(o_url_dl_file_a) && restored;
  restored = restore_win_hook(o_url_dl_file_w) && restored;
  restored = restore_win_hook(o_url_dl_cache_a) && restored;
  restored = restore_win_hook(o_url_dl_cache_w) && restored;
  restored = restore_win_hook(o_url_open_stream_a) && restored;
  restored = restore_win_hook(o_url_open_stream_w) && restored;
  restored = restore_win_hook(o_url_open_blocking_a) && restored;
  restored = restore_win_hook(o_url_open_blocking_w) && restored;
  restored = restore_win_hook(o_init_sec_ctx_a) && restored;
  restored = restore_win_hook(o_init_sec_ctx_w) && restored;
  restored = restore_win_hook(o_encrypt_message) && restored;
  restored = restore_win_hook(o_delete_sec_ctx) && restored;
  {
    std::lock_guard<std::mutex> handles_lock(g_win_handles_mutex);
    g_win_handles.clear();
  }
  g_inspect_http = nullptr;
  return restored;
}

bool try_send_samp_chat_message(std::string_view text, std::uint32_t color)
{
#if defined(_WIN32) && !defined(_WIN64)
  if (text.empty()) return false;
  HMODULE samp_mod = GetModuleHandleW(L"samp.dll");
  if (!samp_mod) return false;

  const auto base = reinterpret_cast<std::uintptr_t>(samp_mod);
  const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
  if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
  const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(base + static_cast<std::uintptr_t>(dos->e_lfanew));
  if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

  struct samp_chat_offsets {
    std::uint32_t entry_point;
    std::uintptr_t ref_chat_rva;
    std::uintptr_t add_message_rva;
  };
  // Verified against BlastHackNet/SAMP-API multiver branch.
  static constexpr samp_chat_offsets kVersions[] = {
    { 0x31DF13u, 0x21A0E4u, 0x645A0u },  // 0.3.7-R1
    { 0x0CC4D0u, 0x26E8C8u, 0x679F0u },  // 0.3.7-R3-1
    { 0x0CBC90u, 0x26EB80u, 0x68170u },  // 0.3.7-R5-1
    { 0x0FDB60u, 0x2ACA10u, 0x67BE0u },  // 0.3.DL-1
  };

  const std::uint32_t ep = nt->OptionalHeader.AddressOfEntryPoint;
  for (const auto& ver : kVersions) {
    if (ep != ver.entry_point) continue;
    void* chat = *reinterpret_cast<void* const*>(base + ver.ref_chat_rva);
    if (!chat) return false;
    using add_message_fn = void(__thiscall*)(void*, std::uint32_t, const char*);
    auto add_message = reinterpret_cast<add_message_fn>(base + ver.add_message_rva);
    const std::string line(text);
    add_message(chat, 0xFF000000u | (color & 0xFFFFFFu), line.c_str());
    return true;
  }
#else
  (void)text;
  (void)color;
#endif
  return false;
}

}  // namespace fuckkeylogger::hooks::win

#endif
