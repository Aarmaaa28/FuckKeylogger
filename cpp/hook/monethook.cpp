#include "monethook.h"
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <tlhelp32.h>
#include "MinHook.h"
#elif defined(__arm__)
#include "backend32/inlineHook.h"
#elif defined(__aarch64__)
#include "backend64/And64InlineHook.hpp"
#endif
#include <fstream>
#include <mutex>
#include <string_view>
#include <utility>

#ifdef _WIN32
namespace {

std::mutex g_minhook_mutex;
bool g_minhook_initialized = false;

bool ensure_minhook_initialized()
{
  if (g_minhook_initialized) return true;
  const MH_STATUS status = MH_Initialize();
  if (status == MH_OK || status == MH_ERROR_ALREADY_INITIALIZED) {
    g_minhook_initialized = true;
    return true;
  }
  return false;
}

std::string wide_to_utf8(const wchar_t* text)
{
  if (!text || !*text) return {};
  const int needed = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
  if (needed <= 1) return {};
  std::string out(static_cast<std::size_t>(needed - 1), '\0');
  if (WideCharToMultiByte(CP_UTF8, 0, text, -1, out.data(), needed, nullptr, nullptr) <= 0) return {};
  return out;
}

}
#endif

monethook::detail::hook_result monethook::detail::hook(void* symbol, void* replace, void** trampoline)
{
#ifdef _WIN32
  std::lock_guard<std::mutex> lock(g_minhook_mutex);
  if (!ensure_minhook_initialized()) return hook_result::backend_error;
  const MH_STATUS created = MH_CreateHook(symbol, replace, trampoline);
  if (created == MH_ERROR_ALREADY_CREATED) return hook_result::already_hooked;
  if (created != MH_OK) return hook_result::backend_error;
  if (MH_EnableHook(symbol) != MH_OK) {
    MH_RemoveHook(symbol);
    if (trampoline) *trampoline = nullptr;
    return hook_result::backend_error;
  }
  return hook_result::success;
#elif defined(__arm__)
  ele7en_status status = registerInlineHook(reinterpret_cast<std::uint32_t>(symbol), reinterpret_cast<std::uint32_t>(replace), reinterpret_cast<std::uint32_t**>(trampoline));
  if (status != ELE7EN_OK) {
    if (status == ELE7EN_ERROR_ALREADY_REGISTERED || status == ELE7EN_ERROR_ALREADY_HOOKED) {
      return hook_result::already_hooked;
    }

    return hook_result::backend_error;
  }

  if (inlineHook(reinterpret_cast<std::uint32_t>(symbol)) != ELE7EN_OK) {
    inlineUnHook(reinterpret_cast<std::uint32_t>(symbol));
    return hook_result::backend_error;
  }

  return hook_result::success;

#elif defined(__aarch64__)
  A64HookError err = A64HookFunction(symbol, replace, trampoline);
  if (err != A64_HOOK_SUCCESS) {
    if (err == A64_HOOK_ALREADY_HOOKED) {
      return hook_result::already_hooked;
    }

    return hook_result::backend_error;
  }

  return hook_result::success;
#else
  (void)symbol;
  (void)replace;
  (void)trampoline;
  return hook_result::backend_error;
#endif
}

monethook::detail::hook_result monethook::detail::unhook(void* symbol)
{
#ifdef _WIN32
  std::lock_guard<std::mutex> lock(g_minhook_mutex);
  if (!g_minhook_initialized) return hook_result::not_hooked;
  const MH_STATUS disabled = MH_DisableHook(symbol);
  if (disabled == MH_ERROR_NOT_CREATED) return hook_result::not_hooked;
  if (disabled != MH_OK && disabled != MH_ERROR_DISABLED) return hook_result::backend_error;
  const MH_STATUS removed = MH_RemoveHook(symbol);
  if (removed != MH_OK && removed != MH_ERROR_NOT_CREATED) return hook_result::backend_error;
  return hook_result::success;
#elif defined(__arm__)
  ele7en_status status = inlineUnHook(reinterpret_cast<std::uint32_t>(symbol));
  if (status != ELE7EN_OK) {
    if (status == ELE7EN_ERROR_NOT_HOOKED) {
      return hook_result::not_hooked;
    }

    return hook_result::backend_error;
  }

  return hook_result::success;

#elif defined(__aarch64__)
  A64HookError err = A64UnHookFunction(symbol);
  if (err != A64_HOOK_SUCCESS) {
    if (err == A64_HOOK_NOT_HOOKED) {
      return hook_result::not_hooked;
    }

    return hook_result::backend_error;
  }

  return hook_result::success;
#else
  (void)symbol;
  return hook_result::backend_error;
#endif
}

namespace {
std::mutex g_library_map_mutex;
std::unordered_set<std::string> g_library_paths;
}

std::unordered_set<std::string> monethook::library_map::snapshot_copy()
{
  std::lock_guard<std::mutex> lock(g_library_map_mutex);
  return g_library_paths;
}

void monethook::library_map::snapshot()
{
  std::unordered_set<std::string> paths;
#ifdef _WIN32
  const HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, GetCurrentProcessId());
  if (snap != INVALID_HANDLE_VALUE) {
    MODULEENTRY32W entry {};
    entry.dwSize = sizeof(entry);
    if (Module32FirstW(snap, &entry)) {
      do {
        std::string utf8 = wide_to_utf8(entry.szExePath);
        if (!utf8.empty()) paths.emplace(std::move(utf8));
      } while (Module32NextW(snap, &entry));
    }
    CloseHandle(snap);
  }
#else
  std::ifstream input("/proc/self/maps");
  std::string line;
  while (std::getline(input, line)) {
    std::string_view rest(line);
    auto skip_ows = [&] {
      while (!rest.empty() && (rest.front() == ' ' || rest.front() == '\t')) rest.remove_prefix(1);
    };
    auto token = [&]() -> std::string_view {
      skip_ows();
      std::size_t end = 0;
      while (end < rest.size() && rest[end] != ' ' && rest[end] != '\t') ++end;
      const std::string_view value = rest.substr(0, end);
      rest.remove_prefix(end);
      return value;
    };

    skip_ows();
    const std::size_t dash = rest.find('-');
    if (dash == std::string_view::npos) continue;
    const std::string_view address = rest.substr(0, dash);
    if (address.empty() || address.find_first_not_of("0123456789abcdefABCDEF") != std::string_view::npos) continue;
    rest.remove_prefix(dash + 1);
    const std::string_view end_address = token();
    if (end_address.empty() || end_address.find_first_not_of("0123456789abcdefABCDEF") != std::string_view::npos) continue;

    const std::string_view permissions = token();
    (void)token();
    const std::string_view device = token();
    (void)token();
    if (permissions.size() != 4 || device.find(':') == std::string_view::npos) continue;
    skip_ows();
    if (!rest.empty()) {
      std::string path(rest);
      constexpr std::string_view deleted_suffix = " (deleted)";
      if (path.size() >= deleted_suffix.size()
          && std::string_view(path).compare(path.size() - deleted_suffix.size(),
              deleted_suffix.size(), deleted_suffix) == 0) {
        path.resize(path.size() - deleted_suffix.size());
      }
      paths.emplace(std::move(path));
    }
  }
#endif
  std::lock_guard<std::mutex> lock(g_library_map_mutex);
  g_library_paths = std::move(paths);
}
