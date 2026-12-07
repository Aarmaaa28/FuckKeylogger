#include "monethook.h"
#ifdef __arm__
#include "backend32/inlineHook.h"
#elif defined(__aarch64__)
#include "backend64/And64InlineHook.hpp"
#endif
#include <fstream>
#include <mutex>
#include <string_view>
#include <utility>

monethook::detail::hook_result monethook::detail::hook(void* symbol, void* replace, void** trampoline)
{
#ifdef __arm__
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
#ifdef __arm__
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
    (void)token(); // File offset.
    const std::string_view device = token();
    (void)token(); // Inode number.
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
  std::lock_guard<std::mutex> lock(g_library_map_mutex);
  g_library_paths = std::move(paths);
}
