#include "FuckKeyloggerAPI.h"
#include "FuckKeylogger.h"

#include <cstring>

#ifdef _WIN32
#define FKL_EXPORT __declspec(dllexport)
#else
#define FKL_EXPORT __attribute__((visibility("default")))
#endif

namespace {

int api_is_enabled() { return fuckkeylogger::core::is_enabled() ? 1 : 0; }
int api_auto_unload()
{
  try {
    return fuckkeylogger::core::auto_unload() ? 1 : 0;
  } catch (...) {
    return 0;
  }
}
int api_block_urls()
{
  try {
    return fuckkeylogger::core::block_urls() ? 1 : 0;
  } catch (...) {
    return 0;
  }
}
uint64_t api_get_blocked_count() { return fuckkeylogger::core::blocked_count(); }
uint64_t api_get_scanned_scripts_count() { return fuckkeylogger::core::scanned_scripts_count(); }
uint64_t api_get_flagged_scripts_count() { return fuckkeylogger::core::flagged_scripts_count(); }
uint64_t api_get_detected_urls_count() { return fuckkeylogger::core::detected_urls_count(); }

void api_reload_config()
{
  try {
    fuckkeylogger::core::reload_config();
  } catch (...) {
    fuckkeylogger::core::log_error("Could not reload FuckKeylogger settings.");
  }
}

int api_inspect_lua_buffer(const char* source, size_t len, char* reason_out, size_t reason_cap)
{
  try {
    const auto result = fuckkeylogger::core::inspect_buffer(source, len, "<api>");
    if (reason_out && reason_cap > 0) {
      if (result.reason.empty()) reason_out[0] = '\0';
      else {
        std::strncpy(reason_out, result.reason.c_str(), reason_cap - 1);
        reason_out[reason_cap - 1] = '\0';
      }
    }
    return result.flagged ? 1 : 0;
  } catch (...) {
    if (reason_out && reason_cap > 0) reason_out[0] = '\0';
    return -1;
  }
}

int api_take_script_unload_request(char* path_out, size_t path_cap)
{
  try {
    return fuckkeylogger::core::take_script_unload_request(path_out, path_cap);
  } catch (...) {
    return -1;
  }
}

int api_get_last_detected_url(char* url_out, size_t url_cap)
{
  try {
    const std::string url = fuckkeylogger::core::last_detected_url();
    if (url.empty()) {
      if (url_out && url_cap > 0) url_out[0] = '\0';
      return 0;
    }
    if (!url_out || url_cap <= url.size()) return -1;
    std::memcpy(url_out, url.c_str(), url.size() + 1);
    return 1;
  } catch (...) {
    return -1;
  }
}

const FuckKeyloggerAPI g_api {
  sizeof(FuckKeyloggerAPI),
  FUCKKEYLOGGER_API_VERSION,
  api_is_enabled,
  api_auto_unload,
  api_block_urls,
  api_get_blocked_count,
  api_get_scanned_scripts_count,
  api_get_flagged_scripts_count,
  api_get_detected_urls_count,
  api_reload_config,
  api_inspect_lua_buffer,
  api_take_script_unload_request,
  api_get_last_detected_url
};

}

extern "C" FKL_EXPORT const FuckKeyloggerAPI* FuckKeylogger_GetAPI(void) { return &g_api; }
