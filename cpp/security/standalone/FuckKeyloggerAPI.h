#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FUCKKEYLOGGER_API_VERSION 4

typedef struct FuckKeyloggerAPI {
  uint32_t struct_size;
  uint32_t api_version;

  int (*is_enabled)(void);
  int (*auto_unload)(void);
  int (*block_urls)(void);

  uint64_t (*get_blocked_count)(void);
  uint64_t (*get_scanned_scripts_count)(void);
  // Kept for compatibility. This always returns 0 because source URLs are no longer flagged.
  uint64_t (*get_flagged_scripts_count)(void);
  uint64_t (*get_detected_urls_count)(void);

  void (*reload_config)(void);
  // Kept for compatibility. Valid buffers return 0; source URLs are no longer flagged.
  int (*inspect_lua_buffer)(const char* source, size_t len, char* reason_out, size_t reason_cap);
  // Returns 1 for a value, 0 when empty, or -1 on failure or insufficient space.
  // An unload request remains queued if the path buffer is too small.
  int (*take_script_unload_request)(char* path_out, size_t path_cap);
  int (*get_last_detected_url)(char* url_out, size_t url_cap);
} FuckKeyloggerAPI;

const FuckKeyloggerAPI* FuckKeylogger_GetAPI(void);

#ifdef __cplusplus
}
#endif
