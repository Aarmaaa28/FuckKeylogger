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
  uint64_t (*get_flagged_scripts_count)(void);
  uint64_t (*get_detected_urls_count)(void);

  void (*reload_config)(void);
  // Returns 1 for a flagged script, 0 for a clean one, or -1 if inspection fails.
  int (*inspect_lua_buffer)(const char* source, size_t len, char* reason_out, size_t reason_cap);
  // Returns 1 with a path, 0 when the queue is empty, or -1 if the buffer is too small.
  int (*take_script_unload_request)(char* path_out, size_t path_cap);
  // Returns 1 with a URL, 0 when none was recorded, or -1 if the buffer is too small.
  int (*get_last_detected_url)(char* url_out, size_t url_cap);
} FuckKeyloggerAPI;

const FuckKeyloggerAPI* FuckKeylogger_GetAPI(void);

#ifdef __cplusplus
}
#endif
