#ifndef _INLINEHOOK_H
#define _INLINEHOOK_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum ele7en_status {
	ELE7EN_ERROR_UNKNOWN = -1,
	ELE7EN_OK = 0,
	ELE7EN_ERROR_NOT_EXECUTABLE,
	ELE7EN_ERROR_NOT_REGISTERED,
	ELE7EN_ERROR_NOT_HOOKED,
	ELE7EN_ERROR_ALREADY_REGISTERED,
	ELE7EN_ERROR_ALREADY_HOOKED,
	ELE7EN_ERROR_MPROTECT_FAILED
};

enum ele7en_status registerInlineHook(uint32_t target_addr, uint32_t new_addr, uint32_t **proto_addr);
enum ele7en_status inlineUnHook(uint32_t target_addr);
enum ele7en_status inlineHook(uint32_t target_addr);

#ifdef __cplusplus
}
#endif
	
#endif
