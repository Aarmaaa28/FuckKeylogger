/*
Inline hooks for Thumb, Thumb-2, and ARM.
Original author: ele7enxxh
Mail: ele7enxxh@qq.com
Website: ele7enxxh.com
Modified: 2015-01-23
Created: 2015-11-30
*/

#ifdef __arm__
#include <stdlib.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <dirent.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#include <unistd.h>
#include <pthread.h>

#include "relocate.h"
#include "inlineHook.h"

#include "../backend_flags.h"

static size_t inlineHookPageSize(void)
{
	static size_t page_size = 0;
	if (page_size == 0) {
		long sz = sysconf(_SC_PAGESIZE);
		page_size = sz > 0 ? (size_t)sz : 4096u;
	}
	return page_size;
}

#undef PAGE_SIZE
#define PAGE_SIZE inlineHookPageSize()
#define PAGE_START(addr)	(~((uintptr_t)PAGE_SIZE - 1) & (uintptr_t)(addr))
#define SET_BIT0(addr)		(addr | 1)
#define CLEAR_BIT0(addr)	(addr & 0xFFFFFFFE)
#define TEST_BIT0(addr)		(addr & 1)

#define ACTION_ENABLE	0
#define ACTION_DISABLE	1
	
enum hook_status {
	REGISTERED,
	HOOKED,
};

#define HOOK_MAX_PAGES 4

struct page_protection {
	uintptr_t start;
	int prot;
};

struct inlineHookItem {
	uint32_t target_addr;
	uint32_t new_addr;
	uint32_t **proto_addr;
	void *orig_instructions;
	int orig_boundaries[6];
	int trampoline_boundaries[6];
	int count;
	void *trampoline_instructions;
	int length;
	int trampoline_length;
	int status;
	int page_count;
	struct page_protection pages[HOOK_MAX_PAGES];
};

enum { HOOK_ITEM_COUNT = 64 };
struct inlineHookInfo {
	struct inlineHookItem item[HOOK_ITEM_COUNT];
	int size;
};

static struct inlineHookInfo info = {0};
static pthread_mutex_t info_mutex = PTHREAD_MUTEX_INITIALIZER;

static int protection_from_permissions(const char *permissions)
{
	if (permissions == NULL) return PROT_NONE;
	int prot = 0;
	if (permissions[0] == 'r') prot |= PROT_READ;
	if (permissions[1] == 'w') prot |= PROT_WRITE;
	if (permissions[2] == 'x') prot |= PROT_EXEC;
	return prot;
}

static bool capture_page_protections(uint32_t addr, int length,
		struct page_protection *pages, int *page_count)
{
	if (length <= 0 || pages == NULL || page_count == NULL) return false;
	uintptr_t first = PAGE_START(addr);
	uintptr_t last = PAGE_START((uintptr_t) addr + (size_t) length - 1u);
	int count = 0;
	for (uintptr_t page = first; page <= last; page += PAGE_SIZE) {
		if (count >= HOOK_MAX_PAGES) return false;
		bool found = false;
		FILE *maps = fopen("/proc/self/maps", "r");
		if (maps == NULL) return false;
		char line[1024];
		while (fgets(line, sizeof(line), maps) != NULL) {
			unsigned long start = 0;
			unsigned long end = 0;
			char permissions[5] = {0};
			if (sscanf(line, "%lx-%lx %4s", &start, &end, permissions) != 3) continue;
			if ((uintptr_t) page >= (uintptr_t) start && (uintptr_t) page < (uintptr_t) end) {
				pages[count].start = page;
				pages[count].prot = protection_from_permissions(permissions);
				++count;
				found = true;
				break;
			}
		}
		fclose(maps);
		if (!found) return false;
	}
	*page_count = count;
	return true;
}

static int make_pages_writable(struct inlineHookItem *item)
{
	for (int i = 0; i < item->page_count; ++i) {
		if (mprotect((void *) item->pages[i].start, PAGE_SIZE,
				PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
			for (int j = 0; j < i; ++j) {
				(void) mprotect((void *) item->pages[j].start, PAGE_SIZE, item->pages[j].prot);
			}
			return -1;
		}
	}
	return 0;
}

static int restore_page_protections(struct inlineHookItem *item)
{
	int result = 0;
	for (int i = 0; i < item->page_count; ++i) {
		if (mprotect((void *) item->pages[i].start, PAGE_SIZE, item->pages[i].prot) != 0) result = -1;
	}
	return result;
}

#ifndef ARM_INLINE_HOOK_NO_FREEZE
static int getAllTids(pid_t exclude_tid, pid_t *tids, size_t capacity)
{
	char dir_path[32];
	DIR *dir;
	size_t count = 0;
	struct dirent *entry;

	if (exclude_tid < 0) snprintf(dir_path, sizeof(dir_path), "/proc/self/task");
	else snprintf(dir_path, sizeof(dir_path), "/proc/%d/task", exclude_tid);

	dir = opendir(dir_path);
	if (dir == NULL) return -1;

	while ((entry = readdir(dir)) != NULL) {
		pid_t tid = atoi(entry->d_name);
		if (tid <= 0 || tid == exclude_tid) continue;
		if (count >= capacity) {
			closedir(dir);
			return -1;
		}
		tids[count++] = tid;
	}
	closedir(dir);
	return (int) count;
}

static bool doProcessThreadPC(struct inlineHookItem *item, struct pt_regs *regs, int action)
{
	int offset;
	int i;

	switch (action)
	{
		case ACTION_ENABLE:
			offset = regs->ARM_pc - CLEAR_BIT0(item->target_addr);
			for (i = 0; i < item->count; ++i) {
				if (offset == item->orig_boundaries[i]) {
					regs->ARM_pc = (uint32_t) item->trampoline_instructions + item->trampoline_boundaries[i];
					return true;
				}
			}
			break;
		case ACTION_DISABLE:
			offset = regs->ARM_pc - (int) item->trampoline_instructions;
			for (i = 0; i < item->count; ++i) {
				if (offset == item->trampoline_boundaries[i]) {
					regs->ARM_pc = CLEAR_BIT0(item->target_addr) + item->orig_boundaries[i];
					return true;
				}
			}
			break;
	}

	return false;
}

static void processThreadPC(pid_t tid, struct inlineHookItem *item, int action)
{
	struct pt_regs regs;

	if (ptrace(PTRACE_GETREGS, tid, NULL, &regs) == 0) {
		doProcessThreadPC(item, &regs, action);
		ptrace(PTRACE_SETREGS, tid, NULL, &regs);
	}
}

struct frozen_threads {
	pid_t tids[1024];
	int count;
};

static int freeze(struct inlineHookItem *item, int action, struct frozen_threads *frozen)
{
	int count;
	pid_t tids[1024];

	frozen->count = 0;
	count = getAllTids(gettid(), tids, sizeof(tids) / sizeof(tids[0]));
	if (count < 0) return -1;

	for (int i = 0; i < count; ++i) {
		if (ptrace(PTRACE_ATTACH, tids[i], NULL, NULL) != 0) {
			for (int j = 0; j < frozen->count; ++j) (void) ptrace(PTRACE_DETACH, frozen->tids[j], NULL, NULL);
			frozen->count = 0;
			return -1;
		}
		frozen->tids[frozen->count++] = tids[i];
		int status = 0;
		pid_t waited;
		do {
			waited = waitpid(tids[i], &status, __WALL | WUNTRACED);
		} while (waited < 0 && errno == EINTR);
		if (waited != tids[i] || !WIFSTOPPED(status)) {
			for (int j = 0; j < frozen->count; ++j) (void) ptrace(PTRACE_DETACH, frozen->tids[j], NULL, NULL);
			frozen->count = 0;
			return -1;
		}
	}
	for (int i = 0; i < frozen->count; ++i) processThreadPC(frozen->tids[i], item, action);
	return 0;
}

static void unFreeze(struct frozen_threads *frozen)
{
	for (int i = 0; i < frozen->count; ++i) {
		(void) ptrace(PTRACE_DETACH, frozen->tids[i], NULL, NULL);
	}
	frozen->count = 0;
}
#endif

#ifdef ARM_INLINE_HOOK_DO_EXECUTABLE_CHECK
static bool isExecutableAddr(uint32_t addr)
{
	FILE *fp;
	char line[1024];
	uint32_t start;
	uint32_t end;

	fp = fopen("/proc/self/maps", "r");
	if (fp == NULL) {
		return false;
	}

	while (fgets(line, sizeof(line), fp)) {
		if (strstr(line, "r-xp") || strstr(line, "rwxp")) {
			start = strtoul(strtok(line, "-"), NULL, 16);
			end = strtoul(strtok(NULL, " "), NULL, 16);
			if (addr >= start && addr <= end) {
				fclose(fp);
				return true;
			}
		}
	}

	fclose(fp);

	return false;
}
#endif

static struct inlineHookItem *findInlineHookItem(uint32_t target_addr)
{
	int i;

	for (i = 0; i < info.size; ++i) {
		if (info.item[i].target_addr == target_addr) {
			return &info.item[i];
		}
	}

	return NULL;
}

static struct inlineHookItem *addInlineHookItem(void)
{
	struct inlineHookItem *item;

	if (info.size >= HOOK_ITEM_COUNT) return NULL;
	item = &info.item[info.size];
	memset(item, 0, sizeof(*item));
	++info.size;
	return item;
}

static void deleteInlineHookItem(int pos)
{
	memmove(&info.item[pos], &info.item[pos + 1],
			sizeof(struct inlineHookItem) * (info.size - pos - 1));
	--info.size;
}

static void destroyInlineHookItem(struct inlineHookItem *item, int pos)
{
	if (item->trampoline_instructions != NULL && item->trampoline_instructions != MAP_FAILED)
		munmap(item->trampoline_instructions, PAGE_SIZE);
	free(item->orig_instructions);
	deleteInlineHookItem(pos);
}

static enum ele7en_status registerInlineHookUnlocked(uint32_t target_addr, uint32_t new_addr, uint32_t **proto_addr)
{
	struct inlineHookItem *item;
#ifdef ARM_INLINE_HOOK_DO_EXECUTABLE_CHECK
	if (!isExecutableAddr(target_addr) || !isExecutableAddr(new_addr))
		return ELE7EN_ERROR_NOT_EXECUTABLE;
#endif

	item = findInlineHookItem(target_addr);
	if (item != NULL) {
		if (item->status == REGISTERED) return ELE7EN_ERROR_ALREADY_REGISTERED;
		if (item->status == HOOKED) return ELE7EN_ERROR_ALREADY_HOOKED;
		return ELE7EN_ERROR_UNKNOWN;
	}

	item = addInlineHookItem();
	if (item == NULL) return ELE7EN_ERROR_UNKNOWN;
	item->target_addr = target_addr;
	item->new_addr = new_addr;
	item->proto_addr = proto_addr;
	item->length = TEST_BIT0(target_addr) ? 12 : 8;
	item->orig_instructions = malloc((size_t) item->length);
	if (item->orig_instructions == NULL) {
		deleteInlineHookItem(info.size - 1);
		return ELE7EN_ERROR_UNKNOWN;
	}
	memcpy(item->orig_instructions, (void *) CLEAR_BIT0(target_addr), (size_t) item->length);
	if (!capture_page_protections(CLEAR_BIT0(target_addr), item->length,
			item->pages, &item->page_count)) {
		free(item->orig_instructions);
		deleteInlineHookItem(info.size - 1);
		return ELE7EN_ERROR_MPROTECT_FAILED;
	}

	item->trampoline_instructions = mmap(NULL, PAGE_SIZE,
			PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
	if (item->trampoline_instructions == MAP_FAILED) {
		free(item->orig_instructions);
		deleteInlineHookItem(info.size - 1);
		return ELE7EN_ERROR_UNKNOWN;
	}
	if (!relocateInstruction(target_addr, item->orig_instructions, item->length,
			item->trampoline_instructions, item->orig_boundaries, item->trampoline_boundaries,
			&item->count, &item->trampoline_length)) {
		destroyInlineHookItem(item, info.size - 1);
		return ELE7EN_ERROR_UNKNOWN;
	}
	if (mprotect(item->trampoline_instructions, PAGE_SIZE, PROT_READ | PROT_EXEC) != 0) {
		destroyInlineHookItem(item, info.size - 1);
		return ELE7EN_ERROR_MPROTECT_FAILED;
	}
	cacheflush((uint32_t) item->trampoline_instructions,
			(uint32_t) item->trampoline_instructions + item->trampoline_length, 0);
	item->status = REGISTERED;
	return ELE7EN_OK;
}

enum ele7en_status registerInlineHook(uint32_t target_addr, uint32_t new_addr, uint32_t **proto_addr)
{
	(void) pthread_mutex_lock(&info_mutex);
	enum ele7en_status result = registerInlineHookUnlocked(target_addr, new_addr, proto_addr);
	(void) pthread_mutex_unlock(&info_mutex);
	return result;
}

static enum ele7en_status doInlineUnHook(struct inlineHookItem *item, int pos)
{
	uint32_t target = CLEAR_BIT0(item->target_addr);
	int length = item->length;

	if (make_pages_writable(item) != 0) return ELE7EN_ERROR_MPROTECT_FAILED;
	memcpy((void *) target, item->orig_instructions, (size_t) length);
	cacheflush(target, target + length, 0);
	if (restore_page_protections(item) != 0) return ELE7EN_ERROR_MPROTECT_FAILED;
	destroyInlineHookItem(item, pos);
	return ELE7EN_OK;
}

static enum ele7en_status inlineUnHookUnlocked(uint32_t target_addr)
{
	for (int i = 0; i < info.size; ++i) {
		if (info.item[i].target_addr != target_addr) continue;
#ifndef ARM_INLINE_HOOK_NO_FREEZE
		struct frozen_threads frozen;
		if (info.item[i].status == HOOKED && freeze(&info.item[i], ACTION_DISABLE, &frozen) != 0) {
			return ELE7EN_ERROR_UNKNOWN;
		}
#endif
		const enum hook_status item_status = info.item[i].status;
		enum ele7en_status result = item_status == HOOKED
			? doInlineUnHook(&info.item[i], i) : ELE7EN_OK;
		if (item_status == REGISTERED) {
			destroyInlineHookItem(&info.item[i], i);
			result = ELE7EN_OK;
		}
#ifndef ARM_INLINE_HOOK_NO_FREEZE
		if (item_status == HOOKED) unFreeze(&frozen);
#endif
		return result;
	}
	return ELE7EN_ERROR_NOT_HOOKED;
}

enum ele7en_status inlineUnHook(uint32_t target_addr)
{
	(void) pthread_mutex_lock(&info_mutex);
	enum ele7en_status result = inlineUnHookUnlocked(target_addr);
	(void) pthread_mutex_unlock(&info_mutex);
	return result;
}

static enum ele7en_status doInlineHook(struct inlineHookItem *item)
{
	uint32_t target = CLEAR_BIT0(item->target_addr);

	if (make_pages_writable(item) != 0) return ELE7EN_ERROR_MPROTECT_FAILED;

	if (TEST_BIT0(item->target_addr)) {
		int i = 0;
		if (target % 4 != 0) ((uint16_t *) target)[i++] = 0xBF00;
		((uint16_t *) target)[i++] = 0xF8DF;
		((uint16_t *) target)[i++] = 0xF000;
		((uint16_t *) target)[i++] = item->new_addr & 0xFFFF;
		((uint16_t *) target)[i++] = item->new_addr >> 16;
	} else {
		((uint32_t *) target)[0] = 0xE51FF004;
		((uint32_t *) target)[1] = item->new_addr;
	}

	cacheflush(target, target + item->length, 0);
	item->status = HOOKED;
	if (restore_page_protections(item) != 0) return ELE7EN_ERROR_MPROTECT_FAILED;
	if (item->proto_addr != NULL) {
		*item->proto_addr = TEST_BIT0(item->target_addr)
			? (uint32_t *) SET_BIT0((uint32_t) item->trampoline_instructions)
			: item->trampoline_instructions;
	}
	return ELE7EN_OK;
}

static enum ele7en_status inlineHookUnlocked(uint32_t target_addr)
{
	struct inlineHookItem *item = findInlineHookItem(target_addr);
	if (item == NULL) return ELE7EN_ERROR_NOT_REGISTERED;
	if (item->status == HOOKED) return ELE7EN_ERROR_ALREADY_HOOKED;
	if (item->status != REGISTERED) return ELE7EN_ERROR_UNKNOWN;

#ifndef ARM_INLINE_HOOK_NO_FREEZE
	struct frozen_threads frozen;
	if (freeze(item, ACTION_ENABLE, &frozen) != 0) return ELE7EN_ERROR_UNKNOWN;
#endif
	enum ele7en_status result = doInlineHook(item);
#ifndef ARM_INLINE_HOOK_NO_FREEZE
	unFreeze(&frozen);
#endif
	return result;
}

enum ele7en_status inlineHook(uint32_t target_addr)
{
	(void) pthread_mutex_lock(&info_mutex);
	enum ele7en_status result = inlineHookUnlocked(target_addr);
	(void) pthread_mutex_unlock(&info_mutex);
	return result;
}
#endif