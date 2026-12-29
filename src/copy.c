#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "relf.h"
#include "raw-syscalls-defs.h"
#include "libcrunch_private.h"

void *__wrap_memcpy(void *dest, const void *src, size_t n) __attribute__((visibility("hidden")));
void *__wrap_memcpy(void *dest, const void *src, size_t n)
{
	void *ret = dest;
	__asm__ volatile ("rep movsb" : "+D"(dest), "+S"(src), "+c"(n) : : "memory");
	return ret;
}

void *__wrap_memmove(void *dest, const void *src, size_t n) __attribute__((visibility("hidden")));
void *__wrap_memmove(void *dest, const void *src, size_t n)
{
	if ((uintptr_t) dest - (uintptr_t) src >= n) return __wrap_memcpy(dest, src, n);
	void *last_dest = (char *) dest + n - 1;
	const void *last_src = (const char *) src + n - 1;
	__asm__ volatile ("std; rep movsb; cld" : "+D"(last_dest), "+S"(last_src), "+c"(n) : : "memory");
	return dest;
}

static void *find_original(const char *name)
{
	void *orig = fake_dlsym(RTLD_NEXT, name);
	if (orig && orig != (void *) -1) return orig;
	const char *parts[] = { "libcrunch: no ", name, " in the objects loaded after libcrunch_preload.so; can't go on\n" };
	for (int i = 0; i < 3; ++i) raw_write(2, parts[i], strlen(parts[i]));
	abort();
}

#define COPY_FUNCTION(name, params, args...) \
	void *name params __attribute__((visibility("default"))); \
	void *name params \
	{ \
		static __typeof__(name) *orig; \
		if (!orig) orig = find_original(#name); \
		void *ret = orig(args); \
		if (__libcrunch_bounds_bases_region_00) __copy_shadow_bounds(dest, src, n); \
		return ret; \
	}

COPY_FUNCTION(memcpy, (void *dest, const void *src, size_t n), dest, src, n)
COPY_FUNCTION(memmove, (void *dest, const void *src, size_t n), dest, src, n)
COPY_FUNCTION(__memcpy_chk, (void *dest, const void *src, size_t n, size_t dest_size), dest, src, n, dest_size)
COPY_FUNCTION(__memmove_chk, (void *dest, const void *src, size_t n, size_t dest_size), dest, src, n, dest_size)
COPY_FUNCTION(mempcpy, (void *dest, const void *src, size_t n), dest, src, n)
COPY_FUNCTION(__mempcpy_chk, (void *dest, const void *src, size_t n, size_t dest_size), dest, src, n, dest_size)
