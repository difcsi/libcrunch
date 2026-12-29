#include <stdint.h>
#include <sys/types.h>
#include "vas.h"

void local_liballocs_nudge_mmap(void **p_addr, size_t *p_length, int *p_prot, int *p_flags,
                  int *p_fd, off_t *p_offset, const void *caller) __attribute__((visibility("hidden")));

void __liballocs_nudge_mmap(void **p_addr, size_t *p_length, int *p_prot, int *p_flags,
                  int *p_fd, off_t *p_offset, const void *caller);
void __liballocs_nudge_mmap(void **p_addr, size_t *p_length, int *p_prot, int *p_flags,
                  int *p_fd, off_t *p_offset, const void *caller)
{
	static uintptr_t next_free = 0x4b0000000000ul;
	_Bool was_unhinted = !*p_addr;
	local_liballocs_nudge_mmap(p_addr, p_length, p_prot, p_flags, p_fd, p_offset, caller);
	if (was_unhinted && *p_addr)
	{
		*p_addr = (void*) next_free;
		next_free += ROUND_UP(*p_length, MIN_PAGE_SIZE);
	}
}
