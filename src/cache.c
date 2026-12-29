#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include "uniqtype-defs.h"
#include "libcrunch_subobjects.h"
#include "libcrunch_cache.h"

// FIXME: this should be thread-local but my gdb can't grok that
struct __libcrunch_memrange_cache /* __thread */ __libcrunch_ool_cache = {
	.max_pos = LIBCRUNCH_MEMRANGE_CACHE_MAX_SIZE,
	.next_victim = 1
};

/* We maintain a *separate* cache of "fake bounds" that remember ranges
 * over which we've let arithmetic go ahead because we had no type info
 * for the allocation. Without this, many programs will repeatedly report
 * failures getting bounds. We keep it separate to avoid interference with
 * the main cache. */
// FIXME: this should be thread-local but my gdb can't grok that
struct __libcrunch_memrange_cache /* __thread */ __libcrunch_fake_bounds_cache = {
	.max_pos = LIBCRUNCH_MEMRANGE_CACHE_MAX_SIZE,
	.next_victim = 1
};

void __liballocs_lock(void);
void __liballocs_unlock(void);

static inline _Bool should_uncache(struct __libcrunch_memrange_cache *cache, unsigned i,
	const void *allocptr, unsigned long size)
{
	return (cache->validity & (1u << (i-1)))
		&& (char*) cache->entries[i].range_limit > (char*) allocptr
		&& (char*) cache->entries[i].range_base < (char*) allocptr + size;
}

static _Bool any_overlapping(struct __libcrunch_memrange_cache *cache,
	const void *allocptr, unsigned long size)
{
	for (unsigned i = 1; i <= cache->max_pos; ++i)
	{
		if (should_uncache(cache, i, allocptr, size)) return 1;
	}
	return 0;
}

static void uncache_overlapping(struct __libcrunch_memrange_cache *cache,
	const void *allocptr, unsigned long size)
{
	for (unsigned i = 1; i <= cache->max_pos; ++i)
	{
		if (should_uncache(cache, i, allocptr, size)) __libcrunch_cache_invalidate(cache, i);
	}
}

void __libcrunch_uncache_all(const void *allocptr, unsigned long size)
{
	if (!any_overlapping(&__libcrunch_ool_cache, allocptr, size)
		&& !any_overlapping(&__libcrunch_fake_bounds_cache, allocptr, size)) return;
	__liballocs_lock();
	uncache_overlapping(&__libcrunch_ool_cache, allocptr, size);
	uncache_overlapping(&__libcrunch_fake_bounds_cache, allocptr, size);
	__liballocs_unlock();
}

#ifdef LIBALLOCS_TRACE_CACHE_EVICTION
void __libcrunch_trace_cache_eviction_ool(struct __libcrunch_memrange_cache_entry_s *old,
	struct __libcrunch_memrange_cache_entry_s *new_c)
{
	fprintf(stderr, "Evicting memrange %p-%p (size %ld; has type %s at offset %u) "
		"in favour of %p-%p (size %ld; has type %s at offset %u)\n",
		old->range_base, old->range_limit, (long) ((char*) old->range_limit - (char*) old->range_base),
			old->t ? NAME_FOR_UNIQTYPE(LIBCRUNCH_CACHE_ENTRY_TYPE(*old)) : "(none)", old->offset_to_t,
		new_c->range_base, new_c->range_limit, (long) ((char*) new_c->range_limit - (char*) new_c->range_base),
			new_c->t ? NAME_FOR_UNIQTYPE(LIBCRUNCH_CACHE_ENTRY_TYPE(*new_c)) : "(none)", new_c->offset_to_t
	);
}
#endif

#ifndef LIBCRUNCH_CACHE_TEST
void __real___liballocs_uncache_all(const void *allocptr, unsigned long size);
void __liballocs_uncache_all(const void *allocptr, unsigned long size);
void __liballocs_uncache_all(const void *allocptr, unsigned long size)
{
	__libcrunch_uncache_all(allocptr, size);
	__real___liballocs_uncache_all(allocptr, size);
}
#endif

/* Instantiate inlines from libcrunch_subobjects.h. */
_Bool
 __liballocs_search_subobjects_spanning_with_ctxt
	(struct uniqtype *u,
	struct uniqtype_containment_ctxt *ucc,
	unsigned u_offset_from_search_start,
	unsigned target_offset_within_u,
	_Bool (*visit_stop_test)(struct uniqtype *, struct uniqtype_containment_ctxt *, unsigned, void*),
	void *arg, unsigned *out_offset, struct uniqtype_rel_info **out_ctxt);

struct uniqtype_rel_info *
__liballocs_find_span(struct uniqtype *u, unsigned target_offset,
	struct uniqtype_rel_info *contained_search_start /* typically NULL */);

struct uniqtype *
 __liballocs_deepest_span
	(struct uniqtype *u, unsigned target_offset,
	unsigned *out_offset, struct uniqtype_rel_info **out_ctxt, struct uniqtype **out_containing_t);
