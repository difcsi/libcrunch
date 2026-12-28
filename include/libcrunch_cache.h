#ifndef LIBCRUNCH_CACHE_H_
#define LIBCRUNCH_CACHE_H_

/* NOTE: this file gets included into user code,
 * so needs to be written to be tolerant of old-ish versions of C,
 * and should not include any standard headers. */

#ifndef unlikely
#define __libcrunch_cache_defined_unlikely
#define unlikely(cond) (__builtin_expect( (cond), 0 ))
#endif
#ifndef assert
#define __libcrunch_cache_defined_assert
#define assert(cond) \
	if (!(cond)) abort()
#endif

/* Prototypes we omit. */
void abort(void) __attribute__((noreturn));

/* Our cache design must integrate bounds and types.
 * It is a bit non-obvious.
 * The idea is to remember the regularity of memory, so as to
 * "cache many type facts at once" in the case of arrays.
 * But it's not always the array element type that we care about;
 * it might be a subobject within the element
 * (say, if the program is repeatedly hitting those subobjects).
 * A "memrange" is a generalisation of arrays.
 * For a memrange, we record its start and end, and also its "period"
 * which is the element type size.
 * Then, separately, we record the offset from one period-sized
 * subdivision *to* a t.
 * In this way, we can cache the same array of structs (say) many times,
 * each time recording a different element type,
 * maybe buried deep in a nest of structs.
 *
 * Our cache entries are useful for checking bounds, in the case where
 * period == size of t.
 */
struct __libcrunch_memrange_cache_entry_s
{
	const void *range_base;
	const void *range_limit;
	unsigned period; /* range_base to range_limit must be a multiple of "period" bytes */
	unsigned offset_to_t; /* at this offset within any period, we have a t */
	unsigned short depth;
	/*struct uniqtype * */ unsigned long t;
	unsigned version;
	unsigned long padding[2];
};

#ifndef LIBCRUNCH_MEMRANGE_CACHE_MAX_SIZE
#define LIBCRUNCH_MEMRANGE_CACHE_MAX_SIZE 8
#endif
struct __libcrunch_memrange_cache
{
	/* We use index 0 to mean "unused" / "null". */
	struct __libcrunch_memrange_cache_entry_s entries[1 + LIBCRUNCH_MEMRANGE_CACHE_MAX_SIZE];
	const unsigned char max_pos;
	unsigned char next_victim;
	unsigned short validity; /* does *not* include the null entry */
} __attribute__((aligned(64)));
extern struct __libcrunch_memrange_cache /* __thread */ __libcrunch_ool_cache;

extern inline void (__attribute__((always_inline,gnu_inline,used)) __libcrunch_check_cache_sanity )(struct __libcrunch_memrange_cache *cache __attribute__((unused)));
extern inline void (__attribute__((always_inline,gnu_inline,used)) __libcrunch_check_cache_sanity )(struct __libcrunch_memrange_cache *cache __attribute__((unused)))
{
#ifdef DEBUG
	/* No two entries should have the same start, end, period, offset and t. */
	int i, j;
	for (i = 1; i <= cache->max_pos; ++i)
	{
		for (j = i+1; j <= cache->max_pos; ++j)
		{
			if ((cache->validity & (1u<<(i-1)))
					&& (cache->validity & (1u<<(j-1))))
			{
				assert(!((cache->entries[i].range_base == cache->entries[j].range_base)
				&& (cache->entries[i].range_limit == cache->entries[j].range_limit)
				&& (cache->entries[i].period == cache->entries[j].period)
				&& (cache->entries[i].offset_to_t == cache->entries[j].offset_to_t)
				&& (cache->entries[i].t == cache->entries[j].t)));
			}
		}
	}
#endif
}

extern inline void (__attribute__((always_inline,gnu_inline,used)) __libcrunch_cache_invalidate )(struct __libcrunch_memrange_cache *cache, unsigned i);
extern inline void (__attribute__((always_inline,gnu_inline,used)) __libcrunch_cache_invalidate )(struct __libcrunch_memrange_cache *cache, unsigned i)
{
	__libcrunch_check_cache_sanity(cache);
	/* unset validity and make this the next victim */
	cache->validity &= ~(1u<<(i-1));
	cache->next_victim = i;
	__libcrunch_check_cache_sanity(cache);
}

extern inline void (__attribute__((always_inline,gnu_inline,used)) __libcrunch_cache_bump )(struct __libcrunch_memrange_cache *cache, unsigned i);
extern inline void (__attribute__((always_inline,gnu_inline,used)) __libcrunch_cache_bump )(struct __libcrunch_memrange_cache *cache, unsigned i)
{
	__libcrunch_check_cache_sanity(cache);
	/* make sure we're not the next victim */
	if (unlikely(cache->next_victim == i))
	{
		cache->next_victim = 1 + (i % cache->max_pos);
	}
	__libcrunch_check_cache_sanity(cache);
}

extern inline _Bool (__attribute__((always_inline,gnu_inline,used)) __libcrunch_cache_read_entry_spanning )(struct __libcrunch_memrange_cache *cache, unsigned i, const void *obj, struct __libcrunch_memrange_cache_entry_s *out);
extern inline _Bool (__attribute__((always_inline,gnu_inline,used)) __libcrunch_cache_read_entry_spanning )(struct __libcrunch_memrange_cache *cache, unsigned i, const void *obj, struct __libcrunch_memrange_cache_entry_s *out)
{
	struct __libcrunch_memrange_cache_entry_s *entry = &cache->entries[i];
	unsigned version;
	if (!(cache->validity & (1u<<(i-1)))) return 0;
	if ((char*) obj < (char*) entry->range_base || (char*) obj >= (char*) entry->range_limit) return 0;
	version = *(volatile unsigned *) &entry->version;
	__asm__ volatile ("" : : : "memory");
	*out = *entry;
	__asm__ volatile ("" : : : "memory");
	return !(version & 1u) && *(volatile unsigned *) &entry->version == version
		&& (char*) obj >= (char*) out->range_base && (char*) obj < (char*) out->range_limit;
}

#define UNIQTYPE_QD_KIND(__t) \
	((LIBCRUNCH_CACHE_UNPACK_TYPE(__t))->un.info.kind)
#define UNIQTYPE_QD_RELATED0_T(__t) \
	((LIBCRUNCH_CACHE_UNPACK_TYPE(__t))->related[0].un.t.ptr)
#define UNIQTYPE_QD_SIZE(__t) \
	((LIBCRUNCH_CACHE_UNPACK_TYPE(__t))->pos_maxoff)
#define UNIQTYPE_QD_ARRAY_ELEMENT_TYPE(t) \
	(UNIQTYPE_QD_RELATED0_T(t))
#define UNIQTYPE_QD_ARRAY_ELEMENT_SIZE(t) \
	(UNIQTYPE_QD_SIZE(UNIQTYPE_QD_RELATED0_T(t)))
#define UNIQTYPE_QD_IS_ARRAY(t) \
	(((UNIQTYPE_QD_KIND(t)) & 0x1) == 1)

/* There are many memranges we can match against.
 * (1) the top-level range of the cache entry
 * (2a) the "offset range" described by the offset-to-t and t fields,
 *          which may or may not be the same as the top-level range
 *       (it is the same iff offset == 0 and period == t->pos_maxoff).
 * (2b) the "offset range" described by offset-to-t and t fields,
 *          if t is an array type
 *       (sanity suggests we should only do this if offset is nonzero)
 *       (FIXME: include this in the sanity checks)
 *       (for types-only libcrunch we never use array types in cache entries,
 *        but this will change for bounds checking)
 *
 * When testing types we can do a match by "start",
 * or (stronger) by size,
 * or (stronger still) by type identity. */
#define LIBCRUNCH_CACHE_UNPACK_TYPE(__t) ((struct uniqtype *) (unsigned long) (__t))
#define LIBCRUNCH_CACHE_ENTRY_TYPE(__e) (LIBCRUNCH_CACHE_UNPACK_TYPE((__e).t))
#define LIBCRUNCH_CACHE_DIFF(__e, __p) ((char*) (__p) - (char*) (__e).range_base)
#define LIBCRUNCH_CACHE_MODULUS(__e, __p) (LIBCRUNCH_CACHE_DIFF(__e, __p) % (__e).period)

/* The query period (target type size) must match the range period.
 * If the range is a singleton, its period is the whole range's type's size.
 * Note that we ignore t and offset_to_t in the simpler case.
 * We don't necessarily know the type of the whole range.
 * In the type-match case, we require offset to be 0 and t to be equal. */
#define QUERY_START_MATCHES_TOPLEVEL_RANGE(__e, __p) ( \
	(__e).period && \
	(LIBCRUNCH_CACHE_MODULUS((__e), (__p)) == 0))
#define QUERY_SIZE_MATCHES_TOPLEVEL_RANGE(__e, __p, __qp) ( \
	QUERY_START_MATCHES_TOPLEVEL_RANGE((__e), (__p)) && \
	((__qp) == (__e).period))
#define QUERY_TYPE_MATCHES_TOPLEVEL_RANGE(__e, __p, __qt) ( \
	QUERY_SIZE_MATCHES_TOPLEVEL_RANGE((__e), (__p), UNIQTYPE_QD_SIZE(__qt)) && \
	(LIBCRUNCH_CACHE_ENTRY_TYPE(__e) == (__qt)) && \
	((__e).offset_to_t == 0) \
    )
/* Now it's the offset range's period that must match the query period. */
#define QUERY_START_MATCHES_OFFSET_RANGE_SINGLETON(__e, __p) ( \
	(__e).period && (LIBCRUNCH_CACHE_ENTRY_TYPE(__e)) && \
	(LIBCRUNCH_CACHE_MODULUS((__e), (__p)) == (__e).offset_to_t))
#define QUERY_SIZE_MATCHES_OFFSET_RANGE_SINGLETON(__e, __p, __qp) ( \
	QUERY_START_MATCHES_OFFSET_RANGE_SINGLETON((__e), (__p)) && \
	(UNIQTYPE_QD_SIZE(LIBCRUNCH_CACHE_ENTRY_TYPE(__e)) == (__qp)))
#define QUERY_TYPE_MATCHES_OFFSET_RANGE_SINGLETON(__e, __p, __qt) ( \
	QUERY_SIZE_MATCHES_OFFSET_RANGE_SINGLETON((__e), (__p), UNIQTYPE_QD_SIZE(__qt)) && \
	(__qt) == LIBCRUNCH_CACHE_ENTRY_TYPE(__e))

#define QUERY_START_MATCHES_OFFSET_RANGE_ARRAY(__e, __p) ( \
		(__e).period && (LIBCRUNCH_CACHE_ENTRY_TYPE(__e)) && \
			UNIQTYPE_QD_IS_ARRAY( LIBCRUNCH_CACHE_ENTRY_TYPE(__e) ) && \
			(LIBCRUNCH_CACHE_MODULUS((__e), (__p)) >= (__e).offset_to_t) && \
			(LIBCRUNCH_CACHE_MODULUS((__e), (__p)) - (__e).offset_to_t < UNIQTYPE_QD_SIZE( LIBCRUNCH_CACHE_ENTRY_TYPE(__e) )) && \
			((LIBCRUNCH_CACHE_MODULUS((__e), (__p)) - (__e).offset_to_t) % \
				UNIQTYPE_QD_ARRAY_ELEMENT_SIZE( LIBCRUNCH_CACHE_ENTRY_TYPE(__e) ) == 0 \
				/* (modulus - offset) is a multiple of element size */) \
	)
#define QUERY_SIZE_MATCHES_OFFSET_RANGE_ARRAY(__e, __p, __qp) ( \
	QUERY_START_MATCHES_OFFSET_RANGE_ARRAY((__e), (__p)) && \
		((__qp) == UNIQTYPE_QD_ARRAY_ELEMENT_SIZE( LIBCRUNCH_CACHE_ENTRY_TYPE(__e) )))
#define QUERY_TYPE_MATCHES_OFFSET_RANGE_ARRAY(__e, __p, __qt) ( \
	QUERY_SIZE_MATCHES_OFFSET_RANGE_ARRAY((__e), (__p), UNIQTYPE_QD_SIZE(__qt)) && \
	UNIQTYPE_QD_ARRAY_ELEMENT_TYPE( LIBCRUNCH_CACHE_ENTRY_TYPE(__e) ) == (__qt))

extern inline
struct __libcrunch_memrange_cache_entry_s *(__attribute__((always_inline,gnu_inline,used))
__libcrunch_memrange_cache_lookup_with_type )(struct __libcrunch_memrange_cache *cache, const void *obj, struct uniqtype *query_t, struct __libcrunch_memrange_cache_entry_s *out);
extern inline
struct __libcrunch_memrange_cache_entry_s *(__attribute__((always_inline,gnu_inline,used))
__libcrunch_memrange_cache_lookup_with_type )(struct __libcrunch_memrange_cache *cache, const void *obj, struct uniqtype *query_t, struct __libcrunch_memrange_cache_entry_s *out)
{
#ifndef LIBALLOCS_NOOP_INLINES
	unsigned char i;
	__libcrunch_check_cache_sanity(cache);
	assert(query_t);
	for (i = 1; i <= cache->max_pos; ++i)
	{
		/* We test whether the object is in-bounds, at an offset
		 * that is congruent to the offset-to-a-t (modulo the entry period)
		 * and that the type there is the one asked for.
		 *
		 * Since division is probably the slowest part of the test, we
		 * save it until last. */
		if (__libcrunch_cache_read_entry_spanning(cache, i, obj, out)
				&& (
					   (QUERY_TYPE_MATCHES_TOPLEVEL_RANGE(*out, obj, query_t))
					|| (QUERY_TYPE_MATCHES_OFFSET_RANGE_SINGLETON(*out, obj, query_t))
					|| (QUERY_TYPE_MATCHES_OFFSET_RANGE_ARRAY(*out, obj, query_t))
				)
		)
		{
			/* hit */
			__libcrunch_cache_bump(cache, i);
			return out;
		}
	}
	__libcrunch_check_cache_sanity(cache);
#endif
	return (struct __libcrunch_memrange_cache_entry_s *)(void*)0;
}

extern inline
struct __libcrunch_memrange_cache_entry_s *(__attribute__((always_inline,gnu_inline,used))
__libcrunch_memrange_cache_lookup_with_size )(struct __libcrunch_memrange_cache *cache, const void *obj, unsigned query_p, struct __libcrunch_memrange_cache_entry_s *out);
extern inline
struct __libcrunch_memrange_cache_entry_s *(__attribute__((always_inline,gnu_inline,used))
__libcrunch_memrange_cache_lookup_with_size )(struct __libcrunch_memrange_cache *cache, const void *obj, unsigned query_p, struct __libcrunch_memrange_cache_entry_s *out)
{
#ifndef LIBALLOCS_NOOP_INLINES
	unsigned char i;
	assert(query_p);
	if (!query_p) __builtin_unreachable();
	__libcrunch_check_cache_sanity(cache);
	for (i = 1; i <= cache->max_pos; ++i)
	{
		if (__libcrunch_cache_read_entry_spanning(cache, i, obj, out)
				&& (QUERY_SIZE_MATCHES_TOPLEVEL_RANGE(*out, obj, query_p)
					|| QUERY_SIZE_MATCHES_OFFSET_RANGE_SINGLETON(*out, obj, query_p)
					|| QUERY_SIZE_MATCHES_OFFSET_RANGE_ARRAY(*out, obj, query_p)))
		{
			/* hit */
			__libcrunch_cache_bump(cache, i);
			return out;
		}
	}
	__libcrunch_check_cache_sanity(cache);
#endif
	return (struct __libcrunch_memrange_cache_entry_s *)(void*)0;
}

extern inline
struct __libcrunch_memrange_cache_entry_s *(__attribute__((always_inline,gnu_inline,used))
__libcrunch_memrange_cache_lookup_range )(struct __libcrunch_memrange_cache *cache, const void *obj, struct __libcrunch_memrange_cache_entry_s *out);
extern inline
struct __libcrunch_memrange_cache_entry_s *(__attribute__((always_inline,gnu_inline,used))
__libcrunch_memrange_cache_lookup_range )(struct __libcrunch_memrange_cache *cache, const void *obj, struct __libcrunch_memrange_cache_entry_s *out)
{
#ifndef LIBALLOCS_NOOP_INLINES
	unsigned char i;
	__libcrunch_check_cache_sanity(cache);
	for (i = 1; i <= cache->max_pos; ++i)
	{
		if (__libcrunch_cache_read_entry_spanning(cache, i, obj, out))
		{
			/* hit */
			__libcrunch_cache_bump(cache, i);
			return out;
		}
	}
	__libcrunch_check_cache_sanity(cache);
#endif
	return (struct __libcrunch_memrange_cache_entry_s *)(void*)0;
}

extern inline struct uniqtype *(__attribute__((always_inline,gnu_inline,used)) __libcrunch_get_cached_object_type)(const void *obj);
extern inline struct uniqtype *(__attribute__((always_inline,gnu_inline,used)) __libcrunch_get_cached_object_type)(const void *obj)
{
	struct uniqtype *retval = (struct uniqtype *)(void*)0;
#ifndef LIBALLOCS_NOOP_INLINES
	struct __libcrunch_memrange_cache *cache = &__libcrunch_ool_cache;
	struct __libcrunch_memrange_cache_entry_s entry;
	unsigned char i;
	__libcrunch_check_cache_sanity(cache);
	for (i = 1; i <= cache->max_pos; ++i)
	{
		/* We're looking for not only a range match, but a
		 * "start match"
		 * where we can extract the type of the thing starting at the query address. */
		if (__libcrunch_cache_read_entry_spanning(cache, i, obj, &entry))
		{
			/* We don't have a query period.
			 * We don't care how big the pointed-to thing is, as long as it
			 * starts at the address we gave. */
			if (QUERY_START_MATCHES_TOPLEVEL_RANGE(entry, obj)
				/* Our type is the cached range's element type, but we only know that if the offset
				 * is zero and the type is nonnull. */
				&& entry.offset_to_t == 0)
			{
				retval = LIBCRUNCH_CACHE_ENTRY_TYPE(entry);
				break;
			}
			else if (QUERY_START_MATCHES_OFFSET_RANGE_SINGLETON(entry, obj))
			{
				/* Our type is the offset range type */
				retval = LIBCRUNCH_CACHE_ENTRY_TYPE(entry);
				break;
			}
			else if (QUERY_START_MATCHES_OFFSET_RANGE_ARRAY(entry, obj))
			{
				/* Our type is the array element type. */
				retval = UNIQTYPE_QD_ARRAY_ELEMENT_TYPE(entry.t);
				break;
			}
		}
	}
	if (retval)
	{
		__libcrunch_cache_bump(cache, i);
	}
	__libcrunch_check_cache_sanity(cache);
#endif /* noop inlines */
	return retval;
}

void __libcrunch_uncache_all(const void *allocptr, unsigned long size);

void __libcrunch_trace_cache_eviction_ool(struct __libcrunch_memrange_cache_entry_s *old,
	struct __libcrunch_memrange_cache_entry_s *new_c);
extern inline void
(__attribute__((always_inline,gnu_inline)) __libcrunch_trace_cache_eviction)
	(struct __libcrunch_memrange_cache_entry_s *old,
	struct __libcrunch_memrange_cache_entry_s *new_c);
extern inline void
(__attribute__((always_inline,gnu_inline)) __libcrunch_trace_cache_eviction)
	(struct __libcrunch_memrange_cache_entry_s *old __attribute__((unused)),
	struct __libcrunch_memrange_cache_entry_s *new_c __attribute__((unused)))
{
#ifdef LIBALLOCS_TRACE_CACHE_EVICTION
	__libcrunch_trace_cache_eviction_ool(old, new_c);
#endif
}

extern inline void
(__attribute__((always_inline,gnu_inline)) __libcrunch_cache_with_type)(
	struct __libcrunch_memrange_cache *c,
	const void *range_base, const void *range_limit, unsigned period,
	unsigned offset_to_t, const struct uniqtype *t, unsigned short depth);
extern inline void
(__attribute__((always_inline,gnu_inline)) __libcrunch_cache_with_type)(
	struct __libcrunch_memrange_cache *c,
	const void *range_base, const void *range_limit, unsigned period,
	unsigned offset_to_t, const struct uniqtype *t, unsigned short depth)
{
	unsigned pos = c->next_victim;
	struct __libcrunch_memrange_cache_entry_s new_c = {
		.range_base = range_base,
		.range_limit = range_limit,
		.period = period,
		.offset_to_t = offset_to_t,
		.depth = depth,
		.t = (unsigned long) t,
		.version = c->entries[pos].version + 1
	};
	if (!c->max_pos) return;
	__libcrunch_check_cache_sanity(c);
	assert(!period || ((unsigned long) range_limit - (unsigned long) range_base) % period == 0);
	if (c->validity & (1u<<(pos-1))) __libcrunch_trace_cache_eviction(&c->entries[pos], &new_c);
	c->validity &= ~(1u<<(pos-1));
	c->entries[pos].version = new_c.version;
	__asm__ volatile ("" : : : "memory");
	c->entries[pos] = new_c;
	__asm__ volatile ("" : : : "memory");
	c->entries[pos].version = new_c.version + 1;
	__asm__ volatile ("" : : : "memory");
	c->validity |= (1u<<(pos-1));
	/* bump us to the top */
	__libcrunch_cache_bump(c, pos);
	__libcrunch_check_cache_sanity(c);
}

#ifdef __libcrunch_cache_defined_unlikely
#undef __libcrunch_cache_defined_unlikely
#undef unlikely
#endif
#ifdef __libcrunch_cache_defined_assert
#undef __libcrunch_cache_defined_assert
#undef assert
#endif

#endif
