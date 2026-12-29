#ifndef LIBCRUNCH_SUBOBJECTS_H_
#define LIBCRUNCH_SUBOBJECTS_H_

#define UNIQTYPE_SUBOBJECT_TYPE(u, r) \
   (UNIQTYPE_IS_ARRAY_TYPE(u) ? (r)->un.t.ptr : \
   UNIQTYPE_IS_COMPOSITE_TYPE(u) ? (r)->un.memb.ptr : NULL_UNIQTYPE)
#define UNIQTYPE_SUBOBJECT_OFFSET(u, r, spanned_offset) \
   (UNIQTYPE_IS_ARRAY_TYPE(u) ? /* round down */ \
       (UNIQTYPE_SUBOBJECT_TYPE(u, r)->pos_maxoff * ((spanned_offset) / UNIQTYPE_SUBOBJECT_TYPE(u, r)->pos_maxoff)) \
       : UNIQTYPE_IS_COMPOSITE_TYPE(u) ? (r)->un.memb.off : (unsigned)-1 )

/* Find the first-level subobject spanning a given offset.
 *
 * The caller knows whether
 * the rel is a .memb or a .t from t->kind.
 * It also knows the starting offset of the contained span:
 * if it's a subobject, it's the member offset.
 * If it's an array element, it's the target offset
 * rounded down to a multiple of the the element size.
 * The macros UNIQTYPE_SUBOBJECT_TYPE and
 * UNIQTYPE_SUBOBJECT_OFFSET can be used to extract these.
 *
 * If there are
 * many contained subobjects that might span the offset
 * (e.g. if we're a union) we can specify which one we
 * want to start from, and we do a linear search until
 * the start offset is > the target offset. Otherwise
 * we do a binary search.
 *
 * We leave recursive search to a separate function. */
inline
struct uniqtype_rel_info *
__liballocs_find_span(struct uniqtype *u, unsigned target_offset,
	struct uniqtype_rel_info *contained_search_start /* typically NULL */)
{
	#define BIGGEST_SANE_UNIQTYPE_STRUCT_SIZE 4096
	if (UNIQTYPE_IS_ARRAY_TYPE(u))
	{
		unsigned num_contained = UNIQTYPE_ARRAY_LENGTH(u);
		struct uniqtype *element_u = UNIQTYPE_ARRAY_ELEMENT_TYPE(u);
		if (element_u->pos_maxoff != 0 &&
				UNIQTYPE_ARRAY_LENGTH(u) > target_offset / UNIQTYPE_SIZE_IN_BYTES(element_u))
		{
			return &u->related[0];
		}
		return NULL;
	}
	// besides arrays, only composites have subobjects
	if (!(UNIQTYPE_IS_COMPOSITE_TYPE(u))) return NULL;
	unsigned num_contained = UNIQTYPE_COMPOSITE_MEMBER_COUNT(u);
	/* If we were given a starting place, linear-search forward from
	 * that until the member offset no longer spans. */
	if (contained_search_start)
	{
		assert((uintptr_t) contained_search_start - (uintptr_t) u < BIGGEST_SANE_UNIQTYPE_STRUCT_SIZE);
		/* linear search until the subobject begins after the
		 * target offset; return the first one that overlaps. */
		for (struct uniqtype_rel_info *p_rel = contained_search_start;
			p_rel - &u->related[0] < UNIQTYPE_COMPOSITE_MEMBER_COUNT(u)
			&& p_rel->un.memb.off <= target_offset; ++p_rel)
		{
			if ((unsigned long) p_rel->un.memb.off + p_rel->un.memb.ptr->pos_maxoff > target_offset)
			{
				return p_rel;
			}
		}
		return NULL;
	}
	/* We're doing a binary search for the first contained subobject
	 * that spans our target address; that is, its offset is <= the
	 * target offset and its offset+size is > the target offset.
	 * The subobject entries are sorted by offset and size.
	 * NOTE that they need nto be any contained object that satisfies
	 * this! */
	int lower_ind = 0;
	int upper_ind = num_contained;
	while (lower_ind + 1 < upper_ind) // difference of >= 2
	{
		/* Bisect the interval */
		int bisect_ind = (upper_ind + lower_ind) / 2;
		assert(bisect_ind > lower_ind && "bisection progress");
		// which half do we want?
		unsigned bisect_pos_off = u->related[bisect_ind].un.memb.off;
		if (bisect_pos_off > target_offset)
		{
			/* Our solution lies in the lower half of the interval */
			upper_ind = bisect_ind;
		} else lower_ind = bisect_ind;
	}
	// did we find anything?
	if (lower_ind >= upper_ind)
	{
		// this should mean num_contained == 0
		assert(num_contained == 0 && "no contained objects");
		return NULL;
	}
	assert(lower_ind + 1 == upper_ind); // difference of 1, i.e. we got down to one slot
	/* We're down to one slot. But we may still have overshot
	 * the target offset, e.g. in the case of a 
	 * stack frame where offset zero might not be used. */
	if (u->related[lower_ind].un.memb.off > target_offset)
	{
		assert(lower_ind == 0);
		return NULL;
	}
	/* We found the highest-indexed subobject whose offset is <= the target offset.
	 * The next subobject, if it exists, is definitely at an offset that is >.
	 * And since the subobjects at a given offset are ordered in increasing size,
	 * we have the one whose end offset is greatest. If it still does not exceed
	 * the target offset, we fail now. */
	unsigned cur_off = u->related[lower_ind].un.memb.off;
	assert(cur_off <= target_offset && "offset underapproximates");
	assert((lower_ind+1 == num_contained
		|| u->related[lower_ind+1].un.memb.off > target_offset) &&
		"found offset is the greatest");
	unsigned long span_end_offset = (unsigned long) u->related[lower_ind].un.memb.off
		+ u->related[lower_ind].un.memb.ptr->pos_maxoff;
	if (span_end_offset <= target_offset) return NULL;
	/* ... but we might not have found the *first* contained object
	 * spanning the target offset -- in the case of a union or stack
	 * frame. We require that same-offset subobjects are sorted in
	 * increasing size. And we don't allow subobjects to left-overlap,
	 * i.e. a *lower*-starting offset spanning until *later*.
	 * So scan backwards through same-offset members until so that we have the lowest.
	 * FIXME: need to account for the element size? Or here are we
	 * ignoring padding anyway? */
	while (
		lower_ind > 0
			&& u->related[lower_ind-1].un.memb.off == cur_off
			&& (unsigned long) u->related[lower_ind-1].un.memb.off + u->related[lower_ind-1].un.memb.ptr->pos_maxoff
				> target_offset
	) --lower_ind;
	return &u->related[lower_ind];
}

/* HMM. I probably should just have coded the descent recursively. */
struct uniqtype_containment_ctxt
{
	struct uniqtype *u_container;
	unsigned u_offset_within_container;
	struct uniqtype_rel_info *u_containpos;
	struct uniqtype_containment_ctxt *next;
};

inline _Bool
 __liballocs_search_subobjects_spanning_with_ctxt
	(struct uniqtype *u,
	struct uniqtype_containment_ctxt *ucc,
	unsigned u_offset_from_search_start,
	unsigned target_offset_within_u,
	_Bool (*visit_stop_test)(struct uniqtype *, struct uniqtype_containment_ctxt *, unsigned, void*),
	void *arg, unsigned *out_offset, struct uniqtype_rel_info **out_ctxt)
{
	assert(!ucc || !ucc->u_containpos ||
		(uintptr_t) ucc->u_containpos - (uintptr_t) ucc->u_container < BIGGEST_SANE_UNIQTYPE_STRUCT_SIZE);
	struct uniqtype_containment_ctxt local_ctxt = (struct uniqtype_containment_ctxt) {
		.u_container = NULL
	};
	/* Use find_span to walk spans, calling the test
	 * until it returns true. Return the context where it does so. */
#define LIBALLOCS_SUBOBJECT_SEARCH_RECURSIVE
#ifndef LIBALLOCS_SUBOBJECT_SEARCH_RECURSIVE
	do // hmm -- should maybe be a "for" loop
	{
#endif
		// 1. process our current position
		_Bool stop = 0;
		assert(u->pos_maxoff > target_offset_within_u);
		stop = visit_stop_test(u, ucc, u_offset_from_search_start, arg);
		if (stop)
		{
			if (out_offset) *out_offset = u_offset_from_search_start;
			if (out_ctxt) *out_ctxt = ucc ? ucc->u_containpos : NULL;
			return 1;
		}

		// 2. if we have a sibling context, process it recursively
		if (ucc && ucc->u_containpos && UNIQTYPE_IS_COMPOSITE_TYPE(ucc->u_container))
		{
			unsigned target_offset_within_container = target_offset_within_u + ucc->u_offset_within_container;
			struct uniqtype_rel_info *sibling = __liballocs_find_span(ucc->u_container,
				target_offset_within_container, ucc->u_containpos + 1);
			if (__builtin_expect(sibling != NULL, 0))
			{
				unsigned sibling_offset_within_container
				 = UNIQTYPE_SUBOBJECT_OFFSET(ucc->u_container, sibling, target_offset_within_container);
				assert(sibling_offset_within_container == ucc->u_offset_within_container);

				// if the sibling doesn't span up to the target offset, skip it
				// (actually this shouldn't happen, if members are sorted by size
				struct uniqtype *sibling_type = UNIQTYPE_SUBOBJECT_TYPE(ucc->u_container, sibling);
				assert(sibling_type->pos_maxoff > target_offset_within_u);
				struct uniqtype_containment_ctxt sibling_ctxt = *ucc;
				sibling_ctxt.u_containpos = sibling;
				stop = __liballocs_search_subobjects_spanning_with_ctxt(
					sibling_type,
					&sibling_ctxt,
					u_offset_from_search_start, // sibling must start at same address as us
					target_offset_within_u,
					visit_stop_test,
					arg,
					out_offset,
					out_ctxt);
				if (stop) return 1;
				// note we only need to process one sibling, because it will recurse down its siblings
			}
		}

		// move deeper iteratively
		struct uniqtype_rel_info *new_u_containpos = __liballocs_find_span(u, target_offset_within_u, NULL);
		if (new_u_containpos)
		{
			unsigned distance_moved = UNIQTYPE_SUBOBJECT_OFFSET(u, new_u_containpos, target_offset_within_u);
			// CARE with these assignments... don't change anything til we have everything
			struct uniqtype *new_u_container = u;
			unsigned new_u_offset_within_container = distance_moved;
			struct uniqtype *new_u = UNIQTYPE_SUBOBJECT_TYPE(u, new_u_containpos);
			unsigned new_u_offset_from_search_start = u_offset_from_search_start + distance_moved;
			unsigned new_target_offset_within_u = target_offset_within_u - distance_moved;
#ifndef LIBALLOCS_SUBOBJECT_SEARCH_RECURSIVE
			// push a new ucc onto the chain and go around the loop again
			local_ctxt.u_container = new_u_container;
			local_ctxt.u_offset_within_container = new_u_offset_within_container;
			local_ctxt.u_containpos = new_u_containpos;
			local_ctxt.next = (ucc == &local_ctxt ? NULL : ucc);
			ucc = &local_ctxt;
			u = new_u;
			u_offset_from_search_start = new_u_offset_from_search_start;
			target_offset_within_u = new_target_offset_within_u;
#else
			/* Make a recursive call with a new containment context on the stack. */
			struct uniqtype_containment_ctxt new_ucc = (struct uniqtype_containment_ctxt) {
				.u_container = new_u_container,
				.u_offset_within_container = new_u_offset_within_container,
				.u_containpos = new_u_containpos,
				.next = ucc
			};
			return __liballocs_search_subobjects_spanning_with_ctxt(
				new_u,
				&new_ucc,
				new_u_offset_from_search_start,
				new_target_offset_within_u,
				visit_stop_test,
				arg,
				out_offset,
				out_ctxt
			);
#endif
		}
		else
		{
#ifndef LIBALLOCS_SUBOBJECT_SEARCH_RECURSIVE
			// termination case
			u = NULL;
#else
			// terminate by returning directly
			return 0;
#endif
		}

#ifndef LIBALLOCS_SUBOBJECT_SEARCH_RECURSIVE
	} while (u);
	// if we got here, no visit function said "stop".
	// so the outputs are not valid.
	return 0;
#endif
}

extern inline _Bool
(__attribute__((always_inline,gnu_inline)) __liballocs_search_subobjects_spanning)
	(struct uniqtype *u,
	unsigned target_offset_within_u,
	_Bool (*visit_stop_test)(struct uniqtype *, struct uniqtype_containment_ctxt *, unsigned, void*),
	void *arg, unsigned *out_offset, struct uniqtype_rel_info **out_ctxt)
{
	struct uniqtype_containment_ctxt ctxt = (struct uniqtype_containment_ctxt) {
		.u_container = NULL
	};
	return __liballocs_search_subobjects_spanning_with_ctxt(
		u,
		&ctxt,
		0,
		target_offset_within_u,
		visit_stop_test,
		arg,
		out_offset,
		out_ctxt
	);
}

// was gnu_inline, but made it plain inline so I can call an out-of-line copy from debugger
inline struct uniqtype *
 __liballocs_deepest_span
	(struct uniqtype *u, unsigned target_offset,
	unsigned *out_offset, struct uniqtype_rel_info **out_ctxt, struct uniqtype **out_containing_t)
{
	// FIXME: does backtracking search make sense here?
	struct uniqtype_rel_info *contained;
	struct uniqtype_rel_info *last_contained = NULL;
	struct uniqtype *last_containing = NULL;
	struct uniqtype *t_reached = u;
	unsigned offset_reached = 0;
	while (NULL != (contained = __liballocs_find_span(t_reached, target_offset, NULL)))
	{
		// -- make the sibling case a recursive call, so that commonly recursion is not needed
		// For now, we immediately descend a level
		unsigned distance_traversed = UNIQTYPE_SUBOBJECT_OFFSET(t_reached, contained, target_offset);
		struct uniqtype *subobj_type = UNIQTYPE_SUBOBJECT_TYPE(t_reached, contained);
		offset_reached += distance_traversed;
		target_offset -= distance_traversed;
		last_containing = t_reached;
		last_contained = contained;
		t_reached = subobj_type;
	}
	if (out_offset) *out_offset = offset_reached;
	if (out_ctxt) *out_ctxt = last_contained;
	if (out_containing_t) *out_containing_t = last_containing;
	return t_reached;
}

extern inline struct uniqtype *
( __attribute__((always_inline,gnu_inline))
 __liballocs_outermost_subobject_at_offset)
	(struct uniqtype *u, unsigned target_offset,
	unsigned *out_offset)
{
	/* Backtracking search *does* makes sense here. We want
	 * a subobject that starts exactly at the target offset.
	 * Our breadth-first (siblings-first) approach does a good
	 * approximation of the Right Thing, although I think
	 * probably not exactly the Right Thing, when there are
	 unions in the mix. */
	struct uniqtype_rel_info *contained;
	struct uniqtype *t_reached = u;
	unsigned offset_reached = 0;
	while (target_offset != 0)
	{
		contained = __liballocs_find_span(t_reached, target_offset, NULL);
		if (!contained) break;
		// we've descended a level
		unsigned distance_traversed = UNIQTYPE_SUBOBJECT_OFFSET(t_reached, contained, target_offset);
		struct uniqtype *subobj_type = UNIQTYPE_SUBOBJECT_TYPE(t_reached, contained);
		offset_reached += distance_traversed;
		target_offset -= distance_traversed;
		t_reached = subobj_type;
		// FIXME: backtracking search: use "contained" to check for sibling possibilities
	}
	if (target_offset != 0)
	{
		// we failed
		return NULL;
	}
	if (out_offset) *out_offset = offset_reached;
	return t_reached;
}

#endif
