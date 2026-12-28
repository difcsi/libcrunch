#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <threads.h>
#include <unistd.h>
#include "vas.h"
#include "raw-syscalls-defs.h"
#include "libcrunch_private.h"
#include "libcrunch_cil_inlines.h"

#define MAIN_BOUNDS_STACK_SIZE (1ul<<30)
#define BOUNDS_STACK_GUARD_SIZE 4096
#define BOUNDS_BYTES_PER_STACK_BYTE 8
#define KEYS_WITHOUT_MALLOC 32
#define SPARE_KEYS 32

struct thread
{
	union { void *(*pthread)(void *); thrd_start_t c11; } start;
	void *arg;
	size_t bounds_stack_size;
	void (*unmap)(struct thread *t);
	sigset_t mask;
	_Bool has_mask_from_attr;
	unsigned destructor_rounds;
} __attribute__((aligned(16)));

static pthread_key_t thread_key = PTHREAD_KEYS_MAX, last_key = PTHREAD_KEYS_MAX;
static pthread_once_t thread_keys_once = PTHREAD_ONCE_INIT;

void leave_out_of_core_dumps(unsigned long begin, unsigned long end)
{
	static _Bool has_warned;
	if (0 != madvise((void*) begin, end - begin, MADV_DONTDUMP) && !has_warned)
	{
		static const char msg[] = "could not leave the shadow space out of core dumps, so they will be slow\n";
		has_warned = 1;
		raw_write(2, msg, sizeof msg - 1);
	}
}

static void *map_bounds_stack(size_t size)
{
	char *begin = raw_mmap(NULL, size, PROT_READ|PROT_WRITE,
		MAP_ANONYMOUS|MAP_PRIVATE|MAP_NORESERVE, -1, 0);
	if (MMAP_RETURN_IS_ERROR(begin)) return NULL;
	if (0 != raw_mprotect(begin, BOUNDS_STACK_GUARD_SIZE, PROT_NONE))
	{
		raw_munmap(begin, size);
		return NULL;
	}
	leave_out_of_core_dumps((unsigned long) begin, (unsigned long) begin + size);
	madvise(begin, size, MADV_NOHUGEPAGE);
	return begin + size;
}

void __libcrunch_ensure_bounds_stack(void)
{
	if (__bounds_sp) return;
	char *end = map_bounds_stack(MAIN_BOUNDS_STACK_SIZE);
	if (!end) abort();
	__bounds_sp = (unsigned long *) end - 1;
}

void fill_with_asynchronous_signals(sigset_t *set)
{
	static const int synchronous[] = { SIGILL, SIGTRAP, SIGBUS, SIGFPE, SIGSEGV, SIGSYS };
	memset(set, 0xff, sizeof *set);
	for (unsigned i = 0; i < sizeof synchronous / sizeof synchronous[0]; ++i) sigdelset(set, synchronous[i]);
}

static void block_asynchronous_signals(sigset_t *old)
{
	sigset_t set;
	fill_with_asynchronous_signals(&set);
	pthread_sigmask(SIG_BLOCK, &set, old);
}

static void unmap(struct thread *t)
{
	raw_munmap((char *) (t + 1) - t->bounds_stack_size, t->bounds_stack_size);
}

static void say_that_stacks_stay_mapped(void)
{
	static const char msg[] = "libcrunch: the bounds stacks of some threads stay mapped after they end: "
		"no memory, or the program uses nearly all pthread keys; delete keys it doesn't need\n";
	static _Bool has_said;
	if (!__atomic_exchange_n(&has_said, 1, __ATOMIC_RELAXED)) raw_write(2, msg, sizeof msg - 1);
}

static void remember_thread(pthread_key_t key, struct thread *t)
{
	if (0 != pthread_setspecific(key, t)) say_that_stacks_stay_mapped();
}

static _Bool have_data(pthread_key_t first, pthread_key_t end)
{
	for (pthread_key_t key = first; key < end; ++key)
	{
		if (pthread_getspecific(key)) return 1;
	}
	return 0;
}

static void end_thread(void *arg)
{
	struct thread *t = arg;
	++t->destructor_rounds;
	if (t->destructor_rounds < PTHREAD_DESTRUCTOR_ITERATIONS)
	{
		remember_thread(thread_key, t);
		return;
	}
	if (t->destructor_rounds == PTHREAD_DESTRUCTOR_ITERATIONS && have_data(thread_key + 1, last_key))
	{
		remember_thread(last_key, t);
		return;
	}
	if (have_data(last_key + 1, PTHREAD_KEYS_MAX))
	{
		say_that_stacks_stay_mapped();
		return;
	}
	block_asynchronous_signals(NULL);
	__bounds_sp = NULL;
	t->unmap(t);
}

static void make_thread_keys(void)
{
	pthread_key_t keys[PTHREAD_KEYS_MAX];
	unsigned n = 0;
	while (n < PTHREAD_KEYS_MAX && (n == 0 || last_key < PTHREAD_KEYS_MAX - 1 - SPARE_KEYS)
		&& 0 == pthread_key_create(&keys[n], end_thread))
	{
		last_key = keys[n++];
		if (n == 1 || last_key < KEYS_WITHOUT_MALLOC) thread_key = last_key;
	}
	while (n-- > 0)
	{
		if (keys[n] != thread_key && keys[n] != last_key) pthread_key_delete(keys[n]);
	}
}

static struct thread *new_thread(const pthread_attr_t *attr, void *arg, sigset_t *old_mask)
{
	size_t stack_size = 0;
	pthread_attr_t default_attr;
	pthread_attr_init(&default_attr);
	pthread_attr_getstacksize(attr ? attr : &default_attr, &stack_size);
	pthread_attr_destroy(&default_attr);
	size_t size = stack_size < MAIN_BOUNDS_STACK_SIZE / BOUNDS_BYTES_PER_STACK_BYTE
		? ROUND_UP(BOUNDS_BYTES_PER_STACK_BYTE * stack_size + BOUNDS_STACK_GUARD_SIZE, MIN_PAGE_SIZE)
		: MAIN_BOUNDS_STACK_SIZE;
	struct thread *end = map_bounds_stack(size);
	if (!end) return NULL;
	struct thread *t = end - 1;
	t->arg = arg;
	t->bounds_stack_size = size;
	t->unmap = unmap;
#if __GLIBC_PREREQ(2, 32)
	t->has_mask_from_attr = attr && 0 == pthread_attr_getsigmask_np(attr, &t->mask);
#endif
	pthread_once(&thread_keys_once, make_thread_keys);
	block_asynchronous_signals(old_mask);
	if (!t->has_mask_from_attr) t->mask = *old_mask;
	return t;
}

static int finish_creating(struct thread *t, const sigset_t *old_mask, int ret)
{
	pthread_sigmask(SIG_SETMASK, old_mask, NULL);
	if (ret != 0) t->unmap(t);
	return ret;
}

static struct thread start_thread(struct thread *t)
{
	struct thread copy = *t;
	if (__bounds_sp) t->unmap(t);
	else
	{
		__bounds_sp = (unsigned long *) t - 1;
		remember_thread(thread_key, t);
	}
	if (!copy.has_mask_from_attr) pthread_sigmask(SIG_SETMASK, &copy.mask, NULL);
	return copy;
}

void *__libcrunch_run_pthread(void *arg)
{
	struct thread t = start_thread(arg);
	return t.start.pthread(t.arg);
}

int __libcrunch_run_c11_thread(void *arg)
{
	struct thread t = start_thread(arg);
	return t.start.c11(t.arg);
}

static void *find_next(const char *name)
{
	void *next = dlsym(RTLD_NEXT, name);
	if (next) return next;
	const char *parts[] = { "libcrunch: no ", name, " in the objects loaded after libcrunch; can't go on\n" };
	for (int i = 0; i < 3; ++i) raw_write(2, parts[i], strlen(parts[i]));
	abort();
}

int pthread_create(pthread_t *out, const pthread_attr_t *attr, void *(*start)(void *), void *arg)
{
	static __typeof__(pthread_create) *next;
	sigset_t old_mask;
	if (!next) next = find_next("pthread_create");
	if (start == __libcrunch_run_pthread) return next(out, attr, start, arg);
	struct thread *t = new_thread(attr, arg, &old_mask);
	if (!t) return EAGAIN;
	t->start.pthread = start;
	return finish_creating(t, &old_mask, next(out, attr, __libcrunch_run_pthread, t));
}

int thrd_create(thrd_t *out, thrd_start_t start, void *arg)
{
	static __typeof__(thrd_create) *next;
	sigset_t old_mask;
	if (!next) next = find_next("thrd_create");
	if (start == __libcrunch_run_c11_thread) return next(out, start, arg);
	struct thread *t = new_thread(NULL, arg, &old_mask);
	if (!t) return thrd_error;
	t->start.c11 = start;
	return finish_creating(t, &old_mask, next(out, __libcrunch_run_c11_thread, t));
}
