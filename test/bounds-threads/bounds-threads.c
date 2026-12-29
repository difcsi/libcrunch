#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define NTHREADS 8
#define NELEMS 20
#define DEPTH 500

extern unsigned long int __libcrunch_created_invalid_pointer;

struct job
{
	int numbers[NELEMS];
	int sum;
	int depth;
	int copied;
};
static struct job jobs[NTHREADS];

static int sum(int *p, int n)
{
	int s = 0;
	for (int *q = p; q < p + n; ++q) s += *q;
	return s;
}

static int recurse(int *a, int *b, int n)
{
	if (n == 0) return *a - *b;
	return recurse(b, a, n - 1) + 1;
}

static int *copy(int *p, int n)
{
	int *copied = malloc(n * sizeof (int));
	for (int i = 0; i < n; ++i) copied[i] = p[i];
	return copied;
}

static void finish(struct job *j, int n)
{
	if (n > 0) finish(j, n - 1);
	j->depth = recurse(&j->numbers[0], &j->numbers[1], DEPTH);
	pthread_exit((void *) (intptr_t) 42);
}

/* The argument is a number, not a pointer: SoftBound knows no bounds for
 * a pointer that comes from the C library. */
static void *work(void *arg)
{
	intptr_t id = (intptr_t) arg;
	struct job *j = &jobs[id];
	for (int i = 0; i < NELEMS; ++i) j->numbers[i] = id + i;
	j->sum = sum(j->numbers, NELEMS);
	for (int i = 0; i < 50; ++i)
	{
		int *copied = copy(j->numbers, NELEMS);
		j->copied += sum(copied + 1, NELEMS - 1) + copied[0] == j->sum;
		free(copied);
	}
	if (id == 0) finish(j, 10);
	j->depth = recurse(&j->numbers[0], &j->numbers[1], DEPTH);
	return (void *) (intptr_t) 42;
}

static void *overflow(void *arg)
{
	int local[4] = { 1, 2, 3, 4 };
	int *volatile beyond = local + NELEMS;
	return NULL;
}

int main(void)
{
	pthread_t threads[NTHREADS], bad;
	void *ret;

	/* The first use of this array type makes it, which liballocs can't do in
	 * several threads at once. */
	free(copy(jobs[0].numbers, NELEMS));

	for (intptr_t i = 0; i < NTHREADS; ++i)
	{
		assert(0 == pthread_create(&threads[i], NULL, work, (void *) i));
	}
	for (int i = 0; i < NTHREADS; ++i)
	{
		assert(0 == pthread_join(threads[i], &ret));
		assert((intptr_t) ret == 42);
		assert(jobs[i].sum == NELEMS * i + NELEMS * (NELEMS - 1) / 2);
		assert(jobs[i].copied == 50);
		assert(jobs[i].depth == DEPTH - 1);
	}
	assert(__libcrunch_created_invalid_pointer == 0);

#if defined(LIBCRUNCH_CHECK_DERIVE) && !defined(LIBCRUNCH_ABORT_ON_INVALID_DERIVE)
	/* An out-of-bounds pointer made in a thread is caught, though nothing uses it. */
	assert(0 == pthread_create(&bad, NULL, overflow, NULL));
	assert(0 == pthread_join(bad, NULL));
	assert(__libcrunch_created_invalid_pointer == 1);
#endif

	printf("%d threads done\n", NTHREADS);
	return 0;
}
