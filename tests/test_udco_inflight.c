// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — tests for udco's device-wide bound on packets in flight
 * (UDCO_INFLIGHT_MAX): received batches over it are dropped, the tun reader
 * waits for room, a freed batch or a stop wakes it, and the two directions
 * do not share the budget.
 *
 * Includes udco.c to reach its static helpers.
 */

#define _GNU_SOURCE

#include "../src/udco.c"

#include <stdio.h>
#include <time.h>

static int failures;

#define CHECK(cond)                                                          \
	do {                                                                 \
		if (!(cond)) {                                               \
			fprintf(stderr, "%s:%d: %s: check failed: %s\n",     \
				__FILE__, __LINE__, __func__, #cond);        \
			failures++;                                          \
		}                                                            \
	} while (0)

static struct udco_peer peer; /* refs never reach zero */

static struct udco *engine(void)
{
	struct udco *u = calloc(1, sizeof(*u));

	pthread_mutex_init(&u->pool_lock, NULL);
	pthread_cond_init(&u->inflight_space, NULL);
	atomic_init(&u->stopping, false);
	return u;
}

static struct udco_batch *batch(bool tx, int n)
{
	struct udco_batch *b = calloc(1, sizeof(*b));

	atomic_fetch_add(&peer.refs, 1);
	b->peer = &peer;
	b->tx = tx;
	b->n = n; /* no packets attached: pkts_put skips NULL */
	return b;
}

/* Fill direction @tx to exactly UDCO_INFLIGHT_MAX; returns the batches */
static struct udco_batch **fill(struct udco *u, bool tx, int *count)
{
	int n = UDCO_INFLIGHT_MAX / UDCO_BATCH;
	struct udco_batch **bs = calloc((size_t)n, sizeof(*bs));

	for (int i = 0; i < n; i++) {
		bs[i] = batch(tx, UDCO_BATCH);
		CHECK(inflight_charge(u, bs[i], false));
	}
	*count = n;
	return bs;
}

static void test_rx_over_budget_dropped(void)
{
	struct udco *u = engine();
	int n;
	struct udco_batch **bs = fill(u, false, &n);
	struct udco_batch *one = batch(false, 1);

	CHECK(u->inflight[0] == UDCO_INFLIGHT_MAX);
	CHECK(!inflight_charge(u, one, false));
	CHECK(one->charged == 0);
	CHECK(u->inflight[0] == UDCO_INFLIGHT_MAX);

	for (int i = 0; i < n; i++)
		batch_free(u, bs[i]);
	CHECK(u->inflight[0] == 0); /* every charge returned */
}

static void test_boundaries(void)
{
	struct udco *u = engine();
	struct udco_batch *a = batch(false, UDCO_BATCH);
	struct udco_batch *b = batch(false, UDCO_BATCH);

	/* exactly at the cap fits, one packet past it does not */
	u->inflight[0] = UDCO_INFLIGHT_MAX - UDCO_BATCH;
	CHECK(inflight_charge(u, a, false));
	u->inflight[0] = UDCO_INFLIGHT_MAX - UDCO_BATCH + 1;
	CHECK(!inflight_charge(u, b, false));

	/* an empty budget takes any batch */
	u->inflight[0] = 0;
	CHECK(inflight_charge(u, b, false));
	CHECK(u->inflight[0] == UDCO_BATCH);
}

static void test_directions_apart(void)
{
	struct udco *u = engine();
	int n;

	fill(u, true, &n);
	CHECK(inflight_charge(u, batch(false, UDCO_BATCH), false));
	CHECK(!inflight_charge(u, batch(true, 1), false));
}

struct waiter {
	struct udco *u;
	struct udco_batch *b;
	atomic_bool done;
	bool ok;
};

static void *wait_charge(void *arg)
{
	struct waiter *w = arg;

	w->ok = inflight_charge(w->u, w->b, true);
	atomic_store(&w->done, true);
	return NULL;
}

static bool done_within(struct waiter *w, int ms)
{
	for (int i = 0; i < ms && !atomic_load(&w->done); i++)
		nanosleep(&(struct timespec){ 0, 1000000 }, NULL);
	return atomic_load(&w->done);
}

static void test_tx_waits_then_wakes(void)
{
	struct udco *u = engine();
	int n;
	struct udco_batch **bs = fill(u, true, &n);
	struct waiter w = { .u = u, .b = batch(true, UDCO_BATCH) };
	pthread_t t;

	atomic_init(&w.done, false);
	pthread_create(&t, NULL, wait_charge, &w);
	CHECK(!done_within(&w, 200)); /* blocked while full */
	batch_free(u, bs[0]);
	CHECK(done_within(&w, 2000)); /* the free wakes it */
	CHECK(w.ok);
	if (!atomic_load(&w.done)) {
		atomic_store(&u->stopping, true);
		pthread_cond_broadcast(&u->inflight_space);
	}
	pthread_join(t, NULL);
}

static void test_stop_wakes_waiter(void)
{
	struct udco *u = engine();
	int n;
	struct waiter w;
	pthread_t t;

	fill(u, true, &n);
	w = (struct waiter){ .u = u, .b = batch(true, UDCO_BATCH) };
	atomic_init(&w.done, false);
	pthread_create(&t, NULL, wait_charge, &w);
	CHECK(!done_within(&w, 200));
	/* what udco_stop() does */
	atomic_store(&u->stopping, true);
	pthread_mutex_lock(&u->pool_lock);
	pthread_cond_broadcast(&u->inflight_space);
	pthread_mutex_unlock(&u->pool_lock);
	CHECK(done_within(&w, 2000));
	CHECK(!w.ok); /* stopped: the batch is dropped, not queued */
	pthread_join(t, NULL);
}

int main(void)
{
	atomic_init(&peer.refs, 1);
	test_rx_over_budget_dropped();
	test_boundaries();
	test_directions_apart();
	test_tx_waits_then_wakes();
	test_stop_wakes_waiter();
	if (failures)
		fprintf(stderr, "%d check(s) failed\n", failures);
	return failures ? 1 : 0;
}
