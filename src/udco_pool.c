// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — udco's crypto workers, on every platform but Windows
 *
 * The pipeline is wireguard-go's.  A thread reads the tun and gives each
 * peer's packets their ids (the packet interface's packets, and all RX, come
 * from the caller's thread instead).  Every batch goes on two queues: the
 * crypto queue, from which any worker takes it, and its peer's TX or RX
 * queue.  The worker that finishes the batch at the head of a peer's queue
 * drains it, one worker at a time, so a peer's packets leave in order.
 *
 * What the caller's thread alone may do is handed back to it, for its next
 * event pass: queue on a TCP connection, run a wire filter, call the packet
 * interface.  A UDP peer's first batches go that way as well: that is when it
 * gets too late for a filter, and the workers may send from then on.
 *
 * No worker waits: for a socket whose send buffer is full the sender thread
 * does.  The table lock is taken before a peer's locks, a queue's before the
 * hand-back list's, and no callback runs under any.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Pablo Renero <pablo.renero@cipherscale.com>
 */

#define _GNU_SOURCE

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "udco_pool.h"

#define POOL_MAX_WORKERS 64
/* A peer's queue: batches to send, and packets received */
#define POOL_TX_BATCHES 64
#define POOL_RX_PKTS (64 * UDCO_BATCH)
/* Packets of all peers in flight, each direction */
#define POOL_INFLIGHT 8192
/* TX batches in flight past which the packet interface's queue waits: less
 * than POOL_TX_BATCHES, so that no peer's queue drops its packets
 */
#define POOL_TX_ROOM 48
/* A socket full for this long is stuck, and its peer drops what comes past
 * these packets, so that it does not take the room of the others
 */
#define POOL_STUCK_MS 20
#define POOL_STUCK_PKTS 128
/* How long a deleted peer's or key's packets may wait for room in the socket:
 * for all of them together, and regained as time passes
 */
#define POOL_LINGER_MS 1000

/* A peer's batches, oldest first, some still in the crypto queue */
struct pool_seq {
	pthread_mutex_t lock;
	pthread_cond_t cond; /* it moved */
	struct udco_batch *head, *tail;
	int batches, pkts;
	bool draining; /* a worker is sending or delivering its head */
};

struct pool_peer {
	struct udco_peer *p;
	struct pool_seq tx, rx;
	pthread_mutex_t remote_lock;

	/* under tx.lock, as the peer's keys are */
	int back; /* TX batches the caller's thread has */
	bool direct; /* the workers send, without the caller's thread */
	int64_t full_since; /* the socket takes nothing; 0: it does */
	bool stuck; /* for POOL_STUCK_MS */

	int64_t tx_by; /* drop what a full socket holds up then; 0: never */

	/* whoever drains tx */
	int off; /* datagrams of its head already sent */
	bool moved; /* the last tx_send() sent something */
	struct pool_peer *stall_next;

	/* the caller's thread's */
	bool delivering; /* in a callback for one of its packets */
	/* where what it received since it was last settled came from */
	struct sockaddr_storage src;
	bool src_any, src_mixed;
};

struct pool_worker {
	struct udco *u;
	pthread_t thread;
	int idx;
};

struct udco_pool {
	pid_t pid; /* whose threads these are */
	bool stopping, stopped;
	int64_t linger, linger_at; /* ms left to wait for sockets, and when */

	pthread_mutex_t gate;
	pthread_rwlock_t table;

	/* the free lists, and what is in flight */
	pthread_mutex_t mem;
	pthread_cond_t space;
	int inflight[2]; /* packets, [tx] */
	int tx_batches;
	bool tx_waiting; /* the packet interface waits for room */

	pthread_mutex_t cq_lock;
	pthread_cond_t cq_cond;
	struct udco_batch *cq_head, *cq_tail;
	bool cq_stop;

	pthread_mutex_t back_lock;
	struct udco_batch *back_head, *back_tail;

	pthread_mutex_t stall_lock;
	pthread_cond_t stall_cond;
	struct pool_peer *stalled;
	bool stall_stop;

	pthread_t reader, sender;
	bool has_reader, has_sender;
	int nworkers; /* started */
	int want;
	struct pool_worker workers[POOL_MAX_WORKERS];
};

static int g_workers;

int ldco_userspace_set_workers(int n)
{
	if (n < 0 || n > POOL_MAX_WORKERS)
		return -EINVAL;
	g_workers = n;
	return 0;
}

/* ------------------------------------------------------------------ */
/* Locks                                                                */
/* ------------------------------------------------------------------ */

/* A waiting writer keeps the gate, so that new readers queue behind it: with
 * the rwlock alone, glibc's default and musl let readers starve a writer.
 * Never take the read lock twice on one thread.
 */
static void table_rdlock(struct udco_pool *pool)
{
	pthread_mutex_lock(&pool->gate);
	pthread_mutex_unlock(&pool->gate);
	pthread_rwlock_rdlock(&pool->table);
}

void pool_wrlock(struct udco *u)
{
	if (!u->pool)
		return;
	pthread_mutex_lock(&u->pool->gate);
	pthread_rwlock_wrlock(&u->pool->table);
	pthread_mutex_unlock(&u->pool->gate);
}

void pool_wrunlock(struct udco *u)
{
	if (u->pool)
		pthread_rwlock_unlock(&u->pool->table);
}

void pool_mem_lock(struct udco *u)
{
	if (u->pool)
		pthread_mutex_lock(&u->pool->mem);
}

void pool_mem_unlock(struct udco *u)
{
	if (u->pool)
		pthread_mutex_unlock(&u->pool->mem);
}

void pool_tx_lock(struct udco_peer *p)
{
	if (p->q)
		pthread_mutex_lock(&p->q->tx.lock);
}

void pool_tx_unlock(struct udco_peer *p)
{
	if (p->q)
		pthread_mutex_unlock(&p->q->tx.lock);
}

void pool_remote_lock(struct udco_peer *p)
{
	if (p->q)
		pthread_mutex_lock(&p->q->remote_lock);
}

void pool_remote_unlock(struct udco_peer *p)
{
	if (p->q)
		pthread_mutex_unlock(&p->q->remote_lock);
}

/* ------------------------------------------------------------------ */
/* Packets in flight                                                    */
/* ------------------------------------------------------------------ */

/* Count @b as in flight.  With @wait, once it fits, or the engine stops;
 * false means drop it
 */
static bool inflight_charge(struct udco_pool *pool, struct udco_batch *b,
			    bool wait)
{
	int *n = &pool->inflight[b->tx];
	bool ok;

	pthread_mutex_lock(&pool->mem);
	while (wait && *n + b->n > POOL_INFLIGHT && !at_load(&pool->stopping))
		pthread_cond_wait(&pool->space, &pool->mem);
	ok = *n + b->n <= POOL_INFLIGHT;
	if (ok) {
		*n += b->n;
		b->charged = b->n;
		pool->tx_batches += b->tx;
	}
	pthread_mutex_unlock(&pool->mem);
	return ok;
}

/* Under pool->mem, a TX batch less: whether the caller's thread is to know */
static bool room_again(struct udco_pool *pool)
{
	pool->tx_batches--;
	if (!pool->tx_waiting || pool->tx_batches > POOL_TX_ROOM / 2)
		return false;
	pool->tx_waiting = false;
	return true;
}

bool pool_uncharge(const struct udco *u, const struct udco_batch *b)
{
	struct udco_pool *pool = u->pool;

	if (!pool || !b->charged)
		return false;
	pool->inflight[b->tx] -= b->charged;
	if (!b->tx)
		return false;
	pthread_cond_signal(&pool->space);
	return !b->parked && room_again(pool);
}

/* @q is stuck, and its lock held: the packet interface does not wait for its
 * batches
 */
static void tx_park(struct udco *u, const struct pool_peer *q)
{
	bool kick = false;

	pthread_mutex_lock(&u->pool->mem);
	for (struct udco_batch *b = q->tx.head; b; b = b->seq_next) {
		if (b->parked)
			continue;
		b->parked = true;
		kick |= room_again(u->pool);
	}
	pthread_mutex_unlock(&u->pool->mem);
	if (kick)
		pool_kick(u);
}

void pool_kick(const struct udco *u)
{
	udco_os_kick(u->os);
}

bool udco_tx_room(struct ldco_context *dco)
{
	struct udco_pool *pool = dco->udco->pool;
	bool ok;

	if (!pool)
		return true;
	pthread_mutex_lock(&pool->mem);
	ok = pool->tx_batches < POOL_TX_ROOM;
	if (!ok)
		pool->tx_waiting = true;
	pthread_mutex_unlock(&pool->mem);
	return ok;
}

/* ------------------------------------------------------------------ */
/* A peer's queue drained, by the workers and the sender thread         */
/* ------------------------------------------------------------------ */

static void list_free(struct udco *u, struct udco_batch *b)
{
	while (b) {
		struct udco_batch *next = b->seq_next;

		batch_free(u, b);
		b = next;
	}
}

/* Leave @list to the caller's thread, in order */
static void hand_back(struct udco *u, struct udco_batch *list)
{
	struct udco_pool *pool = u->pool;

	pthread_mutex_lock(&pool->back_lock);
	while (list) {
		struct udco_batch *b = list;

		list = b->seq_next;
		b->next = NULL;
		if (pool->back_tail)
			pool->back_tail->next = b;
		else
			pool->back_head = b;
		pool->back_tail = b;
	}
	pthread_mutex_unlock(&pool->back_lock);
	pool_kick(u);
}

/*
 * Send @b to @dst from datagram *@off on, without waiting.  False if the
 * socket is full: *@off is then the first datagram not sent.  Any other
 * failure costs that datagram, not the rest.
 */
static bool udp_send(struct udco_peer *p, const struct udco_batch *b,
		     const struct sockaddr_storage *dst, socklen_t dstlen,
		     int *off)
{
	struct iovec iov[UDCO_BATCH];
	uint64_t sent = 0, bytes = 0;
	bool done = true;
	int n = 0;

	for (int i = 0; i < b->n; i++) {
		if (b->pkts[i]->len < 0)
			continue;
		iov[n].iov_base = pkt_wire(b->pkts[i]);
		iov[n++].iov_len = (size_t)b->pkts[i]->len;
	}
	while (*off < n) {
		int r = udp_send_iov(p->sockfd, p->sock->family,
				     (const struct sockaddr *)dst, dstlen,
				     iov + *off, n - *off);

		if (r == -EAGAIN) {
			done = false;
			break;
		}
		if (r <= 0) {
			(*off)++;
			continue;
		}
		for (int i = *off; i < *off + r; i++)
			bytes += iov[i].iov_len;
		sent += (uint64_t)r;
		*off += r;
	}
	if (!sent)
		return done;
	at_add(&p->stats.link_tx_packets, sent);
	at_add(&p->stats.link_tx_bytes, bytes);
	if (!b->keepalive) {
		at_add(&p->stats.vpn_tx_packets, sent);
		at_add(&p->stats.vpn_tx_bytes, bytes - sent * UDCO_HDR_SIZE);
	}
	at_store(&p->last_tx, now_sec());
	return done;
}

/* @b waited too long for room: its peer or its key is gone */
static bool tx_late(const struct pool_peer *q, const struct udco_batch *b)
{
	int64_t peer_by = at_load(&q->tx_by), key_by = at_load(&b->key->tx_by);
	int64_t now = os_now_ms();

	return (peer_by && now >= peer_by) || (key_by && now >= key_by);
}

/* Send and free @list, from datagram q->off of its first batch on.  Returns
 * what a full socket did not take, which is not late
 */
static struct udco_batch *tx_send(struct udco *u, struct pool_peer *q,
				  struct udco_batch *list)
{
	struct sockaddr_storage dst;
	socklen_t dstlen;

	pthread_mutex_lock(&q->remote_lock);
	dst = q->p->remote;
	dstlen = q->p->remote_len;
	pthread_mutex_unlock(&q->remote_lock);

	q->moved = false;
	while (list) {
		struct udco_batch *b = list;
		int off = q->off;
		bool sent = udp_send(q->p, b, &dst, dstlen, &q->off);

		q->moved |= q->off > off;
		if (!sent && !tx_late(q, b))
			break;
		list = b->seq_next;
		q->off = 0;
		batch_free(u, b);
	}
	return list;
}

/* The RX queue's @list is decrypted */
static void rx_done(struct udco *u, struct udco_batch *list)
{
	/* the packet interface's callbacks belong to the caller's thread */
	bool hold = udco_os_tun_sync(u->os);

	table_rdlock(u->pool);
	for (struct udco_batch *b = list; b; b = b->seq_next) {
		batch_receive(u, b, hold);
		batch_unkey(b);
	}
	pthread_rwlock_unlock(&u->pool->table);
	if (hold)
		hand_back(u, list);
	else
		list_free(u, list);
}

/* Hand @q, whose socket is full, to the sender thread */
static void stall_add(struct udco_pool *pool, struct pool_peer *q)
{
	peer_get(q->p);
	pthread_mutex_lock(&pool->stall_lock);
	q->stall_next = pool->stalled;
	pool->stalled = q;
	pthread_cond_signal(&pool->stall_cond);
	pthread_mutex_unlock(&pool->stall_lock);
}

/* Put @list, of batches done, back at the head of @s, which is locked */
static void seq_unpop(struct pool_seq *s, struct udco_batch *list)
{
	struct udco_batch *last = list;

	for (struct udco_batch *b = list; b; b = b->seq_next) {
		s->batches++;
		s->pkts += b->n;
		last = b;
	}
	last->seq_next = s->head;
	s->head = list;
	if (!s->tail)
		s->tail = last;
}

/* The socket is full, and @q's lock held.  Once it is stuck, the oldest
 * packets make room for those of the other peers
 */
static void tx_full(struct udco *u, struct pool_peer *q)
{
	struct pool_seq *s = &q->tx;
	int64_t now = os_now_ms();

	if (q->moved || !q->full_since) {
		q->full_since = now;
		q->stuck = false;
	}
	if (now - q->full_since < POOL_STUCK_MS)
		return;
	q->stuck = true;
	while (s->pkts > POOL_STUCK_PKTS && s->head->seq_next) {
		struct udco_batch *b = s->head;

		if (!at_load(&b->seq_next->done))
			break; /* the head has to be done */
		s->head = b->seq_next;
		s->batches--;
		s->pkts -= b->n;
		q->off = 0;
		batch_free(u, b);
	}
	tx_park(u, q);
}

/* Drain @s, a queue of @q, of the batches done at its head: under its lock,
 * with draining set, both of which this releases, unless the socket is full
 */
static void seq_drain(struct udco *u, struct pool_peer *q, struct pool_seq *s)
{
	while (s->head && at_load(&s->head->done)) {
		struct udco_batch *list = s->head, *last = list;
		int n = 1;

		s->pkts -= last->n;
		while (last->seq_next && at_load(&last->seq_next->done)) {
			last = last->seq_next;
			s->pkts -= last->n;
			n++;
		}
		s->head = last->seq_next;
		if (!s->head)
			s->tail = NULL;
		last->seq_next = NULL;
		s->batches -= n;
		if (s == &q->tx && !q->direct) {
			q->back += n;
			hand_back(u, list);
			continue;
		}
		pthread_cond_broadcast(&s->cond);
		pthread_mutex_unlock(&s->lock);

		if (s == &q->rx) {
			rx_done(u, list);
			pthread_mutex_lock(&s->lock);
			continue;
		}
		list = tx_send(u, q, list);
		pthread_mutex_lock(&s->lock);
		if (list) {
			seq_unpop(s, list);
			tx_full(u, q);
			pthread_cond_broadcast(&s->cond);
			pthread_mutex_unlock(&s->lock);
			stall_add(u->pool, q); /* it goes on from there */
			return;
		}
		q->full_since = 0;
		q->stuck = false;
	}
	s->draining = false;
	pthread_cond_broadcast(&s->cond);
	pthread_mutex_unlock(&s->lock);
}

/* ------------------------------------------------------------------ */
/* The threads                                                          */
/* ------------------------------------------------------------------ */

static void cq_push(struct udco_pool *pool, struct udco_batch *b)
{
	pthread_mutex_lock(&pool->cq_lock);
	b->next = NULL;
	if (pool->cq_tail)
		pool->cq_tail->next = b;
	else
		pool->cq_head = b;
	pool->cq_tail = b;
	pthread_cond_signal(&pool->cq_cond);
	pthread_mutex_unlock(&pool->cq_lock);
}

/* The next batch, or NULL once stopped with none left */
static struct udco_batch *cq_pop(struct udco_pool *pool)
{
	struct udco_batch *b;

	pthread_mutex_lock(&pool->cq_lock);
	while (!pool->cq_head && !pool->cq_stop)
		pthread_cond_wait(&pool->cq_cond, &pool->cq_lock);
	b = pool->cq_head;
	if (b) {
		pool->cq_head = b->next;
		if (!pool->cq_head)
			pool->cq_tail = NULL;
	}
	pthread_mutex_unlock(&pool->cq_lock);
	return b;
}

/* cppcheck-suppress constParameterCallback ; a thread */
static void *crypto_worker(void *arg)
{
	const struct pool_worker *w = arg;
	struct udco *u = w->u;
	struct udco_batch *b;
	char name[16];

	snprintf(name, sizeof(name), "udco-crypto%d", w->idx);
	udco_os_thread_name(name);
	while ((b = cq_pop(u->pool))) {
		struct udco_peer *p = peer_get(b->peer);
		struct pool_seq *s = b->tx ? &p->q->tx : &p->q->rx;

		batch_crypt(b, w->idx);
		/* from here on @b belongs to whoever drains the queue */
		at_store(&b->done, true);
		pthread_mutex_lock(&s->lock);
		if (s->draining) { /* it looks at the head again */
			pthread_mutex_unlock(&s->lock);
		} else {
			s->draining = true;
			seq_drain(u, p->q, s);
		}
		peer_put(p);
	}
	return NULL;
}

/* Waits for room in the sockets of the stalled peers, and sends the rest.
 * Such a peer's queue fills meanwhile, which holds back the tun reader until
 * the peer is stuck
 */
static void *tx_sender(void *arg)
{
	struct udco *u = arg;
	struct udco_pool *pool = u->pool;

	udco_os_thread_name("udco-send");
	pthread_mutex_lock(&pool->stall_lock);
	while (pool->stalled || !pool->stall_stop) {
		struct pool_peer *qs[UDCO_MAX_PEERS];
		struct pollfd pf[UDCO_MAX_PEERS];
		int n = 0;

		if (!pool->stalled) {
			pthread_cond_wait(&pool->stall_cond, &pool->stall_lock);
			continue;
		}
		while (pool->stalled && n < UDCO_MAX_PEERS) {
			qs[n] = pool->stalled;
			pool->stalled = qs[n]->stall_next;
			pf[n] = (struct pollfd){ .fd = qs[n]->p->sockfd,
						 .events = POLLOUT };
			n++;
		}
		pthread_mutex_unlock(&pool->stall_lock);
		/* short: others may stall meanwhile */
		poll(pf, (nfds_t)n, 10);
		for (int i = 0; i < n; i++) {
			struct pool_peer *q = qs[i];
			struct udco_peer *p = q->p;

			pthread_mutex_lock(&q->tx.lock);
			seq_drain(u, q, &q->tx);
			peer_put(p);
		}
		pthread_mutex_lock(&pool->stall_lock);
	}
	pthread_mutex_unlock(&pool->stall_lock);
	return NULL;
}

/*
 * Give TX batch @b the peer's key and its packet ids, and queue it.  The tun
 * reader @waits for room, but not behind a peer that is stuck.  The caller's
 * thread does not wait: the workers may need it to make room.
 */
static void tx_submit(struct udco *u, struct udco_batch *b, bool wait)
{
	struct udco_pool *pool = u->pool;
	const struct udco_peer *p = b->peer;
	struct pool_peer *q = p->q;
	struct pool_seq *s = &q->tx;
	bool ok = inflight_charge(pool, b, wait);

	pthread_mutex_lock(&s->lock);
	while (ok && wait && !at_load(&p->dead) && !at_load(&pool->stopping) &&
	       !q->stuck && s->batches + q->back >= POOL_TX_BATCHES)
		pthread_cond_wait(&s->cond, &s->lock);
	if (!ok || at_load(&p->dead) || !p->keys[LDCO_KEY_SLOT_PRIMARY] ||
	    s->batches + q->back >= POOL_TX_BATCHES ||
	    (q->stuck && s->pkts + b->n > POOL_STUCK_PKTS)) {
		pthread_mutex_unlock(&s->lock);
		batch_free(u, b);
		return;
	}
	b->key = key_get(p->keys[LDCO_KEY_SLOT_PRIMARY]);
	batch_stamp(b); /* in the queue's order */
	if (s->tail)
		s->tail->seq_next = b;
	else
		s->head = b;
	s->tail = b;
	s->batches++;
	s->pkts += b->n;
	if (q->stuck)
		tx_park(u, q);
	pthread_mutex_unlock(&s->lock);
	cq_push(pool, b);
}

static void *tun_reader(void *arg)
{
	struct udco *u = arg;
	struct udco_pool *pool = u->pool;
	struct udco_pkt *pkts[UDCO_BATCH] = { 0 };

	udco_os_thread_name("udco-tun");
	while (!at_load(&pool->stopping)) {
		/* room for every packet of a read to be another peer's */
		struct udco_stage st = { .max = UDCO_BATCH };
		int n = 0;

		if (!pkts_fill(u, pkts, UDCO_BATCH)) {
			udco_os_tun_wait(u->os, false); /* for memory */
			continue;
		}
		if (!udco_os_tun_wait(u->os, true))
			continue; /* stopping, or another tun */
		while (n < UDCO_BATCH) {
			size_t len = udco_os_tun_read(u->os, pkt_plain(pkts[n]),
						      UDCO_MAX_PKT);

			if (!len)
				break;
			pkts[n++]->len = (int)len;
		}

		table_rdlock(pool);
		for (int i = 0; i < n; i++) {
			struct udco_peer *p = tx_route(u, pkt_plain(pkts[i]),
						       (size_t)pkts[i]->len);

			if (p && tx_stage(u, &st, p, pkts[i]))
				pkts[i] = NULL;
		}
		pthread_rwlock_unlock(&pool->table);
		for (int i = 0; i < st.n; i++)
			tx_submit(u, st.open[i], true);
	}
	pkts_put(u, pkts, UDCO_BATCH);
	return NULL;
}

/* ------------------------------------------------------------------ */
/* The caller's thread                                                  */
/* ------------------------------------------------------------------ */

/* Queue RX batch @b, dropped if its peer is too far behind */
static void rx_submit(struct udco *u, struct udco_batch *b)
{
	struct pool_peer *q = b->peer->q;
	struct pool_seq *s = &q->rx;

	for (int i = 0; i < b->n; i++) {
		const struct sockaddr *src =
			(const struct sockaddr *)&b->pkts[i]->src;

		if (!b->pkts[i]->srclen)
			continue;
		if (!q->src_any)
			memcpy(&q->src, src, b->pkts[i]->srclen);
		else if (!sockaddr_equal((const struct sockaddr *)&q->src, src))
			q->src_mixed = true;
		q->src_any = true;
	}

	bool ok = inflight_charge(u->pool, b, false);

	pthread_mutex_lock(&s->lock);
	if (!ok || s->pkts + b->n > POOL_RX_PKTS) {
		pthread_mutex_unlock(&s->lock);
		batch_free(u, b);
		return;
	}
	if (s->tail)
		s->tail->seq_next = b;
	else
		s->head = b;
	s->tail = b;
	s->batches++;
	s->pkts += b->n;
	pthread_mutex_unlock(&s->lock);
	cq_push(u->pool, b);
}

void pool_submit(struct udco *u, struct udco_batch *b)
{
	if (b->tx)
		tx_submit(u, b, false);
	else
		rx_submit(u, b);
}

/* The first batch handed back: any, or with @p only @p's of direction @tx,
 * and with @k only one under @k
 */
static struct udco_batch *back_take(struct udco_pool *pool,
				    const struct udco_peer *p, bool tx,
				    const struct udco_key *k)
{
	struct udco_batch *b, *prev = NULL;

	pthread_mutex_lock(&pool->back_lock);
	for (b = pool->back_head; b; prev = b, b = b->next)
		if (!p || (b->peer == p && b->tx == tx && (!k || b->key == k)))
			break;
	if (b) {
		if (prev)
			prev->next = b->next;
		else
			pool->back_head = b->next;
		if (pool->back_tail == b)
			pool->back_tail = prev;
	}
	pthread_mutex_unlock(&pool->back_lock);
	return b;
}

/* Send and free @b, handed back, or just free it if @drop */
static void back_send(struct udco *u, struct udco_batch *b, bool drop)
{
	struct pool_peer *q = b->peer->q;

	batch_unkey(b); /* a filter may delete it */
	if (!drop)
		batch_send(u, b);
	pthread_mutex_lock(&q->tx.lock);
	q->back--;
	pthread_cond_broadcast(&q->tx.cond);
	pthread_mutex_unlock(&q->tx.lock);
	batch_free(u, b);
}

/* Whether only this thread may send @p's packets, or the workers as well */
static bool tx_ours(const struct udco_peer *p)
{
	return p->is_tcp || p->sock->wire.tx;
}

/* @p is not tx_ours(): have the workers send its packets, from @b on, the
 * first one handed back, or NULL.  Here just what the socket takes at once
 */
static void tx_go_direct(struct udco *u, struct udco_peer *p,
			 struct udco_batch *b)
{
	struct pool_peer *q = p->q;
	struct udco_batch *list = NULL, **end = &list;

	pthread_mutex_lock(&q->tx.lock);
	if (q->direct) {
		pthread_mutex_unlock(&q->tx.lock);
		return;
	}
	peer_get(p);
	p->sock->carried = true;
	/* until direct is set, no thread drains the queue without the lock */
	for (; b || (b = back_take(u->pool, p, true, NULL)); b = NULL) {
		b->seq_next = NULL;
		*end = b;
		end = &b->seq_next;
		q->back--;
	}
	if (list)
		seq_unpop(&q->tx, list);
	q->direct = true;
	q->tx.draining = true;
	seq_drain(u, q, &q->tx);
	peer_put(p);
}

static void back_deliver(struct udco *u, struct udco_batch *b)
{
	struct pool_peer *q = b->peer->q;

	/* deliveries a callback makes wait, as inside a dispatch */
	u->dco->wire_depth++;
	q->delivering = true;
	batch_deliver(u, b);
	q->delivering = false;
	u->dco->wire_depth--;
	batch_free(u, b);
}

void udco_hand_back(struct ldco_context *dco)
{
	struct udco *u = dco->udco;
	struct udco_pool *pool = u->pool;
	int n = 0;

	/* those there now, one at a time: what a callback deletes or settles
	 * finds the later ones still listed
	 */
	pthread_mutex_lock(&pool->back_lock);
	for (const struct udco_batch *b = pool->back_head; b; b = b->next)
		n++;
	pthread_mutex_unlock(&pool->back_lock);
	while (n--) {
		struct udco_batch *b = back_take(pool, NULL, false, NULL);

		if (!b)
			break;
		if (b->tx && !tx_ours(b->peer))
			tx_go_direct(u, b->peer, b);
		else if (b->tx)
			back_send(u, b, false);
		else
			back_deliver(u, b);
	}
}

/* Wait until what @p received is judged.  No worker waits on this thread or
 * for a socket, so the crypto queue ahead of it is all this waits for.
 */
static void rx_wait(struct pool_peer *q)
{
	pthread_mutex_lock(&q->rx.lock);
	while (q->rx.batches || q->rx.draining)
		pthread_cond_wait(&q->rx.cond, &q->rx.lock);
	pthread_mutex_unlock(&q->rx.lock);
}

void pool_rx_wait(struct udco *u)
{
	for (int i = 0; i < UDCO_MAX_PEERS && u->pool; i++)
		if (u->peers[i])
			rx_wait(u->peers[i]->q);
}

/*
 * Inside a callback for one of @p's own packets there is nothing to do: what
 * is left came later.  Without @now the packet interface's callbacks wait for
 * the pass to get to them, or the next one, whatever happens to @p.
 */
void pool_settle(struct udco *u, struct udco_peer *p, bool now)
{
	struct pool_peer *q = p->q;
	struct udco_batch *b;

	if (!q || q->delivering)
		return;
	rx_wait(q);
	while (now && (b = back_take(u->pool, p, false, NULL))) {
		back_deliver(u, b);
		rx_wait(q);
	}
	if (now)
		q->src_any = q->src_mixed = false;
	pthread_mutex_lock(&u->pool->back_lock);
	for (b = u->pool->back_head; b; b = b->next)
		if (b->peer == p && !b->tx)
			b->keep = true;
	pthread_mutex_unlock(&u->pool->back_lock);
}

void pool_settle_sock(struct udco *u, const struct ldco_socket *s,
		      const struct sockaddr *src)
{
	struct udco_peer *ps[UDCO_MAX_PEERS];
	int n = 0;

	if (!u->pool)
		return;
	for (int i = 0; i < UDCO_MAX_PEERS; i++) {
		struct udco_peer *p = u->peers[i];
		bool from = true;

		if (!p || p->sock != s)
			continue;
		if (src && !p->is_tcp) {
			const struct pool_peer *q = p->q;

			pool_remote_lock(p);
			from = q->src_mixed ||
			       (q->src_any &&
				sockaddr_equal((const struct sockaddr *)&q->src,
					       src)) ||
			       sockaddr_equal((const struct sockaddr *)&p->remote,
					      src);
			pool_remote_unlock(p);
		}
		if (from)
			ps[n++] = peer_get(p); /* a callback may delete it */
	}
	for (int i = 0; i < n; i++) {
		pool_settle(u, ps[i], true);
		peer_put(ps[i]);
	}
}

/* Have @p's packets sent, or with @k those under @k, and wait for it until
 * @by.  No filter runs: this may be inside another callback.
 */
static void tx_finish(struct udco *u, struct udco_peer *p,
		      const struct udco_key *k, int64_t *late, int64_t by)
{
	struct pool_peer *q = p->q;
	struct pool_seq *s = &q->tx;
	bool drop = p->sock->wire.tx;

	at_store(late, by);
	if (!tx_ours(p))
		tx_go_direct(u, p, NULL);
	pthread_mutex_lock(&s->lock);
	pthread_cond_broadcast(&s->cond); /* the tun reader drops its batch */
	for (;;) {
		struct udco_batch *b;

		while ((b = back_take(u->pool, p, true, drop ? k : NULL))) {
			pthread_mutex_unlock(&s->lock);
			back_send(u, b, drop);
			pthread_mutex_lock(&s->lock);
		}
		if (k ? at_load(&k->refs) == 1 : !s->batches && !s->draining)
			break;
		pthread_cond_wait(&s->cond, &s->lock);
	}
	pthread_mutex_unlock(&s->lock);
}

/* tx_finish(), within what is left to wait */
static void tx_linger(struct udco *u, struct udco_peer *p,
		      const struct udco_key *k, int64_t *late)
{
	struct udco_pool *pool = u->pool;
	int64_t start = os_now_ms();

	pool->linger += start - pool->linger_at;
	if (pool->linger > POOL_LINGER_MS)
		pool->linger = POOL_LINGER_MS;
	tx_finish(u, p, k, late, start + pool->linger);
	pool->linger_at = os_now_ms();
	pool->linger -= pool->linger_at - start;
	if (pool->linger < 0)
		pool->linger = 0;
}

void pool_peer_gone(struct udco *u, struct udco_peer *p, bool wait)
{
	if (!p->q)
		return;
	if (wait)
		tx_linger(u, p, NULL, &p->q->tx_by);
	else
		tx_finish(u, p, NULL, &p->q->tx_by, os_now_ms());
}

void pool_key_gone(struct udco *u, struct udco_peer *p, struct udco_key *k)
{
	if (!p->q || !k)
		return;
	rx_wait(p->q);
	if (at_load(&k->refs) > 1)
		tx_linger(u, p, k, &k->tx_by);
}

/* ------------------------------------------------------------------ */
/* Lifecycle                                                            */
/* ------------------------------------------------------------------ */

static void seq_init(struct pool_seq *s)
{
	pthread_mutex_init(&s->lock, NULL);
	pthread_cond_init(&s->cond, NULL);
}

static void seq_destroy(struct pool_seq *s)
{
	pthread_mutex_destroy(&s->lock);
	pthread_cond_destroy(&s->cond);
}

int pool_peer_new(const struct udco *u, struct udco_peer *p)
{
	if (!u->pool)
		return 0;
	p->q = calloc(1, sizeof(*p->q));
	if (!p->q)
		return -ENOMEM;
	p->q->p = p;
	seq_init(&p->q->tx);
	seq_init(&p->q->rx);
	pthread_mutex_init(&p->q->remote_lock, NULL);
	return 0;
}

void pool_peer_free(struct udco_peer *p)
{
	if (!p->q)
		return;
	seq_destroy(&p->q->tx);
	seq_destroy(&p->q->rx);
	pthread_mutex_destroy(&p->q->remote_lock);
	free(p->q);
}

bool pool_forked(const struct udco *u)
{
	return u->pool && u->pool->pid != getpid();
}

int pool_new(struct udco *u)
{
	struct udco_pool *pool;

	if (!g_workers)
		return 0;
	pool = calloc(1, sizeof(*pool));
	if (!pool)
		return -ENOMEM;
	pthread_mutex_init(&pool->gate, NULL);
	pthread_rwlock_init(&pool->table, NULL);
	pthread_mutex_init(&pool->mem, NULL);
	pthread_cond_init(&pool->space, NULL);
	pthread_mutex_init(&pool->cq_lock, NULL);
	pthread_cond_init(&pool->cq_cond, NULL);
	pthread_mutex_init(&pool->back_lock, NULL);
	pthread_mutex_init(&pool->stall_lock, NULL);
	pthread_cond_init(&pool->stall_cond, NULL);
	pool->linger = POOL_LINGER_MS;
	pool->linger_at = os_now_ms();
	pool->pid = getpid();
	pool->want = g_workers;
	u->pool = pool;
	u->nctx = pool->want;
	/* the peers' packets need no order among them */
	u->tx.max = u->rx.max = UDCO_BATCH;
	return 0;
}

int pool_start(struct udco *u)
{
	/* the consumer's handlers belong to its own threads, but a crash
	 * has to reach them
	 */
	static const int faults[] = { SIGSEGV, SIGBUS, SIGFPE, SIGILL,
				      SIGABRT, SIGTRAP, SIGSYS };
	struct udco_pool *pool = u->pool;
	sigset_t set, old;
	int ret;

	if (!pool)
		return 0;
	sigfillset(&set);
	for (size_t i = 0; i < sizeof(faults) / sizeof(faults[0]); i++)
		sigdelset(&set, faults[i]);
	pthread_sigmask(SIG_SETMASK, &set, &old);

	ret = pthread_create(&pool->sender, NULL, tx_sender, u);
	pool->has_sender = !ret;
	while (!ret && pool->nworkers < pool->want) {
		struct pool_worker *w = &pool->workers[pool->nworkers];

		w->u = u;
		w->idx = pool->nworkers;
		ret = pthread_create(&w->thread, NULL, crypto_worker, w);
		pool->nworkers += !ret;
	}
	if (!ret && !udco_os_tun_sync(u->os)) {
		ret = pthread_create(&pool->reader, NULL, tun_reader, u);
		pool->has_reader = !ret;
	}
	pthread_sigmask(SIG_SETMASK, &old, NULL);
	return -ret;
}

/* In the pipeline's order: no more packets in, those queued out, then the
 * threads
 */
void pool_stop(struct udco *u)
{
	struct udco_pool *pool = u->pool;
	int64_t by = os_now_ms() + POOL_LINGER_MS;
	struct udco_batch *b;

	if (!pool || pool->stopped || pool_forked(u))
		return;
	pool->stopped = true;

	at_store(&pool->stopping, true);
	pthread_mutex_lock(&pool->mem);
	pthread_cond_broadcast(&pool->space);
	pthread_mutex_unlock(&pool->mem);
	for (int i = 0; i < UDCO_MAX_PEERS; i++) {
		struct udco_peer *p = u->peers[i];

		if (!p)
			continue;
		pthread_mutex_lock(&p->q->tx.lock);
		pthread_cond_broadcast(&p->q->tx.cond);
		pthread_mutex_unlock(&p->q->tx.lock);
	}
	if (pool->has_reader) {
		udco_os_tun_wake(u->os);
		pthread_join(pool->reader, NULL);
	}
	for (int i = 0; i < UDCO_MAX_PEERS; i++) {
		struct udco_peer *p = u->peers[i];

		if (!p)
			continue;
		rx_wait(p->q);
		at_store(&p->dead, true);
		tx_finish(u, p, NULL, &p->q->tx_by, by);
	}

	pthread_mutex_lock(&pool->cq_lock);
	pool->cq_stop = true;
	pthread_cond_broadcast(&pool->cq_cond);
	pthread_mutex_unlock(&pool->cq_lock);
	for (int i = 0; i < pool->nworkers; i++)
		pthread_join(pool->workers[i].thread, NULL);
	pthread_mutex_lock(&pool->stall_lock);
	pool->stall_stop = true;
	pthread_cond_signal(&pool->stall_cond);
	pthread_mutex_unlock(&pool->stall_lock);
	if (pool->has_sender)
		pthread_join(pool->sender, NULL);

	/* the packet interface's: ldco_free() makes no callback */
	while ((b = back_take(pool, NULL, false, NULL)))
		batch_free(u, b);
}

void pool_free(struct udco *u)
{
	struct udco_pool *pool = u->pool;

	if (!pool)
		return;
	pthread_mutex_destroy(&pool->gate);
	pthread_rwlock_destroy(&pool->table);
	pthread_mutex_destroy(&pool->mem);
	pthread_cond_destroy(&pool->space);
	pthread_mutex_destroy(&pool->cq_lock);
	pthread_cond_destroy(&pool->cq_cond);
	pthread_mutex_destroy(&pool->back_lock);
	pthread_mutex_destroy(&pool->stall_lock);
	pthread_cond_destroy(&pool->stall_cond);
	free(pool);
	u->pool = NULL;
}
