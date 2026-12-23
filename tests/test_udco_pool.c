// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — udco's crypto workers where the API cannot take them: the bounds
 * on what is queued, a busy peer table, and sockets that are slow or full,
 * which a loopback one never is.  Also what a key leaves in memory, and
 * packets the API would not send.  Includes udco_pool.c for its static
 * helpers, and has it send, encrypt and stamp ids through functions of this
 * file's.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Pablo Renero <pablo.renero@cipherscale.com>
 */

#define _GNU_SOURCE

#define udp_send_iov pool_send_iov
#define batch_crypt pool_batch_crypt
#define batch_stamp pool_batch_stamp
#include "../src/udco_pool.c"
#undef udp_send_iov
#undef batch_crypt
#undef batch_stamp

#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>

#include "workers.h"

static int failures;

#define CHECK(cond)                                                          \
	do {                                                                 \
		if (!(cond)) {                                               \
			fprintf(stderr, "%s:%d: %s: check failed: %s\n",     \
				__FILE__, __LINE__, __func__, #cond);        \
			failures++;                                          \
		}                                                            \
	} while (0)

int udp_send_iov(int fd, int family, const struct sockaddr *dst,
		 socklen_t dstlen, struct iovec *iov, int n);
void batch_crypt(struct udco_batch *b, int w);
void batch_stamp(struct udco_batch *b);

static pthread_t caller; /* the one thread that is not udco's */
static bool slow_crypto; /* a batch takes its time */
static bool unlocked; /* ids were stamped outside the peer's queue lock */

void pool_batch_crypt(struct udco_batch *b, int w)
{
	if (at_load(&slow_crypto))
		usleep(100000);
	batch_crypt(b, w);
}

void pool_batch_stamp(struct udco_batch *b)
{
	pthread_mutex_t *lock = &b->peer->q->tx.lock;

	if (pthread_mutex_trylock(lock) == 0) {
		pthread_mutex_unlock(lock);
		at_store(&unlocked, true);
	}
	batch_stamp(b);
}

static int full_fd = -1; /* the socket that takes nothing; -2: none does */
static int nfull; /* how often it was tried */
static int partial; /* room for this many datagrams at a time; 0: for all */
static bool bad_mask; /* a thread of udco's has the wrong signals blocked */
static bool uneven; /* every other send takes its time */

int pool_send_iov(int fd, int family, const struct sockaddr *dst,
		  socklen_t dstlen, struct iovec *iov, int n)
{
	static int calls;
	int max = at_load(&partial);
	sigset_t set;

	/* the consumer's signals are not for this thread, but its own faults */
	pthread_sigmask(SIG_SETMASK, NULL, &set);
	if (!pthread_equal(pthread_self(), caller) &&
	    (!sigismember(&set, SIGTERM) || sigismember(&set, SIGSEGV)))
		at_store(&bad_mask, true);
	if (at_load(&uneven) && at_take(&calls, 1) % 2 == 0)
		usleep(2000);
	if (fd == at_load(&full_fd) || at_load(&full_fd) == -2) {
		at_add(&nfull, 1);
		return -EAGAIN;
	}
	if (max && at_take(&calls, 1) % 2)
		return -EAGAIN;
	return udp_send_iov(fd, family, dst, dstlen, iov,
			    max && n > max ? max : n);
}

static const uint8_t tail[LDCO_NONCE_TAIL_SIZE] = "tail567";
static int wiped; /* nonce tails */

/* In place of libcrypto's: what does udco wipe? */
void OPENSSL_cleanse(void *ptr, size_t len)
{
	volatile uint8_t *p = ptr;

	for (size_t i = 0; i + sizeof(tail) <= len; i++)
		if (!memcmp((uint8_t *)ptr + i, tail, sizeof(tail)))
			at_add(&wiped, 1);
	while (len--)
		*p++ = 0;
}

static int64_t since(int64_t t)
{
	return os_now_ms() - t;
}

/* ------------------------------------------------------------------ */
/* The bounds, without threads                                          */
/* ------------------------------------------------------------------ */

static struct udco *engine(void)
{
	struct udco *u = calloc(1, sizeof(*u));

	g_workers = 1;
	if (!u || pool_new(u) < 0) {
		perror("engine");
		exit(1);
	}
	return u;
}

static struct udco_peer *peer(const struct udco *u)
{
	struct udco_peer *p = calloc(1, sizeof(*p));

	if (!p || pool_peer_new(u, p) < 0) {
		perror("peer");
		exit(1);
	}
	p->refs = 1;
	p->keys[LDCO_KEY_SLOT_PRIMARY] = calloc(1, sizeof(struct udco_key));
	if (!p->keys[LDCO_KEY_SLOT_PRIMARY]) {
		perror("key");
		exit(1);
	}
	p->keys[LDCO_KEY_SLOT_PRIMARY]->refs = 1;
	return p;
}

static struct udco_batch *batch(struct udco *u, struct udco_peer *p, bool tx,
				int n)
{
	struct udco_batch *b = calloc(1, sizeof(*b));

	if (!b || !pkts_fill(u, b->pkts, n)) {
		perror("batch");
		exit(1);
	}
	for (int i = 0; i < n; i++)
		b->pkts[i]->srclen = 0;
	b->peer = peer_get(p);
	b->tx = tx;
	b->n = n;
	return b;
}

/* Free @u, with what is in its crypto queue */
static void engine_free(struct udco *u, struct udco_peer *p)
{
	u->pool->cq_stop = true;
	for (struct udco_batch *b; (b = cq_pop(u->pool));)
		batch_free(u, b);
	CHECK(u->pool->inflight[0] == 0 && u->pool->inflight[1] == 0);
	CHECK(u->pool->tx_batches == 0);
	CHECK(p->refs == 1);
	peer_put(p);
	while (u->free_pkts) {
		struct udco_pkt *pkt = u->free_pkts;

		u->free_pkts = pkt->next;
		free(pkt);
	}
	while (u->free_batches) {
		struct udco_batch *b = u->free_batches;

		u->free_batches = b->next;
		free(b);
	}
	pool_free(u);
	free(u);
}

/* A peer's RX queue is bounded in packets, however many a batch has. */
static void test_rx_bound(void)
{
	static const int sizes[] = { 1, 3, UDCO_BATCH };

	for (int i = 0; i < 3; i++) {
		struct udco *u = engine();
		struct udco_peer *p = peer(u);
		int n = sizes[i];

		for (int k = 0; k < POOL_RX_PKTS / n + 10; k++)
			pool_submit(u, batch(u, p, false, n));
		CHECK(p->q->rx.pkts == POOL_RX_PKTS / n * n);
		CHECK(p->q->rx.batches == POOL_RX_PKTS / n);
		CHECK(u->pool->inflight[0] == p->q->rx.pkts);
		engine_free(u, p);
	}
}

/* So is what is in flight for all peers, each direction by itself. */
static void test_inflight_bound(void)
{
	struct udco *u = engine();
	struct udco_peer *p = peer(u);
	struct udco_batch *b;

	for (int tx = 0; tx < 2; tx++) {
		u->pool->inflight[tx] = POOL_INFLIGHT - UDCO_BATCH + 1;
		b = batch(u, p, tx, UDCO_BATCH);
		CHECK(!inflight_charge(u->pool, b, false));
		CHECK(b->charged == 0);
		batch_free(u, b);
		b = batch(u, p, tx, UDCO_BATCH - 1);
		CHECK(inflight_charge(u->pool, b, false));
		CHECK(u->pool->inflight[tx] == POOL_INFLIGHT);
		batch_free(u, b);
		CHECK(u->pool->inflight[tx] == POOL_INFLIGHT - UDCO_BATCH + 1);
		u->pool->inflight[tx] = 0;
	}
	engine_free(u, p);
}

/* A peer's TX queue holds that many batches, and a stuck peer's that many
 * packets, for which the packet interface does not wait. */
static void test_tx_bound(void)
{
	struct udco *u = engine();
	struct udco_peer *p = peer(u);
	struct ldco_context dco = { .udco = u };

	for (int i = 0; i < 2 * POOL_TX_BATCHES; i++)
		pool_submit(u, batch(u, p, true, 1));
	CHECK(p->q->tx.batches == POOL_TX_BATCHES);
	CHECK(u->pool->tx_batches == POOL_TX_BATCHES);
	CHECK(!udco_tx_room(&dco));
	u->pool->tx_waiting = false; /* there is no one to wake */
	engine_free(u, p);

	u = dco.udco = engine();
	p = peer(u);
	p->q->stuck = true;
	for (int i = 0; i < POOL_TX_BATCHES; i++)
		pool_submit(u, batch(u, p, true, UDCO_BATCH));
	CHECK(p->q->tx.pkts == POOL_STUCK_PKTS);
	CHECK(u->pool->inflight[1] == POOL_STUCK_PKTS);
	CHECK(u->pool->tx_batches == 0);
	CHECK(udco_tx_room(&dco));
	engine_free(u, p);
}

struct waiter {
	struct udco *u;
	struct udco_batch *b;
	bool done, ok;
};

static void *wait_charge(void *arg)
{
	struct waiter *w = arg;

	w->ok = inflight_charge(w->u->pool, w->b, true);
	at_store(&w->done, true);
	return NULL;
}

static bool done_within(const struct waiter *w, int ms)
{
	for (int i = 0; i < ms && !at_load(&w->done); i++)
		usleep(1000);
	return at_load(&w->done);
}

/* The tun reader waits for room: a freed batch wakes it, and so does the
 * engine's end. */
static void test_reader_waits(void)
{
	for (int stop = 0; stop < 2; stop++) {
		struct udco *u = engine();
		struct udco_peer *p = peer(u);
		struct udco_batch *b = batch(u, p, true, 1);
		struct waiter w = { .u = u, .b = batch(u, p, true, 1) };
		pthread_t t;

		CHECK(inflight_charge(u->pool, b, false));
		u->pool->inflight[1] += POOL_INFLIGHT - 1;
		pthread_create(&t, NULL, wait_charge, &w);
		CHECK(!done_within(&w, 100));
		if (stop) {
			at_store(&u->pool->stopping, true);
			pthread_mutex_lock(&u->pool->mem);
			pthread_cond_broadcast(&u->pool->space);
			pthread_mutex_unlock(&u->pool->mem);
		} else {
			batch_free(u, b);
		}
		CHECK(done_within(&w, 5000));
		pthread_join(t, NULL);
		CHECK(w.ok == !stop);
		if (stop)
			batch_free(u, b);
		u->pool->inflight[1] -= POOL_INFLIGHT - 1;
		batch_free(u, w.b);
		engine_free(u, p);
	}
}

static void *wait_submit(void *arg)
{
	struct waiter *w = arg;

	tx_submit(w->u, w->b, true);
	at_store(&w->done, true);
	return NULL;
}

/* It waits for room in a peer's queue as well, but not once that is stuck. */
static void test_reader_leaves_stuck(void)
{
	struct udco *u = engine();
	struct udco_peer *p = peer(u);
	struct waiter w = { .u = u, .b = batch(u, p, true, 1) };
	pthread_t t;

	for (int i = 0; i < POOL_TX_BATCHES; i++)
		pool_submit(u, batch(u, p, true, 1));
	pthread_create(&t, NULL, wait_submit, &w);
	CHECK(!done_within(&w, 100));
	pthread_mutex_lock(&p->q->tx.lock);
	p->q->full_since = os_now_ms() - POOL_STUCK_MS;
	tx_full(u, p->q);
	pthread_cond_broadcast(&p->q->tx.cond);
	pthread_mutex_unlock(&p->q->tx.lock);
	CHECK(done_within(&w, 5000));
	at_store(&u->pool->stopping, true); /* if it did not */
	pthread_mutex_lock(&p->q->tx.lock);
	pthread_cond_broadcast(&p->q->tx.cond);
	pthread_mutex_unlock(&p->q->tx.lock);
	pthread_join(t, NULL);
	CHECK(p->q->tx.batches == POOL_TX_BATCHES);
	engine_free(u, p);
}

#define READERS 4

static void *read_table(void *arg)
{
	struct udco_pool *pool = arg;

	while (!at_load(&pool->stopping)) {
		table_rdlock(pool);
		usleep(500);
		pthread_rwlock_unlock(&pool->table);
	}
	return NULL;
}

/* The caller's thread gets the peer table, however busy the readers are. */
static void test_writer_gets_in(void)
{
	struct udco *u = engine();
	struct udco_peer *p = peer(u);
	pthread_t t[READERS];
	int64_t start;

	for (int i = 0; i < READERS; i++)
		pthread_create(&t[i], NULL, read_table, u->pool);
	usleep(10000);
	start = os_now_ms();
	for (int i = 0; i < 100 && since(start) < 5000; i++) {
		pool_wrlock(u);
		pool_wrunlock(u);
	}
	CHECK(since(start) < 2000);
	at_store(&u->pool->stopping, true);
	for (int i = 0; i < READERS; i++)
		pthread_join(t[i], NULL);
	engine_free(u, p);
}

/* ------------------------------------------------------------------ */
/* Slow and full sockets, with them                                     */
/* ------------------------------------------------------------------ */

#define WORKERS 2
#define PEERS (WORKERS + 1)
#define PKT_LEN 100

static ldco_context_t *ctx;
static ldco_socket_t *socks[PEERS];
static int far[PEERS]; /* each peer's other end, a plain socket */
static struct sockaddr_in near[PEERS]; /* and where that reaches the peer */
static int tun = -1; /* the test's end of it; -1: the packet interface */
static int nrx, nexpired;

static void on_rx(const uint8_t *pkt, size_t len, void *user_data)
{
	(void)pkt;
	(void)len;
	(void)user_data;
	nrx++;
}

static void on_del(uint32_t peer_id, ldco_del_peer_reason_t reason, void *user)
{
	(void)peer_id;
	(void)reason;
	(void)user;
	nexpired++;
}

static void feed(int i, int n)
{
	uint8_t pkt[PKT_LEN] = { 0x45, 0, 0, PKT_LEN };

	pkt[16] = 10;
	pkt[19] = (uint8_t)(i + 1);
	while (n--)
		CHECK(tun < 0 ? ldco_userspace_tx(pkt, sizeof(pkt)) == 0 :
				write(tun, pkt, sizeof(pkt)) == PKT_LEN);
}

static void pass(int ms)
{
	struct pollfd pfd = { .fd = ldco_get_fd(ctx), .events = POLLIN };

	if (poll(&pfd, 1, ms) > 0)
		CHECK(ldco_process_events(ctx) == 0);
}

/* Run the engine until @n datagrams came to @i, whose ids go on from @*id */
static int arrive(int i, int n, uint32_t *id, int ms)
{
	int64_t t = os_now_ms();
	uint8_t pkt[2048];
	int got = 0;

	while (got < n && since(t) < ms) {
		pass(5);
		while (recv(far[i], pkt, sizeof(pkt), MSG_DONTWAIT) > 0) {
			CHECK(pkt[7] == (uint8_t)++*id);
			got++;
		}
	}
	return got;
}

static const uint8_t key[32] = { 1 };

static int set_key(int i, int key_id, ldco_key_slot_t slot)
{
	return ldco_new_key(ctx, (uint32_t)i, key_id, slot, LDCO_CIPHER_AES_GCM,
			    key, 32, tail, key, 32, tail);
}

static void open_with(int workers, bool with_tun)
{
	static const struct ldco_packet_io io = { .rx = on_rx };
	const struct ldco_callbacks cbs = { .peer_del = on_del };
	int fds[2] = { -1, -1 };

	if (with_tun && socketpair(AF_UNIX, SOCK_SEQPACKET, 0, fds) < 0) {
		perror("socketpair");
		exit(1);
	}
	tun = fds[1];
	nrx = nexpired = 0;
	at_store(&slow_crypto, false);
	at_store(&full_fd, -1);
	at_store(&partial, 0);
	at_store(&uneven, false);
	ldco_userspace_set_workers(workers);
	ldco_userspace_set_packet_io(with_tun ? NULL : &io, NULL);
#ifdef __linux__
	ldco_userspace_set_tun_fd(fds[0]);
#endif
	ctx = ldco_new_userspace("ldcotest0", LDCO_MODE_MP, &cbs, NULL);
	for (int i = 0; i < PEERS; i++) {
		struct sockaddr_in addr = { .sin_family = AF_INET };
		struct in_addr ip = { htonl(0x0a000001 + (uint32_t)i) };
		struct sockaddr_storage ss;
		socklen_t len = sizeof(ss);

		socks[i] = ctx ? test_udp_open(ctx, 0) : NULL;
		if (!socks[i] ||
		    ldco_socket_local(socks[i], (struct sockaddr *)&ss, &len) < 0) {
			perror("cannot open the sockets");
			exit(1);
		}
		addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		near[i] = addr;
		near[i].sin_port =
			ss.ss_family == AF_INET6 ?
				((struct sockaddr_in6 *)&ss)->sin6_port :
				((struct sockaddr_in *)&ss)->sin_port;
		len = sizeof(addr);
		far[i] = socket(AF_INET, SOCK_DGRAM, 0);
		if (far[i] < 0 ||
		    bind(far[i], (struct sockaddr *)&addr, len) < 0 ||
		    getsockname(far[i], (struct sockaddr *)&addr, &len) < 0) {
			perror("cannot set the peers up");
			exit(1);
		}
		CHECK(ldco_new_peer(ctx, (uint32_t)i, 0, 0, socks[i], NULL,
				    (struct sockaddr *)&addr, &ip, NULL) == 0);
		CHECK(set_key(i, 0, LDCO_KEY_SLOT_PRIMARY) == 0);
	}
}

static void open_all(void)
{
	open_with(WORKERS, false);
}

static void close_all(void)
{
	for (int i = 0; i < PEERS; i++)
		close(far[i]);
	if (tun >= 0)
		close(tun);
	tun = -1;
}

/* The datagrams at @i's far end now */
static int far_read(int i)
{
	uint8_t pkt[2048];
	int n = 0;

	while (recv(far[i], pkt, sizeof(pkt), MSG_DONTWAIT) > 0)
		n++;
	return n;
}

/* Run the engine until @n datagrams came to @i, or for @ms; how many did? */
static int comes(int i, int n, int ms)
{
	int64_t t = os_now_ms();
	int got = 0;

	while (got < n && since(t) < ms) {
		pass(5);
		got += far_read(i);
	}
	return got;
}

/* Run the engine until nothing is in flight */
static void settle(void)
{
	struct udco *u = ctx->udco;
	int64_t t = os_now_ms();
	bool idle = false;

	while (!idle && since(t) < 5000) {
		pass(5);
		pool_mem_lock(u);
		idle = !u->pool->inflight[0] && !u->pool->inflight[1];
		CHECK(!idle || !u->pool->tx_batches);
		pool_mem_unlock(u);
	}
	CHECK(idle);
}

/* Have the workers find the socket of each peer full with @n packets */
static void fill(int n)
{
	at_store(&full_fd, -2);
	for (int i = 0; i < PEERS; i++) {
		struct pool_peer *q = ctx->udco->peers[i]->q;
		bool full = false;

		feed(i, n);
		for (int k = 0; k < 2000 && !full; k++) {
			pass(1);
			pthread_mutex_lock(&q->tx.lock);
			full = q->full_since != 0;
			pthread_mutex_unlock(&q->tx.lock);
		}
		CHECK(full);
	}
}

/* A data packet for peer @i from its far end, with an IP packet in it: @flip
 * is added to the tag */
static void far_send(int i, uint32_t id, uint8_t flip)
{
	uint8_t pkt[UDCO_HDR_SIZE + PKT_LEN] = { 9 << 3, 0, 0, (uint8_t)i };
	uint8_t ip[PKT_LEN] = { 0x45, 0, 0, PKT_LEN };
	EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
	uint8_t iv[12];
	int n;

	ip[12] = ip[16] = 10;
	ip[15] = (uint8_t)(i + 1);
	ip[19] = 99;
	memcpy(ip + 40, tail, sizeof(tail)); /* what is secret of it */
	id = htonl(id);
	memcpy(pkt + 4, &id, 4);
	memcpy(iv, &id, 4);
	memcpy(iv + 4, tail, 8);
	CHECK(c &&
	      EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, iv) == 1 &&
	      EVP_EncryptUpdate(c, NULL, &n, pkt, 8) == 1 &&
	      EVP_EncryptUpdate(c, pkt + UDCO_HDR_SIZE, &n, ip, PKT_LEN) == 1 &&
	      EVP_EncryptFinal_ex(c, pkt + UDCO_HDR_SIZE + n, &n) == 1 &&
	      EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, pkt + 8) == 1);
	EVP_CIPHER_CTX_free(c);
	pkt[8] = (uint8_t)(pkt[8] + flip);
	CHECK(sendto(far[i], pkt, sizeof(pkt), 0, (struct sockaddr *)&near[i],
		     sizeof(near[i])) == sizeof(pkt));
}

/* One worker at a time sends a peer's packets, so that a slow send does not
 * let the next ones overtake it. */
static void test_slow_send(void)
{
	uint32_t id = 0;

	open_all();
	feed(0, 1);
	CHECK(arrive(0, 1, &id, 2000) == 1);
	at_store(&uneven, true);
	for (int i = 0; i < 100; i++) {
		feed(0, 1);
		pass(1);
	}
	CHECK(arrive(0, 100, &id, 5000) == 100);
	CHECK(!at_load(&bad_mask));
	ldco_free(ctx);
	close_all();
}

/* A full socket holds back its own peer, not a worker; what waited goes out
 * in order once there is room, also if that is for a few at a time. */
static void test_full_socket(void)
{
	uint32_t id[PEERS] = { 0 };

	open_all();
	for (int i = 0; i < PEERS; i++) {
		feed(i, 1);
		CHECK(arrive(i, 1, &id[i], 2000) == 1);
	}
	for (int round = 0; round < 2; round++) {
		at_store(&full_fd, socks[0]->fd);
		at_store(&nfull, 0);
		feed(0, 80);
		while (at_load(&nfull) < 3)
			pass(1);
		CHECK(arrive(0, 1, &id[0], 20) == 0);
		for (int i = 0; i < 20; i++) {
			feed(1, 10);
			CHECK(arrive(1, 10, &id[1], 2000) == 10);
		}
		at_store(&partial, round * 3);
		at_store(&full_fd, -1);
		CHECK(arrive(0, 80, &id[0], 5000) == 80);
	}
	ldco_free(ctx);
	close_all();
}

/* Run the engine until peer @i is stuck, or no longer */
static bool gets_stuck(int i, bool want)
{
	struct pool_peer *q = ctx->udco->peers[i]->q;
	int64_t t = os_now_ms();
	bool stuck = !want;

	while (stuck != want && since(t) < 5000) {
		pass(5);
		pthread_mutex_lock(&q->tx.lock);
		stuck = q->stuck && q->tx.pkts <= POOL_STUCK_PKTS;
		pthread_mutex_unlock(&q->tx.lock);
	}
	return stuck == want;
}

/* Of a burst too, a peer that is stuck keeps its last packets only. */
static void test_stuck_burst(void)
{
	open_all();
	fill(300);
	for (int i = 0; i < PEERS; i++)
		CHECK(gets_stuck(i, true));
	at_store(&full_fd, -1);
	settle();
	CHECK(far_read(0) <= POOL_STUCK_PKTS);
	ldco_free(ctx);
	close_all();
}

/* A peer whose socket stays full does not keep those with others from sending,
 * however many batches of its own wait, off the tun as well. */
static void test_stuck_peer(void)
{
#ifdef __linux__
	const int kinds = 2;
#else
	const int kinds = 1;
#endif

	for (int with_tun = 0; with_tun < kinds; with_tun++) {
		uint32_t id = 0;

		open_with(WORKERS, with_tun);
		at_store(&full_fd, socks[0]->fd);
		for (int i = 0; i < 300; i++) { /* a batch each */
			feed(0, 1);
			pass(0);
			usleep(200);
		}
		feed(1, 10);
		CHECK(arrive(1, 10, &id, 1000) == 10);
		CHECK(gets_stuck(0, true));
		at_store(&full_fd, -1);
		CHECK(gets_stuck(0, false));
		settle();
		CHECK(far_read(0) > 0);
		/* it works again, and waits for no one */
		feed(0, 10);
		CHECK(comes(0, 10, 5000) == 10);
		settle();
		ldco_free(ctx);
		close_all();
	}
}

/* Not even a peer's first packets wait for room on the caller's thread. */
static void test_first_send(void)
{
	open_all();
	at_store(&full_fd, socks[0]->fd);
	feed(0, 40);
	CHECK(comes(0, 1, 50) == 0);
	at_store(&full_fd, -1);
	CHECK(comes(0, 40, 5000) == 40);
	ldco_free(ctx);
	close_all();
}

/* The peers deleted together wait for a second together, and a peer that
 * expires not at all. */
static void test_full_together(void)
{
	int64_t t;

	open_all();
	fill(40);
	t = os_now_ms();
	for (int i = 0; i < PEERS; i++)
		CHECK(ldco_del_peer(ctx, (uint32_t)i) == 0);
	CHECK(since(t) < 2 * POOL_LINGER_MS);
	t = os_now_ms();
	ldco_free(ctx);
	CHECK(since(t) < POOL_LINGER_MS / 2);
	close_all();

	open_all();
	fill(40);
	for (int i = 0; i < PEERS; i++) {
		struct udco_peer *p = ctx->udco->peers[i];

		CHECK(ldco_set_peer(ctx, (uint32_t)i, 0, 60, 0) == 0);
		at_store(&p->last_rx, at_load(&p->last_rx) - 100);
	}
	t = os_now_ms();
	udco_timer_tick(ctx);
	CHECK(since(t) < POOL_LINGER_MS / 2);
	CHECK(nexpired == PEERS);
	ldco_free(ctx);
	close_all();
}

/* A key deleted or replaced is wiped on return, and nothing is sent under it
 * from then on: what was queued went out before, or never does if the socket
 * is full.  The peer's other key is not in the way. */
static void test_key_gone(void)
{
	for (int full = 0; full < 2; full++) {
		open_all();
		CHECK(set_key(0, 1, LDCO_KEY_SLOT_SECONDARY) == 0);
		if (full)
			fill(80);
		else
			feed(0, 80);
		pass(100);
		at_store(&wiped, 0);
		if (!full) {
			CHECK(ldco_del_key(ctx, 0, LDCO_KEY_SLOT_PRIMARY) == 0);
			CHECK(far_read(0) == 80);
		} else {
			int64_t t;

			/* under both keys, and the first goes */
			CHECK(ldco_swap_keys(ctx, 0) == 0);
			feed(0, 20);
			for (int i = 0; i < 5; i++)
				pass(5);
			t = os_now_ms();
			CHECK(set_key(0, 2, LDCO_KEY_SLOT_SECONDARY) == 0);
			CHECK(since(t) < 2 * POOL_LINGER_MS);
		}
		CHECK(at_load(&wiped) >= 2);
		at_store(&full_fd, -1);
		if (full)
			CHECK(comes(0, 20, 5000) == 20);
		CHECK(comes(0, 1, 100) == 0);
		ldco_free(ctx);
		close_all();
	}
}

/* Nor does a fork()ed child keep the peers' keys once it frees the engine. */
static void test_child_wipes(void)
{
	int status = -1;
	pid_t pid;

	open_all();
	fflush(NULL);
	pid = fork();
	if (pid == 0) {
		alarm(10);
		at_store(&wiped, 0);
		ldco_free(ctx);
		_exit(at_load(&wiped) == 2 * PEERS ? 0 : 1);
	}
	CHECK(pid > 0 && waitpid(pid, &status, 0) == pid);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	ldco_free(ctx);
	close_all();
}

/* A peer is not due while the workers still have a packet from it. */
static void test_news_in_queue(void)
{
	struct udco_peer *p;

	open_all();
	p = ctx->udco->peers[0];
	CHECK(ldco_set_peer(ctx, 0, 0, 60, 0) == 0);
	at_store(&slow_crypto, true);
	far_send(0, 1, 0);
	pass(1000);
	at_store(&p->last_rx, at_load(&p->last_rx) - 100);
	udco_timer_tick(ctx);
	CHECK(nexpired == 0);
	CHECK(ctx->udco->peers[0] == p);
	ldco_free(ctx);
	close_all();
}

/* A packet with a wrong tag goes nowhere, nor does it move the replay window
 * past the good ones; and a key sends no id twice, even out of ids. */
static void test_bad_packets(void)
{
	for (int w = 0; w <= WORKERS; w += WORKERS) {
		open_with(w, false);
		far_send(0, 5000, 1);
		far_send(0, 1, 0);
		far_send(0, 2, 0); /* two, if only the bad one is dropped */
		for (int i = 0; i < 200 && nrx < 2; i++)
			pass(10);
		CHECK(comes(0, 1, 30) == 0);
		CHECK(nrx == 2);

		ctx->udco->peers[0]->keys[0]->tx_ctr = UINT32_MAX - 5;
		feed(0, 20);
		CHECK(comes(0, 5, 5000) == 5);
		feed(0, 20);
		CHECK(comes(0, 1, 100) == 0);
		ldco_free(ctx);
		close_all();
	}
}

/* A burst's packets are not kept for ever, and are wiped before they go. */
static void test_idle_memory(void)
{
	const struct udco *u;

	open_all();
	u = ctx->udco;
	fill(300);
	at_store(&full_fd, -1);
	settle();
	far_read(0);
	far_send(0, 1, 0);
	for (int i = 0; i < 200 && !nrx; i++)
		pass(10);
	CHECK(nrx == 1);
	settle();
	CHECK(u->n_free_pkts > 100);
	at_store(&wiped, 0);
	udco_timer_tick(ctx);
	udco_timer_tick(ctx);
	CHECK(u->n_free_pkts == 0 && !u->free_pkts && !u->free_batches);
	CHECK(at_load(&wiped) >= 1);
	feed(0, 40);
	CHECK(comes(0, 40, 5000) == 40);
	ldco_free(ctx);
	close_all();
}

/* Deleting a peer whose socket stays full takes a second, not for ever, and
 * so does freeing the engine; what waited is lost. */
static void test_full_at_delete(void)
{
	for (int whole = 0; whole < 2; whole++) {
		uint32_t id = 0;
		int64_t t;

		open_all();
		feed(0, 1);
		CHECK(arrive(0, 1, &id, 2000) == 1);
		at_store(&full_fd, socks[0]->fd);
		at_store(&nfull, 0);
		feed(0, 80);
		while (at_load(&nfull) < 3)
			pass(1);
		t = os_now_ms();
		if (!whole) {
			CHECK(ldco_del_peer(ctx, 0) == 0);
			CHECK(since(t) >= POOL_LINGER_MS - 100);
			CHECK(since(t) < 3 * POOL_LINGER_MS);
			at_store(&full_fd, -1);
			CHECK(arrive(0, 1, &id, 50) == 0);
		}
		t = os_now_ms();
		ldco_free(ctx);
		CHECK(since(t) < 3 * POOL_LINGER_MS);
		close_all();
	}
}

/* A key takes its nonce tails with it, one for each direction. */
static void test_wipe(void)
{
	open_all();
	at_store(&wiped, 0);
	CHECK(ldco_del_key(ctx, 0, LDCO_KEY_SLOT_PRIMARY) == 0);
	CHECK(at_load(&wiped) == 2);
	CHECK(ldco_del_peer(ctx, 1) == 0);
	CHECK(at_load(&wiped) == 4);
	ldco_free(ctx);
	CHECK(at_load(&wiped) == 2 * PEERS);
	close_all();
}

int main(void)
{
	struct {
		const char *name;
		void (*fn)(void);
	} tests[] = {
		{ "rx_bound", test_rx_bound },
		{ "inflight_bound", test_inflight_bound },
		{ "tx_bound", test_tx_bound },
		{ "reader_waits", test_reader_waits },
		{ "reader_leaves_stuck", test_reader_leaves_stuck },
		{ "writer_gets_in", test_writer_gets_in },
		{ "slow_send", test_slow_send },
		{ "full_socket", test_full_socket },
		{ "stuck_peer", test_stuck_peer },
		{ "stuck_burst", test_stuck_burst },
		{ "first_send", test_first_send },
		{ "full_at_delete", test_full_at_delete },
		{ "full_together", test_full_together },
		{ "key_gone", test_key_gone },
		{ "child_wipes", test_child_wipes },
		{ "news_in_queue", test_news_in_queue },
		{ "bad_packets", test_bad_packets },
		{ "idle_memory", test_idle_memory },
		{ "wipe", test_wipe },
	};

	caller = pthread_self();
	setvbuf(stdout, NULL, _IOLBF, 0);
	for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		int before = failures;

		tests[i].fn();
		/* cppcheck does not see fn() change failures */
		/* cppcheck-suppress knownConditionTrueFalse */
		printf("%s %s\n", failures == before ? "PASS" : "FAIL",
		       tests[i].name);
	}
	CHECK(!at_load(&unlocked));
	return failures ? 1 : 0;
}
