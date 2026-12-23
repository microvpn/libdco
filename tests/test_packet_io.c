// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — tests for the userspace data plane's packet interface
 *
 * One context holds both ends of a tunnel: peer 1 on one UDP socket and
 * peer 2 on another, each with the other's socket as its remote and the
 * other's keys mirrored.  A packet handed in for peer 1's address is
 * encrypted, crosses the loopback, and comes back out decrypted through
 * peer 2.  No tun device and no privileges are involved.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "libdco.h"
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

#define PKT_LEN 1200

/* What the packet interface saw */
struct state {
	ldco_context_t *dco;
	int nrx; /* packets */
	int nbad; /* of them, not what was sent */
	int ndone; /* rx_done calls */
	int nrx_at_done; /* packets seen by the last rx_done */
	int nready; /* tx_ready calls */
	uint32_t next_seq; /* the packet expected next */
};

/* An IPv4 packet from 10.0.0.2 to 10.0.0.1 carrying @seq */
static void make_pkt(uint8_t *pkt, uint32_t seq)
{
	memset(pkt, 0, PKT_LEN);
	pkt[0] = 0x45;
	pkt[2] = PKT_LEN >> 8;
	pkt[3] = PKT_LEN & 0xff;
	pkt[8] = 64; /* ttl */
	pkt[9] = 253; /* protocol: experimental */
	memcpy(pkt + 12, (uint8_t[]){ 10, 0, 0, 2 }, 4);
	memcpy(pkt + 16, (uint8_t[]){ 10, 0, 0, 1 }, 4);
	for (int i = 0; i < 4; i++)
		pkt[20 + i] = (uint8_t)(seq >> (24 - 8 * i));
	for (int i = 24; i < PKT_LEN; i++)
		pkt[i] = (uint8_t)(seq + (uint32_t)i);
}

static void on_rx(const uint8_t *pkt, size_t len, void *user_data)
{
	struct state *st = user_data;
	uint8_t want[PKT_LEN];

	make_pkt(want, st->next_seq++);
	if (len != PKT_LEN || memcmp(pkt, want, PKT_LEN) != 0)
		st->nbad++;
	__atomic_add_fetch(&st->nrx, 1, __ATOMIC_RELEASE); /* sender() */
}

static void on_rx_done(void *user_data)
{
	struct state *st = user_data;

	st->ndone++;
	st->nrx_at_done = st->nrx;
}

static void on_tx_ready(void *user_data)
{
	struct state *st = user_data;

	st->nready++;
}

static const struct ldco_packet_io PACKET_IO = {
	.rx = on_rx,
	.rx_done = on_rx_done,
	.tx_ready = on_tx_ready,
};

static long now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Run the event loop until *@count reaches @want or @ms pass */
static void pump_until(struct state *st, const int *count, int want, int ms)
{
	long end = now_ms() + ms;

	while (*count < want) {
		long left = end - now_ms();

		if (left <= 0)
			return;

		struct pollfd pfd = { .fd = ldco_get_fd(st->dco),
				      .events = POLLIN };

		if (poll(&pfd, 1, (int)left) > 0)
			ldco_process_events(st->dco);
	}
}

/* Where @s receives, on the loopback */
static void local_addr(const ldco_socket_t *s, struct sockaddr_storage *ss)
{
	socklen_t sl = sizeof(*ss);

	memset(ss, 0, sizeof(*ss));
	if (ldco_socket_local(s, (struct sockaddr *)ss, &sl) < 0) {
		perror("ldco_socket_local");
		exit(1);
	}
	if (ss->ss_family == AF_INET6)
		((struct sockaddr_in6 *)ss)->sin6_addr = in6addr_loopback;
	else
		((struct sockaddr_in *)ss)->sin_addr.s_addr =
			htonl(INADDR_LOOPBACK);
}

/* A context with the tunnel described at the top, over the packet interface */
static ldco_context_t *new_tunnel_io(struct state *st,
				     const struct ldco_packet_io *io)
{
	static const uint8_t key_a[32] = { 0xa1, 2, 3, 4, 5, 6, 7, 8 };
	static const uint8_t key_b[32] = { 0xb1, 2, 3, 4, 5, 6, 7, 8 };
	static const uint8_t tail_a[LDCO_NONCE_TAIL_SIZE] = { 0xa2, 1 };
	static const uint8_t tail_b[LDCO_NONCE_TAIL_SIZE] = { 0xb2, 1 };
	struct ldco_callbacks cbs = { 0 };
	struct sockaddr_storage addr_a, addr_b;
	struct in_addr ip1 = { htonl(0x0a000001) };
	struct in_addr ip2 = { htonl(0x0a000002) };
	ldco_socket_t *a, *b;

	memset(st, 0, sizeof(*st));
	ldco_userspace_set_packet_io(io, st);
	st->dco = ldco_new("ldcotest0", LDCO_MODE_MP, &cbs, st);
	if (!st->dco) {
		fprintf(stderr, "ldco_new: %s\n", strerror(errno));
		exit(1);
	}

	a = ldco_udp_open(st->dco, 0, 0);
	b = ldco_udp_open(st->dco, 0, 0);
	if (!a || !b) {
		perror("ldco_udp_open");
		exit(1);
	}
	local_addr(a, &addr_a);
	local_addr(b, &addr_b);

	/* peer 1 sends as id 5 from a; peer 2 expects id 5 on b */
	if (ldco_new_peer(st->dco, 1, 5, 6, a, NULL,
			  (struct sockaddr *)&addr_b, &ip1, NULL) < 0 ||
	    ldco_new_peer(st->dco, 2, 6, 5, b, NULL,
			  (struct sockaddr *)&addr_a, &ip2, NULL) < 0 ||
	    ldco_new_key(st->dco, 1, 0, LDCO_KEY_SLOT_PRIMARY,
			 LDCO_CIPHER_AES_GCM, key_a, sizeof(key_a), tail_a,
			 key_b, sizeof(key_b), tail_b) < 0 ||
	    ldco_new_key(st->dco, 2, 0, LDCO_KEY_SLOT_PRIMARY,
			 LDCO_CIPHER_AES_GCM, key_b, sizeof(key_b), tail_b,
			 key_a, sizeof(key_a), tail_a) < 0) {
		fprintf(stderr, "cannot set the tunnel up\n");
		exit(1);
	}
	return st->dco;
}

static ldco_context_t *new_tunnel(struct state *st)
{
	return new_tunnel_io(st, &PACKET_IO);
}

/* Packets handed in come back out, whole and in order, and each event pass
 * that delivered some ends with rx_done. */
static void test_loop(void)
{
	struct state st;
	ldco_context_t *dco = new_tunnel(&st);
	uint8_t pkt[PKT_LEN];

	for (uint32_t seq = 0; seq < 8; seq++) {
		make_pkt(pkt, seq);
		CHECK(ldco_userspace_tx(pkt, sizeof(pkt)) == 0);
	}
	pump_until(&st, &st.nrx, 8, 2000);
	CHECK(st.nrx == 8);
	CHECK(st.nbad == 0);
	CHECK(st.ndone >= 1);
	CHECK(st.nrx_at_done == st.nrx);
	CHECK(st.nready == 0); /* the queue never filled up */

	ldco_free(dco);
}

/* What cannot be taken is refused, each for its own reason. */
static void test_refusals(void)
{
	static uint8_t big[4097];
	struct state st;
	uint8_t pkt[PKT_LEN];
	ldco_context_t *dco;

	make_pkt(pkt, 0);
	ldco_userspace_set_packet_io(&PACKET_IO, &st);
	CHECK(ldco_userspace_tx(pkt, sizeof(pkt)) == -ENODEV); /* no engine */

	dco = new_tunnel(&st);
	CHECK(ldco_userspace_tx(NULL, 20) == -EINVAL);
	CHECK(ldco_userspace_tx(pkt, 0) == -EINVAL);
	CHECK(ldco_userspace_tx(big, sizeof(big)) == -EMSGSIZE);
#ifdef __APPLE__
	CHECK(ldco_userspace_attach_tun_fd(0) == -EOPNOTSUPP); /* never a tun */
#else
	CHECK(ldco_userspace_attach_tun_fd(0) == -EBUSY);
#endif
	ldco_free(dco);

	CHECK(ldco_userspace_tx(pkt, sizeof(pkt)) == -ENODEV); /* gone again */
}

/* A full queue refuses packets and announces the room it has again. */
static void test_full_queue(void)
{
	struct state st;
	ldco_context_t *dco = new_tunnel(&st);
	uint8_t pkt[PKT_LEN];
	uint32_t sent = 0;
	int ret;

	/* nothing runs the engine: the queue only fills */
	for (;;) {
		make_pkt(pkt, sent);
		ret = ldco_userspace_tx(pkt, sizeof(pkt));
		if (ret < 0 || sent > 100000)
			break;
		sent++;
	}
	CHECK(ret == -EAGAIN);
	CHECK(sent > 64 && sent <= 100000);
	CHECK(st.nready == 0);

	pump_until(&st, &st.nready, 1, 2000);
	CHECK(st.nready == 1);
	CHECK(ldco_userspace_tx(pkt, sizeof(pkt)) == 0); /* the refused one */
	sent++;

	/* a burst this size overruns the receiving socket's buffer unless
	 * it is drained meanwhile, so only what arrived is checked
	 */
	pump_until(&st, &st.nrx, (int)sent, 500);
	CHECK(st.nrx >= 1 && st.nrx <= (int)sent);
	CHECK(st.nready == 1); /* once per refusal, not per pass */

	ldco_free(dco);
}

#define THREAD_PKTS 2000

/* cppcheck-suppress constParameterCallback ; a thread */
static void *sender(void *arg)
{
	const int *nrx = arg;
	int idle = 0;
	uint8_t pkt[PKT_LEN];

	for (uint32_t seq = 0; seq < THREAD_PKTS;) {
		int ret;

		/* no more under way than a socket's default buffer holds,
		 * however late the engine's thread runs
		 */
		if ((int)seq - __atomic_load_n(nrx, __ATOMIC_ACQUIRE) >= 32) {
			if (++idle > 100000)
				/* cppcheck-suppress intToPointerCast */
				return (void *)1; /* one was lost */
			usleep(100);
			continue;
		}
		make_pkt(pkt, seq);
		ret = ldco_userspace_tx(pkt, sizeof(pkt));
		if (ret == 0) {
			seq++;
		} else if (ret == -EAGAIN) {
			usleep(1000);
		} else {
			/* cppcheck-suppress intToPointerCast */
			return (void *)1;
		}
	}
	return NULL;
}

/* A second thread feeds the engine while it runs. */
static void test_threaded(void)
{
	struct state st;
	ldco_context_t *dco = new_tunnel(&st);
	pthread_t thr;
	/* cppcheck-suppress intToPointerCast */
	void *res = (void *)1;

	if (pthread_create(&thr, NULL, sender, &st.nrx) != 0) {
		perror("pthread_create");
		exit(1);
	}
	pump_until(&st, &st.nrx, THREAD_PKTS, 20000);
	pthread_join(thr, &res);
	CHECK(res == NULL);
	CHECK(st.nrx == THREAD_PKTS);
	CHECK(st.nbad == 0);

	ldco_free(dco);
}

/* An engine keeps the callbacks it came up with: clearing them is for the
 * engines created next. */
static void test_reset_live(void)
{
	struct state st;
	ldco_context_t *dco = new_tunnel(&st);
	uint8_t pkt[PKT_LEN];

	ldco_userspace_set_packet_io(NULL, NULL);
	for (uint32_t seq = 0; seq < 4; seq++) {
		make_pkt(pkt, seq);
		CHECK(ldco_userspace_tx(pkt, sizeof(pkt)) == 0);
	}
	pump_until(&st, &st.nrx, 4, 2000);
	CHECK(st.nrx == 4);
	CHECK(st.nbad == 0);
	CHECK(st.ndone >= 1);

	/* and tx_ready too: fill the queue, nothing running the engine */
	uint32_t seq = 4;

	do
		make_pkt(pkt, seq++);
	while (ldco_userspace_tx(pkt, sizeof(pkt)) == 0 && seq < 100000);
	CHECK(st.nready == 0);
	pump_until(&st, &st.nready, 1, 2000);
	CHECK(st.nready == 1);
	ldco_free(dco);
}

/* A second engine on the packet interface is refused, and the first one
 * goes on as before. */
static void test_second_engine(void)
{
	struct ldco_callbacks cbs = { 0 };
	struct state st, st2;
	ldco_context_t *dco = new_tunnel(&st), *dco2;
	uint8_t pkt[PKT_LEN];

	memset(&st2, 0, sizeof(st2));
	ldco_userspace_set_packet_io(&PACKET_IO, &st2);
	errno = 0;
	dco2 = ldco_new("ldcotest1", LDCO_MODE_MP, &cbs, &st2);
	CHECK(dco2 == NULL && errno == EBUSY);
	if (dco2)
		ldco_free(dco2);

	for (uint32_t seq = 0; seq < 4; seq++) {
		make_pkt(pkt, seq);
		CHECK(ldco_userspace_tx(pkt, sizeof(pkt)) == 0);
	}
	pump_until(&st, &st.nrx, 4, 2000);
	CHECK(st.nrx == 4);
	CHECK(st.nbad == 0);
	CHECK(st2.nrx == 0);
	ldco_free(dco);
}

static ldco_context_t *del_dco;
static int del_rx, del_ret;

static void on_rx_del(const uint8_t *pkt, size_t len, void *user_data)
{
	(void)pkt;
	(void)len;
	(void)user_data;
	if (del_rx++ == 0)
		del_ret = ldco_del_peer(del_dco, 2);
}

/* The rx callback may delete the peer whose packets it gets, in the middle
 * of a pass that has more of them than one batch holds. */
static void test_delete_in_rx(void)
{
	static const struct ldco_packet_io io = { .rx = on_rx_del };
	struct state st;
	ldco_context_t *dco;
	uint8_t pkt[PKT_LEN];

	del_rx = 0;
	del_ret = 1;
	dco = del_dco = new_tunnel_io(&st, &io);
	for (uint32_t seq = 0; seq < 100; seq++) {
		make_pkt(pkt, seq);
		CHECK(ldco_userspace_tx(pkt, sizeof(pkt)) == 0);
	}
	pump_until(&st, &del_rx, 1, 2000);
	pump_until(&st, &st.nrx, 1, 100); /* the rest is dropped */
	CHECK(del_ret == 0);
	CHECK(ldco_del_peer(dco, 2) == -ENOENT);
	ldco_free(dco);
}

/* Without the packet interface an engine takes no packets this way. */
static void test_cleared(void)
{
	struct ldco_callbacks cbs = { 0 };
	uint8_t pkt[PKT_LEN];
	ldco_context_t *dco;

	make_pkt(pkt, 0);
	ldco_userspace_set_packet_io(NULL, NULL);
	ldco_userspace_defer_tun();
	dco = ldco_new("ldcotest0", LDCO_MODE_MP, &cbs, NULL);
	CHECK(dco != NULL);
	CHECK(ldco_userspace_tx(pkt, sizeof(pkt)) == -ENODEV);
	ldco_free(dco);
}

/* A lone peer that is its own remote: what it sends comes back through it */
static ldco_context_t *new_lone(struct state *st)
{
	static const uint8_t key[32] = { 0xc1, 2, 3, 4, 5, 6, 7, 8 };
	static const uint8_t tail[LDCO_NONCE_TAIL_SIZE] = { 0xc2, 1 };
	struct ldco_callbacks cbs = { 0 };
	struct sockaddr_storage addr;
	struct in_addr ip = { htonl(0x0a000001) };
	ldco_socket_t *a;

	memset(st, 0, sizeof(*st));
	ldco_userspace_set_packet_io(&PACKET_IO, st);
	st->dco = ldco_new("ldcotest0", LDCO_MODE_MP, &cbs, st);
	a = st->dco ? ldco_udp_open(st->dco, 0, 0) : NULL;
	if (!a) {
		perror("cannot open the lone peer's socket");
		exit(1);
	}
	local_addr(a, &addr);
	if (ldco_new_peer(st->dco, 1, 5, 5, a, NULL, (struct sockaddr *)&addr,
			  &ip, NULL) < 0 ||
	    ldco_new_key(st->dco, 1, 0, LDCO_KEY_SLOT_PRIMARY,
			 LDCO_CIPHER_AES_GCM, key, sizeof(key), tail, key,
			 sizeof(key), tail) < 0) {
		fprintf(stderr, "cannot set the lone peer up\n");
		exit(1);
	}
	return st->dco;
}

/* Hand in a packet from @src to @dst; returns whether it came back out */
static bool lone_send(struct state *st, uint32_t src, uint32_t dst)
{
	uint8_t pkt[PKT_LEN];
	int before = st->nrx;

	make_pkt(pkt, 0);
	src = htonl(src);
	dst = htonl(dst);
	memcpy(pkt + 12, &src, 4);
	memcpy(pkt + 16, &dst, 4);
	CHECK(ldco_userspace_tx(pkt, sizeof(pkt)) == 0);
	pump_until(st, &st->nrx, before + 1, 300);
	return st->nrx > before;
}

/* A lone peer is held to its own addresses, as with more peers, until it
 * is made a router: then it routes every address no peer serves. */
static void test_lone_router(void)
{
	const uint32_t own = 0x0a000001, other = 0x0a140001;
	struct state st;
	ldco_context_t *dco = new_lone(&st);

	CHECK(lone_send(&st, own, own));
	CHECK(!lone_send(&st, own, other)); /* not sent */
	CHECK(!lone_send(&st, other, own)); /* not delivered */

	CHECK(ldco_peer_set_router(dco, 1, 1) == 0);
	CHECK(lone_send(&st, own, other));
	CHECK(lone_send(&st, other, own));

	CHECK(ldco_peer_set_router(dco, 2, 1) == -ENOENT);
	ldco_free(dco);
}

int main(void)
{
	test_workers();
	setenv("LIBDCO_BACKEND", "userspace", 1);

	struct {
		const char *name;
		void (*fn)(void);
	} tests[] = {
		{ "loop", test_loop },
		{ "refusals", test_refusals },
		{ "full_queue", test_full_queue },
		{ "threaded", test_threaded },
		{ "reset_live", test_reset_live },
		{ "second_engine", test_second_engine },
		{ "delete_in_rx", test_delete_in_rx },
		{ "cleared", test_cleared },
		{ "lone_router", test_lone_router },
	};

	setvbuf(stdout, NULL, _IOLBF, 0);
	for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		int before = failures;

		tests[i].fn();
		/* cppcheck does not see fn() change failures */
		/* cppcheck-suppress knownConditionTrueFalse */
		printf("%s %s\n", failures == before ? "PASS" : "FAIL",
		       tests[i].name);
	}
	return failures ? 1 : 0;
}
