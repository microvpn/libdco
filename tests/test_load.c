// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — the userspace data plane under load, on one thread and on crypto
 * workers: `test_load <workers>`
 *
 * One engine holds both ends of several tunnels.  A packet for 10.0.<i>.2
 * goes to peer 2i, from socket a[i] to b[i], where it is peer 2i+1's, which
 * owns its source, 10.0.<i>.1: so it comes back out of the tun.  One thread
 * feeds the engine while the main one runs it, rekeys, deletes and re-adds
 * peers, changes routes and, at the end, frees the engine with the traffic
 * still coming.  Each tunnel's packets have to arrive whole and in order.
 *
 * One more peer sends to a plain socket of the test's own, which sees the
 * packet ids: under one key they only grow.
 *
 * The tun is a socket pair on Linux; there and on Darwin it is the packet
 * interface too.  Neither needs privileges.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Pablo Renero <pablo.renero@cipherscale.com>
 */

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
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

#define PAIRS 4
#define TAP PAIRS /* the tunnel whose far end is the test's own socket */
#define TAP_ID (2 * TAP)
#define PKT_LEN 600
#define LOAD_MS 700
/* Packets under way at once: about what the sockets' default buffers hold */
#define WINDOW (32 * PAIRS)

static ldco_context_t *dco;
static ldco_socket_t *a[PAIRS + 1], *b[PAIRS];
static struct sockaddr_storage a_addr[PAIRS + 1], b_addr[PAIRS];
static int tap_fd;
static int tun = -1; /* the test's end; -1: the packet interface */
static uint8_t gen[PAIRS + 1]; /* the key a tunnel is at */

/* What arrived.  Written by the thread that reads the tun */
static uint32_t last_seq[PAIRS];
static int arrived[PAIRS]; /* atomic */
static int bad, reordered; /* atomic */

/* What the tap saw: the last packet id under each key id */
static uint32_t tap_last[8];
static int tap_n, tap_bad;

/* The feeder's */
static uint32_t sent[PAIRS + 1]; /* atomic */
static bool feeding, stop; /* atomic */

#define LOAD(x) __atomic_load_n(&(x), __ATOMIC_ACQUIRE)
#define STORE(x, v) __atomic_store_n(&(x), v, __ATOMIC_RELEASE)
#define ADD(x, v) __atomic_fetch_add(&(x), v, __ATOMIC_ACQ_REL)

static int64_t now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void fail(const char *what)
{
	perror(what);
	exit(1);
}

static void make_pkt(uint8_t *pkt, int i, uint32_t seq)
{
	memset(pkt, 0, PKT_LEN);
	pkt[0] = 0x45;
	pkt[2] = PKT_LEN >> 8;
	pkt[3] = PKT_LEN & 0xff;
	pkt[8] = 64; /* ttl */
	pkt[9] = 253; /* protocol: experimental */
	memcpy(pkt + 12, (uint8_t[]){ 10, 0, (uint8_t)i, 1 }, 4);
	memcpy(pkt + 16, (uint8_t[]){ 10, 0, (uint8_t)i, 2 }, 4);
	memcpy(pkt + 20, &seq, 4);
	memset(pkt + 24, (int)(seq & 0xff), PKT_LEN - 24);
}

/* One packet out of the tun */
static void on_rx(const uint8_t *pkt, size_t len, void *user_data)
{
	uint8_t want[PKT_LEN];
	uint32_t seq;
	int i = len > 14 ? pkt[14] : PAIRS;

	(void)user_data;
	if (len != PKT_LEN || i >= PAIRS) {
		ADD(bad, 1);
		return;
	}
	memcpy(&seq, pkt + 20, 4);
	make_pkt(want, i, seq);
	if (memcmp(pkt, want, PKT_LEN) != 0)
		ADD(bad, 1);
	if (seq <= last_seq[i])
		ADD(reordered, 1);
	last_seq[i] = seq;
	ADD(arrived[i], 1);
}

static void *tun_reader(void *arg)
{
	uint8_t pkt[2048];
	ssize_t n;

	(void)arg;
	/* ends when the engine closes its end */
	while ((n = read(tun, pkt, sizeof(pkt))) > 0)
		on_rx(pkt, (size_t)n, NULL);
	return NULL;
}

/* Packets sent that are still to arrive */
static int under_way(void)
{
	int n = 0;

	for (int i = 0; i < PAIRS; i++)
		n += (int)LOAD(sent[i]) - LOAD(arrived[i]);
	return n;
}

static void *feeder(void *arg)
{
	uint8_t pkt[PKT_LEN];
	int lost = 0; /* so far, as far as this thread can tell */
	int i = 0;

	(void)arg;
	while (!LOAD(stop)) {
		int waited = 0;

		if (!LOAD(feeding)) {
			usleep(100);
			continue;
		}
		while (under_way() - lost > WINDOW && waited++ < 20)
			usleep(100);
		if (waited > 20) /* these do not come any more */
			lost = under_way();

		make_pkt(pkt, i, LOAD(sent[i]) + 1);
		if (tun < 0 ? ldco_userspace_tx(pkt, PKT_LEN) == 0 :
			      send(tun, pkt, PKT_LEN,
				   MSG_DONTWAIT | MSG_NOSIGNAL) == PKT_LEN)
			ADD(sent[i], 1);
		i = (i + 1) % (PAIRS + 1);
	}
	return NULL;
}

/* The tap's packets: (key id, packet id) never twice, nor out of order */
static void tap_read(void)
{
	uint8_t pkt[2048];

	while (recv(tap_fd, pkt, sizeof(pkt), MSG_DONTWAIT) >= 24) {
		uint8_t key_id = pkt[0] & 7;
		uint32_t id;

		memcpy(&id, pkt + 4, 4);
		id = ntohl(id);
		if (id <= tap_last[key_id])
			tap_bad++;
		tap_last[key_id] = id;
		tap_n++;
	}
}

static void pass(int ms)
{
	struct pollfd pfd = { .fd = ldco_get_fd(dco), .events = POLLIN };

	if (poll(&pfd, 1, ms) > 0)
		CHECK(ldco_process_events(dco) == 0);
	tap_read();
}

/* Tunnel @i's next key, for @peer_id: both ends know it by the same id */
static void new_key(uint32_t peer_id, int i, uint8_t g, ldco_key_slot_t slot)
{
	static const uint8_t tail[LDCO_NONCE_TAIL_SIZE] = { 1, 2, 3 };
	uint8_t key[2][32] = { { 0 } };
	int in = peer_id & 1;

	for (int d = 0; d < 2; d++) {
		key[d][0] = (uint8_t)d;
		key[d][1] = (uint8_t)i;
		key[d][2] = g;
	}
	CHECK(ldco_new_key(dco, peer_id, g & 7, slot, LDCO_CIPHER_AES_GCM,
			   key[in], 32, tail, key[!in], 32, tail) == 0);
}

static void add_peers(int i, ldco_socket_t *far, struct sockaddr_storage *addr)
{
	struct in_addr dst = { htonl(0x0a000002u | (uint32_t)i << 8) };
	struct in_addr src = { htonl(0x0a000001u | (uint32_t)i << 8) };
	uint32_t id = 2 * (uint32_t)i;

	CHECK(ldco_new_peer(dco, id, id, id, a[i], NULL,
			    (struct sockaddr *)addr, &dst, NULL) == 0);
	gen[i]++;
	if (i == TAP)
		tap_last[gen[i] & 7] = 0;
	new_key(id, i, gen[i], LDCO_KEY_SLOT_PRIMARY);
	if (!far)
		return;
	CHECK(ldco_new_peer(dco, id + 1, id, id, far, NULL,
			    (struct sockaddr *)&a_addr[i], &src, NULL) == 0);
	new_key(id + 1, i, gen[i], LDCO_KEY_SLOT_PRIMARY);
}

static void add_tunnel(int i)
{
	if (i == TAP) {
		struct sockaddr_storage addr;
		socklen_t len = sizeof(addr);

		if (getsockname(tap_fd, (struct sockaddr *)&addr, &len) < 0)
			fail("getsockname");
		add_peers(i, NULL, &addr);
	} else {
		add_peers(i, b[i], &b_addr[i]);
	}
}

static void rekey(int i)
{
	uint32_t id = 2 * (uint32_t)i;

	gen[i]++;
	if (i == TAP)
		tap_last[gen[i] & 7] = 0;
	/* the far end takes the new key before the near one uses it */
	if (i != TAP) {
		new_key(id + 1, i, gen[i], LDCO_KEY_SLOT_SECONDARY);
		CHECK(ldco_swap_keys(dco, id + 1) == 0);
	}
	new_key(id, i, gen[i], LDCO_KEY_SLOT_SECONDARY);
	CHECK(ldco_swap_keys(dco, id) == 0);
}

static ldco_socket_t *open_sock(struct sockaddr_storage *addr)
{
	socklen_t len = sizeof(*addr);
	ldco_socket_t *s = test_udp_open(dco, 4 * 1024 * 1024);

	if (!s || ldco_socket_local(s, (struct sockaddr *)addr, &len) < 0)
		fail("ldco_udp_open");
	/* all addresses: reach it on the loopback */
	if (addr->ss_family == AF_INET6)
		((struct sockaddr_in6 *)addr)->sin6_addr = in6addr_loopback;
	else
		((struct sockaddr_in *)addr)->sin_addr.s_addr =
			htonl(INADDR_LOOPBACK);
	return s;
}

static void engine_new(bool pktio)
{
	static const struct ldco_packet_io io = { .rx = on_rx };
	const struct ldco_callbacks cbs = { 0 };
	int fds[2] = { -1, -1 };

	if (pktio) {
		ldco_userspace_set_packet_io(&io, NULL);
	} else {
		int size = 4 * 1024 * 1024;

		ldco_userspace_set_packet_io(NULL, NULL);
		if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, fds) < 0)
			fail("socketpair");
		setsockopt(fds[0], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
		ldco_userspace_set_tun_fd(fds[0]);
	}
	tun = fds[1];
	dco = ldco_new_userspace("ldcotest0", LDCO_MODE_MP, &cbs, NULL);
	if (!dco)
		fail("ldco_new_userspace");

	memset(last_seq, 0, sizeof(last_seq));
	memset(arrived, 0, sizeof(arrived));
	memset(sent, 0, sizeof(sent));
	bad = reordered = tap_n = tap_bad = 0;
	stop = false;
	feeding = true;
	for (int i = 0; i < PAIRS; i++) {
		a[i] = open_sock(&a_addr[i]);
		b[i] = open_sock(&b_addr[i]);
		add_tunnel(i);
	}
	a[TAP] = open_sock(&a_addr[TAP]);
	add_tunnel(TAP);
}

static void run(const char *name, bool pktio)
{
	int before = failures;
	struct in_addr net = { htonl(0x0a630000) }; /* 10.99.0.0 */
	pthread_t feed, reader;
	int64_t end;
	int n = 0;

	engine_new(pktio);
	if (pthread_create(&feed, NULL, feeder, NULL) != 0 ||
	    (!pktio && pthread_create(&reader, NULL, tun_reader, NULL) != 0))
		fail("pthread_create");

	end = now_ms() + LOAD_MS;
	for (int64_t next = 0; now_ms() < end;) {
		int i = n % (PAIRS + 1);

		pass(2);
		if (now_ms() < next)
			continue;
		next = now_ms() + 3;
		if (n % 7 == 3) {
			CHECK(ldco_del_peer(dco, 2 * (uint32_t)i) == 0);
			if (i != TAP)
				CHECK(ldco_del_peer(dco, 2 * (uint32_t)i + 1) ==
				      0);
			add_tunnel(i);
		} else {
			rekey(i);
		}
		CHECK(ldco_route_add(dco, 2 * (uint32_t)i, &net, NULL, 24) == 0);
		CHECK(ldco_get_all_peer_stats(dco) == 0);
		n++;
	}

	/* once none has come for a while the load lost the rest: none is lost
	 * without it
	 */
	STORE(feeding, false);
	end = now_ms() + 300;
	for (int left = under_way(); now_ms() < end;) {
		pass(10);
		if (under_way() != left)
			end = now_ms() + 300;
		left = under_way();
	}
	for (int i = 0; i < PAIRS; i++) {
		CHECK(LOAD(arrived[i]) > 0);
		STORE(arrived[i], (int)LOAD(sent[i]));
	}
	CHECK(tap_n > 0);
	STORE(feeding, true);
	for (end = now_ms() + 100; now_ms() < end;)
		pass(10);
	STORE(feeding, false);
	for (end = now_ms() + 5000; under_way() && now_ms() < end;)
		pass(10);
	if (under_way())
		fprintf(stderr, "%d packets lost at rest\n", under_way());
	CHECK(under_way() == 0);

	/* the end, with traffic */
	STORE(feeding, true);
	for (end = now_ms() + 20; now_ms() < end;)
		pass(2);
	ldco_free(dco);
	STORE(stop, true);
	pthread_join(feed, NULL);
	if (!pktio) {
		pthread_join(reader, NULL);
		close(tun);
	}
	tap_read();

	CHECK(bad == 0);
	CHECK(reordered == 0);
	CHECK(tap_bad == 0);
	printf("%s %s: %u packets, %d changes\n",
	       failures == before ? "PASS" : "FAIL", name,
	       sent[0] + sent[1] + sent[2] + sent[3] + sent[TAP], n);
}

int main(int argc, char **argv)
{
	struct sockaddr_in any = { .sin_family = AF_INET };
	struct sockaddr_in6 any6 = { .sin6_family = AF_INET6 };
	int workers = argc > 1 ? atoi(argv[1]) : 0;

	any.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	any6.sin6_addr = in6addr_loopback;
	tap_fd = socket(AF_INET6, SOCK_DGRAM, 0);
	if (tap_fd < 0 ||
	    bind(tap_fd, (struct sockaddr *)&any6, sizeof(any6)) < 0) {
		if (tap_fd >= 0)
			close(tap_fd);
		tap_fd = socket(AF_INET, SOCK_DGRAM, 0);
		if (tap_fd < 0 ||
		    bind(tap_fd, (struct sockaddr *)&any, sizeof(any)) < 0)
			fail("the tap's socket");
	}
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (ldco_userspace_set_workers(workers) < 0) {
		fprintf(stderr, "cannot set %d workers\n", workers);
		return 1;
	}
#ifdef __linux__
	run("tun", false);
#endif
	run("packet interface", true);
	return failures ? 1 : 0;
}
