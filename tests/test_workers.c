// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — what the userspace data plane promises with and without crypto
 * workers: `test_workers <workers>`
 *
 * What is queued when a peer or the engine goes is sent first, a fork()ed
 * child gets errors and no hang, an empty packet keeps a peer alive, and the
 * tun may be replaced.  What came in before a change of routes or peers is
 * judged before it.  The peers' far end is a plain socket of the test's.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Pablo Renero <pablo.renero@cipherscale.com>
 */

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <openssl/evp.h>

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

#define PEER 7
#define PKT_LEN 100
#define HDR 24

static const uint8_t KEY[32] = { 1, 2, 3 };
static const uint8_t TAIL[LDCO_NONCE_TAIL_SIZE] = { 4, 5, 6 };

static int workers;
static ldco_context_t *dco;
static ldco_socket_t *sock;
static struct sockaddr_in far_addr, near_addr;
static int far_fd;
static int nrx, nexpired;
static int nrx_at_ctl, nrx_at_closed; /* packets delivered before these */
static ldco_socket_t *conn; /* accepted */
static struct ldco_peer_stats stats;
static uint8_t last_dst; /* the last byte of the last packet's */
static bool del_in_ctl; /* control_rx deletes the peer */
static bool in_ctl;
static int nfilter, nested; /* the filter's tx: calls, those in control_rx */

static void on_rx(const uint8_t *pkt, size_t len, void *user_data)
{
	(void)len;
	(void)user_data;
	last_dst = pkt[19];
	nrx++;
}

static void on_ctl(ldco_socket_t *s, const uint8_t *pkt, size_t len,
		   const struct sockaddr *src, socklen_t srclen, void *user)
{
	(void)s;
	(void)pkt;
	(void)len;
	(void)src;
	(void)srclen;
	(void)user;
	nrx_at_ctl = nrx;
	if (!del_in_ctl)
		return;
	in_ctl = true;
	CHECK(ldco_del_peer(dco, PEER) == 0);
	in_ctl = false;
}

static enum ldco_wire_verdict on_wire_tx(struct ldco_wire_pkt *pkt, void *user)
{
	(void)pkt;
	(void)user;
	nfilter++;
	nested += in_ctl;
	return LDCO_WIRE_PASS;
}

static void on_accept(ldco_socket_t *listener, ldco_socket_t *s,
		      const struct sockaddr *src, socklen_t srclen, void *user)
{
	(void)listener;
	(void)src;
	(void)srclen;
	(void)user;
	conn = s;
}

/* cppcheck-suppress constParameterCallback ; ldco_callbacks' signature */
static void on_closed(ldco_socket_t *s, int err, void *user)
{
	(void)err;
	(void)user;
	CHECK(s == conn);
	nrx_at_closed = nrx;
}

static void on_del(uint32_t peer_id, ldco_del_peer_reason_t reason, void *user)
{
	(void)user;
	CHECK(peer_id == PEER && reason == LDCO_DEL_PEER_REASON_EXPIRED);
	nexpired++;
}

static void on_stats(uint32_t peer_id, const struct ldco_peer_stats *st,
		     void *user)
{
	(void)peer_id;
	(void)user;
	stats = *st;
}

static void make_pkt(uint8_t *pkt)
{
	memset(pkt, 0, PKT_LEN);
	pkt[0] = 0x45;
	pkt[3] = PKT_LEN;
	memcpy(pkt + 12, (uint8_t[]){ 10, 0, 0, 1 }, 4);
	memcpy(pkt + 16, (uint8_t[]){ 10, 0, 0, 2 }, 4);
}

static void add_peer(void)
{
	struct in_addr ip = { htonl(0x0a000002) };

	CHECK(ldco_new_peer(dco, PEER, PEER, PEER, sock, NULL,
			    (struct sockaddr *)&far_addr, &ip, NULL) == 0);
	CHECK(ldco_new_key(dco, PEER, 0, LDCO_KEY_SLOT_PRIMARY,
			   LDCO_CIPHER_AES_GCM, KEY, sizeof(KEY), TAIL, KEY,
			   sizeof(KEY), TAIL) == 0);
}

/* An engine with one peer, over the tun @fd or, with -1, the packet
 * interface */
static void engine_new(int fd)
{
	static const struct ldco_packet_io io = { .rx = on_rx };
	const struct ldco_callbacks cbs = { .peer_del = on_del,
					    .peer_stats = on_stats,
					    .control_rx = on_ctl,
					    .tcp_accept = on_accept,
					    .socket_closed = on_closed };
	struct sockaddr_storage ss;
	socklen_t len = sizeof(ss);

	ldco_userspace_set_packet_io(fd < 0 ? &io : NULL, NULL);
	ldco_userspace_set_tun_fd(fd);
	dco = ldco_new_userspace("ldcotest0", LDCO_MODE_MP, &cbs, NULL);
	sock = dco ? test_udp_open(dco, 1024 * 1024) : NULL;
	if (!sock || ldco_socket_local(sock, (struct sockaddr *)&ss, &len) < 0) {
		perror("cannot start the engine");
		exit(1);
	}
	near_addr = (struct sockaddr_in){
		.sin_family = AF_INET,
		.sin_port = ss.ss_family == AF_INET6 ?
				    ((struct sockaddr_in6 *)&ss)->sin6_port :
				    ((struct sockaddr_in *)&ss)->sin_port,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	nrx = nexpired = 0;
	nrx_at_ctl = nrx_at_closed = -1;
	conn = NULL;
	add_peer();
}

static void pass(int ms)
{
	struct pollfd pfd = { .fd = ldco_get_fd(dco), .events = POLLIN };

	if (poll(&pfd, 1, ms) > 0)
		CHECK(ldco_process_events(dco) == 0);
}

/* The datagrams at the far end now */
static int far_read(void)
{
	uint8_t pkt[2048];
	int n = 0;

	while (recv(far_fd, pkt, sizeof(pkt), MSG_DONTWAIT) > 0)
		n++;
	return n;
}

/* Hand the engine @n packets, and run it once: it took them all */
static void feed(int n)
{
	uint8_t pkt[PKT_LEN];

	make_pkt(pkt);
	for (int i = 0; i < n; i++)
		CHECK(ldco_userspace_tx(pkt, sizeof(pkt)) == 0);
	pass(1000);
}

static void test_setter(void)
{
	CHECK(ldco_userspace_set_workers(-1) == -EINVAL);
	CHECK(ldco_userspace_set_workers(65) == -EINVAL);
	CHECK(ldco_userspace_set_workers(64) == 0);
	CHECK(ldco_userspace_set_workers(workers) == 0);
}

/* ldco_del_peer() and ldco_free() send what the engine took before, and
 * nothing after. */
static void test_sent_before_gone(void)
{
	for (int settled = 0; settled < 2; settled++) {
		engine_new(-1);
		if (settled) { /* the workers send by themselves from now on */
			feed(1);
			for (int i = 0, n = 0; !n && i < 200; i++) {
				pass(10);
				n = far_read();
			}
		}
		feed(100);
		CHECK(ldco_del_peer(dco, PEER) == 0);
		CHECK(far_read() == 100);
		add_peer();
		feed(100);
		ldco_free(dco);
		CHECK(far_read() == 100);
		usleep(20000);
		CHECK(far_read() == 0);
	}
}

/* A packet of the far end's, with @payload, into @pkt */
static void far_seal(uint8_t *pkt, uint32_t id, const uint8_t *payload, int len)
{
	uint8_t iv[12];
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	int n;

	memcpy(pkt, (uint8_t[]){ 9 << 3, 0, 0, PEER }, 4);
	id = htonl(id);
	memcpy(pkt + 4, &id, 4);
	memcpy(iv, &id, 4);
	memcpy(iv + 4, TAIL, 8);
	CHECK(ctx &&
	      EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, KEY, iv) == 1 &&
	      EVP_EncryptUpdate(ctx, NULL, &n, pkt, 8) == 1 &&
	      EVP_EncryptUpdate(ctx, pkt + HDR, &n, payload, len) == 1 &&
	      EVP_EncryptFinal_ex(ctx, pkt + HDR + n, &n) == 1 &&
	      EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, pkt + 8) == 1);
	EVP_CIPHER_CTX_free(ctx);
}

static void far_send(uint32_t id, const uint8_t *payload, int len)
{
	uint8_t pkt[HDR + PKT_LEN];

	far_seal(pkt, id, payload, len);
	CHECK(sendto(far_fd, pkt, (size_t)(HDR + len), 0,
		     (struct sockaddr *)&near_addr,
		     sizeof(near_addr)) == HDR + len);
}

static void make_far_pkt(uint8_t *pkt)
{
	make_pkt(pkt);
	memcpy(pkt + 12, (uint8_t[]){ 10, 0, 0, 2 }, 4);
	memcpy(pkt + 16, (uint8_t[]){ 10, 0, 0, 1 }, 4);
}

static void send_empty(uint32_t id)
{
	far_send(id, (const uint8_t *)"", 0);
}

/* What came in before a control packet, or before the application deletes
 * the peer, is delivered: here in the control callback at the latest, there
 * by the next pass. */
static void test_received_before(void)
{
	static const uint8_t ctl[] = { 0x38, 1 };
	uint8_t pkt[PKT_LEN];
	int before;

	make_far_pkt(pkt);
	engine_new(-1);
	for (uint32_t id = 1; id <= 50; id++)
		far_send(id, pkt, PKT_LEN);
	CHECK(sendto(far_fd, ctl, sizeof(ctl), 0,
		     (struct sockaddr *)&near_addr, sizeof(near_addr)) > 0);
	for (int i = 0; i < 100 && nrx_at_ctl < 0; i++)
		pass(10);
	CHECK(nrx_at_ctl == 50);

	for (uint32_t id = 51; id <= 100; id++)
		far_send(id, pkt, PKT_LEN);
	pass(1000);
	before = nrx;
	CHECK(ldco_del_peer(dco, PEER) == 0);
	CHECK(nrx == before); /* no callback outside a pass */
	for (int i = 0; i < 200 && nrx < 100; i++)
		pass(10);
	CHECK(nrx == 100);
	ldco_free(dco);
}

/* What came in before a call that changes whose it is, or what it is rewritten
 * to, is not judged by that change. */
static void test_judged_before(void)
{
	struct in_addr net = { htonl(0x0a050000) }, src = { htonl(0x0a050001) };
	struct in_addr local = { htonl(0x0a000009) };
	struct in_addr mine = { htonl(0x0a000001) };
	uint8_t pkt[PKT_LEN];

	for (int change = 0; change < 4; change++) {
		make_far_pkt(pkt);
		if (change != 3)
			memcpy(pkt + 12, &src, 4);
		engine_new(-1);
		CHECK(ldco_peer_set_router(dco, PEER, change == 1) == 0);
		if (change == 0 || change == 2)
			CHECK(ldco_route_add(dco, PEER, &net, NULL, 16) == 0);
		if (change == 3)
			CHECK(ldco_peer_set_snat(dco, PEER, AF_INET, &local,
						 &mine) == 0);
		for (uint32_t id = 1; id <= 50; id++)
			far_send(id, pkt, PKT_LEN);
		pass(1000);
		switch (change) {
		case 0:
			CHECK(ldco_route_del(dco, PEER, &net, NULL, 16) == 0);
			break;
		case 1:
			CHECK(ldco_peer_set_router(dco, PEER, 0) == 0);
			break;
		case 2:
			CHECK(ldco_new_peer(dco, PEER + 1, 1, 1, sock, NULL,
					    (struct sockaddr *)&far_addr, &src,
					    NULL) == 0);
			break;
		case 3:
			CHECK(ldco_peer_set_snat(dco, PEER, AF_INET, NULL,
						 NULL) == 0);
			break;
		}
		for (int i = 0; i < 200 && nrx < 50; i++)
			pass(10);
		CHECK(nrx == 50);
		if (change == 3)
			CHECK(last_dst == 9);
		ldco_free(dco);
	}
}

/* A peer follows its far end to another address, but only for packets that
 * come to its own socket: what it sends leaves from there. */
static void test_float(void)
{
	struct sockaddr_in addr = { .sin_family = AF_INET };
	struct sockaddr_in own;
	struct sockaddr_storage ss;
	socklen_t len = sizeof(ss);
	int other = socket(AF_INET, SOCK_DGRAM, 0), old = far_fd;
	uint8_t pkt[PKT_LEN];
	const ldco_socket_t *s;

	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	CHECK(bind(other, (struct sockaddr *)&addr, sizeof(addr)) == 0);
	make_far_pkt(pkt);
	engine_new(-1);
	own = near_addr;
	s = test_udp_open(dco, 0);
	CHECK(s && ldco_socket_local(s, (struct sockaddr *)&ss, &len) == 0);
	for (int same = 0; same < 2; same++) {
		int to[2] = { 0 }; /* its packets at the old address, the new */

		near_addr = own;
		if (!same)
			near_addr.sin_port =
				ss.ss_family == AF_INET6 ?
					((struct sockaddr_in6 *)&ss)->sin6_port :
					((struct sockaddr_in *)&ss)->sin_port;
		far_fd = other;
		far_send(1 + (uint32_t)same, pkt, PKT_LEN);
		for (int i = 0; i < 200 && nrx <= same; i++)
			pass(10);
		CHECK(nrx == 1 + same);
		feed(1);
		for (int i = 0; i < 200 && !to[0] && !to[1]; i++) {
			pass(10);
			far_fd = old;
			to[0] += far_read();
			far_fd = other;
			to[1] += far_read();
		}
		CHECK(to[same] == 1 && to[!same] == 0);
		far_fd = old;
	}
	ldco_free(dco);
	close(other);
}

/* A filter's tx runs from the event pass alone: not while the application
 * deletes the peer, outside a pass or in another callback. */
static void test_filter_at_delete(void)
{
	static const struct ldco_wire_ops ops = { .size = sizeof(ops),
						  .tx = on_wire_tx };
	static const uint8_t ctl[] = { 0x38, 1 };

	for (int in_pass = 0; in_pass < 2; in_pass++) {
		engine_new(-1);
		CHECK(ldco_socket_set_wire(dco, sock, &ops, NULL) == 0);
		nfilter = nested = 0;
		if (in_pass) {
			del_in_ctl = true;
			CHECK(sendto(far_fd, ctl, sizeof(ctl), 0,
				     (struct sockaddr *)&near_addr,
				     sizeof(near_addr)) > 0);
		}
		feed(40);
		if (in_pass) {
			for (int i = 0; i < 100 && nrx_at_ctl < 0; i++)
				pass(10);
			CHECK(nrx_at_ctl == 0);
			CHECK(nested == 0);
		} else {
			int before = nfilter;

			usleep(20000); /* what is queued is encrypted */
			CHECK(ldco_del_peer(dco, PEER) == 0);
			CHECK(nfilter == before);
		}
		del_in_ctl = false;
		if (!workers)
			CHECK(nfilter == 40);
		ldco_free(dco);
		far_read();
	}
}

/* What a connection brought in is delivered before its end is reported,
 * where the application deletes the peer. */
static void test_data_then_closed(void)
{
	uint8_t pkt[PKT_LEN], buf[50 * (2 + HDR + PKT_LEN)], *p = buf;
	struct sockaddr_in addr = { .sin_family = AF_INET };
	struct in_addr ip = { htonl(0x0a000002) };
	struct sockaddr_storage ss;
	socklen_t len = sizeof(ss);
	const ldco_socket_t *listener;
	int fd = socket(AF_INET, SOCK_STREAM, 0);

	engine_new(-1);
	CHECK(ldco_del_peer(dco, PEER) == 0);
	listener = ldco_tcp_listen(dco, 0);
	if (!listener ||
	    ldco_socket_local(listener, (struct sockaddr *)&ss, &len) < 0) {
		perror("ldco_tcp_listen");
		exit(1);
	}
	addr.sin_port = ss.ss_family == AF_INET6 ?
				((struct sockaddr_in6 *)&ss)->sin6_port :
				((struct sockaddr_in *)&ss)->sin_port;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	CHECK(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
	for (int i = 0; i < 100 && !conn; i++)
		pass(10);
	CHECK(ldco_new_peer(dco, PEER, PEER, PEER, conn, NULL, NULL, &ip,
			    NULL) == 0);
	CHECK(ldco_new_key(dco, PEER, 0, LDCO_KEY_SLOT_PRIMARY,
			   LDCO_CIPHER_AES_GCM, KEY, sizeof(KEY), TAIL, KEY,
			   sizeof(KEY), TAIL) == 0);

	make_far_pkt(pkt);
	for (uint32_t id = 1; id <= 50; id++) {
		*p++ = 0;
		*p++ = HDR + PKT_LEN;
		far_seal(p, id, pkt, PKT_LEN);
		p += HDR + PKT_LEN;
	}
	CHECK(send(fd, buf, sizeof(buf), 0) == (ssize_t)sizeof(buf));
	close(fd);
	usleep(20000);
	for (int i = 0; i < 100 && nrx_at_closed < 0; i++)
		pass(10);
	CHECK(nrx_at_closed == 50);
	ldco_free(dco);
}

/* An authenticated packet with nothing in it is not delivered, but counts:
 * the peer lives. */
static void test_empty_packet(void)
{
	uint32_t id = 0;

	engine_new(-1);
	CHECK(ldco_set_peer(dco, PEER, 0, 2, 0) == 0);
	for (int i = 0; i < 35; i++) {
		send_empty(++id);
		pass(100);
		usleep(100000);
	}
	pass(100);
	CHECK(nexpired == 0);
	CHECK(nrx == 0);
	CHECK(ldco_get_peer_stats(dco, PEER) == 0);
	CHECK(stats.link_rx_packets >= id - 1);
	CHECK(stats.link_rx_bytes == stats.link_rx_packets * HDR);
	/* without them it does not */
	for (int i = 0; i < 40 && !nexpired; i++)
		pass(100);
	CHECK(nexpired == 1);
	ldco_free(dco);
}

/* A packet id counts once, in any order, unless it is far behind. */
static void test_replay(void)
{
	static const uint32_t ids[] = { 5, 5, 3, 3, 300, 30, 299, 300 };

	engine_new(-1);
	for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); i++)
		send_empty(ids[i]);
	/* until they are counted, and a little longer for one too many */
	for (int i = 0, more = 10; i < 500 && more; i++) {
		pass(10);
		CHECK(ldco_get_peer_stats(dco, PEER) == 0);
		more -= stats.link_rx_packets >= 4;
	}
	CHECK(stats.link_rx_packets == 4);
	ldco_free(dco);
}

#define CHILD(cond)                                                       \
	do {                                                              \
		if (!(cond)) {                                            \
			fprintf(stderr, "child: %s failed\n", #cond);     \
			_exit(1);                                         \
		}                                                         \
	} while (0)

static void child(void)
{
	struct in_addr ip = { htonl(0x0a000003) };
	uint8_t ctl[] = { 0x38 };
	int want = workers ? -ECHILD : 0;

	alarm(10); /* a hang is a failure */
	if (workers)
		CHILD(ldco_process_events(dco) == -ECHILD);
	CHILD(ldco_set_peer(dco, PEER, 1, 2, 0) == want);
	CHILD(ldco_route_add(dco, PEER, &ip, NULL, 32) == want);
	CHILD(ldco_route_del(dco, PEER, &ip, NULL, 32) == want);
	CHILD(ldco_peer_set_router(dco, PEER, 1) == want);
	CHILD(ldco_get_peer_stats(dco, PEER) == want);
	CHILD(ldco_get_all_peer_stats(dco) == want);
	CHILD(ldco_new_key(dco, PEER, 1, LDCO_KEY_SLOT_SECONDARY,
			   LDCO_CIPHER_AES_GCM, KEY, sizeof(KEY), TAIL, KEY,
			   sizeof(KEY), TAIL) == want);
	CHILD(ldco_swap_keys(dco, PEER) == want);
	CHILD(ldco_del_key(dco, PEER, LDCO_KEY_SLOT_SECONDARY) == want);
	CHILD(ldco_socket_send(dco, sock, ctl, sizeof(ctl),
			       (struct sockaddr *)&far_addr,
			       sizeof(far_addr)) == want);
	CHILD(ldco_del_peer(dco, PEER) == want);
	CHILD(ldco_new_peer(dco, PEER, PEER, PEER, sock, NULL,
			    (struct sockaddr *)&far_addr, &ip, NULL) == want);
	if (workers) {
		errno = 0;
		CHILD(!ldco_udp_open(dco, 0, 0) && errno == ECHILD);
		CHILD(ldco_socket_close(dco, sock) == -ECHILD);
		CHILD(ldco_userspace_tx(ctl, sizeof(ctl)) == -ECHILD);
	}
	ldco_free(dco);
	_exit(0);
}

/* A child has no workers: with them the calls fail, and without them they
 * do what they did.  Neither hangs, nor harms the parent. */
static void test_fork(void)
{
	int status = -1;
	pid_t pid;

	engine_new(-1);
	feed(10);
	fflush(NULL);
	pid = fork();
	if (pid == 0)
		child();
	CHECK(pid > 0 && waitpid(pid, &status, 0) == pid);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);

	far_read();
	feed(10);
	CHECK(ldco_del_peer(dco, PEER) == 0);
	CHECK(far_read() >= 10);
	ldco_free(dco);
}

#ifdef __linux__
/* A new tun takes the place of the old one, which is closed. */
static void test_new_tun(void)
{
	uint8_t pkt[PKT_LEN];
	int old[2], new[2];
	int n = 0;

	make_pkt(pkt);
	if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, old) < 0 ||
	    socketpair(AF_UNIX, SOCK_SEQPACKET, 0, new) < 0) {
		perror("socketpair");
		exit(1);
	}
	engine_new(old[0]);
	CHECK(write(old[1], pkt, sizeof(pkt)) == PKT_LEN);
	for (int i = 0; i < 100 && !n; i++) {
		pass(10);
		n = far_read();
	}
	CHECK(n == 1);

	CHECK(ldco_userspace_attach_tun_fd(new[0]) == 0);
	/* closed at once, or when the workers' reader looks up */
	for (n = 0; n < 200 &&
		    send(old[1], pkt, sizeof(pkt), MSG_NOSIGNAL) >= 0; n++)
		usleep(5000);
	CHECK(n < 200);
	far_read();
	CHECK(write(new[1], pkt, sizeof(pkt)) == PKT_LEN);
	n = 0;
	for (int i = 0; i < 100 && !n; i++) {
		pass(10);
		n = far_read();
	}
	CHECK(n == 1);
	ldco_free(dco);
	CHECK(send(new[1], pkt, sizeof(pkt), MSG_NOSIGNAL) < 0);
	close(old[1]);
	close(new[1]);
}
#endif

int main(int argc, char **argv)
{
	socklen_t len = sizeof(far_addr);
	int size = 1024 * 1024;

	workers = argc > 1 ? atoi(argv[1]) : 0;
	far_addr.sin_family = AF_INET;
	far_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	far_fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (far_fd < 0 ||
	    bind(far_fd, (struct sockaddr *)&far_addr, sizeof(far_addr)) < 0 ||
	    getsockname(far_fd, (struct sockaddr *)&far_addr, &len) < 0) {
		perror("the far end's socket");
		return 1;
	}
	setsockopt(far_fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));

	struct {
		const char *name;
		void (*fn)(void);
	} tests[] = {
		{ "setter", test_setter },
		{ "sent_before_gone", test_sent_before_gone },
		{ "received_before", test_received_before },
		{ "judged_before", test_judged_before },
		{ "float", test_float },
		{ "filter_at_delete", test_filter_at_delete },
		{ "data_then_closed", test_data_then_closed },
		{ "empty_packet", test_empty_packet },
		{ "replay", test_replay },
		{ "fork", test_fork },
#ifdef __linux__
		{ "new_tun", test_new_tun },
#endif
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
