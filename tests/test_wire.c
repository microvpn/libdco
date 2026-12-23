// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — tests for wire filters
 *
 * As test_packet_io.c, one context holds both ends of a tunnel: peer 1 on
 * socket a, peer 2 on socket b (two UDP sockets, or a TCP connection and
 * the one its listener accepted).  A packet handed in for 10.0.0.1 leaves
 * encrypted from a, crosses the loopback and comes out of the packet
 * interface through peer 2.  Filters sit on a and b.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "libdco.h"
#include "wire_examples.h"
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
#define CTL_LEN 32
#define MAX_CTL 64
#define MAX_KEPT 64

/* One filter's state and what it saw */
struct filt {
	uint8_t key; /* XOR */
	int ntx, nrx, nattach, ndetach, ntick;
	int tx_data, tx_ctl; /* tx calls on data and control packets */
	uint32_t data_peer, ctl_peer; /* peer_id tx saw on each */
	int tick_ms; /* what tick returns */
	long first_tick_ms; /* after attach */
	long attach_at;
	/* kept packets, sent from tick */
	bool steal;
	bool no_peer; /* send them with LDCO_WIRE_NO_PEER */
	int nkept;
	struct {
		uint8_t pkt[PKT_LEN + 64];
		size_t len;
		uint32_t peer;
		struct sockaddr_storage dst;
		socklen_t dstlen;
	} kept[MAX_KEPT];
	ldco_socket_t *sock;
};

/* What the context's callbacks saw */
struct state {
	ldco_context_t *dco;
	int nrx, nbad; /* from the packet interface */
	uint32_t next_seq, tx_seq;
	int nctl;
	struct {
		ldco_socket_t *sock;
		uint8_t pkt[CTL_LEN];
		size_t len;
	} ctl[MAX_CTL];
	int in_ctl, nested; /* control_rx depth, times it nested */
	bool deliver_in_ctl; /* deliver a copy from inside control_rx */
	/* send the packet on from inside control_rx, once */
	ldco_socket_t *fwd_sock;
	struct sockaddr_storage fwd_to;
	int naccepted;
	ldco_socket_t *accepted[8];
	int nclosed;
	int nfloat;
	struct ldco_peer_stats stats[3];
	/* a relay: what a's filter sends there goes on to b */
	int relay_fd;
	struct sockaddr_storage relay_to;
};

static struct state g;

static long now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* An IPv4 packet from 10.0.0.2 to 10.0.0.1 carrying @seq */
static void make_pkt(uint8_t *pkt, uint32_t seq)
{
	memset(pkt, 0, PKT_LEN);
	pkt[0] = 0x45;
	pkt[2] = PKT_LEN >> 8;
	pkt[3] = PKT_LEN & 0xff;
	pkt[8] = 64;
	pkt[9] = 253;
	memcpy(pkt + 12, (uint8_t[]){ 10, 0, 0, 2 }, 4);
	memcpy(pkt + 16, (uint8_t[]){ 10, 0, 0, 1 }, 4);
	for (int i = 0; i < 4; i++)
		pkt[20 + i] = (uint8_t)(seq >> (24 - 8 * i));
	for (int i = 24; i < PKT_LEN; i++)
		pkt[i] = (uint8_t)(seq + (uint32_t)i);
}

/* A control packet: P_CONTROL_HARD_RESET_CLIENT_V2, then @tag */
static void make_ctl(uint8_t *pkt, uint8_t tag)
{
	pkt[0] = 7 << 3;
	for (int i = 1; i < CTL_LEN; i++)
		pkt[i] = (uint8_t)(tag + i);
}

static void on_rx(const uint8_t *pkt, size_t len, void *user_data)
{
	uint8_t want[PKT_LEN];

	(void)user_data;
	make_pkt(want, g.next_seq++);
	if (len != PKT_LEN || memcmp(pkt, want, PKT_LEN) != 0)
		g.nbad++;
	g.nrx++;
}

static const struct ldco_packet_io PACKET_IO = { .rx = on_rx };

static void on_control_rx(ldco_socket_t *sock, const uint8_t *pkt, size_t len,
			  const struct sockaddr *src, socklen_t srclen,
			  void *user_data)
{
	(void)user_data;
	if (g.in_ctl++)
		g.nested++;
	if (g.nctl < MAX_CTL) {
		g.ctl[g.nctl].sock = sock;
		g.ctl[g.nctl].len = len;
		memcpy(g.ctl[g.nctl].pkt, pkt, len < CTL_LEN ? len : CTL_LEN);
		g.nctl++;
	}
	if (g.fwd_sock) {
		ldco_socket_t *fs = g.fwd_sock;

		g.fwd_sock = NULL;
		CHECK(ldco_socket_send(g.dco, fs, pkt, len,
				       (struct sockaddr *)&g.fwd_to,
				       sizeof(struct sockaddr_in6)) == 0);
	}
	if (g.deliver_in_ctl) {
		g.deliver_in_ctl = false;
		CHECK(ldco_wire_deliver(g.dco, sock, pkt, len, src, srclen) ==
		      0);
	}
	g.in_ctl--;
}

static void on_tcp_accept(ldco_socket_t *listener, ldco_socket_t *conn,
			  const struct sockaddr *src, socklen_t srclen,
			  void *user_data)
{
	(void)listener;
	(void)src;
	(void)srclen;
	(void)user_data;
	if (g.naccepted < 8)
		g.accepted[g.naccepted++] = conn;
}

static void on_socket_closed(ldco_socket_t *sock, int err, void *user_data)
{
	(void)sock;
	(void)err;
	(void)user_data;
	g.nclosed++;
}

static void on_peer_float(uint32_t peer_id, const struct sockaddr *addr,
			  socklen_t addrlen, void *user_data)
{
	(void)peer_id;
	(void)addr;
	(void)addrlen;
	(void)user_data;
	g.nfloat++;
}

static void on_peer_stats(uint32_t peer_id, const struct ldco_peer_stats *s,
			  void *user_data)
{
	(void)user_data;
	if (peer_id < 3)
		g.stats[peer_id] = *s;
}

/* Hand what reached the relay on to its destination */
static void relay_pump(void)
{
	uint8_t buf[2048];
	ssize_t n;

	if (g.relay_fd < 0)
		return;
	while ((n = recv(g.relay_fd, buf, sizeof(buf), MSG_DONTWAIT)) > 0)
		sendto(g.relay_fd, buf, (size_t)n, 0,
		       (struct sockaddr *)&g.relay_to, sizeof(struct sockaddr_in6));
}

/* Run the loop until *@count reaches @want (NULL: never) or @ms pass */
static void pump(const int *count, int want, int ms)
{
	long end = now_ms() + ms;

	while (!count || *count < want) {
		long left = end - now_ms();

		if (left <= 0)
			return;

		struct pollfd pfd[2] = {
			{ .fd = ldco_get_fd(g.dco), .events = POLLIN },
			{ .fd = g.relay_fd, .events = POLLIN },
		};

		if (poll(pfd, g.relay_fd >= 0 ? 2 : 1, (int)left) > 0) {
			relay_pump();
			ldco_process_events(g.dco);
		}
	}
}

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

/* A plain socket on the loopback, outside the library */
static int raw_socket(struct sockaddr_storage *addr)
{
	struct sockaddr_in6 sa = { .sin6_family = AF_INET6,
				   .sin6_addr = IN6ADDR_LOOPBACK_INIT };
	socklen_t sl = sizeof(*addr);
	int fd = socket(AF_INET6, SOCK_DGRAM, 0);

	if (fd < 0 || fcntl(fd, F_SETFL, O_NONBLOCK) < 0 || bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0 ||
	    getsockname(fd, (struct sockaddr *)addr, &sl) < 0) {
		perror("raw socket");
		exit(1);
	}
	return fd;
}

static void ctx_new(void)
{
	struct ldco_callbacks cbs = {
		.control_rx = on_control_rx,
		.tcp_accept = on_tcp_accept,
		.socket_closed = on_socket_closed,
		.peer_float = on_peer_float,
		.peer_stats = on_peer_stats,
	};

	memset(&g, 0, sizeof(g));
	g.relay_fd = -1;
	ldco_userspace_set_packet_io(&PACKET_IO, NULL);
	g.dco = ldco_new_userspace("ldcowire0", LDCO_MODE_MP, &cbs, NULL);
	if (!g.dco) {
		fprintf(stderr, "ldco_new_userspace: %s\n", strerror(errno));
		exit(1);
	}
}

static void ctx_free(void)
{
	ldco_free(g.dco);
	if (g.relay_fd >= 0)
		close(g.relay_fd);
	g.relay_fd = -1;
}

/* Peers 1 on @a and 2 on @b, each with the other's address unless TCP */
static void add_peers(ldco_socket_t *a, ldco_socket_t *b, bool tcp)
{
	static const uint8_t key_a[32] = { 0xa1, 2, 3, 4, 5, 6, 7, 8 };
	static const uint8_t key_b[32] = { 0xb1, 2, 3, 4, 5, 6, 7, 8 };
	static const uint8_t tail_a[LDCO_NONCE_TAIL_SIZE] = { 0xa2, 1 };
	static const uint8_t tail_b[LDCO_NONCE_TAIL_SIZE] = { 0xb2, 1 };
	struct in_addr ip1 = { htonl(0x0a000001) };
	struct in_addr ip2 = { htonl(0x0a000002) };
	struct sockaddr_storage addr_a, addr_b;

	if (!tcp) {
		local_addr(a, &addr_a);
		local_addr(b, &addr_b);
	}
	if (ldco_new_peer(g.dco, 1, 5, 6, a, NULL,
			  tcp ? NULL : (struct sockaddr *)&addr_b, &ip1,
			  NULL) < 0 ||
	    ldco_new_peer(g.dco, 2, 6, 5, b, NULL,
			  tcp ? NULL : (struct sockaddr *)&addr_a, &ip2,
			  NULL) < 0 ||
	    ldco_new_key(g.dco, 1, 0, LDCO_KEY_SLOT_PRIMARY,
			 LDCO_CIPHER_AES_GCM, key_a, sizeof(key_a), tail_a,
			 key_b, sizeof(key_b), tail_b) < 0 ||
	    ldco_new_key(g.dco, 2, 0, LDCO_KEY_SLOT_PRIMARY,
			 LDCO_CIPHER_AES_GCM, key_b, sizeof(key_b), tail_b,
			 key_a, sizeof(key_a), tail_a) < 0) {
		fprintf(stderr, "cannot set the tunnel up\n");
		exit(1);
	}
}

static void send_data(int n)
{
	uint8_t pkt[PKT_LEN];

	for (int i = 0; i < n; i++) {
		make_pkt(pkt, g.tx_seq++);
		CHECK(ldco_userspace_tx(pkt, sizeof(pkt)) == 0);
	}
}

static void get_stats(uint32_t peer_id)
{
	CHECK(ldco_get_peer_stats(g.dco, peer_id) == 0);
}

/* ------------------------------------------------------------------ */
/* Filters                                                              */
/* ------------------------------------------------------------------ */

static void xor_bytes(struct ldco_wire_pkt *p, uint8_t key)
{
	for (size_t i = 0; i < p->len; i++)
		p->data[i] ^= key;
}

static enum ldco_wire_verdict f_tx(struct ldco_wire_pkt *p, void *user)
{
	struct filt *f = user;

	f->ntx++;
	if (p->is_data) {
		f->tx_data++;
		f->data_peer = p->peer_id;
	} else {
		f->tx_ctl++;
		f->ctl_peer = p->peer_id;
	}
	xor_bytes(p, f->key);
	if (f->steal && p->is_data && f->nkept < MAX_KEPT) {
		memcpy(f->kept[f->nkept].pkt, p->data, p->len);
		f->kept[f->nkept].len = p->len;
		f->kept[f->nkept].peer = f->no_peer ? LDCO_WIRE_NO_PEER :
						      p->peer_id;
		memcpy(&f->kept[f->nkept].dst, &p->addr, p->addrlen);
		f->kept[f->nkept].dstlen = p->addrlen;
		f->nkept++;
		return LDCO_WIRE_STOLEN;
	}
	return LDCO_WIRE_PASS;
}

static enum ldco_wire_verdict f_rx(struct ldco_wire_pkt *p, void *user)
{
	struct filt *f = user;

	f->nrx++;
	xor_bytes(p, f->key);
	return LDCO_WIRE_PASS;
}

static int f_attach(ldco_socket_t *sock, void *attach_user, void **user)
{
	struct filt *f = attach_user;

	f->nattach++;
	f->attach_at = now_ms();
	f->sock = sock;
	*user = f;
	return 0;
}

/* Through the host table only, as a plugin would */
static int f_tick(void *user)
{
	struct filt *f = user;
	const struct ldco_wire_host *h = ldco_wire_host();

	if (!f->ntick++)
		f->first_tick_ms = now_ms() - f->attach_at;
	for (int i = 0; i < f->nkept; i++)
		CHECK(h->send(h->socket_context(f->sock), f->sock,
			      f->kept[i].peer, f->kept[i].pkt, f->kept[i].len,
			      (struct sockaddr *)&f->kept[i].dst,
			      f->kept[i].dstlen) == 0);
	f->nkept = 0;
	return f->tick_ms;
}

static void f_detach(void *user)
{
	struct filt *f = user;

	f->ndetach++;
}

static const struct ldco_wire_ops XOR = {
	.size = sizeof(struct ldco_wire_ops),
	.max_overhead = 0,
	.attach = f_attach,
	.tx = f_tx,
	.rx = f_rx,
	.tick = f_tick,
	.detach = f_detach,
};

/* Two UDP sockets with @fa and @fb (NULL: none) and the peers on them */
static void udp_tunnel(struct filt *fa, struct filt *fb, ldco_socket_t **pa,
		       ldco_socket_t **pb)
{
	ldco_socket_t *a = ldco_udp_open(g.dco, 0, 0);
	ldco_socket_t *b = ldco_udp_open(g.dco, 0, 0);

	CHECK(a && b);
	if (fa)
		CHECK(ldco_socket_set_wire(g.dco, a, &XOR, fa) == 0);
	if (fb)
		CHECK(ldco_socket_set_wire(g.dco, b, &XOR, fb) == 0);
	add_peers(a, b, false);
	*pa = a;
	*pb = b;
}

/* ------------------------------------------------------------------ */
/* Tests                                                                */
/* ------------------------------------------------------------------ */

/* The same filter both ends: data and control get through, scrambled on
 * the wire */
static void test_xor_both(void)
{
	struct filt fa = { .key = 0x5a, .tick_ms = -1 };
	struct filt fb = { .key = 0x5a, .tick_ms = -1 };
	struct sockaddr_storage raw_addr, addr_b;
	ldco_socket_t *a, *b;
	uint8_t ctl[CTL_LEN], seen[CTL_LEN];
	int raw;

	ctx_new();
	udp_tunnel(&fa, &fb, &a, &b);
	CHECK(fa.nattach == 1 && fb.nattach == 1);
	CHECK(ldco_socket_wire_overhead(a) == 0);

	send_data(20);
	pump(&g.nrx, 20, 2000);
	CHECK(g.nrx == 20 && g.nbad == 0);
	CHECK(fa.tx_data >= 20 && fa.data_peer == 1);
	CHECK(fb.nrx >= 20);

	local_addr(b, &addr_b);
	make_ctl(ctl, 1);
	CHECK(ldco_socket_send(g.dco, a, ctl, sizeof(ctl),
			       (struct sockaddr *)&addr_b,
			       sizeof(addr_b)) == 0);
	pump(&g.nctl, 1, 2000);
	CHECK(g.nctl == 1 && g.ctl[0].sock == b && g.ctl[0].len == CTL_LEN &&
	      memcmp(g.ctl[0].pkt, ctl, CTL_LEN) == 0);
	CHECK(fa.tx_ctl == 1 && fa.ctl_peer == LDCO_WIRE_NO_PEER);

	/* what goes on the wire */
	raw = raw_socket(&raw_addr);
	CHECK(ldco_socket_send(g.dco, a, ctl, sizeof(ctl),
			       (struct sockaddr *)&raw_addr,
			       sizeof(raw_addr)) == 0);
	usleep(50000);
	CHECK(recv(raw, seen, sizeof(seen), MSG_DONTWAIT) == CTL_LEN);
	for (int i = 0; i < CTL_LEN; i++)
		CHECK(seen[i] == (ctl[i] ^ 0x5a));
	close(raw);

	ctx_free();
	CHECK(fa.ndetach == 1 && fb.ndetach == 1);
}

/* A filter at one end only: nothing gets through */
static void test_xor_one_end(void)
{
	struct filt fa = { .key = 0x5a, .tick_ms = -1 };
	struct sockaddr_storage addr_b;
	ldco_socket_t *a, *b;
	uint8_t ctl[CTL_LEN];

	ctx_new();
	udp_tunnel(&fa, NULL, &a, &b);
	send_data(10);
	local_addr(b, &addr_b);
	make_ctl(ctl, 2);
	CHECK(ldco_socket_send(g.dco, a, ctl, sizeof(ctl),
			       (struct sockaddr *)&addr_b,
			       sizeof(addr_b)) == 0);
	pump(NULL, 0, 300);
	CHECK(g.nrx == 0);
	for (int i = 0; i < g.nctl; i++)
		CHECK(memcmp(g.ctl[i].pkt, ctl, CTL_LEN) != 0);
	ctx_free();
}

static int refuse_attach(ldco_socket_t *sock, void *attach_user, void **user)
{
	(void)sock;
	(void)attach_user;
	(void)user;
	return -EPERM;
}

static int null_attach(ldco_socket_t *sock, void *attach_user, void **user)
{
	(void)sock;
	(void)attach_user;
	*user = NULL;
	return 0;
}

static int not_null;
static void *null_seen = &not_null;

static enum ldco_wire_verdict null_tx(struct ldco_wire_pkt *p, void *user)
{
	(void)p;
	null_seen = user;
	return LDCO_WIRE_PASS;
}

static enum ldco_wire_verdict crash_tx(struct ldco_wire_pkt *p, void *user)
{
	(void)p;
	(void)user;
	abort();
}

/* What ldco_socket_set_wire() refuses, and what it takes */
static void test_set_wire(void)
{
	struct filt f = { .tick_ms = -1 };
	struct ldco_wire_ops ops = XOR;
	struct sockaddr_storage addr;
	ldco_socket_t *s;
	uint8_t ctl[CTL_LEN];

	ctx_new();
	s = ldco_udp_open(g.dco, 0, 0);

	ops.max_overhead = LDCO_WIRE_MAX_OVERHEAD + 1;
	CHECK(ldco_socket_set_wire(g.dco, s, &ops, &f) == -EINVAL);
	ops = XOR;
	ops.size = offsetof(struct ldco_wire_ops, rx);
	CHECK(ldco_socket_set_wire(g.dco, s, &ops, &f) == -EINVAL);
	ops.size = sizeof(ops) + 8;
	CHECK(ldco_socket_set_wire(g.dco, s, &ops, &f) == -EINVAL);
	CHECK(f.nattach == 0);

	ops = XOR;
	ops.attach = refuse_attach;
	CHECK(ldco_socket_set_wire(g.dco, s, &ops, &f) == -EPERM);

	/* this layout only */
	ops = XOR;
	ops.size = offsetof(struct ldco_wire_ops, tick);
	CHECK(ldco_socket_set_wire(g.dco, s, &ops, &f) == -EINVAL);
	CHECK(f.nattach == 0);
	/* removed: no detach to call */
	ops = XOR;
	ops.tick = NULL;
	ops.detach = NULL;
	CHECK(ldco_socket_set_wire(g.dco, s, &ops, &f) == 0);
	CHECK(f.nattach == 1);
	CHECK(ldco_socket_set_wire(g.dco, s, NULL, NULL) == 0);
	CHECK(f.ndetach == 0);

	/* NULL state kept; the caller's ops copied */
	ops = XOR;
	ops.attach = null_attach;
	ops.tx = null_tx;
	ops.tick = NULL;
	ops.detach = NULL;
	CHECK(ldco_socket_set_wire(g.dco, s, &ops, &f) == 0);
	ops.tx = crash_tx;
	local_addr(s, &addr);
	make_ctl(ctl, 3);
	CHECK(ldco_socket_send(g.dco, s, ctl, sizeof(ctl),
			       (struct sockaddr *)&addr, sizeof(addr)) == 0);
	CHECK(null_seen == NULL);

	/* it has carried traffic */
	CHECK(ldco_socket_set_wire(g.dco, s, &XOR, &f) == -EBUSY);
	CHECK(ldco_socket_set_wire(g.dco, s, NULL, NULL) == -EBUSY);
	ctx_free();
}

static int escape_mode;

static enum ldco_wire_verdict escape_tx(struct ldco_wire_pkt *p, void *user)
{
	(void)user;
	if (escape_mode == 0)
		p->data -= p->headroom + 1; /* before the buffer */
	else if (escape_mode == 1)
		p->len += p->tailroom + 1; /* past it */
	else
		p->len += 8; /* more than max_overhead, 4 */
	return LDCO_WIRE_PASS;
}

static enum ldco_wire_verdict grow_rx(struct ldco_wire_pkt *p, void *user)
{
	(void)user;
	p->len += 1; /* into the next datagram */
	return LDCO_WIRE_PASS;
}

/* A filter that returns a packet outside its buffer: dropped */
static void test_bad_filter(void)
{
	struct ldco_wire_ops tx_ops = {
		.size = sizeof(tx_ops),
		.max_overhead = 4,
		.tx = escape_tx,
	};
	struct ldco_wire_ops rx_ops = {
		.size = sizeof(rx_ops),
		.rx = grow_rx,
	};

	for (int mode = 0; mode < 3; mode++) {
		ldco_socket_t *a, *b;

		ctx_new();
		a = ldco_udp_open(g.dco, 0, 0);
		b = ldco_udp_open(g.dco, 0, 0);
		escape_mode = mode;
		CHECK(ldco_socket_set_wire(g.dco, a, &tx_ops, NULL) == 0);
		add_peers(a, b, false);
		send_data(5);
		pump(NULL, 0, 200);
		CHECK(g.nrx == 0);
		get_stats(1);
		CHECK(g.stats[1].link_tx_packets == 0);
		ctx_free();
	}

	ldco_socket_t *a, *b;
	struct sockaddr_storage addr_b;
	uint8_t ctl[CTL_LEN];

	ctx_new();
	a = ldco_udp_open(g.dco, 0, 0);
	b = ldco_udp_open(g.dco, 0, 0);
	CHECK(ldco_socket_set_wire(g.dco, b, &rx_ops, NULL) == 0);
	local_addr(b, &addr_b);
	make_ctl(ctl, 7);
	CHECK(ldco_socket_send(g.dco, a, ctl, sizeof(ctl),
			       (struct sockaddr *)&addr_b,
			       sizeof(addr_b)) == 0);
	pump(NULL, 0, 200);
	CHECK(g.nctl == 0);
	ctx_free();
}

/* Data packets kept and sent later from tick land on the peer's counters,
 * or on none */
static void test_steal(void)
{
	for (int no_peer = 0; no_peer < 2; no_peer++) {
		struct filt fa = { .key = 0x11, .steal = true, .tick_ms = 20,
				   .no_peer = no_peer };
		struct filt fb = { .key = 0x11, .tick_ms = -1 };
		ldco_socket_t *a, *b;

		ctx_new();
		udp_tunnel(&fa, &fb, &a, &b);
		send_data(10);
		pump(&g.nrx, 10, 3000);
		CHECK(g.nrx == 10 && g.nbad == 0);
		get_stats(1);
		CHECK(g.stats[1].link_tx_packets == (no_peer ? 0 : 10));
		ctx_free();
	}
}

static enum ldco_wire_verdict deliver_rx(struct ldco_wire_pkt *p, void *user)
{
	(void)user;
	xor_bytes(p, 0x22);
	/* twice, from inside rx: queued, handled when it returns */
	for (int i = 0; i < 2; i++)
		CHECK(ldco_wire_deliver(g.dco, p->sock, p->data, p->len,
					(struct sockaddr *)&p->addr,
					p->addrlen) == 0);
	return LDCO_WIRE_STOLEN;
}

static bool marker_long; /* the marker's address with the storage's size */

static enum ldco_wire_verdict marker_tx(struct ldco_wire_pkt *p, void *user)
{
	static const uint8_t marker[4] = { 0xee, 0xee, 0xee, 0xee };

	(void)user;
	if (!p->is_data)
		CHECK(ldco_wire_send(g.dco, p->sock, LDCO_WIRE_NO_PEER, marker,
				     sizeof(marker),
				     (struct sockaddr *)&p->addr,
				     marker_long ? sizeof(p->addr) :
						   p->addrlen) == 0);
	return LDCO_WIRE_PASS;
}

/* Deliveries from rx and from control_rx do not nest; a send from tx goes
 * first */
static void test_reentry(void)
{
	struct filt fa = { .key = 0x22, .tick_ms = -1 };
	struct ldco_wire_ops ops = { .size = sizeof(ops), .rx = deliver_rx };
	struct ldco_wire_ops mops = { .size = sizeof(mops), .tx = marker_tx };
	struct sockaddr_storage addr_b, raw_addr;
	ldco_socket_t *a, *b, *c;
	uint8_t ctl[CTL_LEN], seen[CTL_LEN];

	ctx_new();
	a = ldco_udp_open(g.dco, 0, 0);
	b = ldco_udp_open(g.dco, 0, 0);
	CHECK(ldco_socket_set_wire(g.dco, a, &XOR, &fa) == 0);
	CHECK(ldco_socket_set_wire(g.dco, b, &ops, NULL) == 0);
	local_addr(b, &addr_b);
	make_ctl(ctl, 4);
	g.deliver_in_ctl = true;
	CHECK(ldco_socket_send(g.dco, a, ctl, sizeof(ctl),
			       (struct sockaddr *)&addr_b,
			       sizeof(addr_b)) == 0);
	pump(&g.nctl, 3, 2000);
	/* two from rx, one more from the first control_rx */
	CHECK(g.nctl == 3 && g.nested == 0);
	for (int i = 0; i < g.nctl; i++)
		CHECK(memcmp(g.ctl[i].pkt, ctl, CTL_LEN) == 0);
	ctx_free();

	/* a delivery after its socket closed, and one queued before */
	ctx_new();
	c = ldco_udp_open(g.dco, 0, 0);
	local_addr(c, &addr_b);
	CHECK(ldco_wire_deliver(g.dco, c, ctl, sizeof(ctl),
				(struct sockaddr *)&addr_b,
				sizeof(struct sockaddr_in6)) == 0);
	CHECK(ldco_socket_close(g.dco, c) == 0);
	c = ldco_udp_open(g.dco, 0, 0); /* the same slot */
	CHECK(ldco_wire_deliver(g.dco, c, ctl, sizeof(ctl), NULL, 0) ==
	      -EINVAL);
	CHECK(ldco_socket_close(g.dco, c) == 0);
	CHECK(ldco_wire_deliver(g.dco, c, ctl, sizeof(ctl),
				(struct sockaddr *)&addr_b,
				sizeof(addr_b)) == -EBADF);
	pump(NULL, 0, 100);
	CHECK(g.nctl == 0);
	ctx_free();

	/* ldco_wire_send() from tx, inside a pass, goes before the packet,
	 * whatever address length it is given */
	for (int lng = 0; lng < 2; lng++) {
		marker_long = lng;
		ctx_new();
		a = ldco_udp_open(g.dco, 0, 0);
		b = ldco_udp_open(g.dco, 0, 0);
		CHECK(ldco_socket_set_wire(g.dco, a, &mops, NULL) == 0);
		int raw = raw_socket(&raw_addr);

		g.fwd_sock = a;
		memcpy(&g.fwd_to, &raw_addr, sizeof(raw_addr));
		local_addr(b, &addr_b);
		CHECK(sendto(raw, ctl, sizeof(ctl), 0, (struct sockaddr *)&addr_b,
			     sizeof(struct sockaddr_in6)) == CTL_LEN);
		pump(&g.nctl, 1, 2000);
		CHECK(g.fwd_sock == NULL);
		usleep(50000);
		CHECK(recv(raw, seen, sizeof(seen), MSG_DONTWAIT) == 4 &&
		      seen[0] == 0xee);
		CHECK(recv(raw, seen, sizeof(seen), MSG_DONTWAIT) == CTL_LEN &&
		      seen[0] == ctl[0]);
		close(raw);
		ctx_free();

	}
	marker_long = false;
}

/* What a filter does wrong, refuses or keeps never reaches the wire or
 * control_rx; closing a socket from a callback is safe */
static int hole_mode;
static int hole_detached;

static enum ldco_wire_verdict hole_tx(struct ldco_wire_pkt *p, void *user)
{
	(void)user;
	switch (hole_mode) {
	case 0:
		return LDCO_WIRE_DROP;
	case 1:
		return (enum ldco_wire_verdict)42;
	case 2:
		p->addr.ss_family = AF_UNIX;
		return LDCO_WIRE_PASS;
	default:
		CHECK(ldco_socket_close(g.dco, p->sock) == 0);
		return LDCO_WIRE_PASS;
	}
}

static enum ldco_wire_verdict hole_rx(struct ldco_wire_pkt *p, void *user)
{
	(void)p;
	(void)user;
	return hole_mode ? LDCO_WIRE_STOLEN : LDCO_WIRE_DROP;
}

static int hole_attach(ldco_socket_t *sock, void *attach_user, void **user)
{
	(void)attach_user;
	*user = &hole_detached;
	if (hole_mode == 4)
		CHECK(ldco_socket_close(g.dco, sock) == 0);
	return 0;
}

static ldco_socket_t *hole_sock;

/* cppcheck-suppress constParameterCallback ; the ops' signature */
static void hole_detach(void *user)
{
	CHECK(user == &hole_detached);
	hole_detached++;
	if (hole_sock) /* while its socket is being released */
		ldco_socket_close(g.dco, hole_sock);
}

static void test_holes(void)
{
	struct ldco_wire_ops tx = { .size = sizeof(tx), .tx = hole_tx,
				    .attach = hole_attach,
				    .detach = hole_detach };
	struct ldco_wire_ops rx = { .size = sizeof(rx), .rx = hole_rx };
	struct sockaddr_storage raw_addr, addr_b;
	ldco_socket_t *a, *b;
	uint8_t ctl[CTL_LEN], seen[CTL_LEN], big[4121] = { 0 };

	/* tx: dropped, a bad verdict, a bad address, its socket closed */
	for (hole_mode = 0; hole_mode < 4; hole_mode++) {
		ctx_new();
		hole_detached = 0;
		a = ldco_udp_open(g.dco, 0, 0);
		CHECK(ldco_socket_set_wire(g.dco, a, &tx, NULL) == 0);
		int raw = raw_socket(&raw_addr);

		make_ctl(ctl, 9);
		CHECK(ldco_socket_send(g.dco, a, ctl, sizeof(ctl),
				       (struct sockaddr *)&raw_addr,
				       sizeof(struct sockaddr_in6)) == 0);
		pump(NULL, 0, 100);
		CHECK(recv(raw, seen, sizeof(seen), MSG_DONTWAIT) < 0);
		if (hole_mode == 3) { /* released after tx, detached once */
			CHECK(hole_detached == 1);
			CHECK(ldco_socket_set_wire(g.dco, a, NULL, NULL) ==
			      -EBADF);
		}
		close(raw);
		ctx_free();
	}

	/* rx: dropped, kept */
	for (hole_mode = 0; hole_mode < 2; hole_mode++) {
		ctx_new();
		a = ldco_udp_open(g.dco, 0, 0);
		b = ldco_udp_open(g.dco, 0, 0);
		CHECK(ldco_socket_set_wire(g.dco, b, &rx, NULL) == 0);
		local_addr(b, &addr_b);
		make_ctl(ctl, 10);
		CHECK(ldco_socket_send(g.dco, a, ctl, sizeof(ctl),
				       (struct sockaddr *)&addr_b,
				       sizeof(struct sockaddr_in6)) == 0);
		pump(NULL, 0, 200);
		CHECK(g.nctl == 0);
		ctx_free();
	}

	/* sizes */
	ctx_new();
	a = ldco_udp_open(g.dco, 0, 0);
	hole_mode = 0;
	CHECK(ldco_socket_set_wire(g.dco, a, &tx, NULL) == 0);
	local_addr(a, &addr_b);
	CHECK(ldco_socket_send(g.dco, a, big, sizeof(big),
			       (struct sockaddr *)&addr_b,
			       sizeof(struct sockaddr_in6)) == -EMSGSIZE);
	CHECK(ldco_wire_send(g.dco, a, LDCO_WIRE_NO_PEER, big, 0,
			     (struct sockaddr *)&addr_b,
			     sizeof(struct sockaddr_in6)) == -EMSGSIZE);
	CHECK(ldco_wire_send(g.dco, a, LDCO_WIRE_NO_PEER, big, 0x10000,
			     (struct sockaddr *)&addr_b,
			     sizeof(struct sockaddr_in6)) == -EMSGSIZE);
	CHECK(ldco_wire_deliver(g.dco, a, big, 0x10000,
				(struct sockaddr *)&addr_b,
				sizeof(struct sockaddr_in6)) == -EMSGSIZE);
	CHECK(ldco_wire_send(g.dco, a, LDCO_WIRE_NO_PEER, big, 4,
			     (struct sockaddr *)&addr_b, 8) == -EINVAL);
	ctx_free();

	/* attach closes its socket: refused, its state detached */
	ctx_new();
	hole_mode = 4;
	hole_detached = 0;
	a = ldco_udp_open(g.dco, 0, 0);
	CHECK(ldco_socket_set_wire(g.dco, a, &tx, NULL) == -EBADF);
	CHECK(hole_detached == 1);
	pump(NULL, 0, 50);
	ctx_free();

	/* detach closes its socket, which is being closed */
	ctx_new();
	hole_mode = 0;
	hole_detached = 0;
	a = ldco_udp_open(g.dco, 0, 0);
	CHECK(ldco_socket_set_wire(g.dco, a, &tx, NULL) == 0);
	hole_sock = a;
	CHECK(ldco_socket_close(g.dco, a) == 0);
	hole_sock = NULL;
	CHECK(hole_detached == 1);
	pump(NULL, 0, 50);
	CHECK(hole_detached == 1);
	ctx_free();
}

/* A data packet handed back with the storage's address length stays
 * behind what the filter sent before it */
static struct sockaddr_storage order_to;

static enum ldco_wire_verdict order_tx(struct ldco_wire_pkt *p, void *user)
{
	static const uint8_t marker[4] = { 0xdd, 0xdd, 0xdd, 0xdd };

	(void)user;
	if (!p->is_data)
		return LDCO_WIRE_PASS;
	CHECK(ldco_wire_send(g.dco, p->sock, LDCO_WIRE_NO_PEER, marker,
			     sizeof(marker), (struct sockaddr *)&order_to,
			     sizeof(struct sockaddr_in6)) == 0);
	memcpy(&p->addr, &order_to, sizeof(order_to));
	p->addrlen = sizeof(p->addr);
	return LDCO_WIRE_PASS;
}

static void test_addr_len(void)
{
	struct ldco_wire_ops ops = { .size = sizeof(ops), .tx = order_tx };
	ldco_socket_t *a, *b;
	uint8_t seen[PKT_LEN + 64];
	int raw;

	ctx_new();
	a = ldco_udp_open(g.dco, 0, 0);
	b = ldco_udp_open(g.dco, 0, 0);
	CHECK(ldco_socket_set_wire(g.dco, a, &ops, NULL) == 0);
	raw = raw_socket(&order_to);
	add_peers(a, b, false);
	send_data(1);
	for (int i = 0; i < 100 && recv(raw, seen, 1, MSG_PEEK) < 0; i++)
		pump(NULL, 0, 20);
	pump(NULL, 0, 20);
	CHECK(recv(raw, seen, sizeof(seen), MSG_DONTWAIT) == 4 &&
	      seen[0] == 0xdd);
	CHECK(recv(raw, seen, sizeof(seen), MSG_DONTWAIT) > 4);
	close(raw);
	ctx_free();
}

/* A datagram already waiting when the filter comes goes through it */
static void test_queued_before_attach(void)
{
	struct filt fb = { .key = 0x66, .tick_ms = -1 };
	struct sockaddr_storage raw_addr, addr_b;
	ldco_socket_t *b;
	uint8_t ctl[CTL_LEN], wire[CTL_LEN];
	int raw;

	ctx_new();
	b = ldco_udp_open(g.dco, 0, 0);
	local_addr(b, &addr_b);
	raw = raw_socket(&raw_addr);
	make_ctl(ctl, 8);
	for (int i = 0; i < CTL_LEN; i++)
		wire[i] = ctl[i] ^ 0x66;
	CHECK(sendto(raw, wire, sizeof(wire), 0, (struct sockaddr *)&addr_b,
		     sizeof(struct sockaddr_in6)) == CTL_LEN);
	usleep(50000);
	CHECK(ldco_socket_set_wire(g.dco, b, &XOR, &fb) == 0);
	pump(&g.nctl, 1, 2000);
	CHECK(g.nctl == 1 && memcmp(g.ctl[0].pkt, ctl, CTL_LEN) == 0);
	close(raw);
	ctx_free();
}

/* Ticks come when asked, each socket's its own, and leave the engine's
 * keepalives alone */
static void test_tick(void)
{
	struct filt fa = { .key = 0x33, .tick_ms = 20 };
	struct filt fb = { .key = 0x33, .tick_ms = 50 };
	ldco_socket_t *a, *b;

	ctx_new();
	udp_tunnel(&fa, &fb, &a, &b);
	CHECK(ldco_set_peer(g.dco, 1, 1, 0, 0) == 0);
	pump(NULL, 0, 2500);
	CHECK(fa.first_tick_ms >= 900 && fa.first_tick_ms <= 1500);
	/* about 1.5 s of ticks after the first; a busy host runs timers late */
	CHECK(fa.ntick >= 25 && fa.ntick <= 85);
	CHECK(fb.ntick >= 10 && fb.ntick <= 35);
	get_stats(1);
	CHECK(g.stats[1].link_tx_packets >= 1 &&
	      g.stats[1].link_tx_packets <= 3);
	ctx_free();

	/* tick 0: at most about once a millisecond, packets still flow */
	struct filt fz = { .key = 0, .tick_ms = 0 };

	ctx_new();
	udp_tunnel(&fz, NULL, &a, &b);
	pump(NULL, 0, 1000);
	fz.ntick = 0;
	send_data(10);
	pump(NULL, 0, 600);
	CHECK(g.nrx == 10);
	CHECK(fz.ntick > 0 && fz.ntick <= 700);
	ctx_free();
}

/* Each connection a listener accepts gets its own attach and detach */
static void test_tcp(void)
{
	struct filt fc = { .key = 0x44, .tick_ms = -1 };
	struct filt fs = { .key = 0x44, .tick_ms = -1 };
	struct sockaddr_storage laddr;
	ldco_socket_t *l, *c1, *c2;
	uint8_t ctl[CTL_LEN];

	ctx_new();
	l = ldco_tcp_listen(g.dco, 0);
	CHECK(l != NULL);
	CHECK(ldco_socket_set_wire(g.dco, l, &XOR, &fs) == 0);
	CHECK(fs.nattach == 0); /* the listener itself carries nothing */
	local_addr(l, &laddr);
	c1 = ldco_tcp_connect(g.dco, (struct sockaddr *)&laddr,
			       sizeof(struct sockaddr_in6));
	CHECK(ldco_socket_set_wire(g.dco, c1, &XOR, &fc) == 0);
	pump(&g.naccepted, 1, 2000);
	CHECK(g.naccepted == 1 && fs.nattach == 1);

	/* data and control through the filtered stream */
	pump(NULL, 0, 100); /* c1's connect completes */
	add_peers(c1, g.accepted[0], true);
	send_data(20);
	pump(&g.nrx, 20, 2000);
	CHECK(g.nrx == 20 && g.nbad == 0);
	make_ctl(ctl, 5);
	CHECK(ldco_socket_send(g.dco, c1, ctl, sizeof(ctl), NULL, 0) == 0);
	pump(&g.nctl, 1, 2000);
	CHECK(g.nctl == 1 && g.ctl[0].sock == g.accepted[0] &&
	      memcmp(g.ctl[0].pkt, ctl, CTL_LEN) == 0);

	/* a second connection: a second attach of the listener's filter */
	c2 = ldco_tcp_connect(g.dco, (struct sockaddr *)&laddr,
			       sizeof(struct sockaddr_in6));
	CHECK(ldco_socket_set_wire(g.dco, c2, &XOR, &fc) == 0);
	pump(&g.naccepted, 2, 2000);
	CHECK(g.naccepted == 2 && fs.nattach == 2);
	CHECK(ldco_socket_close(g.dco, c2) == 0);
	CHECK(ldco_socket_close(g.dco, g.accepted[1]) == 0);
	CHECK(fs.ndetach == 1 && fc.ndetach == 1);
	ctx_free();
	CHECK(fs.ndetach == 2 && fc.ndetach == 2);

	/* a listener whose filter refuses: the connection is closed */
	struct ldco_wire_ops ops = XOR;

	ops.attach = refuse_attach;
	ctx_new();
	l = ldco_tcp_listen(g.dco, 0);
	CHECK(ldco_socket_set_wire(g.dco, l, &ops, NULL) == 0);
	local_addr(l, &laddr);
	CHECK(ldco_tcp_connect(g.dco, (struct sockaddr *)&laddr,
			       sizeof(struct sockaddr_in6)) != NULL);
	pump(&g.nclosed, 1, 2000);
	CHECK(g.naccepted == 0 && g.nclosed == 1);
	ctx_free();
}

static struct sockaddr_storage relay_addr, relay_peer;

static enum ldco_wire_verdict relay_tx(struct ldco_wire_pkt *p, void *user)
{
	(void)user;
	memcpy(&p->addr, &relay_addr, sizeof(relay_addr));
	p->addrlen = sizeof(struct sockaddr_in6);
	return LDCO_WIRE_PASS;
}

static enum ldco_wire_verdict relay_rx(struct ldco_wire_pkt *p, void *user)
{
	(void)user;
	memcpy(&p->addr, &relay_peer, sizeof(relay_peer));
	p->addrlen = sizeof(struct sockaddr_in6);
	return LDCO_WIRE_PASS;
}

/* Redirected through a relay and back, without the peer floating to it */
static void test_relay(void)
{
	struct ldco_wire_ops tx = { .size = sizeof(tx), .tx = relay_tx };
	struct ldco_wire_ops rx = { .size = sizeof(rx), .rx = relay_rx };
	ldco_socket_t *a, *b;

	ctx_new();
	a = ldco_udp_open(g.dco, 0, 0);
	b = ldco_udp_open(g.dco, 0, 0);
	CHECK(ldco_socket_set_wire(g.dco, a, &tx, NULL) == 0);
	CHECK(ldco_socket_set_wire(g.dco, b, &rx, NULL) == 0);
	g.relay_fd = raw_socket(&relay_addr);
	local_addr(b, &g.relay_to);
	local_addr(a, &relay_peer);
	add_peers(a, b, false);
	send_data(10);
	pump(&g.nrx, 10, 2000);
	CHECK(g.nrx == 10 && g.nbad == 0);
	pump(NULL, 0, 1200); /* floats are reported from the 1 s tick */
	CHECK(g.nfloat == 0);
	ctx_free();
}

/* The examples: XOR and padding both ends, a relay at one */
static void test_examples(void)
{
	static const uint8_t key[] = { 1, 2, 3, 4, 5 };
	struct wire_xor *x = wire_xor_new(key, sizeof(key));
	struct wire_pad *pad = wire_pad_new(64);
	struct sockaddr_storage raw_addr, addr_b;
	ldco_socket_t *a, *b;
	uint8_t ctl[CTL_LEN], seen[256];

	CHECK(x && pad);
	CHECK(!wire_xor_new(key, 0) && !wire_pad_new(1) && !wire_pad_new(255));

	for (int which = 0; which < 2; which++) {
		const struct ldco_wire_ops *ops = which ? &wire_pad_ops :
							  &wire_xor_ops;
		void *st = which ? (void *)pad : (void *)x;

		ctx_new();
		a = ldco_udp_open(g.dco, 0, 0);
		b = ldco_udp_open(g.dco, 0, 0);
		CHECK(ldco_socket_set_wire(g.dco, a, ops, st) == 0);
		CHECK(ldco_socket_set_wire(g.dco, b, ops, st) == 0);
		CHECK(ldco_socket_wire_overhead(a) == ops->max_overhead);
		add_peers(a, b, false);
		send_data(10);
		pump(&g.nrx, 10, 2000);
		CHECK(g.nrx == 10 && g.nbad == 0);
		local_addr(b, &addr_b);
		make_ctl(ctl, 6);
		CHECK(ldco_socket_send(g.dco, a, ctl, sizeof(ctl),
				       (struct sockaddr *)&addr_b,
				       sizeof(addr_b)) == 0);
		pump(&g.nctl, 1, 2000);
		CHECK(g.nctl == 1 && memcmp(g.ctl[0].pkt, ctl, CTL_LEN) == 0);

		int raw = raw_socket(&raw_addr);
		CHECK(ldco_socket_send(g.dco, a, ctl, sizeof(ctl),
				       (struct sockaddr *)&raw_addr,
				       sizeof(raw_addr)) == 0);
		usleep(50000);
		ssize_t n = recv(raw, seen, sizeof(seen), MSG_DONTWAIT);

		if (which)
			CHECK(n == 64 && memcmp(seen, ctl, CTL_LEN) == 0);
		else
			CHECK(n == CTL_LEN && seen[0] == (ctl[0] ^ key[0]));
		close(raw);
		ctx_free();
	}

	/* relay: a's packets for b go through it; b needs no filter */
	ctx_new();
	a = ldco_udp_open(g.dco, 0, 0);
	b = ldco_udp_open(g.dco, 0, 0);
	g.relay_fd = raw_socket(&raw_addr);
	local_addr(b, &g.relay_to);
	struct wire_relay *r = wire_relay_new(
		(struct sockaddr *)&g.relay_to, sizeof(struct sockaddr_in6),
		(struct sockaddr *)&raw_addr, sizeof(struct sockaddr_in6));

	CHECK(r && ldco_socket_set_wire(g.dco, a, &wire_relay_ops, r) == 0);
	add_peers(a, b, false);
	send_data(10);
	pump(&g.nrx, 10, 2000);
	CHECK(g.nrx == 10 && g.nbad == 0);
	ctx_free();
	wire_relay_free(r);

	wire_xor_free(x);
	wire_pad_free(pad);
}

int main(void)
{
	test_workers();
	test_xor_both();
	test_xor_one_end();
	test_set_wire();
	test_bad_filter();
	test_steal();
	test_reentry();
	test_holes();
	test_addr_len();
	test_queued_before_attach();
	test_tick();
	test_tcp();
	test_relay();
	test_examples();
	if (failures) {
		fprintf(stderr, "%d check(s) failed\n", failures);
		return 1;
	}
	printf("all wire filter tests passed\n");
	return 0;
}
