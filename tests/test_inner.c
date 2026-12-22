// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — tests for the userspace data plane's inner filter
 *
 * The tunnel of test_snat.c: one context holds both ends over the packet
 * interface, peer 1 rewrites the source TUN_SRC to VPN2 on the way in and
 * peer 2 the destination VPN1 to TUN_DST on the way out.  A filter sees
 * what is handed in before both the route lookup and peer 1's rewrite, and
 * what comes out after peer 2's, before the packet interface.  No tun
 * device and no privileges are involved.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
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
#include <time.h>

#include "libdco.h"

static int failures;

#define CHECK(cond)                                                          \
	do {                                                                 \
		if (!(cond)) {                                               \
			fprintf(stderr, "%s:%d: %s: check failed: %s\n",     \
				__FILE__, __LINE__, __func__, #cond);        \
			failures++;                                          \
		}                                                            \
	} while (0)

#define PKT_LEN 120
#define IP_HLEN 20

/* libdco's largest packet (UDCO_MAX_PKT), not in its public header */
#define MAX_PKT 4096

static const uint8_t VPN1[4] = { 10, 0, 0, 1 };
static const uint8_t VPN2[4] = { 10, 0, 0, 2 };
static const uint8_t NOWHERE[4] = { 10, 0, 0, 99 }; /* no peer's */
static const uint8_t TUN_SRC[4] = { 192, 168, 1, 1 };
static const uint8_t TUN_DST[4] = { 192, 168, 7, 9 };

/* What the packet interface saw: the last packet and how many */
struct state {
	ldco_context_t *dco;
	int nrx;
	size_t len;
	uint8_t pkt[PKT_LEN];
};

static void on_rx(const uint8_t *pkt, size_t len, void *user_data)
{
	struct state *st = user_data;

	st->len = len;
	if (len <= sizeof(st->pkt))
		memcpy(st->pkt, pkt, len);
	st->nrx++;
}

static const struct ldco_packet_io PACKET_IO = { .rx = on_rx };

static uint32_t sum16(const uint8_t *p, size_t len, uint32_t sum)
{
	for (size_t i = 0; i + 1 < len; i += 2)
		sum += (uint32_t)p[i] << 8 | p[i + 1];
	if (len & 1)
		sum += (uint32_t)p[len - 1] << 8;
	return sum;
}

static void put_csum(uint8_t *at, uint32_t sum)
{
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	sum = ~sum & 0xffff;
	at[0] = (uint8_t)(sum >> 8);
	at[1] = (uint8_t)sum;
}

/* The IP and UDP checksums of @pkt, from scratch */
static void set_csums(uint8_t *pkt)
{
	uint8_t *seg = pkt + IP_HLEN;
	size_t seglen = PKT_LEN - IP_HLEN;

	pkt[10] = pkt[11] = 0;
	put_csum(pkt + 10, sum16(pkt, IP_HLEN, 0));
	seg[6] = seg[7] = 0;
	put_csum(seg + 6, sum16(seg, seglen,
				sum16(pkt + 12, 8, 17 + (uint32_t)seglen)));
}

/* A UDP packet from @src to @dst, payload marked with @tag */
static void make_pkt(uint8_t *pkt, const uint8_t *src, const uint8_t *dst,
		     uint8_t tag)
{
	memset(pkt, 0, PKT_LEN);
	pkt[0] = 0x45;
	pkt[3] = PKT_LEN;
	pkt[5] = 7; /* id */
	pkt[8] = 64; /* ttl */
	pkt[9] = 17;
	memcpy(pkt + 12, src, 4);
	memcpy(pkt + 16, dst, 4);
	pkt[IP_HLEN + 1] = 99; /* ports */
	pkt[IP_HLEN + 3] = 53;
	pkt[IP_HLEN + 5] = PKT_LEN - IP_HLEN;
	for (int i = IP_HLEN + 8; i < PKT_LEN; i++)
		pkt[i] = (uint8_t)(tag + 3 * i);
	set_csums(pkt);
}

/* @pkt as peer 2 delivers it: from VPN2 to TUN_DST */
static void delivered(uint8_t *pkt)
{
	memcpy(pkt + 12, VPN2, 4);
	memcpy(pkt + 16, TUN_DST, 4);
	set_csums(pkt);
}

static long now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Run the event loop until @want packets came out or @ms pass */
static void pump(struct state *st, int want, int ms)
{
	long end = now_ms() + ms;

	while (st->nrx < want) {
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

/* The tunnel described at the top */
static void new_tunnel(struct state *st)
{
	static const uint8_t key_a[32] = { 0xa1, 2, 3, 4, 5, 6, 7, 8 };
	static const uint8_t key_b[32] = { 0xb1, 2, 3, 4, 5, 6, 7, 8 };
	static const uint8_t tail_a[LDCO_NONCE_TAIL_SIZE] = { 0xa2, 1 };
	static const uint8_t tail_b[LDCO_NONCE_TAIL_SIZE] = { 0xb2, 1 };
	struct ldco_callbacks cbs = { 0 };
	struct sockaddr_storage addr_a, addr_b;
	struct in_addr ip1, ip2;
	ldco_socket_t *a, *b;

	memcpy(&ip1, VPN1, 4);
	memcpy(&ip2, VPN2, 4);
	memset(st, 0, sizeof(*st));
	ldco_userspace_set_packet_io(&PACKET_IO, st);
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

	if (ldco_new_peer(st->dco, 1, 5, 6, a, NULL,
			  (struct sockaddr *)&addr_b, &ip1, NULL) < 0 ||
	    ldco_new_peer(st->dco, 2, 6, 5, b, NULL,
			  (struct sockaddr *)&addr_a, &ip2, NULL) < 0 ||
	    ldco_new_key(st->dco, 1, 0, LDCO_KEY_SLOT_PRIMARY,
			 LDCO_CIPHER_AES_GCM, key_a, sizeof(key_a), tail_a,
			 key_b, sizeof(key_b), tail_b) < 0 ||
	    ldco_new_key(st->dco, 2, 0, LDCO_KEY_SLOT_PRIMARY,
			 LDCO_CIPHER_AES_GCM, key_b, sizeof(key_b), tail_b,
			 key_a, sizeof(key_a), tail_a) < 0 ||
	    ldco_peer_set_snat(st->dco, 1, AF_INET, TUN_SRC, VPN2) < 0 ||
	    ldco_peer_set_snat(st->dco, 2, AF_INET, TUN_DST, VPN1) < 0) {
		fprintf(stderr, "cannot set the tunnel up\n");
		exit(1);
	}
}

/* ------------------------------------------------------------------ */
/* The filter under test                                                */
/* ------------------------------------------------------------------ */

enum action {
	ACT_PASS,
	ACT_DROP,
	ACT_TO_VPN1, /* readdress to VPN1 */
	ACT_MARK, /* change a payload byte */
	ACT_DELIVER, /* deliver a packet of its own, drop this one */
};

struct filt {
	struct state *st;
	enum action tx_act, rx_act;
	int ntx, nrx;
	void *tx_user, *rx_user;
	uint8_t tx_seen[PKT_LEN], rx_seen[PKT_LEN];
	size_t tx_len, rx_len;
	int ret; /* of the call made from inside */
};

#define MARK_AT 60

static enum ldco_inner_verdict act(struct filt *f, enum action a,
				   uint8_t *pkt, size_t len)
{
	uint8_t own[PKT_LEN];

	switch (a) {
	case ACT_PASS:
		break;
	case ACT_DROP:
		return LDCO_INNER_DROP;
	case ACT_TO_VPN1:
		memcpy(pkt + 16, VPN1, 4);
		set_csums(pkt);
		break;
	case ACT_MARK:
		pkt[MARK_AT] ^= 0xff;
		break;
	case ACT_DELIVER:
		make_pkt(own, VPN1, TUN_SRC, 0x42);
		f->ret = ldco_inner_deliver(f->st->dco, own, sizeof(own));
		return LDCO_INNER_DROP;
	}
	(void)len;
	return LDCO_INNER_PASS;
}

static enum ldco_inner_verdict ftx(uint8_t *pkt, size_t len, void *user)
{
	struct filt *f = user;

	f->ntx++;
	f->tx_user = user;
	f->tx_len = len;
	if (len <= sizeof(f->tx_seen))
		memcpy(f->tx_seen, pkt, len);
	return act(f, f->tx_act, pkt, len);
}

static enum ldco_inner_verdict frx(uint8_t *pkt, size_t len, void *user)
{
	struct filt *f = user;

	f->nrx++;
	f->rx_user = user;
	f->rx_len = len;
	if (len <= sizeof(f->rx_seen))
		memcpy(f->rx_seen, pkt, len);
	return act(f, f->rx_act, pkt, len);
}

static const struct ldco_inner_ops OPS = {
	.size = sizeof(struct ldco_inner_ops),
	.tx = ftx,
	.rx = frx,
};

/* A tunnel with a filter of @tx_act and @rx_act */
static void setup(struct state *st, struct filt *f, enum action tx_act,
		  enum action rx_act)
{
	new_tunnel(st);
	memset(f, 0, sizeof(*f));
	f->st = st;
	f->tx_act = tx_act;
	f->rx_act = rx_act;
	CHECK(ldco_set_inner(st->dco, &OPS, f) == 0);
}

/* ------------------------------------------------------------------ */

/* Both directions see the packet, each where it should be. */
static void test_pass(void)
{
	struct state st;
	struct filt f;
	uint8_t pkt[PKT_LEN], sent[PKT_LEN], want[PKT_LEN];

	setup(&st, &f, ACT_PASS, ACT_PASS);
	make_pkt(pkt, TUN_SRC, VPN1, 1);
	memcpy(sent, pkt, PKT_LEN);
	memcpy(want, pkt, PKT_LEN);
	delivered(want);

	CHECK(ldco_userspace_tx(pkt, sizeof(pkt)) == 0);
	pump(&st, 1, 2000);
	CHECK(f.ntx == 1 && f.nrx == 1);
	CHECK(f.tx_user == &f && f.rx_user == &f);
	/* before peer 1's rewrite, after peer 2's */
	CHECK(f.tx_len == PKT_LEN && !memcmp(f.tx_seen, sent, PKT_LEN));
	CHECK(f.rx_len == PKT_LEN && !memcmp(f.rx_seen, want, PKT_LEN));
	CHECK(st.nrx == 1 && st.len == PKT_LEN &&
	      !memcmp(st.pkt, want, PKT_LEN));
	ldco_free(st.dco);
}

/* tx runs before the route lookup: a packet for no peer is readdressed. */
static void test_tx_rewrite(void)
{
	struct state st;
	struct filt f;
	uint8_t pkt[PKT_LEN], want[PKT_LEN];

	setup(&st, &f, ACT_TO_VPN1, ACT_PASS);
	make_pkt(pkt, TUN_SRC, NOWHERE, 2);
	make_pkt(want, TUN_SRC, VPN1, 2);
	delivered(want);

	CHECK(ldco_userspace_tx(pkt, sizeof(pkt)) == 0);
	pump(&st, 1, 2000);
	CHECK(f.ntx == 1 && !memcmp(f.tx_seen + 16, NOWHERE, 4));
	CHECK(st.nrx == 1 && !memcmp(st.pkt, want, PKT_LEN));
	ldco_free(st.dco);
}

static void test_tx_drop(void)
{
	struct state st;
	struct filt f;
	uint8_t pkt[PKT_LEN];

	setup(&st, &f, ACT_DROP, ACT_PASS);
	make_pkt(pkt, TUN_SRC, VPN1, 3);
	CHECK(ldco_userspace_tx(pkt, sizeof(pkt)) == 0);
	pump(&st, 1, 300);
	CHECK(f.ntx == 1 && f.nrx == 0 && st.nrx == 0);
	ldco_free(st.dco);
}

/* What rx leaves in the packet is what comes out. */
static void test_rx_rewrite(void)
{
	struct state st;
	struct filt f;
	uint8_t pkt[PKT_LEN], want[PKT_LEN];

	setup(&st, &f, ACT_PASS, ACT_MARK);
	make_pkt(pkt, TUN_SRC, VPN1, 4);
	memcpy(want, pkt, PKT_LEN);
	delivered(want);
	want[MARK_AT] ^= 0xff;

	CHECK(ldco_userspace_tx(pkt, sizeof(pkt)) == 0);
	pump(&st, 1, 2000);
	CHECK(f.nrx == 1 && f.rx_seen[MARK_AT] == (want[MARK_AT] ^ 0xff));
	CHECK(st.nrx == 1 && !memcmp(st.pkt, want, PKT_LEN));
	ldco_free(st.dco);
}

static void test_rx_drop(void)
{
	struct state st;
	struct filt f;
	uint8_t pkt[PKT_LEN];

	setup(&st, &f, ACT_PASS, ACT_DROP);
	make_pkt(pkt, TUN_SRC, VPN1, 5);
	CHECK(ldco_userspace_tx(pkt, sizeof(pkt)) == 0);
	pump(&st, 1, 300);
	CHECK(f.ntx == 1 && f.nrx == 1 && st.nrx == 0);
	ldco_free(st.dco);
}

/* A NULL direction passes untouched; the other still runs. */
static void test_null_direction(void)
{
	static const struct ldco_inner_ops tx_only = {
		.size = sizeof(struct ldco_inner_ops),
		.tx = ftx,
	};
	static const struct ldco_inner_ops rx_only = {
		.size = sizeof(struct ldco_inner_ops),
		.rx = frx,
	};
	struct state st;
	struct filt f;
	uint8_t pkt[PKT_LEN];

	setup(&st, &f, ACT_DROP, ACT_DROP);
	CHECK(ldco_set_inner(st.dco, &tx_only, &f) == 0);
	f.tx_act = ACT_PASS;
	make_pkt(pkt, TUN_SRC, VPN1, 6);
	CHECK(ldco_userspace_tx(pkt, sizeof(pkt)) == 0);
	pump(&st, 1, 2000);
	CHECK(f.ntx == 1 && f.nrx == 0 && st.nrx == 1);

	CHECK(ldco_set_inner(st.dco, &rx_only, &f) == 0);
	f.rx_act = ACT_PASS;
	CHECK(ldco_userspace_tx(pkt, sizeof(pkt)) == 0);
	pump(&st, 2, 2000);
	CHECK(f.ntx == 1 && f.nrx == 1 && st.nrx == 2);
	ldco_free(st.dco);
}

/* A filter replaces the one before, with its user pointer; NULL removes. */
static void test_replace_remove(void)
{
	struct state st;
	struct filt f, g;
	uint8_t pkt[PKT_LEN];

	setup(&st, &f, ACT_DROP, ACT_DROP);
	memset(&g, 0, sizeof(g));
	g.st = &st;
	CHECK(ldco_set_inner(st.dco, &OPS, &g) == 0);
	make_pkt(pkt, TUN_SRC, VPN1, 7);
	CHECK(ldco_userspace_tx(pkt, sizeof(pkt)) == 0);
	pump(&st, 1, 2000);
	CHECK(f.ntx == 0 && f.nrx == 0);
	CHECK(g.ntx == 1 && g.nrx == 1 && g.tx_user == &g && st.nrx == 1);

	CHECK(ldco_set_inner(st.dco, NULL, &g) == 0);
	CHECK(ldco_userspace_tx(pkt, sizeof(pkt)) == 0);
	pump(&st, 2, 2000);
	CHECK(g.ntx == 1 && g.nrx == 1 && st.nrx == 2);
	ldco_free(st.dco);
}

/* Another size is refused and leaves the filter in place. */
static void test_size(void)
{
	struct state st;
	struct filt f, g;
	struct ldco_inner_ops ops = OPS;
	uint8_t pkt[PKT_LEN];

	setup(&st, &f, ACT_PASS, ACT_PASS);
	memset(&g, 0, sizeof(g));
	ops.size = sizeof(ops) - 1;
	CHECK(ldco_set_inner(st.dco, &ops, &g) == -EINVAL);
	ops.size = sizeof(ops) + 8;
	CHECK(ldco_set_inner(st.dco, &ops, &g) == -EINVAL);
	ops.size = 0;
	CHECK(ldco_set_inner(st.dco, &ops, &g) == -EINVAL);

	make_pkt(pkt, TUN_SRC, VPN1, 8);
	CHECK(ldco_userspace_tx(pkt, sizeof(pkt)) == 0);
	pump(&st, 1, 2000);
	CHECK(f.ntx == 1 && f.nrx == 1 && g.ntx == 0 && g.nrx == 0);
	CHECK(st.nrx == 1);
	ldco_free(st.dco);
}

/* A packet delivered past rx reaches the packet interface as it is. */
static void test_deliver(void)
{
	struct state st;
	struct filt f;
	uint8_t pkt[PKT_LEN], big[MAX_PKT + 1];

	setup(&st, &f, ACT_PASS, ACT_DROP);
	make_pkt(pkt, VPN1, TUN_SRC, 10);
	CHECK(ldco_inner_deliver(st.dco, pkt, sizeof(pkt)) == 0);
	CHECK(st.nrx == 1 && st.len == PKT_LEN &&
	      !memcmp(st.pkt, pkt, PKT_LEN));
	CHECK(f.nrx == 0 && f.ntx == 0);

	memset(big, 0, sizeof(big));
	CHECK(ldco_inner_deliver(st.dco, pkt, 0) == -EMSGSIZE);
	CHECK(ldco_inner_deliver(st.dco, big, sizeof(big)) == -EMSGSIZE);
	CHECK(st.nrx == 1);
	ldco_free(st.dco);
}

/* tx answers a packet itself, from inside the event loop, and drops it. */
static void test_deliver_from_tx(void)
{
	struct state st;
	struct filt f;
	uint8_t pkt[PKT_LEN], want[PKT_LEN];

	setup(&st, &f, ACT_DELIVER, ACT_PASS);
	f.ret = 1;
	make_pkt(pkt, TUN_SRC, VPN1, 11);
	make_pkt(want, VPN1, TUN_SRC, 0x42);
	CHECK(ldco_userspace_tx(pkt, sizeof(pkt)) == 0);
	pump(&st, 1, 2000);
	CHECK(f.ret == 0 && f.ntx == 1);
	CHECK(st.nrx == 1 && !memcmp(st.pkt, want, PKT_LEN));
	/* the query itself went nowhere */
	pump(&st, 2, 300);
	CHECK(st.nrx == 1 && f.nrx == 0);
	ldco_free(st.dco);
}

/* No tun and no packet interface: nowhere to deliver to. */
static void test_no_tun(void)
{
	struct ldco_callbacks cbs = { 0 };
	uint8_t pkt[PKT_LEN];
	ldco_context_t *dco;

	/* no tun opened (that needs privileges), none attached later */
	ldco_userspace_set_packet_io(NULL, NULL);
	ldco_userspace_defer_tun();
	dco = ldco_new("ldcotest1", LDCO_MODE_MP, &cbs, NULL);
	CHECK(dco != NULL);
	if (!dco)
		return;
	make_pkt(pkt, VPN1, TUN_SRC, 13);
	CHECK(ldco_inner_deliver(dco, pkt, sizeof(pkt)) == -ENODEV);
	CHECK(ldco_set_inner(dco, &OPS, NULL) == 0);
	CHECK(ldco_set_inner(dco, NULL, NULL) == 0);
	ldco_free(dco);
}

int main(void)
{
	setenv("LIBDCO_BACKEND", "userspace", 1);

	struct {
		const char *name;
		void (*fn)(void);
	} tests[] = {
		{ "pass", test_pass },
		{ "tx_rewrite", test_tx_rewrite },
		{ "tx_drop", test_tx_drop },
		{ "rx_rewrite", test_rx_rewrite },
		{ "rx_drop", test_rx_drop },
		{ "null_direction", test_null_direction },
		{ "replace_remove", test_replace_remove },
		{ "size", test_size },
		{ "deliver", test_deliver },
		{ "deliver_from_tx", test_deliver_from_tx },
		{ "no_tun", test_no_tun },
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
