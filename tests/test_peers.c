// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — tests for the userspace backend's peer and route tables: many
 * peers, lookups after the tables grow, removal and reuse, duplicate
 * rejection and the limit, route removal and replacement, IPv6, the
 * receive fallback, the lone router, and the walks over the live peers
 *
 * A socketpair stands in for the tun device, so it needs no privileges.
 * Every check sends real packets: a packet written to the fake tun must
 * leave encrypted for the peer its destination routes to (checked by the
 * peer-id in the DATA_V2 header), and a keepalive encrypted with a peer's
 * key must be counted for that peer and no other.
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
#include <time.h>
#include <unistd.h>

#include <openssl/evp.h>

#include "libdco.h"
#include "udco_limits.h" /* the userspace backend's peer limit */

static int failures;

#define CHECK(cond)                                                          \
	do {                                                                 \
		if (!(cond)) {                                               \
			fprintf(stderr, "%s:%d: %s: check failed: %s\n",     \
				__FILE__, __LINE__, __func__, #cond);        \
			failures++;                                          \
		}                                                            \
	} while (0)

/* The most peers a case may hold, most with a route: the build's limits */
#define LIMIT                                                                \
	(UDCO_MAX_PEERS < UDCO_MAX_ROUTES ? UDCO_MAX_PEERS : UDCO_MAX_ROUTES)
/* At most @n peers, and no more than the limits allow */
#define UPTO(n) ((n) < LIMIT ? (n) : LIMIT)
/* 64 slots to start with, so the tables double six times */
#define NPEERS UPTO(4096)
/* Below this the cases cannot grow the table past its first block */
#define MIN_LIMIT 100

#define PEER_ID(i) (1000u + (uint32_t)(i))
#define STATS_ADD_ID 0x200000u /* ids and rx_ids the stats callback adds */
#define TX_ID(i) (0x100000u + (uint32_t)(i))
#define RX_ID(i) ((uint32_t)(i) * 7u + 3u)

static const uint8_t KEEPALIVE[16] = {
	0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb,
	0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48
};

struct state {
	ldco_context_t *dco;
	ldco_socket_t *sock;
	int tun; /* the test's end of the fake tun */
	int rcv; /* the peers' remote: where their packets arrive */
	struct sockaddr_in rcv_addr;

	uint32_t stats_peer;
	uint64_t stats_rx_packets;
	uint64_t stats_rx_sum; /* link_rx_packets over every peer reported */
	int nstats;
	enum {
		STATS_NONE,
		STATS_DEL_NEXT, /* delete peer-id + 1 */
		STATS_ADD, /* add a peer, STATS_ADD_ID + n */
		STATS_READD, /* delete the peer given and add it again */
	} stats_act; /* what the stats callback does besides counting */
	uint32_t nadded;

	int nexpired; /* peer_del callbacks, LDCO_DEL_PEER_REASON_EXPIRED */
};

static void on_peer_stats(uint32_t peer_id, const struct ldco_peer_stats *s,
			  void *user_data)
{
	struct state *st = user_data;

	st->stats_peer = peer_id;
	st->stats_rx_packets = s->link_rx_packets;
	st->stats_rx_sum += s->link_rx_packets;
	/* a dump that does not end acts only so many times */
	if (st->nstats++ > 2 * NPEERS)
		return;
	if (st->stats_act == STATS_DEL_NEXT) {
		ldco_del_peer(st->dco, peer_id + 1);
	} else if (st->stats_act == STATS_ADD) {
		uint32_t id = STATS_ADD_ID + st->nadded++;

		ldco_new_peer(st->dco, id, id, id, st->sock, NULL,
			      (struct sockaddr *)&st->rcv_addr, NULL, NULL);
	} else if (st->stats_act == STATS_READD) {
		uint32_t id = STATS_ADD_ID + peer_id;

		ldco_del_peer(st->dco, peer_id);
		ldco_new_peer(st->dco, peer_id, id, id, st->sock, NULL,
			      (struct sockaddr *)&st->rcv_addr, NULL, NULL);
	}
}

static void on_peer_del(uint32_t peer_id, ldco_del_peer_reason_t reason,
			void *user_data)
{
	(void)peer_id;
	if (reason == LDCO_DEL_PEER_REASON_EXPIRED)
		((struct state *)user_data)->nexpired++;
}

static long now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void new_ctx(struct state *st)
{
	struct ldco_callbacks cbs = { .peer_stats = on_peer_stats,
				      .peer_del = on_peer_del };
	int sv[2];

	memset(st, 0, sizeof(*st));
	st->dco = ldco_new("ldcotest0", LDCO_MODE_MP, &cbs, st);
	if (!st->dco) {
		fprintf(stderr, "ldco_new: %s\n", strerror(errno));
		exit(1);
	}
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) < 0 ||
	    ldco_userspace_attach_tun_fd(sv[0]) < 0) {
		fprintf(stderr, "fake tun: %s\n", strerror(errno));
		exit(1);
	}
	st->tun = sv[1];

	st->sock = ldco_udp_open(st->dco, 0, 0);
	CHECK(st->sock);

	socklen_t sl = sizeof(st->rcv_addr);

	st->rcv = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
	st->rcv_addr.sin_family = AF_INET;
	st->rcv_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (st->rcv < 0 ||
	    bind(st->rcv, (struct sockaddr *)&st->rcv_addr,
		 sizeof(st->rcv_addr)) < 0 ||
	    getsockname(st->rcv, (struct sockaddr *)&st->rcv_addr, &sl) < 0) {
		fprintf(stderr, "receiver: %s\n", strerror(errno));
		exit(1);
	}
}

static void free_ctx(struct state *st)
{
	ldco_free(st->dco);
	close(st->tun);
	close(st->rcv);
}

/* Peer @i's own VPN address, 10.1.0.0 + i */
static struct in_addr vpn_addr(int i)
{
	struct in_addr a = { htonl(0x0a010000u + (uint32_t)i) };

	return a;
}

/* An address inside the /24 routed to peer @i: 100.64.0.9 + 256 * i */
static struct in_addr routed_addr(int i)
{
	struct in_addr a = { htonl(0x64400009u + ((uint32_t)i << 8)) };

	return a;
}

/* Peer @i's own IPv6 VPN address, fd00::1:0 + i */
static struct in6_addr vpn6_addr(int i)
{
	struct in6_addr a = { 0 };

	a.s6_addr[0] = 0xfd;
	a.s6_addr[13] = 1;
	a.s6_addr[14] = (uint8_t)(i >> 8);
	a.s6_addr[15] = (uint8_t)i;
	return a;
}

/* The IPv4 address @host, given in host byte order */
static struct in_addr ip4(uint32_t host)
{
	struct in_addr a = { htonl(host) };

	return a;
}

/* Peer @i's decrypt key (what the test encrypts with) and nonce tail */
static void peer_key(int i, uint8_t key[32], uint8_t tail[8])
{
	for (int b = 0; b < 32; b++)
		key[b] = (uint8_t)(i * 31 + b);
	for (int b = 0; b < 8; b++)
		tail[b] = (uint8_t)(i * 17 + b);
}

static int add_peer(struct state *st, ldco_socket_t *sock, uint32_t peer_id,
		    uint32_t tx_id, uint32_t rx_id, int i)
{
	struct in_addr v4 = vpn_addr(i);
	int ret = ldco_new_peer(st->dco, peer_id, tx_id, rx_id, sock, NULL,
				(struct sockaddr *)&st->rcv_addr, &v4, NULL);

	if (ret < 0)
		return ret;

	uint8_t key[32], tail[8];

	peer_key(i, key, tail);
	ret = ldco_new_key(st->dco, peer_id, 0, LDCO_KEY_SLOT_PRIMARY,
			   LDCO_CIPHER_AES_GCM, key, sizeof(key), tail, key,
			   sizeof(key), tail);
	if (ret < 0)
		return ret;

	struct in_addr net = { routed_addr(i).s_addr & htonl(0xffffff00u) };

	return ldco_route_add(st->dco, peer_id, &net, NULL, 24);
}

static void pump_once(struct state *st, int ms)
{
	struct pollfd pfd = { .fd = ldco_get_fd(st->dco), .events = POLLIN };

	if (poll(&pfd, 1, ms) > 0)
		ldco_process_events(st->dco);
}

/*
 * Write @len bytes of @ip to the fake tun and return the peer-id of the
 * DATA_V2 packet that leaves for it, or -1 when none arrives in @ms.
 */
static long tx_pkt(struct state *st, const uint8_t *ip, size_t len, int ms)
{
	if (write(st->tun, ip, len) != (ssize_t)len)
		return -1;

	long end = now_ms() + ms;

	while (now_ms() < end) {
		uint8_t out[256];
		ssize_t n = recv(st->rcv, out, sizeof(out), 0);

		if (n >= 4)
			return (long)(((uint32_t)out[1] << 16) |
				      ((uint32_t)out[2] << 8) | out[3]);
		pump_once(st, 10);
	}
	return -1;
}

/* tx_pkt() for an IPv4 packet to @dst */
static long tx_to(struct state *st, struct in_addr dst, int ms)
{
	uint8_t ip[28] = { 0x45, 0, 0, sizeof(ip), 0, 0, 0, 0, 64, 17 };
	struct in_addr src = { htonl(0x0a00ff01u) };

	memcpy(ip + 12, &src, 4);
	memcpy(ip + 16, &dst, 4);
	return tx_pkt(st, ip, sizeof(ip), ms);
}

/* tx_pkt() for an IPv6 packet to @dst */
static long tx_to6(struct state *st, struct in6_addr dst, int ms)
{
	uint8_t ip[40] = { 0x60, 0, 0, 0, 0, 0, 59, 64 };

	ip[8] = 0xfd;
	ip[23] = 0x01;
	memcpy(ip + 24, &dst, 16);
	return tx_pkt(st, ip, sizeof(ip), ms);
}

/* The port @sock is bound to (an IPv4 or a dual-stack IPv6 socket) */
static uint16_t sock_port(const ldco_socket_t *sock)
{
	struct sockaddr_storage ss;
	socklen_t sl = sizeof(ss);

	if (ldco_socket_local(sock, (struct sockaddr *)&ss, &sl) < 0)
		return 0;
	if (ss.ss_family == AF_INET6)
		return ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
	return ntohs(((struct sockaddr_in *)&ss)->sin_port);
}

/*
 * Send peer @i a keepalive on @sock, stamped with @rx_id and encrypted with
 * its key, and process it.
 */
static void rx_keepalive(struct state *st, const ldco_socket_t *sock, int i,
			 uint32_t rx_id, uint32_t pktid)
{
	uint8_t key[32], tail[8], iv[12], pkt[4 + 4 + 16 + sizeof(KEEPALIVE)];
	uint32_t op = htonl((9u << 27) | (rx_id & 0xFFFFFF));
	uint32_t pid = htonl(pktid);
	int outl = 0, finl = 0;

	peer_key(i, key, tail);
	memcpy(pkt, &op, 4);
	memcpy(pkt + 4, &pid, 4);
	memcpy(iv, pkt + 4, 4);
	memcpy(iv + 4, tail, 8);

	EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();

	CHECK(c && EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, iv) &&
	      EVP_EncryptUpdate(c, NULL, &outl, pkt, 8) &&
	      EVP_EncryptUpdate(c, pkt + 24, &outl, KEEPALIVE,
				sizeof(KEEPALIVE)) &&
	      EVP_EncryptFinal_ex(c, pkt + 24 + outl, &finl) &&
	      EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, pkt + 8));
	EVP_CIPHER_CTX_free(c);

	struct sockaddr_in dst = { .sin_family = AF_INET,
				   .sin_port = htons(sock_port(sock)),
				   .sin_addr = { htonl(INADDR_LOOPBACK) } };

	CHECK(sendto(st->rcv, pkt, sizeof(pkt), 0, (struct sockaddr *)&dst,
		     sizeof(dst)) == (ssize_t)sizeof(pkt));
	for (int k = 0; k < 5; k++)
		pump_once(st, 20);
}

/* link_rx_packets of @peer_id, or -1 when the peer does not exist */
static long rx_packets(struct state *st, uint32_t peer_id)
{
	st->nstats = 0;
	if (ldco_get_peer_stats(st->dco, peer_id) < 0 || st->nstats != 1 ||
	    st->stats_peer != peer_id)
		return -1;
	return (long)st->stats_rx_packets;
}

/* link_rx_packets over every peer, and how many peers were reported */
static uint64_t rx_total(struct state *st, int *npeers)
{
	st->nstats = 0;
	st->stats_rx_sum = 0;
	CHECK(ldco_get_all_peer_stats(st->dco) == 0);
	if (npeers)
		*npeers = st->nstats;
	return st->stats_rx_sum;
}

/* A peer with no route of its own, only its VPN address(es) */
static int add_bare_peer(struct state *st, ldco_socket_t *sock,
			 uint32_t peer_id, uint32_t tx_id, uint32_t rx_id,
			 const struct in_addr *v4, const struct in6_addr *v6,
			 int i)
{
	int ret = ldco_new_peer(st->dco, peer_id, tx_id, rx_id, sock, NULL,
				(struct sockaddr *)&st->rcv_addr, v4, v6);

	if (ret < 0)
		return ret;

	uint8_t key[32], tail[8];

	peer_key(i, key, tail);
	return ldco_new_key(st->dco, peer_id, 0, LDCO_KEY_SLOT_PRIMARY,
			    LDCO_CIPHER_AES_GCM, key, sizeof(key), tail, key,
			    sizeof(key), tail);
}

static const int SAMPLE[] = { 0,	      1,	      63,
			      64,     65,	      NPEERS / 4,
			      NPEERS / 2 - 1, NPEERS / 2, NPEERS - 1 };
#define NSAMPLE ((int)(sizeof(SAMPLE) / sizeof(SAMPLE[0])))

/* Under a small limit two samples can name one peer: use the first only */
static bool sample_repeats(int s)
{
	for (int t = 0; t < s; t++)
		if (SAMPLE[t] == SAMPLE[s])
			return true;
	return false;
}

/* More peers than the initial table holds: every one added and reachable */
static void test_many_peers(void)
{
	struct state st;
	int added = 0, distinct = 0;

	new_ctx(&st);
	for (int i = 0; i < NPEERS; i++)
		if (add_peer(&st, st.sock, PEER_ID(i), TX_ID(i), RX_ID(i),
			     i) == 0)
			added++;
	CHECK(added == NPEERS);

	for (int s = 0; s < NSAMPLE; s++) {
		int i = SAMPLE[s];

		if (sample_repeats(s))
			continue;
		CHECK(tx_to(&st, vpn_addr(i), 1000) == (long)TX_ID(i));
		CHECK(tx_to(&st, routed_addr(i), 1000) == (long)TX_ID(i));
		rx_keepalive(&st, st.sock, i, RX_ID(i), 1);
		CHECK(rx_packets(&st, PEER_ID(i)) == 1);
		distinct++;
	}
	/* a keepalive is counted only for its own peer */
	CHECK(rx_packets(&st, PEER_ID(2)) == 0);
	CHECK(rx_packets(&st, PEER_ID(NPEERS - 2)) == 0);

	/* the dump reports every peer once, past the first 64 slots too */
	int n;

	CHECK(rx_total(&st, &n) == (uint64_t)distinct);
	CHECK(n == NPEERS);
	free_ctx(&st);
}

/* Removed peers and their routes are gone; their ids and slots are reused */
static void test_remove_and_reuse(void)
{
	struct state st;

	new_ctx(&st);
	for (int i = 0; i < NPEERS; i++)
		CHECK(add_peer(&st, st.sock, PEER_ID(i), TX_ID(i), RX_ID(i),
			       i) == 0);
	for (int i = 1; i < NPEERS; i += 2)
		CHECK(ldco_del_peer(st.dco, PEER_ID(i)) == 0);

	for (int s = 0; s < NSAMPLE; s++) {
		int i = SAMPLE[s];

		if (sample_repeats(s))
			continue;
		if (i % 2) {
			CHECK(rx_packets(&st, PEER_ID(i)) == -1);
			CHECK(tx_to(&st, vpn_addr(i), 100) == -1);
			CHECK(tx_to(&st, routed_addr(i), 100) == -1);

			/* its keepalive is dropped: no peer counts it */
			uint64_t before = rx_total(&st, NULL);

			rx_keepalive(&st, st.sock, i, RX_ID(i), 1);
			CHECK(rx_total(&st, NULL) == before);
		} else {
			CHECK(tx_to(&st, routed_addr(i), 1000) ==
			      (long)TX_ID(i));
		}
	}

	/* the odd ones again, under new peer-ids and tx-ids */
	for (int i = 1; i < NPEERS; i += 2)
		CHECK(add_peer(&st, st.sock, PEER_ID(i) + 100000,
			       TX_ID(i) + 0x10000, RX_ID(i), i) == 0);
	for (int s = 0; s < NSAMPLE; s++) {
		int i = SAMPLE[s];

		if (sample_repeats(s))
			continue;

		uint32_t pid = PEER_ID(i) + (i % 2 ? 100000 : 0);
		uint32_t tx = TX_ID(i) + (i % 2 ? 0x10000 : 0);

		CHECK(tx_to(&st, vpn_addr(i), 1000) == (long)tx);
		CHECK(tx_to(&st, routed_addr(i), 1000) == (long)tx);
		rx_keepalive(&st, st.sock, i, RX_ID(i), 2);
		CHECK(rx_packets(&st, pid) == 1);
	}
	free_ctx(&st);
}

/* Duplicates are refused; a shared rx_id is told apart by the socket */
static void test_duplicates(void)
{
	struct state st;

	new_ctx(&st);
	for (int i = 0; i < UPTO(100) - 1; i++)
		CHECK(add_peer(&st, st.sock, PEER_ID(i), TX_ID(i), RX_ID(i),
			       i) == 0);

	struct in_addr v4 = vpn_addr(200);
	const struct sockaddr *r = (const struct sockaddr *)&st.rcv_addr;

	/* the same peer-id */
	CHECK(ldco_new_peer(st.dco, PEER_ID(5), 7000, 7000, st.sock, NULL, r,
			    &v4, NULL) == -EEXIST);
	/* the same rx_id on the same socket */
	CHECK(ldco_new_peer(st.dco, 7000, 7000, RX_ID(5), st.sock, NULL, r,
			    &v4, NULL) == -EEXIST);
	/* an id the wire cannot carry: the 24 bits would be a duplicate */
	CHECK(ldco_new_peer(st.dco, 7001, 7001, RX_ID(5) | (1u << 24),
			    st.sock, NULL, r, &v4, NULL) == -EINVAL);
	CHECK(ldco_new_peer(st.dco, 7001, 1u << 24, 7001, st.sock, NULL, r,
			    &v4, NULL) == -EINVAL);
	CHECK(ldco_new_peer(st.dco, 7001, 0xFFFFFF, 0xFFFFFF, st.sock, NULL, r,
			    &v4, NULL) == 0);
	CHECK(ldco_del_peer(st.dco, 7001) == 0);

	/* the same rx_id on another socket is a different peer */
	ldco_socket_t *other = ldco_udp_open(st.dco, 0, 0);

	CHECK(other);
	CHECK(add_peer(&st, other, 7002, 7002, RX_ID(5), 5) == 0);
	rx_keepalive(&st, other, 5, RX_ID(5), 1);
	CHECK(rx_packets(&st, 7002) == 1);
	CHECK(rx_packets(&st, PEER_ID(5)) == 0);
	rx_keepalive(&st, st.sock, 5, RX_ID(5), 2);
	CHECK(rx_packets(&st, PEER_ID(5)) == 1);
	CHECK(rx_packets(&st, 7002) == 1);
	free_ctx(&st);
}

/* A peer added and deleted again and again does not fill the table, which
 * fills up to exactly its limit and refuses one more, then takes one */
static void test_limit(void)
{
	struct state st;
	const struct sockaddr *r;
	int ret = 0;
	uint32_t n;

	new_ctx(&st);
	r = (const struct sockaddr *)&st.rcv_addr;
	/* added and deleted more times than the table holds: its slot is
	 * taken again each time, so the table does not fill up */
	for (n = 0; n < UDCO_MAX_PEERS + 64; n++)
		if (ldco_new_peer(st.dco, 1, 1, 1, st.sock, NULL, r, NULL,
				  NULL) ||
		    ldco_del_peer(st.dco, 1))
			break;
	CHECK(n == UDCO_MAX_PEERS + 64);
	for (n = 0; n < (1u << 21); n++) {
		ret = ldco_new_peer(st.dco, n, n & 0xFFFFFF, n & 0xFFFFFF,
				    st.sock, NULL, r, NULL, NULL);
		if (ret < 0)
			break;
	}
	CHECK(ret == -ENOSPC);
	CHECK(n == UDCO_MAX_PEERS);
	CHECK(ldco_del_peer(st.dco, n / 2) == 0);
	CHECK(ldco_new_peer(st.dco, n, n & 0xFFFFFF, n & 0xFFFFFF, st.sock,
			    NULL, r, NULL, NULL) == 0);
	CHECK(ldco_new_peer(st.dco, n + 1, (n + 1) & 0xFFFFFF,
			    (n + 1) & 0xFFFFFF, st.sock, NULL, r, NULL,
			    NULL) == -ENOSPC);
	free_ctx(&st);
}

/*
 * ldco_route_del() and the prefix lengths in use: the last route of a
 * length goes while other lengths remain, and a peer's route list stays
 * whole when a route in the middle of it goes
 */
static void test_route_del(void)
{
	struct state st;
	struct in_addr net;

	new_ctx(&st);
	CHECK(add_bare_peer(&st, st.sock, 1, 11, 1, NULL, NULL, 1) == 0);
	CHECK(add_bare_peer(&st, st.sock, 2, 12, 2, NULL, NULL, 2) == 0);

	/* 100.64.0.0/16 on peer 2; on peer 1 a /24 inside it and a /32 */
	net = ip4(0x64400000u);
	CHECK(ldco_route_add(st.dco, 2, &net, NULL, 16) == 0);
	net = ip4(0x64400100u);
	CHECK(ldco_route_add(st.dco, 1, &net, NULL, 24) == 0);
	net = ip4(0x64400207u);
	CHECK(ldco_route_add(st.dco, 1, &net, NULL, 32) == 0);
	CHECK(tx_to(&st, ip4(0x64400105u), 1000) == 11);
	CHECK(tx_to(&st, ip4(0x64400207u), 1000) == 11);
	CHECK(tx_to(&st, ip4(0x64400305u), 1000) == 12);

	/* only the owner deletes a route */
	net = ip4(0x64400100u);
	CHECK(ldco_route_del(st.dco, 2, &net, NULL, 24) == -ENOENT);
	CHECK(ldco_route_del(st.dco, 1, &net, NULL, 24) == 0);
	CHECK(ldco_route_del(st.dco, 1, &net, NULL, 24) == -ENOENT);
	/* the only /24 is gone: the /16 and the /32 still match */
	CHECK(tx_to(&st, ip4(0x64400105u), 1000) == 12);
	CHECK(tx_to(&st, ip4(0x64400207u), 1000) == 11);
	net = ip4(0x64400207u);
	CHECK(ldco_route_del(st.dco, 1, &net, NULL, 32) == 0);
	CHECK(tx_to(&st, ip4(0x64400207u), 1000) == 12);

	/* three routes on peer 1; the middle one goes, then the oldest, then
	 * peer 1 with what is left: peer 2's /24 must stay reachable */
	for (uint32_t k = 0; k < 3; k++) {
		net = ip4(0x0a020000u + (k << 8));
		CHECK(ldco_route_add(st.dco, 1, &net, NULL, 24) == 0);
	}
	net = ip4(0x0a020a00u);
	CHECK(ldco_route_add(st.dco, 2, &net, NULL, 24) == 0);
	net = ip4(0x0a020100u);
	CHECK(ldco_route_del(st.dco, 1, &net, NULL, 24) == 0);
	net = ip4(0x0a020000u);
	CHECK(ldco_route_del(st.dco, 1, &net, NULL, 24) == 0);
	CHECK(tx_to(&st, ip4(0x0a020205u), 1000) == 11);
	CHECK(ldco_del_peer(st.dco, 1) == 0);
	CHECK(tx_to(&st, ip4(0x0a020205u), 100) == -1);
	CHECK(tx_to(&st, ip4(0x0a020a05u), 1000) == 12);
	free_ctx(&st);
}

/*
 * Adding a prefix that another peer serves moves it: the old peer neither
 * gets its packets nor takes it along when it goes.  Longest prefix wins,
 * and a mask that ends inside a byte matches exactly its bits.
 */
static void test_route_replace(void)
{
	struct state st;
	struct in_addr net;

	new_ctx(&st);
	CHECK(add_bare_peer(&st, st.sock, 1, 11, 1, NULL, NULL, 1) == 0);
	CHECK(add_bare_peer(&st, st.sock, 2, 12, 2, NULL, NULL, 2) == 0);
	CHECK(add_bare_peer(&st, st.sock, 3, 13, 3, NULL, NULL, 3) == 0);

	net = ip4(0xc6336400u); /* 198.51.100.0/24 */
	CHECK(ldco_route_add(st.dco, 1, &net, NULL, 24) == 0);
	CHECK(tx_to(&st, ip4(0xc6336405u), 1000) == 11);
	CHECK(ldco_route_add(st.dco, 2, &net, NULL, 24) == 0);
	CHECK(tx_to(&st, ip4(0xc6336405u), 1000) == 12);
	CHECK(ldco_route_del(st.dco, 1, &net, NULL, 24) == -ENOENT);
	CHECK(ldco_del_peer(st.dco, 1) == 0);
	CHECK(tx_to(&st, ip4(0xc6336405u), 1000) == 12);
	CHECK(ldco_del_peer(st.dco, 2) == 0);
	CHECK(tx_to(&st, ip4(0xc6336405u), 100) == -1);

	/* the longer prefix wins over the shorter */
	net = ip4(0xc0800000u); /* 192.128.0.0/9 */
	CHECK(ldco_route_add(st.dco, 3, &net, NULL, 9) == 0);
	CHECK(add_bare_peer(&st, st.sock, 4, 14, 4, NULL, NULL, 4) == 0);
	net = ip4(0xc0a8a000u); /* 192.168.160.0/19 */
	CHECK(ldco_route_add(st.dco, 4, &net, NULL, 19) == 0);
	CHECK(tx_to(&st, ip4(0xc0a8bf01u), 1000) == 14); /* 192.168.191.1 */
	CHECK(tx_to(&st, ip4(0xc0a89f01u), 1000) == 13); /* .159.1: the /9 */
	CHECK(tx_to(&st, ip4(0xc0ff0001u), 1000) == 13); /* 192.255.0.1 */
	CHECK(tx_to(&st, ip4(0xc07f0001u), 100) == -1); /* 192.127: none */
	free_ctx(&st);
}

/* IPv6: VPN addresses (also after the table grows) and routes, longest
 * prefix first, with masks that end inside a byte */
static void test_ipv6(void)
{
	struct state st;
	struct in6_addr net = { 0 }, a;

	new_ctx(&st);
	for (int i = 0; i < UPTO(200); i++) {
		struct in6_addr v6 = vpn6_addr(i);

		CHECK(add_bare_peer(&st, st.sock, PEER_ID(i), TX_ID(i),
				    RX_ID(i), NULL, &v6, i) == 0);
	}
	for (int s = 0; s < NSAMPLE && SAMPLE[s] < UPTO(200); s++)
		CHECK(tx_to6(&st, vpn6_addr(SAMPLE[s]), 1000) ==
		      (long)TX_ID(SAMPLE[s]));

	/* 2001:db8::/32 on peer 0, 2001:db8:0:40::/58 on peer 1,
	 * 2001:db8:0:40::100/121 on peer 2 */
	net.s6_addr[0] = 0x20;
	net.s6_addr[1] = 0x01;
	net.s6_addr[2] = 0x0d;
	net.s6_addr[3] = 0xb8;
	CHECK(ldco_route_add(st.dco, PEER_ID(0), NULL, &net, 32) == 0);
	net.s6_addr[7] = 0x40;
	CHECK(ldco_route_add(st.dco, PEER_ID(1), NULL, &net, 58) == 0);
	net.s6_addr[14] = 0x01;
	CHECK(ldco_route_add(st.dco, PEER_ID(2), NULL, &net, 121) == 0);

	a = net;
	a.s6_addr[15] = 0x7f; /* inside the /121 */
	CHECK(tx_to6(&st, a, 1000) == (long)TX_ID(2));
	a.s6_addr[15] = 0x80; /* past it, inside the /58 */
	CHECK(tx_to6(&st, a, 1000) == (long)TX_ID(1));
	a.s6_addr[7] = 0x7f; /* still the /58: 0x40..0x7f */
	CHECK(tx_to6(&st, a, 1000) == (long)TX_ID(1));
	a.s6_addr[7] = 0x80; /* the /32 only */
	CHECK(tx_to6(&st, a, 1000) == (long)TX_ID(0));
	a.s6_addr[3] = 0xb9; /* none */
	CHECK(tx_to6(&st, a, 100) == -1);

	CHECK(ldco_route_del(st.dco, PEER_ID(2), NULL, &net, 121) == 0);
	a = net;
	a.s6_addr[15] = 0x7f;
	CHECK(tx_to6(&st, a, 1000) == (long)TX_ID(1));
	free_ctx(&st);
}

/*
 * The receive side of a shared rx_id: the peer on the receiving socket
 * wins, a lone peer on another socket is matched, and two on other
 * sockets are ambiguous.  The same after the table grows.
 */
static void test_rx_fallback(void)
{
	enum { SHARED_RX = 0x800001 }; /* no RX_ID(i) */
	struct state st;
	uint32_t pid = 1;

	new_ctx(&st);

	const ldco_socket_t *b = ldco_udp_open(st.dco, 0, 0);
	ldco_socket_t *c = ldco_udp_open(st.dco, 0, 0);

	CHECK(b && c);
	CHECK(add_peer(&st, st.sock, 1, 11, SHARED_RX, 1) == 0);

	/* alone with its rx_id: matched on another socket */
	rx_keepalive(&st, b, 1, SHARED_RX, pid++);
	CHECK(rx_packets(&st, 1) == 1);

	/* the same rx_id on c: on b the packet is ambiguous */
	CHECK(add_peer(&st, c, 2, 12, SHARED_RX, 2) == 0);
	rx_keepalive(&st, b, 1, SHARED_RX, pid++);
	CHECK(rx_packets(&st, 1) == 1);
	CHECK(rx_packets(&st, 2) == 0);
	/* on their own sockets each is found */
	rx_keepalive(&st, st.sock, 1, SHARED_RX, pid++);
	CHECK(rx_packets(&st, 1) == 2);
	rx_keepalive(&st, c, 2, SHARED_RX, pid++);
	CHECK(rx_packets(&st, 2) == 1);

	/* grow the table past its first block, then drop peer 2 */
	for (int i = 10; i < 8 + UPTO(300); i++)
		CHECK(add_peer(&st, st.sock, PEER_ID(i), TX_ID(i), RX_ID(i),
			       i) == 0);
	rx_keepalive(&st, b, 1, SHARED_RX, pid++);
	CHECK(rx_packets(&st, 1) == 2);
	CHECK(ldco_del_peer(st.dco, 2) == 0);
	rx_keepalive(&st, b, 1, SHARED_RX, pid++);
	CHECK(rx_packets(&st, 1) == 3);
	rx_keepalive(&st, c, 1, SHARED_RX, pid++);
	CHECK(rx_packets(&st, 1) == 4);
	free_ctx(&st);
}

/*
 * A lone peer with the router bit routes every address; with a second
 * peer, or without the bit, nothing unrouted goes out.  Through 1 -> 2 ->
 * 1 -> 2 peers, whichever peer is the one left.
 */
static void test_sole_router(void)
{
	struct state st;
	const struct in_addr far = ip4(0xcb007105u); /* routed to nobody */
	struct in_addr va = vpn_addr(1), vb = vpn_addr(2), vc = vpn_addr(3);

	new_ctx(&st);
	CHECK(add_bare_peer(&st, st.sock, 1, 11, 1, &va, NULL, 1) == 0);
	CHECK(tx_to(&st, far, 100) == -1); /* no router bit */
	CHECK(ldco_peer_set_router(st.dco, 1, 1) == 0);
	CHECK(tx_to(&st, far, 1000) == 11);

	CHECK(add_bare_peer(&st, st.sock, 2, 12, 2, &vb, NULL, 2) == 0);
	CHECK(tx_to(&st, far, 100) == -1);
	CHECK(tx_to(&st, vb, 1000) == 12);
	CHECK(ldco_del_peer(st.dco, 2) == 0);
	CHECK(tx_to(&st, far, 1000) == 11);

	CHECK(add_bare_peer(&st, st.sock, 3, 13, 3, &vc, NULL, 3) == 0);
	CHECK(tx_to(&st, far, 100) == -1);
	CHECK(ldco_del_peer(st.dco, 1) == 0);
	CHECK(tx_to(&st, far, 100) == -1); /* peer 3 is alone, no router */
	CHECK(ldco_peer_set_router(st.dco, 3, 1) == 0);
	CHECK(tx_to(&st, far, 1000) == 13);
	CHECK(ldco_peer_set_router(st.dco, 3, 0) == 0);
	CHECK(tx_to(&st, far, 100) == -1);
	free_ctx(&st);
}

/* Two peers with one VPN address: the lower slot wins, and a slot freed
 * is the next one taken */
static void test_vpn_tie(void)
{
	struct state st;
	struct in_addr v = vpn_addr(7);

	new_ctx(&st);
	CHECK(add_bare_peer(&st, st.sock, 1, 11, 1, &v, NULL, 1) == 0);
	CHECK(add_bare_peer(&st, st.sock, 2, 12, 2, &v, NULL, 2) == 0);
	CHECK(tx_to(&st, v, 1000) == 11);
	CHECK(ldco_del_peer(st.dco, 1) == 0);
	CHECK(tx_to(&st, v, 1000) == 12);
	CHECK(add_bare_peer(&st, st.sock, 3, 13, 3, &v, NULL, 3) == 0);
	CHECK(tx_to(&st, v, 1000) == 13);
	free_ctx(&st);
}

/*
 * The walks over the live peers: the timer expires peers past the first
 * 64 slots, and a stats dump whose callback deletes the next peer goes on
 * past it.
 */
static void test_walks(void)
{
	const int half = UPTO(200) / 2;
	struct state st;
	int n;

	new_ctx(&st);
	for (int i = 0; i < 2 * half; i++)
		CHECK(add_peer(&st, st.sock, PEER_ID(i), TX_ID(i), RX_ID(i),
			       i) == 0);

	/* the callback deletes every odd peer-id as the dump reaches the
	 * even one before it */
	st.stats_act = STATS_DEL_NEXT;
	rx_total(&st, &n);
	st.stats_act = STATS_NONE;
	CHECK(n == half);
	rx_total(&st, &n);
	CHECK(n == half);

	/* the even ones time out after a second */
	for (int i = 0; i < 2 * half; i += 2)
		CHECK(ldco_set_peer(st.dco, PEER_ID(i), 0, 1, 0) == 0);
	for (long end = now_ms() + 4000; now_ms() < end && st.nexpired < half;)
		pump_once(&st, 50);
	CHECK(st.nexpired == half);
	rx_total(&st, &n);
	CHECK(n == 0);
	free_ctx(&st);
}

/*
 * A walk visits the peers there when it began, once each: a dump whose
 * callback adds a peer, or deletes the peer it is given and adds it again,
 * still makes one callback per peer.  Past the first 64 slots too.
 */
static void test_walk_adds(void)
{
	const int n0 = UPTO(200) / 2;
	struct state st;
	int n;

	new_ctx(&st);
	for (int i = 0; i < n0; i++)
		CHECK(add_peer(&st, st.sock, PEER_ID(i), TX_ID(i), RX_ID(i),
			       i) == 0);

	st.stats_act = STATS_ADD;
	rx_total(&st, &n);
	CHECK(n == n0);
	st.stats_act = STATS_NONE;
	rx_total(&st, &n);
	CHECK(n == 2 * n0);
	for (int k = 0; k < n0; k++)
		CHECK(ldco_del_peer(st.dco, STATS_ADD_ID + (uint32_t)k) == 0);

	st.stats_act = STATS_READD;
	rx_total(&st, &n);
	CHECK(n == n0);
	st.stats_act = STATS_NONE;
	rx_total(&st, &n);
	CHECK(n == n0);
	free_ctx(&st);
}

/* The socket of each of many peers is tracked: a socket cannot close
 * while one of its peers is left, whatever order they go in, and a
 * peer-id deleted and added again counts on its new socket only */
static void test_peer_sockets(void)
{
	const int np = (UPTO(601) - 1) / 6 * 6; /* and peer 1 */
	struct state st;

	new_ctx(&st);

	ldco_socket_t *b = ldco_udp_open(st.dco, 0, 0);

	CHECK(b);
	CHECK(add_bare_peer(&st, b, 1, 11, 0x700001, NULL, NULL, 1) == 0);
	CHECK(ldco_del_peer(st.dco, 1) == 0);
	CHECK(add_bare_peer(&st, st.sock, 1, 11, 0x700001, NULL, NULL, 1) ==
	      0);
	for (int i = 0; i < np; i++)
		CHECK(add_peer(&st, i % 3 ? st.sock : b, PEER_ID(i), TX_ID(i),
			       RX_ID(i), i) == 0);
	for (int i = 0; i < np; i += 6)
		CHECK(ldco_del_peer(st.dco, PEER_ID(i)) == 0);
	CHECK(ldco_socket_close(st.dco, b) == -EBUSY);
	for (int i = np - 3; i > 0; i -= 3)
		if (i % 6)
			CHECK(ldco_del_peer(st.dco, PEER_ID(i)) == 0);
	CHECK(ldco_socket_close(st.dco, b) == 0);
	CHECK(ldco_socket_close(st.dco, st.sock) == -EBUSY);
	for (int i = 1; i < np; i++)
		if (i % 3)
			CHECK(ldco_del_peer(st.dco, PEER_ID(i)) == 0);
	CHECK(ldco_socket_close(st.dco, st.sock) == -EBUSY); /* peer 1 */
	CHECK(ldco_del_peer(st.dco, 1) == 0);
	CHECK(ldco_socket_close(st.dco, st.sock) == 0);
	free_ctx(&st);
}

int main(void)
{
	/* cppcheck-suppress knownConditionTrueFalse */
	if (LIMIT < MIN_LIMIT) {
		printf("SKIP: the peer and route limits are below %d\n",
		       MIN_LIMIT);
		return 77; /* meson's skip */
	}
	setenv("LIBDCO_BACKEND", "userspace", 1);
	ldco_userspace_defer_tun();

	struct {
		const char *name;
		void (*fn)(void);
	} tests[] = {
		{ "many_peers", test_many_peers },
		{ "remove_and_reuse", test_remove_and_reuse },
		{ "duplicates", test_duplicates },
		{ "limit", test_limit },
		{ "route_del", test_route_del },
		{ "route_replace", test_route_replace },
		{ "ipv6", test_ipv6 },
		{ "rx_fallback", test_rx_fallback },
		{ "sole_router", test_sole_router },
		{ "vpn_tie", test_vpn_tie },
		{ "walks", test_walks },
		{ "walk_adds", test_walk_adds },
		{ "peer_sockets", test_peer_sockets },
	};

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
