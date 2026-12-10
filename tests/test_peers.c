// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — tests for the userspace backend's peer and route tables: many
 * peers, lookups after the tables grow, removal and reuse, and duplicate
 * rejection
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

static int failures;

#define CHECK(cond)                                                          \
	do {                                                                 \
		if (!(cond)) {                                               \
			fprintf(stderr, "%s:%d: %s: check failed: %s\n",     \
				__FILE__, __LINE__, __func__, #cond);        \
			failures++;                                          \
		}                                                            \
	} while (0)

/* 64 slots to start with, so the tables double six times */
#define NPEERS 4096

#define PEER_ID(i) (1000u + (uint32_t)(i))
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
	int nstats;
};

static void on_peer_stats(uint32_t peer_id, const struct ldco_peer_stats *s,
			  void *user_data)
{
	struct state *st = user_data;

	st->stats_peer = peer_id;
	st->stats_rx_packets = s->link_rx_packets;
	st->nstats++;
}

static long now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void new_ctx(struct state *st)
{
	struct ldco_callbacks cbs = { .peer_stats = on_peer_stats };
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
 * Write an IPv4 packet for @dst to the fake tun and return the peer-id of
 * the DATA_V2 packet that leaves for it, or -1 when none arrives in @ms.
 */
static long tx_to(struct state *st, struct in_addr dst, int ms)
{
	uint8_t ip[28] = { 0x45, 0, 0, sizeof(ip), 0, 0, 0, 0, 64, 17 };
	struct in_addr src = { htonl(0x0a00ff01u) };

	memcpy(ip + 12, &src, 4);
	memcpy(ip + 16, &dst, 4);
	if (write(st->tun, ip, sizeof(ip)) != (ssize_t)sizeof(ip))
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

/* The port @sock is bound to (an IPv4 or a dual-stack IPv6 socket) */
static uint16_t sock_port(ldco_socket_t *sock)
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
static void rx_keepalive(struct state *st, ldco_socket_t *sock, int i,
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

static const int SAMPLE[] = { 0, 1, 63, 64, 65, 1000, 2047, 2048, 4095 };
#define NSAMPLE ((int)(sizeof(SAMPLE) / sizeof(SAMPLE[0])))

/* More peers than the initial table holds: every one added and reachable */
static void test_many_peers(void)
{
	struct state st;
	int added = 0;

	new_ctx(&st);
	for (int i = 0; i < NPEERS; i++)
		if (add_peer(&st, st.sock, PEER_ID(i), TX_ID(i), RX_ID(i),
			     i) == 0)
			added++;
	CHECK(added == NPEERS);

	for (int s = 0; s < NSAMPLE; s++) {
		int i = SAMPLE[s];

		CHECK(tx_to(&st, vpn_addr(i), 1000) == (long)TX_ID(i));
		CHECK(tx_to(&st, routed_addr(i), 1000) == (long)TX_ID(i));
		rx_keepalive(&st, st.sock, i, RX_ID(i), 1);
		CHECK(rx_packets(&st, PEER_ID(i)) == 1);
	}
	/* a keepalive is counted only for its own peer */
	CHECK(rx_packets(&st, PEER_ID(2)) == 0);
	CHECK(rx_packets(&st, PEER_ID(4094)) == 0);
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

		if (i % 2) {
			CHECK(rx_packets(&st, PEER_ID(i)) == -1);
			CHECK(tx_to(&st, vpn_addr(i), 100) == -1);
			CHECK(tx_to(&st, routed_addr(i), 100) == -1);
			rx_keepalive(&st, st.sock, i, RX_ID(i), 1);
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
	for (int i = 0; i < 100; i++)
		CHECK(add_peer(&st, st.sock, PEER_ID(i), TX_ID(i), RX_ID(i),
			       i) == 0);

	struct in_addr v4 = vpn_addr(200);
	struct sockaddr *r = (struct sockaddr *)&st.rcv_addr;

	/* the same peer-id */
	CHECK(ldco_new_peer(st.dco, PEER_ID(5), 7000, 7000, st.sock, NULL, r,
			    &v4, NULL) == -EEXIST);
	/* the same rx_id on the same socket */
	CHECK(ldco_new_peer(st.dco, 7000, 7000, RX_ID(5), st.sock, NULL, r,
			    &v4, NULL) == -EEXIST);
	/* the same 24 bits the wire carries */
	CHECK(ldco_new_peer(st.dco, 7001, 7001, RX_ID(5) | (1u << 24),
			    st.sock, NULL, r, &v4, NULL) == -EEXIST);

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

/* The table fills up to its limit and refuses one more, then takes one */
static void test_limit(void)
{
	struct state st;
	struct sockaddr *r;
	int ret = 0;
	uint32_t n;

	new_ctx(&st);
	r = (struct sockaddr *)&st.rcv_addr;
	for (n = 0; n < (1u << 21); n++) {
		ret = ldco_new_peer(st.dco, n, n & 0xFFFFFF, n & 0xFFFFFF,
				    st.sock, NULL, r, NULL, NULL);
		if (ret < 0)
			break;
	}
	CHECK(ret == -ENOSPC);
	CHECK(n > NPEERS);
	CHECK(ldco_del_peer(st.dco, n / 2) == 0);
	CHECK(ldco_new_peer(st.dco, n, n & 0xFFFFFF, n & 0xFFFFFF, st.sock,
			    NULL, r, NULL, NULL) == 0);
	CHECK(ldco_new_peer(st.dco, n + 1, (n + 1) & 0xFFFFFF,
			    (n + 1) & 0xFFFFFF, st.sock, NULL, r, NULL,
			    NULL) == -ENOSPC);
	free_ctx(&st);
}

int main(void)
{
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
	};

	for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		int before = failures;

		tests[i].fn();
		printf("%s %s\n", failures == before ? "PASS" : "FAIL",
		       tests[i].name);
	}
	return failures ? 1 : 0;
}
