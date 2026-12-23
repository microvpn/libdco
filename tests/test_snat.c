// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — tests for the userspace data plane's static source NAT
 *
 * One context holds both ends of a tunnel over the packet interface, as in
 * test_packet_io.c: a packet handed in for peer 1's address is encrypted,
 * crosses the loopback, and comes back out decrypted through peer 2.  Peer 1
 * rewrites the packet's source on the way in and peer 2 its destination on
 * the way out, so what comes back went through both rewrites.  No tun device
 * and no privileges are involved.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Razvan Cojocaru <razvanc@mailbox.org>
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

#define PKT_LEN 120
#define IP_HLEN 20

#define PROTO_TCP 6
#define PROTO_UDP 17

/* The fragment field: more fragments follow, and an offset in 8-byte units */
#define FRAG_MORE 0x2000
#define FRAG_LATER 185

/* The tunnel's addresses, and the ones the embedder's tun has in their place */
static const uint8_t VPN1[4] = { 10, 0, 0, 1 };
static const uint8_t VPN2[4] = { 10, 0, 0, 2 };
static const uint8_t TUN_SRC[4] = { 192, 168, 1, 1 };
static const uint8_t TUN_DST[4] = { 192, 168, 7, 9 };

/* What the packet interface saw */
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

/*
 * Set the checksums of @pkt from scratch: the IP header's, and the
 * transport's too if @l4, which covers the addresses.
 */
static void set_csums(uint8_t *pkt, bool l4)
{
	uint8_t *seg = pkt + IP_HLEN;
	size_t seglen = PKT_LEN - IP_HLEN;
	uint8_t *at = seg + (pkt[9] == PROTO_TCP ? 16 : 6);

	pkt[10] = pkt[11] = 0;
	put_csum(pkt + 10, sum16(pkt, IP_HLEN, 0));
	if (!l4)
		return;
	at[0] = at[1] = 0;
	put_csum(at, sum16(seg, seglen,
			   sum16(pkt + 12, 8, pkt[9] + (uint32_t)seglen)));
}

/*
 * An IPv4 packet of @proto from @src to @dst with fragment field @frag.  A
 * whole packet or a first fragment starts with a transport header and its
 * checksum; a later fragment is payload from its first byte.
 */
static void make_pkt(uint8_t *pkt, uint8_t proto, uint16_t frag,
		     const uint8_t *src, const uint8_t *dst)
{
	memset(pkt, 0, PKT_LEN);
	pkt[0] = 0x45;
	pkt[3] = PKT_LEN;
	pkt[5] = 7; /* id */
	pkt[6] = (uint8_t)(frag >> 8);
	pkt[7] = (uint8_t)frag;
	pkt[8] = 64; /* ttl */
	pkt[9] = proto;
	memcpy(pkt + 12, src, 4);
	memcpy(pkt + 16, dst, 4);
	for (int i = IP_HLEN; i < PKT_LEN; i++)
		pkt[i] = (uint8_t)(0xa5 + 3 * i);
	if (proto == PROTO_UDP && !(frag & 0x1fff)) {
		pkt[IP_HLEN + 4] = 0; /* length */
		pkt[IP_HLEN + 5] = PKT_LEN - IP_HLEN;
	}
	set_csums(pkt, !(frag & 0x1fff));
}

static long now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Run the event loop until a packet comes out or @ms pass */
static void pump(struct state *st, int ms)
{
	long end = now_ms() + ms;

	while (!st->nrx) {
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

/*
 * The tunnel described at the top.  Peer 1 sends TUN_SRC as VPN2, which is
 * peer 2's own address and so passes its reverse-path check, and peer 2
 * delivers what is for VPN1 to TUN_DST.
 */
static ldco_context_t *new_tunnel(struct state *st)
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
			 key_a, sizeof(key_a), tail_a) < 0 ||
	    ldco_peer_set_snat(st->dco, 1, AF_INET, TUN_SRC, VPN2) < 0 ||
	    ldco_peer_set_snat(st->dco, 2, AF_INET, TUN_DST, VPN1) < 0) {
		fprintf(stderr, "cannot set the tunnel up\n");
		exit(1);
	}
	return st->dco;
}

/*
 * Send a @proto packet with fragment field @frag from TUN_SRC to VPN1 and
 * expect it back from VPN2 to TUN_DST: with its checksums set for those,
 * the transport's only if it has a transport header, and otherwise as sent.
 */
static void roundtrip(uint8_t proto, uint16_t frag)
{
	struct state st;
	ldco_context_t *dco = new_tunnel(&st);
	uint8_t pkt[PKT_LEN], want[PKT_LEN];

	make_pkt(pkt, proto, frag, TUN_SRC, VPN1);
	memcpy(want, pkt, PKT_LEN);
	memcpy(want + 12, VPN2, 4);
	memcpy(want + 16, TUN_DST, 4);
	set_csums(want, !(frag & 0x1fff));

	CHECK(ldco_userspace_tx(pkt, sizeof(pkt)) == 0);
	pump(&st, 2000);
	CHECK(st.nrx == 1);
	CHECK(st.len == PKT_LEN);
	CHECK(memcmp(st.pkt, want, IP_HLEN) == 0);
	CHECK(memcmp(st.pkt + IP_HLEN, want + IP_HLEN, PKT_LEN - IP_HLEN) == 0);

	ldco_free(dco);
}

/* A whole packet: the transport checksum follows the addresses. */
static void test_tcp(void)
{
	roundtrip(PROTO_TCP, 0);
}

static void test_udp(void)
{
	roundtrip(PROTO_UDP, 0);
}

/* A first fragment has the transport header, and its checksum, too. */
static void test_tcp_first_fragment(void)
{
	roundtrip(PROTO_TCP, FRAG_MORE);
}

static void test_udp_first_fragment(void)
{
	roundtrip(PROTO_UDP, FRAG_MORE);
}

/* A later fragment is all payload: only its IP header changes. */
static void test_tcp_later_fragment(void)
{
	roundtrip(PROTO_TCP, FRAG_MORE | FRAG_LATER);
}

static void test_udp_later_fragment(void)
{
	roundtrip(PROTO_UDP, FRAG_MORE | FRAG_LATER);
}

static void test_last_fragment(void)
{
	roundtrip(PROTO_TCP, FRAG_LATER);
}

int main(void)
{
	test_workers();
	setenv("LIBDCO_BACKEND", "userspace", 1);

	struct {
		const char *name;
		void (*fn)(void);
	} tests[] = {
		{ "tcp", test_tcp },
		{ "udp", test_udp },
		{ "tcp_first_fragment", test_tcp_first_fragment },
		{ "udp_first_fragment", test_udp_first_fragment },
		{ "tcp_later_fragment", test_tcp_later_fragment },
		{ "udp_later_fragment", test_udp_later_fragment },
		{ "last_fragment", test_last_fragment },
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
