// SPDX-License-Identifier: MPL-2.0
/*
 * udco over an embedder's utun fd on Darwin, without root: one end of a
 * datagram socketpair stands in for the utun device.  The engine carries
 * two peers that send to each other over the loopback, so a packet the
 * "kernel" writes for peer 1 comes back out of the tun from peer 2.
 *
 * Each packet on the tun carries the utun's 4-byte address family ahead
 * of the IP header: the engine must strip it on read and add it on write.
 *
 * A real utun needs root and a far end, so it is not run here.  To repeat
 * it: as root, open a utun (PF_SYSTEM, UTUN_CONTROL_NAME, sc_unit 0), give
 * its fd to ldco_userspace_set_tun_fd(), set the interface's address with
 * ifconfig, and run uvpn's engine against a peer: a host that installs a
 * platform table (uvpn_set_platform_ops()) and runs uvpn_main(), or the
 * uvpn daemon with --tun-fd.  Ping the peer both ways, 1300-byte packets
 * included.
 */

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

#define PKT_LEN 1200
#define AF_LEN 4

/* An IPv4 or IPv6 packet from 10.0.0.2 / fd00::2 to peer 1 */
static size_t make_pkt(uint8_t *pkt, int fam, uint8_t fill)
{
	memset(pkt, fill, PKT_LEN);
	if (fam == AF_INET) {
		memset(pkt, 0, 20);
		pkt[0] = 0x45;
		pkt[2] = PKT_LEN >> 8;
		pkt[3] = PKT_LEN & 0xff;
		pkt[8] = 64;
		pkt[9] = 253; /* experimental */
		memcpy(pkt + 12, (uint8_t[]){ 10, 0, 0, 2 }, 4);
		memcpy(pkt + 16, (uint8_t[]){ 10, 0, 0, 1 }, 4);
	} else {
		memset(pkt, 0, 40);
		pkt[0] = 0x60;
		pkt[4] = (PKT_LEN - 40) >> 8;
		pkt[5] = (PKT_LEN - 40) & 0xff;
		pkt[6] = 253;
		pkt[7] = 64;
		inet_pton(AF_INET6, "fd00::2", pkt + 8);
		inet_pton(AF_INET6, "fd00::1", pkt + 24);
	}
	return PKT_LEN;
}

static long now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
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

/* Two peers on one engine: peer 1 sends from a to b, peer 2 from b to a */
static ldco_context_t *new_engine(void)
{
	static const uint8_t key_a[32] = { 0xa1, 2, 3, 4, 5, 6, 7, 8 };
	static const uint8_t key_b[32] = { 0xb1, 2, 3, 4, 5, 6, 7, 8 };
	static const uint8_t tail_a[LDCO_NONCE_TAIL_SIZE] = { 0xa2, 1 };
	static const uint8_t tail_b[LDCO_NONCE_TAIL_SIZE] = { 0xb2, 1 };
	struct ldco_callbacks cbs = { 0 };
	struct sockaddr_storage addr_a, addr_b;
	struct in_addr ip1 = { htonl(0x0a000001) };
	struct in_addr ip2 = { htonl(0x0a000002) };
	struct in6_addr ip6_1, ip6_2;
	ldco_context_t *dco;
	ldco_socket_t *a, *b;

	inet_pton(AF_INET6, "fd00::1", &ip6_1);
	inet_pton(AF_INET6, "fd00::2", &ip6_2);
	dco = ldco_new("utuntest0", LDCO_MODE_MP, &cbs, NULL);
	if (!dco) {
		fprintf(stderr, "ldco_new: %s\n", strerror(errno));
		exit(1);
	}
	a = ldco_udp_open(dco, 0, 0);
	b = ldco_udp_open(dco, 0, 0);
	if (!a || !b) {
		perror("ldco_udp_open");
		exit(1);
	}
	local_addr(a, &addr_a);
	local_addr(b, &addr_b);
	if (ldco_new_peer(dco, 1, 5, 6, a, NULL, (struct sockaddr *)&addr_b,
			  &ip1, &ip6_1) < 0 ||
	    ldco_new_peer(dco, 2, 6, 5, b, NULL, (struct sockaddr *)&addr_a,
			  &ip2, &ip6_2) < 0 ||
	    ldco_new_key(dco, 1, 0, LDCO_KEY_SLOT_PRIMARY, LDCO_CIPHER_AES_GCM,
			 key_a, sizeof(key_a), tail_a, key_b, sizeof(key_b),
			 tail_b) < 0 ||
	    ldco_new_key(dco, 2, 0, LDCO_KEY_SLOT_PRIMARY, LDCO_CIPHER_AES_GCM,
			 key_b, sizeof(key_b), tail_b, key_a, sizeof(key_a),
			 tail_a) < 0) {
		fprintf(stderr, "cannot set the tunnel up\n");
		exit(1);
	}
	return dco;
}

/* The two ends of a utun stand-in: [0] for the engine, [1] for the test */
static void tun_pair(int sp[2])
{
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sp) < 0) {
		perror("socketpair");
		exit(1);
	}
	/* room for a datagram larger than the engine's buffer */
	for (int i = 0; i < 2; i++) {
		int sz = 32768;

		setsockopt(sp[i], SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz));
		setsockopt(sp[i], SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
	}
}

/* Run the engine until @fd is readable or 2 s pass */
static bool pump_until_readable(ldco_context_t *dco, int fd)
{
	long end = now_ms() + 2000;

	while (now_ms() < end) {
		struct pollfd pfd[2] = {
			{ .fd = ldco_get_fd(dco), .events = POLLIN },
			{ .fd = fd, .events = POLLIN },
		};

		if (poll(pfd, 2, 50) < 0)
			return false;
		if (pfd[1].revents & POLLIN)
			return true;
		if (pfd[0].revents & POLLIN)
			ldco_process_events(dco);
	}
	return false;
}

/* Write one packet of @fam into the tun's far end @fd and expect it back,
 * framed for a utun, after it crossed the tunnel
 */
static void round_trip(ldco_context_t *dco, int fd, int fam, uint8_t fill)
{
	uint8_t frame[AF_LEN + PKT_LEN], back[AF_LEN + PKT_LEN + 16];
	uint32_t af = htonl((uint32_t)fam);
	size_t len = make_pkt(frame + AF_LEN, fam, fill);
	ssize_t n;

	memcpy(frame, &af, AF_LEN);
	CHECK(write(fd, frame, AF_LEN + len) == (ssize_t)(AF_LEN + len));
	CHECK(pump_until_readable(dco, fd));
	n = recv(fd, back, sizeof(back), MSG_DONTWAIT);
	CHECK(n == (ssize_t)(AF_LEN + len));
	if (n != (ssize_t)(AF_LEN + len))
		return;
	CHECK(memcmp(back, &af, AF_LEN) == 0);
	CHECK(memcmp(back + AF_LEN, frame + AF_LEN, len) == 0);
}

/* An fd given before ldco_new() carries both families, framed */
static void test_set_before_new(void)
{
	int sp[2];
	ldco_context_t *dco;

	tun_pair(sp);
	ldco_userspace_set_tun_fd(sp[0]);
	dco = new_engine();
	round_trip(dco, sp[1], AF_INET, 0x11);
	round_trip(dco, sp[1], AF_INET6, 0x22);
	ldco_free(dco);
	/* ldco_free() closed the engine's end */
	CHECK(write(sp[1], "x", 1) < 0);
	close(sp[1]);
}

/* An engine without a tun takes one at runtime, and a second replaces it */
static void test_attach_and_replace(void)
{
	int sp1[2], sp2[2];
	ldco_context_t *dco = new_engine();

	tun_pair(sp1);
	CHECK(ldco_userspace_attach_tun_fd(sp1[0]) == 0);
	round_trip(dco, sp1[1], AF_INET, 0x33);

	tun_pair(sp2);
	CHECK(ldco_userspace_attach_tun_fd(sp2[0]) == 0);
	round_trip(dco, sp2[1], AF_INET6, 0x44);
	/* the replaced fd was closed */
	CHECK(write(sp1[1], "x", 1) < 0);

	ldco_free(dco);
	close(sp1[1]);
	close(sp2[1]);
}

/* What is not an IP packet is not taken off the tun nor written to it */
static void test_refusals(void)
{
	int sp[2];
	ldco_context_t *dco;
	uint8_t junk[AF_LEN + 2] = { 0, 0, 0, 2, 0x45, 0 };

	CHECK(ldco_userspace_attach_tun_fd(-1) == -EINVAL);
	tun_pair(sp);
	ldco_userspace_set_tun_fd(sp[0]);
	dco = new_engine();
	/* a header alone: nothing to send */
	CHECK(write(sp[1], junk, AF_LEN) == AF_LEN);
	/* a two-byte "packet": too short to route, dropped */
	CHECK(write(sp[1], junk, sizeof(junk)) == (ssize_t)sizeof(junk));
	CHECK(!pump_until_readable(dco, sp[1]));
	/* one that does not fit the engine's buffer: dropped whole, not cut,
	 * though its first 4096 bytes would make a packet to peer 1
	 */
	{
		static uint8_t big[AF_LEN + 8192];

		memcpy(big, junk, AF_LEN);
		make_pkt(big + AF_LEN, AF_INET, 0x66);
		memset(big + AF_LEN + PKT_LEN, 0x66, sizeof(big) - AF_LEN - PKT_LEN);
		big[AF_LEN + 2] = 4096 >> 8;
		big[AF_LEN + 3] = 4096 & 0xff;
		CHECK(write(sp[1], big, sizeof(big)) == (ssize_t)sizeof(big));
	}
	CHECK(!pump_until_readable(dco, sp[1]));
	/* the engine still carries what follows */
	round_trip(dco, sp[1], AF_INET, 0x55);
	ldco_free(dco);
	close(sp[1]);
}

int main(void)
{
	struct {
		const char *name;
		void (*fn)(void);
	} tests[] = {
		{ "set_before_new", test_set_before_new },
		{ "attach_and_replace", test_attach_and_replace },
		{ "refusals", test_refusals },
	};

	setenv("LIBDCO_BACKEND", "userspace", 1);
	setvbuf(stdout, NULL, _IOLBF, 0);
	for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		int before = failures;

		tests[i].fn();
		printf("%s %s\n", failures == before ? "PASS" : "FAIL",
		       tests[i].name);
	}
	return failures ? 1 : 0;
}
