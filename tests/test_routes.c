// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — tests for the userspace backend's prefix-to-peer table:
 * ldco_route_add() and ldco_route_del()
 *
 * Runs the userspace backend without a tun device
 * (ldco_userspace_defer_tun), so it needs no privileges.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include "libdco.h"
#include "udco_limits.h" /* the userspace backend's route limit */

static int failures;

#define CHECK(cond)                                                          \
	do {                                                                 \
		if (!(cond)) {                                               \
			fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, \
				__LINE__, #cond);                            \
			failures++;                                          \
		}                                                            \
	} while (0)

static struct in_addr v4(const char *s)
{
	struct in_addr a;

	inet_pton(AF_INET, s, &a);
	return a;
}

static struct in6_addr v6(const char *s)
{
	struct in6_addr a;

	inet_pton(AF_INET6, s, &a);
	return a;
}

/* A context with peers 1 and 2 on one UDP socket */
static ldco_context_t *two_peers(void)
{
	ldco_context_t *dco = ldco_new("ldcotest0", LDCO_MODE_MP, NULL, NULL);
	struct sockaddr_in d4 = { .sin_family = AF_INET,
				  .sin_port = htons(1194),
				  .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	struct sockaddr_in6 d6 = { .sin6_family = AF_INET6,
				   .sin6_port = htons(1194),
				   .sin6_addr = IN6ADDR_LOOPBACK_INIT };
	const struct sockaddr *dst;
	ldco_socket_t *s;

	if (!dco) {
		fprintf(stderr, "ldco_new: %s\n", strerror(errno));
		exit(1);
	}
	s = ldco_udp_open(dco, 0, 0);
	dst = s && ldco_socket_family(s) == AF_INET6 ?
		      (const struct sockaddr *)&d6 :
		      (const struct sockaddr *)&d4;
	if (!s || ldco_new_peer(dco, 1, 1, 1, s, NULL, dst, NULL, NULL) ||
	    ldco_new_peer(dco, 2, 2, 2, s, NULL, dst, NULL, NULL)) {
		fprintf(stderr, "cannot set up two peers\n");
		exit(1);
	}
	return dco;
}

/* A peer's prefix goes, by its own masked or unmasked form; the peer and
 * its other prefixes stay */
static void test_del(void)
{
	ldco_context_t *dco = two_peers();
	struct in_addr net = v4("192.0.2.0"), host = v4("192.0.2.77");
	struct in6_addr net6 = v6("2001:db8:b::");

	CHECK(ldco_route_add(dco, 1, &net, NULL, 24) == 0);
	CHECK(ldco_route_add(dco, 1, NULL, &net6, 48) == 0);
	CHECK(ldco_route_del(dco, 1, &host, NULL, 24) == 0);
	CHECK(ldco_route_del(dco, 1, &net, NULL, 24) == -ENOENT);
	CHECK(ldco_route_del(dco, 1, NULL, &net6, 48) == 0);
	CHECK(ldco_route_del(dco, 1, NULL, &net6, 48) == -ENOENT);
	/* the prefix length is part of the entry */
	CHECK(ldco_route_add(dco, 1, &net, NULL, 24) == 0);
	CHECK(ldco_route_del(dco, 1, &net, NULL, 25) == -ENOENT);
	CHECK(ldco_route_del(dco, 1, &net, NULL, 24) == 0);
	ldco_free(dco);
}

/* Only the peer's own entry: a prefix that went over to another peer is
 * left to it */
static void test_other_owner(void)
{
	ldco_context_t *dco = two_peers();
	struct in_addr net = v4("198.51.100.0");

	CHECK(ldco_route_add(dco, 1, &net, NULL, 24) == 0);
	CHECK(ldco_route_del(dco, 2, &net, NULL, 24) == -ENOENT);
	CHECK(ldco_route_add(dco, 2, &net, NULL, 24) == 0);
	CHECK(ldco_route_del(dco, 1, &net, NULL, 24) == -ENOENT);
	CHECK(ldco_route_del(dco, 2, &net, NULL, 24) == 0);
	ldco_free(dco);
}

/* Bad arguments are refused */
static void test_invalid(void)
{
	ldco_context_t *dco = two_peers();
	struct in_addr net = v4("192.0.2.0");
	struct in6_addr net6 = v6("2001:db8::");

	CHECK(ldco_route_del(dco, 1, NULL, NULL, 24) == -EINVAL);
	CHECK(ldco_route_del(dco, 1, &net, NULL, 33) == -EINVAL);
	CHECK(ldco_route_del(dco, 1, NULL, &net6, 129) == -EINVAL);
	CHECK(ldco_route_del(dco, 1, &net, NULL, -1) == -EINVAL);
	ldco_free(dco);
}

/* A route added and deleted more times than the table holds keeps reusing
 * its slot: the table does not fill up */
static void test_churn(void)
{
	ldco_context_t *dco = two_peers();
	struct in_addr a;
	int i;

	for (i = 0; i < UDCO_MAX_ROUTES + 64; i++) {
		a.s_addr = htonl(0x0A000000u + (uint32_t)i);
		if (ldco_route_add(dco, 1, &a, NULL, 32) ||
		    ldco_route_del(dco, 1, &a, NULL, 32))
			break;
	}
	CHECK(i == UDCO_MAX_ROUTES + 64);
	ldco_free(dco);
}

/* A removed entry's slot can be taken again */
static void test_slot_reuse(void)
{
	ldco_context_t *dco = two_peers();
	struct in_addr a;
	int i;

	for (i = 0; i < UDCO_MAX_ROUTES; i++) {
		a.s_addr = htonl(0x0A000000u + (uint32_t)i);
		if (ldco_route_add(dco, 1, &a, NULL, 32))
			break;
	}
	CHECK(i == UDCO_MAX_ROUTES);
	a.s_addr = htonl(0x0B000000u);
	CHECK(ldco_route_add(dco, 2, &a, NULL, 24) == -ENOSPC);
	/* a full table still takes a prefix it holds, for another peer */
	a.s_addr = htonl(0x0A000007u);
	CHECK(ldco_route_add(dco, 2, &a, NULL, 32) == 0);
	CHECK(ldco_route_del(dco, 1, &a, NULL, 32) == -ENOENT);
	CHECK(ldco_route_del(dco, 2, &a, NULL, 32) == 0);
	CHECK(ldco_route_add(dco, 1, &a, NULL, 32) == 0);
	a.s_addr = htonl(0x0A000005u);
	CHECK(ldco_route_del(dco, 1, &a, NULL, 32) == 0);
	a.s_addr = htonl(0x0B000000u);
	CHECK(ldco_route_add(dco, 2, &a, NULL, 24) == 0);
	/* deleting a peer frees its slots too */
	CHECK(ldco_del_peer(dco, 1) == 0);
	a.s_addr = htonl(0x0C000000u);
	CHECK(ldco_route_add(dco, 2, &a, NULL, 24) == 0);
	ldco_free(dco);
}

int main(void)
{
	/* the userspace backend without a tun device: no privileges needed */
	setenv("LIBDCO_BACKEND", "userspace", 1);
	ldco_userspace_defer_tun();

	struct {
		const char *name;
		void (*fn)(void);
	} tests[] = {
		{ "del", test_del },
		{ "other_owner", test_other_owner },
		{ "churn", test_churn },
		{ "invalid", test_invalid },
		{ "slot_reuse", test_slot_reuse },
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
