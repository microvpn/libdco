/* SPDX-License-Identifier: MPL-2.0 */
/*
 * libdco — the tests with crypto workers: LDCO_TEST_WORKERS=<n> in the
 * environment runs one with n of them, instead of none; and a UDP socket whose
 * port no other test's has
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Pablo Renero <pablo.renero@cipherscale.com>
 */

#ifndef TEST_WORKERS_H
#define TEST_WORKERS_H

#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

#include "libdco.h"

static inline int test_workers(void)
{
	const char *env = getenv("LDCO_TEST_WORKERS");
	int n = env ? atoi(env) : 0;

	if (ldco_userspace_set_workers(n) < 0) {
		fprintf(stderr, "cannot set %d workers\n", n);
		exit(1);
	}
	return n;
}

/* Whether no socket has UDP @port: unlike libdco's, this one does not share */
static inline bool test_port_free(uint16_t port)
{
	struct sockaddr_in6 any6 = { .sin6_family = AF_INET6,
				     .sin6_port = htons(port) };
	struct sockaddr_in any = { .sin_family = AF_INET,
				   .sin_port = htons(port) };
	int fd = socket(AF_INET6, SOCK_DGRAM, 0);
	bool ok;

	if (fd >= 0) {
		ok = bind(fd, (struct sockaddr *)&any6, sizeof(any6)) == 0;
	} else {
		fd = socket(AF_INET, SOCK_DGRAM, 0);
		ok = fd >= 0 &&
		     bind(fd, (struct sockaddr *)&any, sizeof(any)) == 0;
	}
	if (fd >= 0)
		close(fd);
	return ok;
}

/* Port 0 may give the port of another test that runs now, which then takes some
 * of the packets: SO_REUSEADDR lets UDP sockets share one.  These are below
 * what the kernel hands out, and start elsewhere in each process. */
static inline ldco_socket_t *test_udp_open(ldco_context_t *dco, int rcvbuf)
{
	static int n;
	ldco_socket_t *s = NULL;

	for (int i = 0; i < 1000 && !s; i++) {
		uint16_t port =
			(uint16_t)(10000 + (getpid() % 2000 * 10 + n++) % 20000);

		if (test_port_free(port))
			s = ldco_udp_open(dco, port, rcvbuf);
	}
	return s;
}

#endif /* TEST_WORKERS_H */
