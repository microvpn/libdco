// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — example wire filter: redirection through a relay, UDP only
 *
 * The relay's address takes the peer's on the way in too: otherwise the
 * engine would see the peer move to the relay.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#include <stdlib.h>
#include <string.h>

#include "wire_examples.h"

struct wire_relay {
	struct sockaddr_storage peer, relay;
	socklen_t peerlen, relaylen;
};

/* @a, @alen is @b, @blen: same family, address and port */
static int same(const struct sockaddr_storage *a, socklen_t alen,
		const struct sockaddr_storage *b, socklen_t blen)
{
	if (a->ss_family != b->ss_family)
		return 0;
	if (a->ss_family == AF_INET) {
		const struct sockaddr_in *x = (const struct sockaddr_in *)a;
		const struct sockaddr_in *y = (const struct sockaddr_in *)b;

		return alen >= sizeof(*x) && blen >= sizeof(*y) &&
		       x->sin_port == y->sin_port &&
		       x->sin_addr.s_addr == y->sin_addr.s_addr;
	}
	if (a->ss_family == AF_INET6) {
		const struct sockaddr_in6 *x = (const struct sockaddr_in6 *)a;
		const struct sockaddr_in6 *y = (const struct sockaddr_in6 *)b;

		return alen >= sizeof(*x) && blen >= sizeof(*y) &&
		       x->sin6_port == y->sin6_port &&
		       !memcmp(&x->sin6_addr, &y->sin6_addr,
			       sizeof(x->sin6_addr));
	}
	return 0;
}

/* cppcheck-suppress constParameterCallback ; the ops' signature */
static enum ldco_wire_verdict relay_tx(struct ldco_wire_pkt *p, void *user)
{
	const struct wire_relay *r = user;

	if (same(&p->addr, p->addrlen, &r->peer, r->peerlen)) {
		memcpy(&p->addr, &r->relay, r->relaylen);
		p->addrlen = r->relaylen;
	}
	return LDCO_WIRE_PASS;
}

/* cppcheck-suppress constParameterCallback ; the ops' signature */
static enum ldco_wire_verdict relay_rx(struct ldco_wire_pkt *p, void *user)
{
	const struct wire_relay *r = user;

	if (same(&p->addr, p->addrlen, &r->relay, r->relaylen)) {
		memcpy(&p->addr, &r->peer, r->peerlen);
		p->addrlen = r->peerlen;
	}
	return LDCO_WIRE_PASS;
}

const struct ldco_wire_ops wire_relay_ops = {
	.size = sizeof(struct ldco_wire_ops),
	.tx = relay_tx,
	.rx = relay_rx,
};

struct wire_relay *wire_relay_new(const struct sockaddr *peer,
				  socklen_t peerlen,
				  const struct sockaddr *relay,
				  socklen_t relaylen)
{
	struct wire_relay *r;

	if (!peer || !relay || peerlen > sizeof(r->peer) ||
	    relaylen > sizeof(r->relay))
		return NULL;
	r = calloc(1, sizeof(*r));
	if (!r)
		return NULL;
	memcpy(&r->peer, peer, peerlen);
	r->peerlen = peerlen;
	memcpy(&r->relay, relay, relaylen);
	r->relaylen = relaylen;
	return r;
}

void wire_relay_free(struct wire_relay *r)
{
	free(r);
}
