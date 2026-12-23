// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — wire filters: outside code on an owned socket's packets
 *
 * A filter's tx runs where udco builds a data packet and where a control
 * packet is sent; its rx runs on each datagram or TCP packet before data
 * is sorted from control.  What comes
 * back is checked against the buffer offered, so a filter bug costs a
 * packet, not memory.
 *
 * A delivery is dispatched at once only when nothing is being dispatched:
 * otherwise it is queued, and the queue is emptied when the outermost
 * dispatch returns, or at the end of the pass.  So control_rx never nests.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#define _GNU_SOURCE

#include <errno.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "ldco_private.h"

/* Most deliveries waiting at once */
#define WIRE_QUEUE_MAX 256
/* Largest packet a filter sends or delivers: what TCP framing describes */
#define WIRE_SEND_MAX 0xffff

/* @data and @len lie inside @buf, @cap bytes */
static bool in_buf(const uint8_t *data, size_t len, const uint8_t *buf,
		   size_t cap)
{
	uintptr_t d = (uintptr_t)data, b = (uintptr_t)buf;

	return d >= b && d - b <= cap && len <= cap - (d - b);
}

/* An address a UDP send and the roaming check can take, @len trimmed to
 * its family's size; TCP has none */
static bool addr_ok(const struct ldco_socket *s,
		    const struct sockaddr_storage *a, socklen_t *len)
{
	size_t want;

	if (s->kind == LDCO_SOCK_TCP)
		return true;
	if (a->ss_family == AF_INET)
		want = sizeof(struct sockaddr_in);
	else if (a->ss_family == AF_INET6)
		want = sizeof(struct sockaddr_in6);
	else
		return false;
	/* negative where socklen_t is an int: huge as a size_t */
	if ((size_t)*len < want || (size_t)*len > sizeof(*a))
		return false;
	*len = (socklen_t)want;
	return true;
}

/* Run a filter callback: a socket it closes is released afterwards */
#define WIRE_CALL(dco, call)        \
	do {                        \
		(dco)->wire_depth++; \
		call;               \
		(dco)->wire_depth--; \
	} while (0)

static int sock_open(const struct ldco_context *dco,
		     const struct ldco_socket *s)
{
	if (!s || !s->used || s->closing)
		return -EBADF;
	if (s->dco != dco)
		return -EINVAL;
	if (!dco->udco)
		return -EOPNOTSUPP;
	if (udco_usable(dco) < 0)
		return -ECHILD;
	return s->kind == LDCO_SOCK_TCP_LISTEN ? -EINVAL : 0;
}

enum ldco_wire_verdict wire_tx(struct ldco_socket *s, struct ldco_wire_pkt *p,
			       const uint8_t *buf, size_t cap, size_t len)
{
	struct ldco_context *dco = s->dco;
	enum ldco_wire_verdict v;
	bool nested = dco->in_wire_tx;

	dco->wire_depth++;
	dco->in_wire_tx = true;
	v = s->wire.tx(p, s->wire_user);
	dco->in_wire_tx = nested;
	dco->wire_depth--;
	if (v == LDCO_WIRE_STOLEN)
		return v;
	if (v != LDCO_WIRE_PASS || s->closing || !p->len ||
	    !in_buf(p->data, p->len, buf, cap) ||
	    p->len > len + s->wire.max_overhead ||
	    !addr_ok(s, &p->addr, &p->addrlen))
		return LDCO_WIRE_DROP;
	return LDCO_WIRE_PASS;
}

/* Handle the queue, unless a dispatch is under way: it does so at its end */
void wire_drain(struct ldco_context *dco)
{
	struct ldco_wire_queued *q;

	if (dco->wire_depth || !dco->in_events)
		return;
	dco->wire_depth++;
	while ((q = dco->wireq)) {
		dco->wireq = q->next;
		if (!dco->wireq)
			dco->wireq_tail = NULL;
		dco->wireq_len--;
		/* closed since, or its slot taken by another socket */
		if (q->s->used && !q->s->closing && q->s->gen == q->gen)
			ldco_sock_dispatch(q->s, q->pkt, q->len,
					   (const struct sockaddr *)&q->src,
					   q->srclen);
		free(q);
	}
	dco->wire_depth--;
}

void wire_queue_free(struct ldco_context *dco)
{
	while (dco->wireq) {
		struct ldco_wire_queued *q = dco->wireq;

		dco->wireq = q->next;
		free(q);
	}
	dco->wireq_tail = NULL;
	dco->wireq_len = 0;
}

void wire_rx(struct ldco_socket *s, uint8_t *pkt, size_t len,
	     const struct sockaddr *src, socklen_t srclen)
{
	struct ldco_context *dco = s->dco;
	struct ldco_wire_pkt p;

	memset(&p, 0, sizeof(p));
	p.data = pkt;
	p.len = len;
	p.sock = s;
	p.peer_id = LDCO_WIRE_NO_PEER;
	if (src && (size_t)srclen <= sizeof(p.addr)) {
		memcpy(&p.addr, src, srclen);
		p.addrlen = srclen;
	}

	dco->wire_depth++;
	if (s->wire.rx(&p, s->wire_user) == LDCO_WIRE_PASS && p.len &&
	    in_buf(p.data, p.len, pkt, len) && addr_ok(s, &p.addr, &p.addrlen)) {
		/* over TCP the source is the connection's */
		if (s->kind != LDCO_SOCK_TCP) {
			src = (const struct sockaddr *)&p.addr;
			srclen = p.addrlen;
		}
		ldco_sock_dispatch(s, p.data, p.len, src, srclen);
	}
	dco->wire_depth--;
	wire_drain(dco);
}

/* @s's first tick: within a second */
static void wire_schedule(struct ldco_socket *s)
{
	if (!s->wire.tick)
		return;
	s->wire_due = os_now_ms() + 1000; /* the engine's next tick runs it */
}

int wire_inherit(const struct ldco_socket *l, struct ldco_socket *conn)
{
	void *state = l->wire_attach_user;

	if (l->wire.attach) {
		int ret;

		WIRE_CALL(conn->dco,
			  ret = l->wire.attach(conn, l->wire_attach_user, &state));
		if (ret)
			return ret < 0 ? ret : -EINVAL;
		if (conn->closing) {
			if (l->wire.detach)
				WIRE_CALL(conn->dco, l->wire.detach(state));
			return -EBADF;
		}
	}
	conn->wire = l->wire;
	conn->has_wire = true;
	conn->wire_attach_user = l->wire_attach_user;
	conn->wire_user = state;
	wire_schedule(conn);
	return 0;
}

void wire_detach(struct ldco_socket *s)
{
	void (*detach)(void *) = s->wire.detach;
	void *user = s->wire_user;

	if (!s->has_wire)
		return;
	memset(&s->wire, 0, sizeof(s->wire));
	s->has_wire = false;
	s->wire_attach_user = s->wire_user = NULL;
	s->wire_due = INT64_MAX;
	/* a listener's filter was never attached: its connections' were */
	if (s->kind != LDCO_SOCK_TCP_LISTEN && detach)
		WIRE_CALL(s->dco, detach(user));
}

int64_t wire_ticks(struct ldco_context *dco, int64_t now)
{
	int64_t next = INT64_MAX;

	for (int i = 0; i < LDCO_MAX_SOCKETS; i++) {
		struct ldco_socket *s = &dco->socks[i];

		if (!s->used || s->closing || !s->wire.tick ||
		    s->kind == LDCO_SOCK_TCP_LISTEN)
			continue;
		if (s->wire_due <= now) {
			int ms = s->wire.tick(s->wire_user);

			if (!s->used || s->closing || !s->wire.tick)
				continue; /* closed from the tick */
			s->wire_due = now + (ms < 0 ? 1000 : ms == 0 ? 1 : ms);
		}
		if (s->wire_due < next)
			next = s->wire_due;
	}
	return next;
}

/* cppcheck-suppress constParameterPointer ; it changes @dco's socket */
int ldco_socket_set_wire(ldco_context_t *dco, ldco_socket_t *s,
			 const struct ldco_wire_ops *ops, void *user)
{
	struct ldco_wire_ops w;
	void *state = user;

	if (!s || !s->used || s->closing)
		return -EBADF;
	if (s->dco != dco)
		return -EINVAL;
	if (!dco->udco)
		return -EOPNOTSUPP;
	if (udco_usable(dco) < 0)
		return -ECHILD;
	if (s->carried || s->dead)
		return -EBUSY;
	if (!ops) {
		wire_detach(s);
		return 0;
	}
	if (ops->size != sizeof(w) || ops->max_overhead > LDCO_WIRE_MAX_OVERHEAD)
		return -EINVAL;

	w = *ops;
	if (s->kind != LDCO_SOCK_TCP_LISTEN && w.attach) {
		int ret;

		WIRE_CALL(dco, ret = w.attach(s, user, &state));
		if (ret)
			return ret < 0 ? ret : -EINVAL;
		if (s->closing) {
			if (w.detach)
				WIRE_CALL(dco, w.detach(state));
			return -EBADF;
		}
	}
	wire_detach(s); /* the filter it replaces */
	s->wire = w;
	s->has_wire = true;
	s->wire_attach_user = user;
	s->wire_user = state;
	if (s->kind != LDCO_SOCK_TCP_LISTEN)
		wire_schedule(s);
	return 0;
}

size_t ldco_socket_wire_overhead(const ldco_socket_t *s)
{
	return s && s->used && s->has_wire ? s->wire.max_overhead : 0;
}

int ldco_wire_send(ldco_context_t *dco, ldco_socket_t *s, uint32_t peer_id,
		   const uint8_t *pkt, size_t len, const struct sockaddr *dst,
		   socklen_t dstlen)
{
	struct sockaddr_storage a;
	int ret = sock_open(dco, s);

	if (ret < 0)
		return ret;
	if (!pkt || !len || len > WIRE_SEND_MAX)
		return -EMSGSIZE;
	if (s->kind == LDCO_SOCK_UDP) {
		if (!dst || (size_t)dstlen > sizeof(a))
			return -EINVAL;
		memcpy(&a, dst, dstlen);
		if (!addr_ok(s, &a, &dstlen))
			return -EINVAL;
		dst = (const struct sockaddr *)&a;
	}
	s->carried = true;
	return udco_wire_xmit(dco, s, peer_id, pkt, len, dst, dstlen);
}

int ldco_wire_deliver(ldco_context_t *dco, ldco_socket_t *s,
		      const uint8_t *pkt, size_t len,
		      const struct sockaddr *src, socklen_t srclen)
{
	struct ldco_wire_queued *q;
	struct sockaddr_storage a;
	int ret = sock_open(dco, s);

	if (ret < 0)
		return ret;
	if (!pkt || !len || len > WIRE_SEND_MAX)
		return -EMSGSIZE;
	if (s->kind == LDCO_SOCK_TCP) {
		src = (const struct sockaddr *)&s->remote;
		srclen = s->remote_len;
	} else {
		if (!src || (size_t)srclen > sizeof(a))
			return -EINVAL;
		memcpy(&a, src, srclen);
		if (!addr_ok(s, &a, &srclen))
			return -EINVAL;
		src = (const struct sockaddr *)&a;
	}
	s->carried = true;

	if (dco->in_events && !dco->wire_depth) {
		ldco_sock_dispatch(s, pkt, len, src, srclen);
		return 0;
	}
	if (dco->wireq_len >= WIRE_QUEUE_MAX)
		return -ENOBUFS;
	q = malloc(sizeof(*q) + len);
	if (!q)
		return -ENOMEM;
	q->next = NULL;
	q->s = s;
	q->gen = s->gen;
	memcpy(&q->src, src, srclen);
	q->srclen = srclen;
	q->len = len;
	memcpy(q->pkt, pkt, len);
	if (dco->wireq_tail)
		dco->wireq_tail->next = q;
	else
		dco->wireq = q;
	dco->wireq_tail = q;
	dco->wireq_len++;
	ev_wake(dco); /* in case no drain is left in this pass */
	return 0;
}

static ldco_context_t *socket_context(const ldco_socket_t *s)
{
	return s ? s->dco : NULL;
}

const struct ldco_wire_host *ldco_wire_host(void)
{
	static const struct ldco_wire_host host = {
		.size = sizeof(host),
		.send = ldco_wire_send,
		.deliver = ldco_wire_deliver,
		.socket_context = socket_context,
	};

	return &host;
}
