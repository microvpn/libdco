/* SPDX-License-Identifier: MPL-2.0 */
/*
 * libdco — udco's crypto workers (udco_pool.c), which Windows does not
 * have.  Without them udco.pool is NULL and everything here does nothing.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Pablo Renero <pablo.renero@cipherscale.com>
 */

#ifndef UDCO_POOL_H
#define UDCO_POOL_H

#include "udco_int.h"

#ifndef _WIN32
/* Set up what @u's workers need, if ldco_userspace_set_workers() asked for
 * any, then start them: 0, or negative errno
 */
int pool_new(struct udco *u);
int pool_start(struct udco *u);
/* No thread sends or writes past this */
void pool_stop(struct udco *u);
void pool_free(struct udco *u);
/* This is a fork()ed child, which has the engine but not its threads */
bool pool_forked(const struct udco *u);

/* The peer table, for writing */
void pool_wrlock(struct udco *u);
void pool_wrunlock(struct udco *u);
/* The free lists */
void pool_mem_lock(struct udco *u);
void pool_mem_unlock(struct udco *u);
/* A peer's keys */
void pool_tx_lock(struct udco_peer *p);
void pool_tx_unlock(struct udco_peer *p);
/* A peer's remote address */
void pool_remote_lock(struct udco_peer *p);
void pool_remote_unlock(struct udco_peer *p);

int pool_peer_new(const struct udco *u, struct udco_peer *p);
void pool_peer_free(struct udco_peer *p);
/* @p is out of the table: send what it still has queued, for a full socket
 * only if @wait.  The socket may close after this
 */
void pool_peer_gone(struct udco *u, struct udco_peer *p, bool wait);
/* @k is out of @p's slots: decrypt and send what is queued under it, after
 * which the caller has the only reference
 */
void pool_key_gone(struct udco *u, struct udco_peer *p, struct udco_key *k);

/* Queue @b for the workers, from the caller's thread */
void pool_submit(struct udco *u, struct udco_batch *b);
/* @b is freed: it is no longer in flight.  Under pool_mem_lock(); whether
 * pool_kick() is due
 */
bool pool_uncharge(const struct udco *u, const struct udco_batch *b);
void pool_kick(const struct udco *u);
/* Wait until what came in before is judged, by the table as it is */
void pool_rx_wait(struct udco *u);
/* Deliver what @p received before, @now or later in the pass */
void pool_settle(struct udco *u, struct udco_peer *p, bool now);
/* The same for the peers on @s; with @src only for those a packet from there
 * may belong to
 */
void pool_settle_sock(struct udco *u, const struct ldco_socket *s,
		      const struct sockaddr *src);
#else
static inline int pool_new(struct udco *u) { (void)u; return 0; }
static inline int pool_start(struct udco *u) { (void)u; return 0; }
static inline void pool_stop(struct udco *u) { (void)u; }
static inline void pool_free(struct udco *u) { (void)u; }
static inline bool pool_forked(const struct udco *u) { (void)u; return false; }
static inline void pool_wrlock(struct udco *u) { (void)u; }
static inline void pool_wrunlock(struct udco *u) { (void)u; }
static inline void pool_mem_lock(struct udco *u) { (void)u; }
static inline void pool_mem_unlock(struct udco *u) { (void)u; }
static inline void pool_tx_lock(struct udco_peer *p) { (void)p; }
static inline void pool_tx_unlock(struct udco_peer *p) { (void)p; }
static inline void pool_remote_lock(struct udco_peer *p) { (void)p; }
static inline void pool_remote_unlock(struct udco_peer *p) { (void)p; }
static inline int pool_peer_new(const struct udco *u, struct udco_peer *p)
{
	(void)u;
	(void)p;
	return 0;
}
static inline void pool_peer_free(struct udco_peer *p) { (void)p; }
static inline void pool_peer_gone(struct udco *u, struct udco_peer *p,
				  bool wait)
{
	(void)u;
	(void)p;
	(void)wait;
}
static inline void pool_key_gone(struct udco *u, struct udco_peer *p,
				 struct udco_key *k)
{
	(void)u;
	(void)p;
	(void)k;
}
static inline void pool_submit(struct udco *u, struct udco_batch *b)
{
	(void)u;
	(void)b;
}
static inline bool pool_uncharge(const struct udco *u,
				 const struct udco_batch *b)
{
	(void)u;
	(void)b;
	return false;
}
static inline void pool_kick(const struct udco *u) { (void)u; }
static inline void pool_rx_wait(struct udco *u) { (void)u; }
static inline void pool_settle(struct udco *u, struct udco_peer *p, bool now)
{
	(void)u;
	(void)p;
	(void)now;
}
static inline void pool_settle_sock(struct udco *u, const struct ldco_socket *s,
				    const struct sockaddr *src)
{
	(void)u;
	(void)s;
	(void)src;
}
#endif

#endif /* UDCO_POOL_H */
