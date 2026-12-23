// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — userspace data-plane backend ("udco")
 *
 * Implements the libdco API without the ovpn kernel module: data packets
 * are encrypted/decrypted in userspace and moved between a tun device and
 * the peers' UDP sockets.  Wire format, nonce construction, replay window,
 * keepalive and RPF semantics mirror the kernel module (drivers/net/ovpn),
 * so a udco instance is wire-compatible with kernel DCO and with stock
 * OpenVPN.
 *
 *   DATA_V2 AEAD packet:
 *     [ op(4): opcode(5) | key_id(3) | peer_id(24), big endian ]
 *     [ packet id (4, big endian) ]
 *     [ auth tag (16) ]
 *     [ ciphertext ]
 *   AAD   = op ‖ packet id (8 bytes)
 *   nonce = packet id ‖ per-direction 8-byte nonce tail (12 bytes)
 *
 * Unlike the kernel, udco cannot intercept data packets below the socket:
 * the library reads its owned sockets (socket.c) and feeds every P_DATA_*
 * packet in; over TCP its data packets join the connection's send queue,
 * sent at the end of the event pass.  The tun-side TX path and
 * the timers run from ldco_process_events(), so all callbacks fire from
 * within ldco_process_events(), as the API promises.  The tun, the timer
 * and the socket drain are the platform's (udco_os.h): udco_linux.c and
 * udco_win.c.
 *
 * Intended for platforms without the ovpn module — most notably Android,
 * where the data plane must run in userspace over the fd provided by
 * VpnService (tun-fd injection lands with the Android port).
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#define _GNU_SOURCE

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/evp.h>
#include <openssl/rand.h>

#include "udco_limits.h"
#include "udco_os.h"
#include "udco_udp.h"

_Static_assert(LDCO_WIRE_PKT_MAX == UDCO_HDR_SIZE + UDCO_MAX_PKT,
	       "a wire buffer holds a data packet");

/* DATA_V2 framing (mirrors drivers/net/ovpn/proto.h) */
#define UDCO_OP_DATA_V2 9
#define UDCO_NONCE_SIZE 12

/* Ask for a rekey once the 32-bit packet-id space gets low.  (The kernel
 * only notifies on outright exhaustion; warning early is strictly safer
 * and the consumer's reneg timer normally rotates keys long before.)
 */
#define UDCO_PKTID_WARN 0xFF000000u

/* OpenVPN data-channel keepalive magic (drivers/net/ovpn/io.c) */
#define UDCO_KEEPALIVE_SIZE 16
static const uint8_t udco_keepalive_msg[UDCO_KEEPALIVE_SIZE] = {
	0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb,
	0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48
};

/* 256-bit sliding replay window, as in the kernel's pktid_recv */
#define UDCO_REPLAY_WINDOW 256

struct udco_key {
	bool valid;
	uint8_t key_id;
	EVP_CIPHER_CTX *enc;
	EVP_CIPHER_CTX *dec;
	uint8_t enc_tail[LDCO_NONCE_TAIL_SIZE];
	uint8_t dec_tail[LDCO_NONCE_TAIL_SIZE];

	uint32_t tx_pktid; /* last id used; 0 = none yet */
	bool swap_notified;

	/* replay window: highest id seen + bitmap of the ids below it */
	uint32_t rx_max;
	uint64_t rx_window[UDCO_REPLAY_WINDOW / 64];
};

struct udco_peer {
	bool used;
	uint32_t slot; /* own index in the peer table */
	uint32_t lnext, lprev; /* the live peers (struct udco), slot + 1 */
	uint64_t added; /* struct udco's adds when it was linked */
	uint32_t rhead; /* own routes (udco_route.pnext list), slot + 1 */
	uint32_t peer_id; /* unique local handle */
	uint32_t tx_id; /* stamped on TX */
	uint32_t rx_id; /* matched on RX (per socket) */
	int sockfd;
	struct ldco_socket *sock; /* the owned socket sockfd belongs to */
	bool is_tcp; /* TCP stream peer: TX via its send queue, not sendto() */
	struct sockaddr_storage remote;
	socklen_t remote_len;
	bool float_pending; /* remote changed, not yet reported */

	bool has_vpn4, has_vpn6;
	struct in_addr vpn4;
	struct in6_addr vpn6;
	bool router; /* alone, it routes every address (a pulled server) */

	/*
	 * Static per-peer source-NAT for embedders whose tun carries a single
	 * address (Android's VpnService cannot set a per-route source, so the
	 * OS sources every off-subnet packet from the one tun address).  When
	 * set, TX rewrites the inner source snat*_local -> snat*_peer so the
	 * wire carries this server's own assigned address, and RX rewrites the
	 * inner destination back snat*_peer -> snat*_local.  Off (the daemon
	 * uses per-route src hints instead) unless ldco_peer_set_snat() is
	 * called.
	 */
	bool snat4, snat6;
	struct in_addr snat4_local, snat4_peer;
	struct in6_addr snat6_local, snat6_peer;

	struct udco_key keys[2]; /* [LDCO_KEY_SLOT_PRIMARY/SECONDARY] */

	int keepalive_interval; /* seconds, 0 = off */
	int keepalive_timeout; /* seconds, 0 = off */
	time_t last_tx, last_rx;

	struct ldco_peer_stats stats;
};

/*
 * Inner-IP routing table: maps a destination prefix to the peer that
 * serves it (its next-hop is that peer's VPN address).  This is the
 * userspace equivalent of what the kernel ovpn path derives from the
 * system FIB — a destination behind a peer (a pushed subnet, the default
 * route under redirect-gateway, a network behind a mesh peer) is resolved
 * by longest-prefix match to the serving peer.  Each peer's own VPN
 * address is an implicit host route and need not be added here.
 */
struct udco_route {
	bool used;
	uint8_t family; /* AF_INET / AF_INET6 */
	uint8_t addr[16]; /* network, masked to prefixlen */
	uint8_t prefixlen;
	uint32_t peer_id; /* serving peer */
	uint32_t pslot; /* serving peer's slot */
	uint32_t pnext, pprev; /* serving peer's route list, slot + 1 */
};

/*
 * Peers and routes live in slot tables that grow on demand, up to
 * UDCO_MAX_PEERS / UDCO_MAX_ROUTES (counted exactly), and keep their peak
 * size until udco_free().  Peer slots come in fixed blocks that never
 * move, so a peer pointer stays valid across a callback that adds peers.
 * A used-slot bitmap hands out the lowest free slot.  The live peers are
 * also on a list, in the order they were added, so the timer and the
 * stats dump visit the peers rather than the capacity.
 *
 * Lookup indexes are chained hash tables over the slots (head/next hold
 * slot + 1, 0 ends a chain), sized to the slot capacity and rebuilt when
 * it doubles, so the load factor stays at most 1.  Every hash takes a
 * random per-context seed, so a caller who chooses the keys (route
 * prefixes, addresses, ids) cannot aim them at one chain:
 *
 *   by_id  peer_id -> peer   (API calls)
 *   by_rx  rx_id   -> peers  (data RX: the wire id translated to the
 *                             peer, see peer_by_rx())
 *   by_v4  vpn4    -> peers  (implicit /32 host route)
 *   by_v6  vpn6    -> peers  (implicit /128 host route)
 *   rt     (family, prefixlen, net) -> route, probed once per prefix
 *          length in use, longest first (longest-prefix match)
 *
 * Each peer also heads a list of its routes, so removing a peer touches
 * only its own routes.
 */
#define UDCO_SLOT_BLOCK 64 /* peer slots per block; initial capacity */

struct udco_index {
	uint32_t *head; /* [capacity] buckets */
	uint32_t *next; /* [capacity] chain links */
};

struct udco_slots {
	uint64_t *used; /* bitmap, capacity / 64 words */
	uint32_t cap; /* power of two, >= UDCO_SLOT_BLOCK */
	uint32_t hint; /* every slot below it is in use */
};

/* A walk over the live peers that may run callbacks: peer_unlink() moves
 * every open walk past the peer it removes */
struct udco_walk {
	uint32_t next; /* slot + 1 of the peer to visit next, 0 at the end */
	uint64_t until; /* the last peer it visits was added at this count */
	struct udco_walk *outer;
};

struct udco {
	struct udco_os *os; /* the tun and the timer */
	int64_t next_tick; /* the engine's 1 s tick, os_now_ms() */
	int64_t armed; /* when the timer fires */
	struct udp_batch *txb; /* data packets the pass has not sent yet */

	uint32_t seed; /* hash seed, drawn at udco_init() */
	struct udco_peer **pblk; /* cap / UDCO_SLOT_BLOCK blocks */
	struct udco_slots ps;
	uint32_t npeers;
	uint32_t lhead, ltail; /* the live peers, slot + 1 */
	uint64_t adds; /* peers linked so far */
	struct udco_walk *walks; /* open walks, innermost first */
	struct udco_index by_id, by_rx, by_v4, by_v6;

	struct udco_route *routes; /* [rs.cap] */
	struct udco_slots rs;
	uint32_t nroutes;
	struct udco_index rt;
	/* routes per prefix length, and the lengths in use, longest first */
	uint32_t rt_plen_refs[2][129];
	uint8_t rt_plens[2][129];
	int rt_nplens[2];
};

/* ------------------------------------------------------------------ */
/* Small helpers                                                        */
/* ------------------------------------------------------------------ */

static void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}

static uint32_t get_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}

static uint16_t get_be16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void put_be16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}

/* Seconds since boot, suspend included; immune to wall-clock steps */
static time_t now_sec(void)
{
	return (time_t)(os_now_ms() / 1000);
}

/* ------------------------------------------------------------------ */
/* Slot tables and lookup indexes (see struct udco)                     */
/* ------------------------------------------------------------------ */

static struct udco_peer *slot_peer(struct udco *u, uint32_t slot)
{
	return &u->pblk[slot / UDCO_SLOT_BLOCK][slot % UDCO_SLOT_BLOCK];
}

/* Index of the lowest set bit of a non-zero word; MSVC has no
 * __builtin_ctzll, and this runs only when a peer or route is added */
static uint32_t lowest_bit(uint64_t w)
{
	uint32_t i = 0;

	while (!(w & 1)) {
		w >>= 1;
		i++;
	}
	return i;
}

/* Mark and return the lowest free slot, or -1 when the table is full */
static int64_t slot_take(struct udco_slots *s)
{
	for (uint32_t w = s->hint / 64; w < s->cap / 64; w++) {
		if (s->used[w] == ~0ULL)
			continue;
		uint32_t slot = w * 64 + lowest_bit(~s->used[w]);

		s->used[w] |= 1ULL << (slot % 64);
		s->hint = slot;
		return slot;
	}
	s->hint = s->cap;
	return -1;
}

static void slot_put(struct udco_slots *s, uint32_t slot)
{
	s->used[slot / 64] &= ~(1ULL << (slot % 64));
	if (slot < s->hint)
		s->hint = slot;
}

/* Grow @s to @cap slots (zeroed bitmap tail); 0 or -ENOMEM */
static int slots_grow(struct udco_slots *s, uint32_t cap)
{
	uint64_t *used = realloc(s->used, cap / 64 * sizeof(*used));

	if (!used)
		return -ENOMEM;
	memset(used + s->cap / 64, 0, (cap - s->cap) / 64 * sizeof(*used));
	s->used = used;
	return 0;
}

static uint32_t mix32(uint32_t h)
{
	h ^= h >> 16;
	h *= 0x85ebca6bu;
	h ^= h >> 13;
	h *= 0xc2b2ae35u;
	h ^= h >> 16;
	return h;
}

static uint32_t hash_bytes(const uint8_t *b, int len, uint32_t h)
{
	for (int i = 0; i < len; i += 4)
		h = mix32(h ^ get_be32(b + i));
	return h;
}

static void index_free(struct udco_index *ix)
{
	free(ix->head);
	free(ix->next);
	ix->head = ix->next = NULL;
}

static int index_alloc(struct udco_index *ix, uint32_t cap)
{
	ix->head = calloc(cap, sizeof(*ix->head));
	ix->next = calloc(cap, sizeof(*ix->next));
	if (!ix->head || !ix->next) {
		index_free(ix);
		return -ENOMEM;
	}
	return 0;
}

static void index_add(struct udco_index *ix, uint32_t b, uint32_t slot)
{
	ix->next[slot] = ix->head[b];
	ix->head[b] = slot + 1;
}

static void index_del(struct udco_index *ix, uint32_t b, uint32_t slot)
{
	uint32_t *link = &ix->head[b];

	while (*link && *link != slot + 1)
		link = &ix->next[*link - 1];
	if (*link)
		*link = ix->next[slot];
	ix->next[slot] = 0;
}

static uint32_t peer_bucket(const struct udco *u, uint32_t key)
{
	return mix32(key ^ u->seed) & (u->ps.cap - 1);
}

static uint32_t vpn6_key(const struct udco *u, const uint8_t *a)
{
	return hash_bytes(a, 16, u->seed);
}

static void peer_index_add(struct udco *u, uint32_t slot)
{
	const struct udco_peer *p = slot_peer(u, slot);

	index_add(&u->by_id, peer_bucket(u, p->peer_id), slot);
	index_add(&u->by_rx, peer_bucket(u, p->rx_id), slot);
	if (p->has_vpn4)
		index_add(&u->by_v4, peer_bucket(u, p->vpn4.s_addr), slot);
	if (p->has_vpn6)
		index_add(&u->by_v6,
			  peer_bucket(u, vpn6_key(u, p->vpn6.s6_addr)), slot);
}

/* Double the peer table (new blocks, rebuilt indexes); 0, -ENOMEM, or
 * -ENOSPC past the slots UDCO_MAX_PEERS needs (the caller keeps the count
 * under it). */
static int peers_grow(struct udco *u)
{
	uint32_t old = u->ps.cap, cap = old ? old * 2 : UDCO_SLOT_BLOCK;
	struct udco_index ix[4] = { 0 };
	struct udco_peer **pblk;
	uint32_t b;

	if (old >= UDCO_MAX_PEERS)
		return -ENOSPC; /* only reached if a slot was never freed */

	pblk = realloc(u->pblk, cap / UDCO_SLOT_BLOCK * sizeof(*pblk));
	if (!pblk)
		return -ENOMEM;
	u->pblk = pblk;
	for (b = old / UDCO_SLOT_BLOCK; b < cap / UDCO_SLOT_BLOCK; b++)
		if (!(pblk[b] = calloc(UDCO_SLOT_BLOCK, sizeof(**pblk))))
			goto err;
	for (int i = 0; i < 4; i++)
		if (index_alloc(&ix[i], cap) < 0)
			goto err;
	if (slots_grow(&u->ps, cap) < 0)
		goto err;

	index_free(&u->by_id);
	index_free(&u->by_rx);
	index_free(&u->by_v4);
	index_free(&u->by_v6);
	u->by_id = ix[0];
	u->by_rx = ix[1];
	u->by_v4 = ix[2];
	u->by_v6 = ix[3];
	u->ps.cap = cap;
	for (uint32_t s = u->lhead; s; s = slot_peer(u, s - 1)->lnext)
		peer_index_add(u, s - 1);
	return 0;

err:
	for (int i = 0; i < 4; i++)
		index_free(&ix[i]);
	while (b-- > old / UDCO_SLOT_BLOCK) {
		free(pblk[b]);
		pblk[b] = NULL;
	}
	return -ENOMEM;
}

/* Publish a filled-in slot in every index it belongs to, and append it to
 * the live list */
static void peer_link(struct udco *u, uint32_t slot)
{
	struct udco_peer *p = slot_peer(u, slot);

	peer_index_add(u, slot);
	p->added = ++u->adds;
	p->lprev = u->ltail;
	p->lnext = 0;
	if (u->ltail)
		slot_peer(u, u->ltail - 1)->lnext = slot + 1;
	else
		u->lhead = slot + 1;
	u->ltail = slot + 1;
	u->npeers++;
}

/* Withdraw a slot from every index and the live list, and free it; call
 * before clearing it */
static void peer_unlink(struct udco *u, uint32_t slot)
{
	const struct udco_peer *p = slot_peer(u, slot);

	index_del(&u->by_id, peer_bucket(u, p->peer_id), slot);
	index_del(&u->by_rx, peer_bucket(u, p->rx_id), slot);
	if (p->has_vpn4)
		index_del(&u->by_v4, peer_bucket(u, p->vpn4.s_addr), slot);
	if (p->has_vpn6)
		index_del(&u->by_v6,
			  peer_bucket(u, vpn6_key(u, p->vpn6.s6_addr)), slot);
	for (struct udco_walk *w = u->walks; w; w = w->outer)
		if (w->next == slot + 1)
			w->next = p->lnext;
	if (p->lprev)
		slot_peer(u, p->lprev - 1)->lnext = p->lnext;
	else
		u->lhead = p->lnext;
	if (p->lnext)
		slot_peer(u, p->lnext - 1)->lprev = p->lprev;
	else
		u->ltail = p->lprev;
	slot_put(&u->ps, slot);
	u->npeers--;
}

/* A walk visits the peers live when it begins, in the order they were
 * added, less those deleted before it reaches them: never one added since,
 * so a callback that adds peers cannot keep it going. */
static void walk_begin(struct udco *u, struct udco_walk *w)
{
	w->next = u->lhead;
	w->until = u->adds;
	w->outer = u->walks;
	u->walks = w;
}

/* The next live peer of @w, or NULL at the end, which closes @w: a walk
 * runs to its end */
static struct udco_peer *walk_next(struct udco *u, struct udco_walk *w)
{
	struct udco_peer *p = w->next ? slot_peer(u, w->next - 1) : NULL;

	/* the peers added since it began are all at the end of the list */
	if (!p || p->added > w->until) {
		u->walks = w->outer;
		return NULL;
	}
	w->next = p->lnext;
	return p;
}

static struct udco_peer *peer_by_id(struct udco *u, uint32_t peer_id)
{
	for (uint32_t i = u->by_id.head[peer_bucket(u, peer_id)]; i;
	     i = u->by_id.next[i - 1]) {
		struct udco_peer *t = slot_peer(u, i - 1);

		if (t->peer_id == peer_id)
			return t;
	}
	return NULL;
}

/*
 * The peer a DATA_V2 packet with @rx_id, received on @socket_fd, belongs
 * to.  Several peers may share an rx_id when remote servers assign it
 * independently (each pulled session then has its own socket), so the
 * peer on the receiving socket wins; failing that, a lone peer with that
 * rx_id on another socket is accepted, and several are ambiguous.  Same
 * rules as the kernel's lookup.
 *
 * One chain on rx_id answers both questions.  It is short unless many
 * peers share one rx_id, which takes one node with sessions to that many
 * servers that all assigned it the same id: a handful at most.
 */
static struct udco_peer *peer_by_rx(struct udco *u, uint32_t rx_id,
				    int socket_fd)
{
	struct udco_peer *other = NULL;
	bool ambiguous = false;

	for (uint32_t i = u->by_rx.head[peer_bucket(u, rx_id)]; i;
	     i = u->by_rx.next[i - 1]) {
		struct udco_peer *t = slot_peer(u, i - 1);

		if (t->rx_id != rx_id)
			continue;
		if (t->sockfd == socket_fd)
			return t;
		if (other)
			ambiguous = true;
		other = t;
	}
	return ambiguous ? NULL : other;
}

/* The peer whose own VPN address is @addr; the lowest slot on a tie */
static struct udco_peer *peer_by_vpn(struct udco *u, int family,
				     const uint8_t *addr)
{
	const struct udco_index *ix;
	uint32_t key, best = 0;

	if (family == AF_INET) {
		struct in_addr a;

		memcpy(&a, addr, 4);
		key = a.s_addr;
		ix = &u->by_v4;
	} else {
		key = vpn6_key(u, addr);
		ix = &u->by_v6;
	}
	for (uint32_t i = ix->head[peer_bucket(u, key)]; i;
	     i = ix->next[i - 1]) {
		const struct udco_peer *t = slot_peer(u, i - 1);
		bool hit = family == AF_INET ?
				   memcmp(addr, &t->vpn4, 4) == 0 :
				   memcmp(addr, &t->vpn6, 16) == 0;

		if (hit && (!best || i < best))
			best = i;
	}
	return best ? slot_peer(u, best - 1) : NULL;
}

/* IP bytes and port of @sa; an IPv4-mapped IPv6 address counts as IPv4 */
static int sockaddr_ip(const struct sockaddr *sa, const uint8_t **ip,
		       in_port_t *port)
{
	if (sa->sa_family == AF_INET) {
		const struct sockaddr_in *s4 = (const struct sockaddr_in *)sa;

		*ip = (const uint8_t *)&s4->sin_addr;
		*port = s4->sin_port;
		return 4;
	}
	if (sa->sa_family == AF_INET6) {
		const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)sa;

		*port = s6->sin6_port;
		if (IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr)) {
			*ip = s6->sin6_addr.s6_addr + 12;
			return 4;
		}
		*ip = s6->sin6_addr.s6_addr;
		return 16;
	}
	return 0;
}

static bool sockaddr_equal(const struct sockaddr *a, const struct sockaddr *b)
{
	const uint8_t *aip, *bip;
	in_port_t aport, bport;
	int alen = sockaddr_ip(a, &aip, &aport);
	int blen = sockaddr_ip(b, &bip, &bport);

	return alen && alen == blen && aport == bport &&
	       memcmp(aip, bip, (size_t)alen) == 0;
}

/* Follow a UDP peer to the source of an authenticated packet */
static void peer_update_remote(struct udco_peer *p, const struct sockaddr *src,
			       socklen_t srclen)
{
	socklen_t len;

	if (p->is_tcp || !src)
		return;
	if (src->sa_family == AF_INET)
		len = sizeof(struct sockaddr_in);
	else if (src->sa_family == AF_INET6)
		len = sizeof(struct sockaddr_in6);
	else
		return;
	if (srclen < len ||
	    sockaddr_equal((const struct sockaddr *)&p->remote, src))
		return;

	memset(&p->remote, 0, sizeof(p->remote));
	memcpy(&p->remote, src, len);
	p->remote_len = len;
	p->float_pending = true;
}

/* The lone peer, or NULL if there is not exactly one or it is no router.
 * A client/pull tunnel has a single upstream peer that routes every
 * destination beyond the directly-registered VPN addresses (pushed
 * subnets, redirect-gateway traffic, other clients behind the server); a
 * mesh peer, alone or not, is no such default router. */
static struct udco_peer *sole_peer(struct udco *u)
{
	struct udco_peer *only =
		u->npeers == 1 ? slot_peer(u, u->lhead - 1) : NULL;

	return only && only->router ? only : NULL;
}

/* ------------------------------------------------------------------ */
/* Inner-IP routing table                                               */
/* ------------------------------------------------------------------ */

static int fam_idx(int family)
{
	return family == AF_INET ? 0 : 1;
}

static uint32_t route_bucket(const struct udco *u, int family, int plen,
			     const uint8_t *net)
{
	uint32_t h = hash_bytes(net, family == AF_INET ? 4 : 16,
				u->seed ^ (uint32_t)(family << 8 | plen));

	return h & (u->rs.cap - 1);
}

/* Copy @alen-byte @addr into @net masked to @plen bits */
static void mask_prefix(uint8_t *net, const uint8_t *addr, int plen, int alen)
{
	int full = plen / 8, rem = plen % 8;

	memcpy(net, addr, (size_t)alen);
	if (rem)
		net[full++] &= (uint8_t)(0xFF << (8 - rem));
	for (int i = full; i < alen; i++)
		net[i] = 0;
}

/* The route slot for exactly (@family, @plen, @net), or -1 */
static int64_t route_find(struct udco *u, int family, int plen,
			  const uint8_t *net)
{
	int alen = family == AF_INET ? 4 : 16;

	for (uint32_t i = u->rt.head[route_bucket(u, family, plen, net)]; i;
	     i = u->rt.next[i - 1]) {
		const struct udco_route *r = &u->routes[i - 1];

		if (r->family == family && r->prefixlen == plen &&
		    memcmp(r->addr, net, (size_t)alen) == 0)
			return i - 1;
	}
	return -1;
}

/* Rebuild the longest-first list of prefix lengths in use for @f */
static void route_plens_rebuild(struct udco *u, int f)
{
	int n = 0;

	for (int plen = 128; plen >= 0; plen--)
		if (u->rt_plen_refs[f][plen])
			u->rt_plens[f][n++] = (uint8_t)plen;
	u->rt_nplens[f] = n;
}

/* Double the route table (rebuilt index); 0, -ENOMEM, or -ENOSPC past
 * the slots UDCO_MAX_ROUTES needs (the caller keeps the count under it). */
static int routes_grow(struct udco *u)
{
	uint32_t old = u->rs.cap, cap = old ? old * 2 : UDCO_SLOT_BLOCK;
	struct udco_index ix = { 0 };
	struct udco_route *routes;

	if (old >= UDCO_MAX_ROUTES)
		return -ENOSPC; /* only reached if a slot was never freed */

	routes = realloc(u->routes, cap * sizeof(*routes));
	if (!routes)
		return -ENOMEM;
	memset(routes + old, 0, (cap - old) * sizeof(*routes));
	u->routes = routes;
	if (index_alloc(&ix, cap) < 0)
		return -ENOMEM;
	if (slots_grow(&u->rs, cap) < 0) {
		index_free(&ix);
		return -ENOMEM;
	}
	index_free(&u->rt);
	u->rt = ix;
	u->rs.cap = cap;
	for (uint32_t s = 0; s < old; s++) {
		const struct udco_route *r = &u->routes[s];

		if (r->used)
			index_add(&u->rt,
				  route_bucket(u, r->family, r->prefixlen,
					       r->addr),
				  s);
	}
	return 0;
}

/* Put route @rs on the route list of the peer in slot @ps */
static void route_peer_link(struct udco *u, uint32_t rs, uint32_t ps)
{
	struct udco_route *r = &u->routes[rs];
	struct udco_peer *p = slot_peer(u, ps);

	r->pslot = ps;
	r->pprev = 0;
	r->pnext = p->rhead;
	if (r->pnext)
		u->routes[r->pnext - 1].pprev = rs + 1;
	p->rhead = rs + 1;
}

static void route_peer_unlink(struct udco *u, uint32_t rs)
{
	struct udco_route *r = &u->routes[rs];

	if (r->pprev)
		u->routes[r->pprev - 1].pnext = r->pnext;
	else
		slot_peer(u, r->pslot)->rhead = r->pnext;
	if (r->pnext)
		u->routes[r->pnext - 1].pprev = r->pprev;
	r->pnext = r->pprev = 0;
}

static void route_link(struct udco *u, uint32_t slot)
{
	const struct udco_route *r = &u->routes[slot];
	int f = fam_idx(r->family);

	index_add(&u->rt, route_bucket(u, r->family, r->prefixlen, r->addr),
		  slot);
	route_peer_link(u, slot, r->pslot);
	if (u->rt_plen_refs[f][r->prefixlen]++ == 0)
		route_plens_rebuild(u, f);
	u->nroutes++;
}

static void route_unlink(struct udco *u, uint32_t slot)
{
	struct udco_route *r = &u->routes[slot];
	int f = fam_idx(r->family);

	index_del(&u->rt, route_bucket(u, r->family, r->prefixlen, r->addr),
		  slot);
	route_peer_unlink(u, slot);
	if (--u->rt_plen_refs[f][r->prefixlen] == 0)
		route_plens_rebuild(u, f);
	slot_put(&u->rs, slot);
	r->used = false;
	u->nroutes--;
}

/* Resolve @addr to the serving peer by longest-prefix match over the
 * routing table plus each peer's implicit VPN-address host route. */
static struct udco_peer *lookup_peer(struct udco *u, int family,
				     const uint8_t *addr)
{
	int alen = family == AF_INET ? 4 : 16;
	int f = fam_idx(family);
	uint8_t net[16];

	/* implicit host route: a peer's own VPN address (most specific) */
	struct udco_peer *p = peer_by_vpn(u, family, addr);

	if (p)
		return p;

	/* one exact-match probe per prefix length in use, longest first; a
	 * route never outlives its peer (purge_routes) */
	for (int n = 0; n < u->rt_nplens[f]; n++) {
		int plen = u->rt_plens[f][n];

		mask_prefix(net, addr, plen, alen);
		int64_t slot = route_find(u, family, plen, net);

		if (slot >= 0)
			return slot_peer(u, u->routes[slot].pslot);
	}
	return NULL;
}

/* Drop every route served by the peer in slot @ps */
static void purge_routes(struct udco *u, uint32_t ps)
{
	const struct udco_peer *p = slot_peer(u, ps);

	while (p->rhead)
		route_unlink(u, p->rhead - 1);
}

/* ------------------------------------------------------------------ */
/* Key slots                                                            */
/* ------------------------------------------------------------------ */

static void key_clear(struct udco_key *k)
{
	EVP_CIPHER_CTX_free(k->enc);
	EVP_CIPHER_CTX_free(k->dec);
	memset(k, 0, sizeof(*k));
}

/* Free @p's slot: its keys, and the routes that point to it */
static void peer_release(struct udco *u, struct udco_peer *p)
{
	purge_routes(u, p->slot);
	peer_unlink(u, p->slot);
	key_clear(&p->keys[0]);
	key_clear(&p->keys[1]);
	memset(p, 0, sizeof(*p));
}

static const EVP_CIPHER *cipher_for(ldco_cipher_t cipher, size_t klen)
{
	if (cipher != LDCO_CIPHER_AES_GCM)
		return NULL; /* AES-GCM only (what the API consumer uses) */
	switch (klen) {
	case 16:
		return EVP_aes_128_gcm();
	case 24:
		return EVP_aes_192_gcm();
	case 32:
		return EVP_aes_256_gcm();
	default:
		return NULL;
	}
}

static int key_setup(struct udco_key *k, int key_id, ldco_cipher_t cipher,
		     const uint8_t *ekey, size_t eklen, const uint8_t *etail,
		     const uint8_t *dkey, size_t dklen, const uint8_t *dtail)
{
	const EVP_CIPHER *ec = cipher_for(cipher, eklen);
	const EVP_CIPHER *dc = cipher_for(cipher, dklen);

	if (!ec || !dc)
		return -EINVAL;

	key_clear(k);
	k->enc = EVP_CIPHER_CTX_new();
	k->dec = EVP_CIPHER_CTX_new();
	if (!k->enc || !k->dec)
		goto err;

	/* Bind cipher + key once; per-packet calls only reset the IV */
	if (EVP_EncryptInit_ex(k->enc, ec, NULL, NULL, NULL) != 1 ||
	    EVP_CIPHER_CTX_ctrl(k->enc, EVP_CTRL_GCM_SET_IVLEN,
				UDCO_NONCE_SIZE, NULL) != 1 ||
	    EVP_EncryptInit_ex(k->enc, NULL, NULL, ekey, NULL) != 1)
		goto err;
	if (EVP_DecryptInit_ex(k->dec, dc, NULL, NULL, NULL) != 1 ||
	    EVP_CIPHER_CTX_ctrl(k->dec, EVP_CTRL_GCM_SET_IVLEN,
				UDCO_NONCE_SIZE, NULL) != 1 ||
	    EVP_DecryptInit_ex(k->dec, NULL, NULL, dkey, NULL) != 1)
		goto err;

	memcpy(k->enc_tail, etail, LDCO_NONCE_TAIL_SIZE);
	memcpy(k->dec_tail, dtail, LDCO_NONCE_TAIL_SIZE);
	k->key_id = (uint8_t)key_id;
	k->valid = true;
	return 0;

err:
	key_clear(k);
	return -ENOMEM;
}

/* Select the RX key slot whose key_id matches the packet's */
static struct udco_key *key_for_rx(struct udco_peer *p, uint8_t key_id)
{
	for (int s = 0; s < 2; s++)
		if (p->keys[s].valid && p->keys[s].key_id == key_id)
			return &p->keys[s];
	return NULL;
}

/*
 * Sliding-window replay check (mirrors the kernel's pktid_recv): accept
 * ids above the highest seen (advancing the window), reject duplicates
 * and anything older than the window.
 */
static int replay_check(struct udco_key *k, uint32_t id)
{
	if (id == 0)
		return -EINVAL; /* identifies the first, never-reused id */

	if (id > k->rx_max) {
		uint32_t shift = id - k->rx_max;

		if (shift >= UDCO_REPLAY_WINDOW) {
			memset(k->rx_window, 0, sizeof(k->rx_window));
		} else {
			int words = UDCO_REPLAY_WINDOW / 64;

			while (shift >= 64) {
				for (int w = words - 1; w > 0; w--)
					k->rx_window[w] = k->rx_window[w - 1];
				k->rx_window[0] = 0;
				shift -= 64;
			}
			if (shift) {
				for (int w = words - 1; w > 0; w--)
					k->rx_window[w] =
						(k->rx_window[w] << shift) |
						(k->rx_window[w - 1] >>
						 (64 - shift));
				k->rx_window[0] <<= shift;
			}
		}
		k->rx_max = id;
		k->rx_window[0] |= 1; /* bit 0 = rx_max itself */
		return 0;
	}

	uint32_t diff = k->rx_max - id;

	if (diff >= UDCO_REPLAY_WINDOW)
		return -ERANGE; /* too old */
	if (k->rx_window[diff / 64] & (1ULL << (diff % 64)))
		return -EEXIST; /* replay */
	k->rx_window[diff / 64] |= 1ULL << (diff % 64);
	return 0;
}

/* ------------------------------------------------------------------ */
/* TX path: encrypt one payload and send it to a peer                   */
/* ------------------------------------------------------------------ */

int udco_wire_xmit(struct ldco_context *dco, struct ldco_socket *s,
		   uint32_t peer_id, const uint8_t *pkt, size_t len,
		   const struct sockaddr *dst, socklen_t dstlen)
{
	if (s->kind == LDCO_SOCK_TCP) {
		int ret = ldco_tcp_queue_pkt(s, pkt, len,
					     peer_id != LDCO_WIRE_NO_PEER);

		if (ret < 0)
			return ret;
	} else {
		/* sent with others at the end of the pass, see udco_udp.c */
		udp_batch_add(dco->udco->txb, s->fd, s->family, dst, dstlen,
			      pkt, len);
		if (!dco->in_events)
			udp_batch_flush(dco->udco->txb);
	}

	struct udco_peer *p = peer_id == LDCO_WIRE_NO_PEER ?
				      NULL :
				      peer_by_id(dco->udco, peer_id);

	if (p) {
		p->stats.link_tx_packets++;
		p->stats.link_tx_bytes += (uint64_t)len;
	}
	return 0;
}

static int udco_peer_tx(struct udco_peer *p, const uint8_t *payload,
			size_t plen)
{
	struct udco_key *k = &p->keys[LDCO_KEY_SLOT_PRIMARY];
	struct ldco_socket *s = p->sock;
	/* room either side for a filter */
	uint8_t buf[LDCO_WIRE_BUF];
	uint8_t *out = buf + LDCO_WIRE_MAX_OVERHEAD;
	uint8_t iv[UDCO_NONCE_SIZE];
	int outl = 0, finl = 0;

	if (!k->valid || plen > UDCO_MAX_PKT)
		return -EINVAL;

	/* 32-bit id space exhausted: the key is dead */
	if (k->tx_pktid == UINT32_MAX)
		return -ERANGE;

	uint32_t pktid = ++k->tx_pktid;

	/* header: op word + packet id; AAD covers exactly these 8 bytes */
	put_be32(out, ((uint32_t)UDCO_OP_DATA_V2 << 27) |
			      ((uint32_t)k->key_id << 24) |
			      (p->tx_id & 0xFFFFFF));
	put_be32(out + UDCO_OP_SIZE, pktid);

	/* nonce = packet id ‖ enc nonce tail */
	put_be32(iv, pktid);
	memcpy(iv + UDCO_PKTID_SIZE, k->enc_tail, LDCO_NONCE_TAIL_SIZE);

	uint8_t *tag = out + UDCO_OP_SIZE + UDCO_PKTID_SIZE;
	uint8_t *ct = tag + UDCO_TAG_SIZE;

	if (EVP_EncryptInit_ex(k->enc, NULL, NULL, NULL, iv) != 1 ||
	    EVP_EncryptUpdate(k->enc, NULL, &outl, out,
			      UDCO_OP_SIZE + UDCO_PKTID_SIZE) != 1 ||
	    EVP_EncryptUpdate(k->enc, ct, &outl, payload, (int)plen) != 1 ||
	    EVP_EncryptFinal_ex(k->enc, ct + outl, &finl) != 1 ||
	    EVP_CIPHER_CTX_ctrl(k->enc, EVP_CTRL_GCM_GET_TAG, UDCO_TAG_SIZE,
				tag) != 1)
		return -EIO;

	size_t outlen = UDCO_HDR_SIZE + plen;
	const struct sockaddr *dst = (const struct sockaddr *)&p->remote;
	socklen_t dstlen = p->remote_len;
	struct ldco_wire_pkt wp;

	s->carried = true;
	if (s->wire.tx) {
		memset(&wp, 0, sizeof(wp));
		wp.data = out;
		wp.len = outlen;
		wp.headroom = LDCO_WIRE_MAX_OVERHEAD;
		wp.tailroom = sizeof(buf) - LDCO_WIRE_MAX_OVERHEAD - outlen;
		memcpy(&wp.addr, &p->remote, p->remote_len);
		wp.addrlen = p->remote_len;
		wp.sock = s;
		wp.is_data = 1;
		wp.peer_id = p->peer_id;
		switch (wire_tx(s, &wp, buf, sizeof(buf), outlen)) {
		case LDCO_WIRE_PASS:
			out = wp.data;
			outlen = wp.len;
			dst = (const struct sockaddr *)&wp.addr;
			dstlen = wp.addrlen;
			break;
		case LDCO_WIRE_STOLEN:
			/* counted when the filter sends it */
			p->last_tx = now_sec();
			return 0;
		default:
			return -ENOBUFS;
		}
	}

	/* over TCP, onto the send queue control packets share */
	if (udco_wire_xmit(s->dco, s, p->peer_id, out, outlen, dst, dstlen) < 0)
		return -ENOBUFS;
	p->last_tx = now_sec();
	return 0;
}

/* ------------------------------------------------------------------ */
/* Static source-NAT (single-address embedder tun, see struct udco_peer)*/
/* ------------------------------------------------------------------ */

/* Incremental ones-complement checksum fix (RFC 1624) for replacing an
 * @alen-byte address: rewrite the 16-bit checksum at @csum given the old and
 * new address bytes. */
static void csum_replace_addr(uint8_t *csum, const uint8_t *old,
			      const uint8_t *neu, int alen)
{
	uint32_t sum = (uint16_t)~get_be16(csum);

	for (int i = 0; i < alen; i += 2) {
		sum += (uint16_t)~get_be16(old + i);
		sum += get_be16(neu + i);
	}
	while (sum >> 16)
		sum = (sum & 0xFFFF) + (sum >> 16);
	put_be16(csum, (uint16_t)~sum);
}

/* Rewrite the @alen-byte L3 address at @off to @neu, fixing the IPv4 header
 * checksum and the transport checksum (the pseudo-header carries the
 * addresses).  Best-effort: only a directly-addressed (no IPv6 extension
 * header) TCP/UDP/ICMPv6 checksum is corrected — anything else still gets a
 * valid IP header, the guarantee a 1:1 static NAT can make.  Only the first
 * IPv4 fragment has a transport header: in a later one those bytes are
 * payload, and stay as they are. */
static void nat_rewrite(uint8_t *pkt, size_t len, bool v6, int off,
			const uint8_t *neu)
{
	int alen = v6 ? 16 : 4;
	uint8_t old[16];
	int l4off, proto;

	memcpy(old, pkt + off, (size_t)alen);
	if (memcmp(old, neu, (size_t)alen) == 0)
		return;

	if (!v6) {
		int ihl = (pkt[0] & 0x0F) * 4;

		if (ihl < 20 || (size_t)ihl > len)
			return;
		csum_replace_addr(pkt + 10, old, neu, 4); /* IP header csum */
		/* a later fragment: no transport header to fix */
		proto = get_be16(pkt + 6) & 0x1FFF ? -1 : pkt[9];
		l4off = ihl;
	} else {
		proto = pkt[6];
		l4off = 40;
	}

	memcpy(pkt + off, neu, (size_t)alen); /* the address itself */

	uint8_t *l4 = pkt + l4off;
	size_t l4len = len - (size_t)l4off;

	if (proto == 6 && l4len >= 18) { /* TCP */
		csum_replace_addr(l4 + 16, old, neu, alen);
	} else if (proto == 17 && l4len >= 8) { /* UDP */
		if (v6 || get_be16(l4 + 6) != 0) { /* 0 = v4 "no checksum" */
			csum_replace_addr(l4 + 6, old, neu, alen);
			if (get_be16(l4 + 6) == 0)
				put_be16(l4 + 6, 0xFFFF);
		}
	} else if (v6 && proto == 58 && l4len >= 4) { /* ICMPv6 */
		csum_replace_addr(l4 + 2, old, neu, alen);
	}
	/* ICMPv4 (proto 1) has no pseudo-header, so the address change is free */
}

/* tun->wire: rewrite the inner source from the embedder's single tun address
 * to this peer's own assigned address. */
static void snat_tx(struct udco_peer *p, uint8_t *pkt, size_t len)
{
	uint8_t ver = pkt[0] >> 4;

	if (p->snat4 && ver == 4 && len >= 20 &&
	    memcmp(pkt + 12, &p->snat4_local, 4) == 0)
		nat_rewrite(pkt, len, false, 12, (const uint8_t *)&p->snat4_peer);
	else if (p->snat6 && ver == 6 && len >= 40 &&
		 memcmp(pkt + 8, &p->snat6_local, 16) == 0)
		nat_rewrite(pkt, len, true, 8, (const uint8_t *)&p->snat6_peer);
}

/* wire->tun: rewrite the inner destination from this peer's assigned address
 * back to the embedder's single tun address. */
static void snat_rx(struct udco_peer *p, uint8_t *pkt, size_t len)
{
	uint8_t ver = pkt[0] >> 4;

	if (p->snat4 && ver == 4 && len >= 20 &&
	    memcmp(pkt + 16, &p->snat4_peer, 4) == 0)
		nat_rewrite(pkt, len, false, 16, (const uint8_t *)&p->snat4_local);
	else if (p->snat6 && ver == 6 && len >= 40 &&
		 memcmp(pkt + 24, &p->snat6_peer, 16) == 0)
		nat_rewrite(pkt, len, true, 24, (const uint8_t *)&p->snat6_local);
}

/* ------------------------------------------------------------------ */
/* Tun-side TX: route by inner destination, encrypt, send               */
/* ------------------------------------------------------------------ */

void udco_tun_tx(struct ldco_context *dco, uint8_t *pkt, size_t len)
{
	struct udco *u = dco->udco;
	struct udco_peer *p = NULL;

	if (len < 1)
		return;

	/* Route on the inner destination via the routing table (a peer's own
	 * VPN address, a pushed subnet, a network behind a mesh peer, or the
	 * default route under redirect-gateway).  As a last resort, when no
	 * route matches and there is a single upstream peer (client/pull), it
	 * is the implicit router; with several peers and no match there is no
	 * default, so the packet is dropped.
	 */
	uint8_t ver = pkt[0] >> 4;

	if (ver == 4 && len >= 20)
		p = lookup_peer(u, AF_INET, pkt + 16);
	else if (ver == 6 && len >= 40)
		p = lookup_peer(u, AF_INET6, pkt + 24);
	/* cppcheck 2.20 takes neither assignment above for one */
	/* cppcheck-suppress knownConditionTrueFalse */
	if (!p)
		p = sole_peer(u);
	if (!p)
		return; /* no route to a peer: drop */

	snat_tx(p, pkt, len);

	if (udco_peer_tx(p, pkt, len) == 0) {
		p->stats.vpn_tx_packets++;
		p->stats.vpn_tx_bytes += len;
	}
}

/* ------------------------------------------------------------------ */
/* RX path: one P_DATA datagram handed in by the API consumer           */
/* ------------------------------------------------------------------ */

int udco_rx(struct ldco_context *dco, int socket_fd, const uint8_t *pkt,
	    size_t len, const struct sockaddr *src, socklen_t srclen)
{
	struct udco *u = dco->udco;
	uint8_t plain[UDCO_MAX_PKT];
	uint8_t iv[UDCO_NONCE_SIZE];
	int outl = 0, finl = 0;

	if (len < UDCO_HDR_SIZE || len - UDCO_HDR_SIZE > sizeof(plain))
		return -EINVAL;

	uint32_t op = get_be32(pkt);
	uint8_t opcode = (uint8_t)(op >> 27);
	uint8_t key_id = (op >> 24) & 0x7;
	uint32_t rx_id = op & 0xFFFFFF;

	if (opcode != UDCO_OP_DATA_V2)
		return -EPROTONOSUPPORT; /* DATA_V1 not supported */

	/*
	 * Find the peer: match on rx_id; when several peers share an rx_id
	 * (multiple remote servers that independently assigned the same
	 * peer-id) the receiving socket breaks the tie — same rules as the
	 * kernel's by-rx_id lookup.
	 */
	struct udco_peer *p = peer_by_rx(u, rx_id, socket_fd);

	if (!p)
		return -ENOENT;

	struct udco_key *k = key_for_rx(p, key_id);

	if (!k)
		return -ENOENT;

	/* nonce = wire packet id ‖ dec nonce tail; AAD = op ‖ packet id */
	memcpy(iv, pkt + UDCO_OP_SIZE, UDCO_PKTID_SIZE);
	memcpy(iv + UDCO_PKTID_SIZE, k->dec_tail, LDCO_NONCE_TAIL_SIZE);

	const uint8_t *tag = pkt + UDCO_OP_SIZE + UDCO_PKTID_SIZE;
	const uint8_t *ct = tag + UDCO_TAG_SIZE;
	size_t ctlen = len - UDCO_HDR_SIZE;

	if (EVP_DecryptInit_ex(k->dec, NULL, NULL, NULL, iv) != 1 ||
	    EVP_DecryptUpdate(k->dec, NULL, &outl, pkt,
			      UDCO_OP_SIZE + UDCO_PKTID_SIZE) != 1 ||
	    EVP_DecryptUpdate(k->dec, plain, &outl, ct, (int)ctlen) != 1 ||
	    EVP_CIPHER_CTX_ctrl(k->dec, EVP_CTRL_GCM_SET_TAG, UDCO_TAG_SIZE,
				(void *)(uintptr_t)tag) != 1 ||
	    EVP_DecryptFinal_ex(k->dec, plain + outl, &finl) != 1)
		return -EBADMSG; /* authentication failure */

	size_t plen = (size_t)outl + (size_t)finl;

	if (replay_check(k, get_be32(pkt + UDCO_OP_SIZE)) < 0)
		return -EEXIST;

	/* any authenticated packet refreshes the keepalive deadline */
	p->last_rx = now_sec();
	/* TX goes out of the peer's socket: ignore sources seen on another */
	if (socket_fd == p->sockfd)
		peer_update_remote(p, src, srclen);
	p->stats.link_rx_packets++;
	p->stats.link_rx_bytes += len;

	/* keepalive: consumed here, never delivered to the tun */
	if (plen == UDCO_KEEPALIVE_SIZE &&
	    memcmp(plain, udco_keepalive_msg, UDCO_KEEPALIVE_SIZE) == 0)
		return 0;

	if (plen < 1)
		return -EINVAL;

	/* Reverse-path check.  In a multi-peer mesh the inner source must
	 * belong to the peer it arrived on (anti-spoof): reject a source
	 * claimed by a different peer, and reject an unknown source too,
	 * unless the peer is the lone router (client/pull): it routes every
	 * source (pushed subnets, the internet under redirect-gateway), so
	 * any source that is not another peer's address is accepted.
	 */
	uint8_t ver = plain[0] >> 4;
	const struct udco_peer *owner = NULL;

	if (ver == 4 && plen >= 20)
		owner = lookup_peer(u, AF_INET, plain + 12);
	else if (ver == 6 && plen >= 40)
		owner = lookup_peer(u, AF_INET6, plain + 8);
	else
		return -EPROTONOSUPPORT;
	if (dco->mode == LDCO_MODE_MP) {
		if (owner && owner != p)
			return -EXDEV; /* source served by a different peer */
		if (!owner && sole_peer(u) != p)
			return -EXDEV; /* mesh: unroutable source */
	}

	if (!udco_os_tun_up(u->os))
		return -ENODEV; /* no tun attached (yet) */

	snat_rx(p, plain, plen);

	int ret = udco_os_tun_write(u->os, plain, plen);

	if (ret < 0)
		return ret;

	p->stats.vpn_rx_packets++;
	p->stats.vpn_rx_bytes += plen;
	return 0;
}

/* One datagram drained off a socket: through the filter, then sorted */
static void rx_one(struct ldco_socket *s, uint8_t *pkt, size_t len,
		   const struct sockaddr *src, socklen_t srclen)
{
	if (len < 1)
		return;
	s->carried = true;
	if (s->wire.rx)
		wire_rx(s, pkt, len, src, srclen);
	else
		ldco_sock_dispatch(s, pkt, len, src, srclen);
}

int udco_rx_split(struct ldco_socket *s, uint8_t *buf, size_t n, size_t seg,
		  const struct sockaddr *src, socklen_t srclen)
{
	int count = 0;

	if (n == 0) /* an empty datagram */
		return 1;
	for (size_t off = 0; off < n; off += seg) {
		size_t len = n - off < seg ? n - off : seg;

		rx_one(s, buf + off, len, src, srclen);
		count++;
	}
	return count;
}

/* ------------------------------------------------------------------ */
/* Timers: keepalive TX + peer expiry                                   */
/* ------------------------------------------------------------------ */

void udco_timer_tick(struct ldco_context *dco)
{
	struct udco *u = dco->udco;
	time_t now = now_sec();
	struct udco_walk w;
	struct udco_peer *p;

	walk_begin(u, &w);
	while ((p = walk_next(u, &w))) {
		if (p->keepalive_timeout > 0 &&
		    now - p->last_rx >= p->keepalive_timeout) {
			uint32_t peer_id = p->peer_id;

			/* clear the slot BEFORE the callback, like the
			 * kernel, whose notification also follows removal
			 */
			peer_release(u, p);
			ldco_sock_peer_gone(dco, peer_id);
			if (dco->cbs.peer_del)
				dco->cbs.peer_del(peer_id,
						  LDCO_DEL_PEER_REASON_EXPIRED,
						  dco->user_data);
			continue;
		}

		/* Reported here, as callbacks only fire from event
		 * processing and RX runs outside it.
		 */
		if (p->float_pending) {
			struct sockaddr_storage addr = p->remote;
			socklen_t addrlen = p->remote_len;

			p->float_pending = false;
			if (dco->cbs.peer_float) {
				dco->cbs.peer_float(p->peer_id,
						    (struct sockaddr *)&addr,
						    addrlen, dco->user_data);
				if (!p->used)
					continue;
			}
		}

		/* Fired from the timer so the callback may rekey or delete
		 * the peer.
		 */
		struct udco_key *k = &p->keys[LDCO_KEY_SLOT_PRIMARY];

		if (k->valid && k->tx_pktid >= UDCO_PKTID_WARN &&
		    !k->swap_notified && dco->cbs.key_swap_needed) {
			k->swap_notified = true;
			dco->cbs.key_swap_needed(p->peer_id, k->key_id,
						 dco->user_data);
			if (!p->used)
				continue;
		}

		if (p->keepalive_interval > 0 &&
		    now - p->last_tx >= p->keepalive_interval)
			udco_peer_tx(p, udco_keepalive_msg,
				     UDCO_KEEPALIVE_SIZE);
	}
}

void udco_timers(struct ldco_context *dco, bool fired)
{
	struct udco *u = dco->udco;
	int64_t now = os_now_ms();

	if (!fired && now < u->armed)
		return;
	if (now >= u->next_tick) {
		/* after a sleep, tick once, not once per missed second */
		u->next_tick = now - u->next_tick >= 500 ? now + 1000 :
							   u->next_tick + 1000;
		udco_timer_tick(dco);
	}

	int64_t due = wire_ticks(dco, now);

	if (u->next_tick < due)
		due = u->next_tick;
	u->armed = due;
	udco_os_arm(u->os, due - now < 1 ? 1 : due - now);
}

/* ------------------------------------------------------------------ */
/* Peer management                                                      */
/* ------------------------------------------------------------------ */

int udco_new_peer(struct ldco_context *dco, uint32_t peer_id, uint32_t tx_id,
		  uint32_t rx_id, struct ldco_socket *sock,
		  const struct sockaddr *remote,
		  const struct in_addr *vpn_ipv4, const struct in6_addr *vpn_ipv6)
{
	struct udco *u = dco->udco;
	int socket_fd = sock->fd;

	/* the DATA_V2 header carries 24 bits: a larger id could not be
	 * matched on RX, nor stamped as given on TX
	 */
	if (tx_id > 0xFFFFFF || rx_id > 0xFFFFFF)
		return -EINVAL;
	if (peer_by_id(u, peer_id))
		return -EEXIST;

	/* same (rx_id, socket) as an existing peer would make one of the two
	 * unreachable — reject, like the kernel
	 */
	const struct udco_peer *dup = peer_by_rx(u, rx_id, socket_fd);

	if (dup && dup->sockfd == socket_fd)
		return -EEXIST;

	if (u->npeers >= UDCO_MAX_PEERS)
		return -ENOSPC;

	/* A TCP peer is sent through its connection's send queue and needs
	 * no remote address; a UDP peer is sent with sendto() and must have
	 * one (ldco_new_peer() checked both).
	 */
	bool is_tcp = sock->kind == LDCO_SOCK_TCP;

	int64_t slot = slot_take(&u->ps);

	if (slot < 0) {
		int ret = peers_grow(u);

		if (ret < 0)
			return ret;
		slot = slot_take(&u->ps);
	}

	struct udco_peer *p = slot_peer(u, (uint32_t)slot);

	memset(p, 0, sizeof(*p));
	p->slot = (uint32_t)slot;
	p->peer_id = peer_id;
	p->tx_id = tx_id & 0xFFFFFF;
	p->rx_id = rx_id & 0xFFFFFF;
	p->sockfd = socket_fd;
	p->sock = sock;
	p->is_tcp = is_tcp;
	if (remote) {
		p->remote_len = remote->sa_family == AF_INET6 ?
					sizeof(struct sockaddr_in6) :
					sizeof(struct sockaddr_in);
		memcpy(&p->remote, remote, p->remote_len);
	}
	if (vpn_ipv4) {
		p->vpn4 = *vpn_ipv4;
		p->has_vpn4 = true;
	}
	if (vpn_ipv6) {
		p->vpn6 = *vpn_ipv6;
		p->has_vpn6 = true;
	}
	p->last_tx = p->last_rx = now_sec();
	p->used = true;
	peer_link(u, p->slot);
	return 0;
}

int udco_set_peer(struct ldco_context *dco, uint32_t peer_id,
		  int keepalive_interval, int keepalive_timeout)
{
	struct udco_peer *p = peer_by_id(dco->udco, peer_id);

	if (!p)
		return -ENOENT;
	if (keepalive_interval >= 0)
		p->keepalive_interval = keepalive_interval;
	if (keepalive_timeout >= 0)
		p->keepalive_timeout = keepalive_timeout;
	return 0;
}

int udco_del_peer(struct ldco_context *dco, uint32_t peer_id)
{
	struct udco_peer *p = peer_by_id(dco->udco, peer_id);

	if (!p)
		return -ENOENT;
	peer_release(dco->udco, p);
	return 0;
}

/* @addr masked to @prefixlen into @net; -EINVAL for a bad family or
 * prefix
 */
static int route_net(int family, const uint8_t *addr, int prefixlen,
		     uint8_t net[16])
{
	int alen = family == AF_INET ? 4 : 16;

	if ((family != AF_INET && family != AF_INET6) || prefixlen < 0 ||
	    prefixlen > alen * 8)
		return -EINVAL;
	memset(net, 0, 16);
	mask_prefix(net, addr, prefixlen, alen);
	return 0;
}

int udco_route_add(struct ldco_context *dco, uint32_t peer_id, int family,
		   const uint8_t *addr, int prefixlen)
{
	struct udco *u = dco->udco;
	int alen = family == AF_INET ? 4 : 16;
	uint8_t net[16];
	int ret;
	const struct udco_peer *p = peer_by_id(u, peer_id);

	if (!p)
		return -ENOENT;
	ret = route_net(family, addr, prefixlen, net);
	if (ret)
		return ret;

	/* replace an existing identical prefix, else take a free slot */
	int64_t slot = route_find(u, family, prefixlen, net);

	if (slot >= 0) {
		struct udco_route *r = &u->routes[slot];

		if (r->pslot != p->slot) {
			route_peer_unlink(u, (uint32_t)slot);
			route_peer_link(u, (uint32_t)slot, p->slot);
		}
		r->peer_id = peer_id;
		return 0;
	}
	if (u->nroutes >= UDCO_MAX_ROUTES)
		return -ENOSPC;
	slot = slot_take(&u->rs);
	if (slot < 0) {
		ret = routes_grow(u);
		if (ret < 0)
			return ret;
		slot = slot_take(&u->rs);
	}

	struct udco_route *r = &u->routes[slot];

	r->used = true;
	r->family = (uint8_t)family;
	memcpy(r->addr, net, alen);
	r->prefixlen = (uint8_t)prefixlen;
	r->peer_id = peer_id;
	r->pslot = p->slot;
	route_link(u, (uint32_t)slot);
	return 0;
}

int udco_route_del(struct ldco_context *dco, uint32_t peer_id, int family,
		   const uint8_t *addr, int prefixlen)
{
	struct udco *u = dco->udco;
	uint8_t net[16];
	int ret = route_net(family, addr, prefixlen, net);

	if (ret)
		return ret;
	/* only @peer_id's: the prefix may serve another peer by now */
	int64_t slot = route_find(u, family, prefixlen, net);

	if (slot < 0 || u->routes[slot].peer_id != peer_id)
		return -ENOENT;
	route_unlink(u, (uint32_t)slot);
	return 0;
}

int udco_peer_set_router(struct ldco_context *dco, uint32_t peer_id,
			 bool router)
{
	struct udco_peer *p = peer_by_id(dco->udco, peer_id);

	if (!p)
		return -ENOENT;
	p->router = router;
	return 0;
}

int udco_peer_set_snat(struct ldco_context *dco, uint32_t peer_id, int family,
		       const uint8_t *local, const uint8_t *peer)
{
	struct udco_peer *p = peer_by_id(dco->udco, peer_id);

	if (!p)
		return -ENOENT;

	if (family == AF_INET) {
		if (!local || !peer) {
			p->snat4 = false;
			return 0;
		}
		memcpy(&p->snat4_local, local, 4);
		memcpy(&p->snat4_peer, peer, 4);
		p->snat4 = memcmp(local, peer, 4) != 0;
	} else if (family == AF_INET6) {
		if (!local || !peer) {
			p->snat6 = false;
			return 0;
		}
		memcpy(&p->snat6_local, local, 16);
		memcpy(&p->snat6_peer, peer, 16);
		p->snat6 = memcmp(local, peer, 16) != 0;
	} else {
		return -EINVAL;
	}
	return 0;
}

int udco_get_peer_stats(struct ldco_context *dco, uint32_t peer_id)
{
	struct udco_peer *p = peer_by_id(dco->udco, peer_id);

	if (!p)
		return -ENOENT;
	if (dco->cbs.peer_stats)
		dco->cbs.peer_stats(p->peer_id, &p->stats, dco->user_data);
	return 0;
}

int udco_get_all_peer_stats(struct ldco_context *dco)
{
	struct udco *u = dco->udco;
	struct udco_walk w;
	struct udco_peer *p;

	if (!dco->cbs.peer_stats)
		return 0;
	walk_begin(u, &w);
	while ((p = walk_next(u, &w)))
		dco->cbs.peer_stats(p->peer_id, &p->stats, dco->user_data);
	return 0;
}

/* ------------------------------------------------------------------ */
/* Key management                                                       */
/* ------------------------------------------------------------------ */

int udco_new_key(struct ldco_context *dco, uint32_t peer_id, int key_id,
		 ldco_key_slot_t slot, ldco_cipher_t cipher,
		 const uint8_t *encrypt_key, size_t encrypt_key_len,
		 const uint8_t *encrypt_nonce_tail, const uint8_t *decrypt_key,
		 size_t decrypt_key_len, const uint8_t *decrypt_nonce_tail)
{
	struct udco_peer *p = peer_by_id(dco->udco, peer_id);

	if (!p)
		return -ENOENT;
	if (slot != LDCO_KEY_SLOT_PRIMARY && slot != LDCO_KEY_SLOT_SECONDARY)
		return -EINVAL;
	return key_setup(&p->keys[slot], key_id, cipher, encrypt_key,
			 encrypt_key_len, encrypt_nonce_tail, decrypt_key,
			 decrypt_key_len, decrypt_nonce_tail);
}

int udco_swap_keys(struct ldco_context *dco, uint32_t peer_id)
{
	struct udco_peer *p = peer_by_id(dco->udco, peer_id);

	if (!p)
		return -ENOENT;

	struct udco_key tmp = p->keys[LDCO_KEY_SLOT_PRIMARY];

	p->keys[LDCO_KEY_SLOT_PRIMARY] = p->keys[LDCO_KEY_SLOT_SECONDARY];
	p->keys[LDCO_KEY_SLOT_SECONDARY] = tmp;
	return 0;
}

int udco_del_key(struct ldco_context *dco, uint32_t peer_id,
		 ldco_key_slot_t slot)
{
	struct udco_peer *p = peer_by_id(dco->udco, peer_id);

	if (!p)
		return -ENOENT;
	if (slot != LDCO_KEY_SLOT_PRIMARY && slot != LDCO_KEY_SLOT_SECONDARY)
		return -EINVAL;
	key_clear(&p->keys[slot]);
	return 0;
}

/* ------------------------------------------------------------------ */
/* Lifecycle                                                            */
/* ------------------------------------------------------------------ */

struct udco_os *udco_os_of(const struct ldco_context *dco)
{
	return dco->udco->os;
}

int udco_init(struct ldco_context *dco)
{
	struct udco *u = calloc(1, sizeof(*u));
	int ret;

	if (!u)
		return -ENOMEM;
	dco->udco = u;
	if (RAND_bytes((unsigned char *)&u->seed, sizeof(u->seed)) != 1)
		ret = -EIO;
	else if (!(u->txb = calloc(1, sizeof(*u->txb))))
		ret = -ENOMEM;
	else if ((ret = peers_grow(u)) == 0)
		ret = routes_grow(u);
	if (ret < 0) {
		udco_free(dco);
		return ret;
	}
	ret = udco_os_init(dco, &u->os);
	if (ret < 0) {
		udco_free(dco);
		return ret;
	}
	u->next_tick = u->armed = os_now_ms() + 1000;
	udco_os_arm(u->os, 1000);
	return 0;
}

void udco_free(struct ldco_context *dco)
{
	struct udco *u = dco->udco;

	if (!u)
		return;
	for (uint32_t i = u->lhead; i; i = slot_peer(u, i - 1)->lnext) {
		struct udco_peer *p = slot_peer(u, i - 1);

		key_clear(&p->keys[0]);
		key_clear(&p->keys[1]);
	}
	for (uint32_t b = 0; b < u->ps.cap / UDCO_SLOT_BLOCK; b++)
		free(u->pblk[b]);
	free(u->pblk);
	free(u->ps.used);
	index_free(&u->by_id);
	index_free(&u->by_rx);
	index_free(&u->by_v4);
	index_free(&u->by_v6);
	free(u->routes);
	free(u->rs.used);
	index_free(&u->rt);
	udco_os_free(dco, u->os);
	free(u->txb);
	free(u);
	dco->udco = NULL;
}

void udco_flush(struct ldco_context *dco)
{
	udp_batch_flush(dco->udco->txb);
	udco_os_flush(dco->udco->os);
}
