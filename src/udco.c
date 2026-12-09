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
 * packet in via udco_rx(); over TCP its data packets go out on the
 * connection's send queue (ldco_tcp_queue()).  The tun-side TX path and
 * the timers run from ldco_process_events() (epoll fd: tun + 1s timerfd),
 * so all callbacks fire from within ldco_process_events(), as the API
 * promises.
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
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/timerfd.h>

#include <openssl/evp.h>

#include "ldco_private.h"

#ifndef UDCO_MAX_PEERS
#define UDCO_MAX_PEERS 32
#endif
_Static_assert(UDCO_MAX_PEERS > 0 && UDCO_MAX_PEERS <= 32768,
	       "UDCO_MAX_PEERS out of range");

/* DATA_V2 framing (mirrors drivers/net/ovpn/proto.h) */
#define UDCO_OP_DATA_V2 9
#define UDCO_OP_SIZE 4
#define UDCO_PKTID_SIZE 4
#define UDCO_TAG_SIZE 16
#define UDCO_NONCE_SIZE 12
#define UDCO_HDR_SIZE (UDCO_OP_SIZE + UDCO_PKTID_SIZE + UDCO_TAG_SIZE)

/* Tunnel MTU: mirrors the kernel device default, 1500 minus the DATA_V2
 * AEAD header and the worst-case outer encapsulation (UDP/TCP + IPv4/v6).
 */
#define UDCO_MTU (1500 - (UDCO_HDR_SIZE + 20 + 40))

#define UDCO_MAX_PKT 4096
/* Cap per process_events() call so one busy tun cannot starve the caller */
#define UDCO_TX_BURST 256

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
#ifndef UDCO_MAX_ROUTES
#define UDCO_MAX_ROUTES 256
#endif
_Static_assert(UDCO_MAX_ROUTES > 0 && UDCO_MAX_ROUTES <= 32768,
	       "UDCO_MAX_ROUTES out of range");

struct udco_route {
	bool used;
	uint8_t family; /* AF_INET / AF_INET6 */
	uint8_t addr[16]; /* network, masked to prefixlen */
	uint8_t prefixlen;
	uint32_t peer_id; /* serving peer */
};

/*
 * Lookup indexes, so the per-packet paths cost O(1) in the number of peers
 * and routes instead of a scan of every slot.  Chained hash tables over
 * the slot arrays: a head or next value is slot + 1, and 0 ends a chain
 * (so a calloc'd struct udco starts with every index empty).  Chains are
 * bounded by the slot count, so the worst case is the old linear scan.
 *
 *   by_id      peer_id          -> peer  (API calls, route resolution)
 *   by_rxsock  (rx_id, socket)  -> peer  (data RX: the wire id translated
 *                                         to the peer; unique per peer)
 *   by_rx      rx_id            -> peers (RX fallback when the packet came
 *                                         in on another socket)
 *   by_v4  vpn4    -> peers           (implicit /32 host route)
 *   by_v6  vpn6    -> peers           (implicit /128 host route)
 *   rt     (family, prefixlen, net) -> route, probed once per prefix
 *          length in use, longest first (longest-prefix match)
 */
#define UDCO_POW2_GE(n)                                                     \
	((n) <= 64 ? 64 : (n) <= 256 ? 256 : (n) <= 1024 ? 1024 :           \
	 (n) <= 4096 ? 4096 : (n) <= 16384 ? 16384 : 65536)
#define UDCO_PEER_BUCKETS UDCO_POW2_GE(2 * UDCO_MAX_PEERS)
#define UDCO_ROUTE_BUCKETS UDCO_POW2_GE(2 * UDCO_MAX_ROUTES)

struct udco_index {
	uint16_t head[UDCO_PEER_BUCKETS];
	uint16_t next[UDCO_MAX_PEERS];
};

struct udco {
	int tun_fd;
	int epoll_fd;
	int timer_fd;
	struct udco_peer peers[UDCO_MAX_PEERS];
	struct udco_route routes[UDCO_MAX_ROUTES];

	int npeers;
	int sole; /* slot + 1 of the only peer when npeers == 1, else 0 */
	struct udco_index by_id, by_rxsock, by_rx, by_v4, by_v6;

	uint16_t rt_head[UDCO_ROUTE_BUCKETS];
	uint16_t rt_next[UDCO_MAX_ROUTES];
	/* routes per prefix length, and the lengths in use, longest first */
	uint16_t rt_plen_refs[2][129];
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
	struct timespec ts;

	clock_gettime(CLOCK_BOOTTIME, &ts);
	return ts.tv_sec;
}

/* ------------------------------------------------------------------ */
/* Lookup indexes (see struct udco_index)                               */
/* ------------------------------------------------------------------ */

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

static uint32_t peer_bucket(uint32_t key)
{
	return mix32(key) & (UDCO_PEER_BUCKETS - 1);
}

static void index_add(struct udco_index *ix, uint32_t key, int slot)
{
	uint32_t b = peer_bucket(key);

	ix->next[slot] = ix->head[b];
	ix->head[b] = (uint16_t)(slot + 1);
}

static void index_del(struct udco_index *ix, uint32_t key, int slot)
{
	uint16_t *link = &ix->head[peer_bucket(key)];

	while (*link && *link != slot + 1)
		link = &ix->next[*link - 1];
	if (*link)
		*link = ix->next[slot];
	ix->next[slot] = 0;
}

static uint32_t rxsock_key(uint32_t rx_id, int socket_fd)
{
	return rx_id ^ mix32((uint32_t)socket_fd + 0x9e3779b9u);
}

static uint32_t vpn6_key(const struct in6_addr *a)
{
	return hash_bytes(a->s6_addr, 16, 0);
}

/* Publish a filled-in slot in every index it belongs to */
static void peer_link(struct udco *u, int slot)
{
	struct udco_peer *p = &u->peers[slot];

	index_add(&u->by_id, p->peer_id, slot);
	index_add(&u->by_rxsock, rxsock_key(p->rx_id, p->sockfd), slot);
	index_add(&u->by_rx, p->rx_id, slot);
	if (p->has_vpn4)
		index_add(&u->by_v4, p->vpn4.s_addr, slot);
	if (p->has_vpn6)
		index_add(&u->by_v6, vpn6_key(&p->vpn6), slot);
	u->npeers++;
	u->sole = u->npeers == 1 ? slot + 1 : 0;
}

/* Withdraw a slot from every index; call before the slot is cleared */
static void peer_unlink(struct udco *u, int slot)
{
	struct udco_peer *p = &u->peers[slot];

	index_del(&u->by_id, p->peer_id, slot);
	index_del(&u->by_rxsock, rxsock_key(p->rx_id, p->sockfd), slot);
	index_del(&u->by_rx, p->rx_id, slot);
	if (p->has_vpn4)
		index_del(&u->by_v4, p->vpn4.s_addr, slot);
	if (p->has_vpn6)
		index_del(&u->by_v6, vpn6_key(&p->vpn6), slot);
	u->npeers--;
	u->sole = 0;
	if (u->npeers == 1) {
		for (int i = 0; i < UDCO_MAX_PEERS; i++)
			if (i != slot && u->peers[i].used) {
				u->sole = i + 1;
				break;
			}
	}
}

static struct udco_peer *peer_by_id(struct udco *u, uint32_t peer_id)
{
	for (int i = u->by_id.head[peer_bucket(peer_id)]; i;
	     i = u->by_id.next[i - 1])
		if (u->peers[i - 1].peer_id == peer_id)
			return &u->peers[i - 1];
	return NULL;
}

/*
 * The peer a DATA_V2 packet with @rx_id belongs to.  Several peers may
 * share an rx_id when remote servers assign it independently (each pulled
 * session then has its own socket), so (rx_id, receiving socket) is the
 * key.  On a miss, a lone peer with that rx_id on another socket is
 * accepted; several are ambiguous.  Same rules as the kernel's lookup.
 */
static struct udco_peer *peer_by_rx(struct udco *u, uint32_t rx_id,
				    int socket_fd)
{
	uint32_t key = rxsock_key(rx_id, socket_fd);

	for (int i = u->by_rxsock.head[peer_bucket(key)]; i;
	     i = u->by_rxsock.next[i - 1]) {
		struct udco_peer *t = &u->peers[i - 1];

		if (t->rx_id == rx_id && t->sockfd == socket_fd)
			return t;
	}

	struct udco_peer *p = NULL;

	for (int i = u->by_rx.head[peer_bucket(rx_id)]; i;
	     i = u->by_rx.next[i - 1]) {
		struct udco_peer *t = &u->peers[i - 1];

		if (t->rx_id != rx_id)
			continue;
		if (p)
			return NULL; /* ambiguous */
		p = t;
	}
	return p;
}

/* The peer whose own VPN address is @addr; the lowest slot on a tie */
static struct udco_peer *peer_by_vpn(struct udco *u, int family,
				     const uint8_t *addr)
{
	const struct udco_index *ix;
	uint32_t key;
	int best = 0;

	if (family == AF_INET) {
		struct in_addr a;

		memcpy(&a, addr, 4);
		key = a.s_addr;
		ix = &u->by_v4;
	} else {
		key = hash_bytes(addr, 16, 0);
		ix = &u->by_v6;
	}
	for (int i = ix->head[peer_bucket(key)]; i; i = ix->next[i - 1]) {
		const struct udco_peer *t = &u->peers[i - 1];
		bool hit = family == AF_INET ?
				   memcmp(addr, &t->vpn4, 4) == 0 :
				   memcmp(addr, &t->vpn6, 16) == 0;

		if (hit && (!best || i < best))
			best = i;
	}
	return best ? &u->peers[best - 1] : NULL;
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

static int peer_count(struct udco *u)
{
	return u->npeers;
}

/* The lone peer, or NULL if there is not exactly one.  A client/pull
 * tunnel has a single upstream peer that routes every destination beyond
 * the directly-registered VPN addresses (pushed subnets, redirect-gateway
 * traffic, other clients behind the server); a multi-peer mesh has no such
 * default router. */
static struct udco_peer *sole_peer(struct udco *u)
{
	return u->sole ? &u->peers[u->sole - 1] : NULL;
}

/* ------------------------------------------------------------------ */
/* Inner-IP routing table                                               */
/* ------------------------------------------------------------------ */

static int fam_idx(int family)
{
	return family == AF_INET ? 0 : 1;
}

static uint32_t route_bucket(int family, int plen, const uint8_t *net)
{
	uint32_t h = hash_bytes(net, family == AF_INET ? 4 : 16,
				(uint32_t)(family << 8 | plen));

	return h & (UDCO_ROUTE_BUCKETS - 1);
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
static int route_find(struct udco *u, int family, int plen,
		      const uint8_t *net)
{
	int alen = family == AF_INET ? 4 : 16;

	for (int i = u->rt_head[route_bucket(family, plen, net)]; i;
	     i = u->rt_next[i - 1]) {
		struct udco_route *r = &u->routes[i - 1];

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

static void route_link(struct udco *u, int slot)
{
	struct udco_route *r = &u->routes[slot];
	uint32_t b = route_bucket(r->family, r->prefixlen, r->addr);
	int f = fam_idx(r->family);

	u->rt_next[slot] = u->rt_head[b];
	u->rt_head[b] = (uint16_t)(slot + 1);
	if (u->rt_plen_refs[f][r->prefixlen]++ == 0)
		route_plens_rebuild(u, f);
}

static void route_unlink(struct udco *u, int slot)
{
	struct udco_route *r = &u->routes[slot];
	uint16_t *link = &u->rt_head[route_bucket(r->family, r->prefixlen,
						  r->addr)];
	int f = fam_idx(r->family);

	while (*link && *link != slot + 1)
		link = &u->rt_next[*link - 1];
	if (*link)
		*link = u->rt_next[slot];
	u->rt_next[slot] = 0;
	if (--u->rt_plen_refs[f][r->prefixlen] == 0)
		route_plens_rebuild(u, f);
	r->used = false;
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

	/* one exact-match probe per prefix length in use, longest first */
	for (int n = 0; n < u->rt_nplens[f]; n++) {
		int plen = u->rt_plens[f][n];

		mask_prefix(net, addr, plen, alen);
		int slot = route_find(u, family, plen, net);

		if (slot >= 0) {
			p = peer_by_id(u, u->routes[slot].peer_id);
			if (p)
				return p;
		}
	}
	return NULL;
}

static void purge_routes(struct udco *u, uint32_t peer_id)
{
	for (int i = 0; i < UDCO_MAX_ROUTES; i++)
		if (u->routes[i].used && u->routes[i].peer_id == peer_id)
			route_unlink(u, i);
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
		int words = UDCO_REPLAY_WINDOW / 64;

		if (shift >= UDCO_REPLAY_WINDOW) {
			memset(k->rx_window, 0, sizeof(k->rx_window));
		} else {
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

static int udco_peer_tx(struct udco_peer *p, const uint8_t *payload,
			size_t plen)
{
	struct udco_key *k = &p->keys[LDCO_KEY_SLOT_PRIMARY];
	uint8_t out[UDCO_HDR_SIZE + UDCO_MAX_PKT];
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

	if (p->is_tcp) {
		/* Framed onto the connection's send queue, which control
		 * packets share, so frames never interleave
		 */
		if (ldco_tcp_queue(p->sock, out, outlen) < 0)
			return -ENOBUFS;
	} else {
		ssize_t n = sendto(p->sockfd, out, outlen, 0,
				   (const struct sockaddr *)&p->remote,
				   p->remote_len);

		if (n < 0)
			return -errno;
	}

	p->last_tx = now_sec();
	p->stats.link_tx_packets++;
	p->stats.link_tx_bytes += (uint64_t)outlen;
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
 * valid IP header, the guarantee a 1:1 static NAT can make. */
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
		proto = pkt[9];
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

static void udco_tun_tx(struct ldco_context *dco, uint8_t *pkt, size_t len)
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
	 * claimed by a different peer, and — with more than one peer —
	 * reject an unknown source too.  A single upstream peer (client/
	 * pull) is the router for every source (pushed subnets, the internet
	 * under redirect-gateway), so any source that is not another peer's
	 * address is legitimately forwarded by it and is accepted.
	 */
	uint8_t ver = plain[0] >> 4;
	struct udco_peer *owner = NULL;

	if (ver == 4 && plen >= 20)
		owner = lookup_peer(u, AF_INET, plain + 12);
	else if (ver == 6 && plen >= 40)
		owner = lookup_peer(u, AF_INET6, plain + 8);
	else
		return -EPROTONOSUPPORT;
	if (dco->mode == LDCO_MODE_MP) {
		if (owner && owner != p)
			return -EXDEV; /* source served by a different peer */
		if (!owner && peer_count(u) > 1)
			return -EXDEV; /* mesh: unroutable source */
	}

	if (u->tun_fd < 0)
		return -ENODEV; /* no tun attached (yet) */

	snat_rx(p, plain, plen);

	if (write(u->tun_fd, plain, plen) < 0)
		return -errno;

	p->stats.vpn_rx_packets++;
	p->stats.vpn_rx_bytes += plen;
	return 0;
}

/*
 * Batched socket drain + data/control demux (the userspace RX fast path).
 * Reading the socket one datagram per event-loop wakeup is a real
 * throughput limiter; batching with recvmmsg here keeps that hot loop
 * identical and optimal across every consumer.  Data packets are decrypted
 * and delivered to the tun in-library; the rare control packets are handed
 * back to the caller.
 */
#define UDCO_RX_BATCH 16
#define UDCO_RX_CAP 1024 /* max datagrams processed per call (fairness) */

int udco_rx_socket(struct ldco_context *dco, int socket_fd,
		   udco_control_cb on_control, void *user_data)
{
	static uint8_t bufs[UDCO_RX_BATCH][UDCO_MAX_PKT];
	static struct iovec iov[UDCO_RX_BATCH];
	static struct mmsghdr msgs[UDCO_RX_BATCH];
	static struct sockaddr_storage srcs[UDCO_RX_BATCH];
	int total = 0;

	while (total < UDCO_RX_CAP) {
		for (int i = 0; i < UDCO_RX_BATCH; i++) {
			iov[i].iov_base = bufs[i];
			iov[i].iov_len = sizeof(bufs[i]);
			memset(&msgs[i].msg_hdr, 0, sizeof(msgs[i].msg_hdr));
			msgs[i].msg_hdr.msg_iov = &iov[i];
			msgs[i].msg_hdr.msg_iovlen = 1;
			msgs[i].msg_hdr.msg_name = &srcs[i];
			msgs[i].msg_hdr.msg_namelen = sizeof(srcs[i]);
		}

		int n = recvmmsg(socket_fd, msgs, UDCO_RX_BATCH, MSG_DONTWAIT, NULL);

		if (n < 0)
			return (errno == EAGAIN || errno == EWOULDBLOCK) ? total
									 : -errno;
		if (n == 0)
			break;

		for (int i = 0; i < n; i++) {
			uint8_t *pkt = bufs[i];
			size_t len = msgs[i].msg_len;
			struct sockaddr *src = (struct sockaddr *)&srcs[i];
			socklen_t srclen = msgs[i].msg_hdr.msg_namelen;

			if (len < 1)
				continue;

			/* data packet (first byte >> 3 is P_DATA_V2/V1) */
			uint8_t opcode = pkt[0] >> 3;
			if (opcode == UDCO_OP_DATA_V2 || opcode == 6) {
				if (dco->udco)
					udco_rx(dco, socket_fd, pkt, len, src,
						srclen);
				/* kernel backend: data never surfaces here */
			} else if (on_control) {
				on_control(socket_fd, pkt, len, src, srclen,
					   user_data);
			}
		}

		total += n;
		if (n < UDCO_RX_BATCH)
			break; /* socket drained */
	}

	return total;
}

/* ------------------------------------------------------------------ */
/* Timers: keepalive TX + peer expiry                                   */
/* ------------------------------------------------------------------ */

static void udco_timer_tick(struct ldco_context *dco)
{
	struct udco *u = dco->udco;
	time_t now = now_sec();

	for (int i = 0; i < UDCO_MAX_PEERS; i++) {
		struct udco_peer *p = &u->peers[i];

		if (!p->used)
			continue;

		if (p->keepalive_timeout > 0 &&
		    now - p->last_rx >= p->keepalive_timeout) {
			uint32_t peer_id = p->peer_id;

			/* clear the slot BEFORE the callback, like the
			 * kernel, whose notification also follows removal
			 */
			peer_unlink(u, i);
			key_clear(&p->keys[0]);
			key_clear(&p->keys[1]);
			memset(p, 0, sizeof(*p));
			purge_routes(u, peer_id);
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

/* ------------------------------------------------------------------ */
/* Event loop integration                                               */
/* ------------------------------------------------------------------ */

int udco_get_fd(struct ldco_context *dco)
{
	return dco->udco->epoll_fd;
}

int udco_process_events(struct ldco_context *dco)
{
	struct udco *u = dco->udco;
	struct epoll_event evs[8];
	int n;

	while ((n = epoll_wait(u->epoll_fd, evs, 8, 0)) > 0) {
		for (int e = 0; e < n; e++) {
			if (evs[e].data.fd == u->tun_fd) {
				uint8_t pkt[UDCO_MAX_PKT];
				ssize_t len;
				int burst = 0;

				while (burst++ < UDCO_TX_BURST &&
				       (len = read(u->tun_fd, pkt,
						   sizeof(pkt))) > 0)
					udco_tun_tx(dco, pkt, (size_t)len);
			} else if (evs[e].data.fd == u->timer_fd) {
				uint64_t ticks;

				if (read(u->timer_fd, &ticks,
					 sizeof(ticks)) > 0)
					udco_timer_tick(dco);
			}
		}
		/* level-triggered: a capped tun burst re-arms by itself */
		if (n < (int)(sizeof(evs) / sizeof(evs[0])))
			break;
	}
	return 0;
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
	struct udco_peer *p = NULL;
	int socket_fd = sock->fd;

	if (peer_by_id(u, peer_id))
		return -EEXIST;

	/* same (rx_id, socket) as an existing peer would make one of the two
	 * unreachable — reject, like the kernel
	 */
	struct udco_peer *dup = peer_by_rx(u, rx_id & 0xFFFFFF, socket_fd);

	if (dup && dup->sockfd == socket_fd)
		return -EEXIST;

	for (int i = 0; i < UDCO_MAX_PEERS && !p; i++)
		if (!u->peers[i].used)
			p = &u->peers[i];
	if (!p)
		return -ENOSPC;

	/* A TCP peer is sent through its connection's send queue and needs
	 * no remote address; a UDP peer is sent with sendto() and must have
	 * one (ldco_new_peer() checked both).
	 */
	bool is_tcp = sock->kind == LDCO_SOCK_TCP;

	memset(p, 0, sizeof(*p));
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
	peer_link(u, (int)(p - u->peers));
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
	peer_unlink(dco->udco, (int)(p - dco->udco->peers));
	key_clear(&p->keys[0]);
	key_clear(&p->keys[1]);
	memset(p, 0, sizeof(*p));
	purge_routes(dco->udco, peer_id);
	return 0;
}

int udco_route_add(struct ldco_context *dco, uint32_t peer_id, int family,
		   const uint8_t *addr, int prefixlen)
{
	struct udco *u = dco->udco;
	int alen = family == AF_INET ? 4 : 16;
	uint8_t net[16] = { 0 };
	int free_slot = -1;

	if (!peer_by_id(u, peer_id))
		return -ENOENT;
	if ((family != AF_INET && family != AF_INET6) || prefixlen < 0 ||
	    prefixlen > alen * 8)
		return -EINVAL;

	/* store the address masked to the prefix */
	mask_prefix(net, addr, prefixlen, alen);

	/* replace an existing identical prefix, else take a free slot */
	int slot = route_find(u, family, prefixlen, net);

	if (slot >= 0) {
		u->routes[slot].peer_id = peer_id;
		return 0;
	}
	for (int i = 0; i < UDCO_MAX_ROUTES && free_slot < 0; i++)
		if (!u->routes[i].used)
			free_slot = i;
	if (free_slot < 0)
		return -ENOSPC;

	struct udco_route *r = &u->routes[free_slot];

	r->used = true;
	r->family = (uint8_t)family;
	memcpy(r->addr, net, alen);
	r->prefixlen = (uint8_t)prefixlen;
	r->peer_id = peer_id;
	route_link(u, free_slot);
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

	for (int i = 0; i < UDCO_MAX_PEERS; i++)
		if (u->peers[i].used && dco->cbs.peer_stats)
			dco->cbs.peer_stats(u->peers[i].peer_id,
					    &u->peers[i].stats,
					    dco->user_data);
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

/*
 * Externally-supplied tun fd (e.g. Android VpnService.establish()).  When
 * set, udco_init() runs the data plane over it instead of opening
 * /dev/net/tun itself, and the embedder owns interface configuration
 * (addresses/routes/MTU) — udco only reads and writes packets.  Set via
 * ldco_userspace_set_tun_fd() before ldco_new(); consumed (reset to -1) by
 * the next udco_init().  Process-global, like the LIBDCO_BACKEND backend
 * selection: one tunnel engine per process — g_engine tracks the live
 * instance so a tun fd can also be attached (or replaced) while the
 * engine is running, which is how the Android flow works: the fd only
 * exists after VpnService.establish(), i.e. mid-handshake, long after
 * ldco_new().
 */
static int g_pending_tun_fd = -1;
static bool g_defer_tun;
static struct ldco_context *g_engine;

void ldco_userspace_set_tun_fd(int fd)
{
	g_pending_tun_fd = fd;
}

void ldco_userspace_defer_tun(void)
{
	g_defer_tun = true;
}

int ldco_userspace_attach_tun_fd(int fd)
{
	if (fd < 0)
		return -EINVAL;

	if (!g_engine) {
		/* engine not up yet: queue for udco_init() */
		g_pending_tun_fd = fd;
		return 0;
	}

	struct udco *u = g_engine->udco;
	int fl = fcntl(fd, F_GETFL, 0);

	if (fl >= 0)
		fcntl(fd, F_SETFL, fl | O_NONBLOCK);

	if (u->tun_fd >= 0) {
		epoll_ctl(u->epoll_fd, EPOLL_CTL_DEL, u->tun_fd, NULL);
		close(u->tun_fd);
	}
	u->tun_fd = fd;

	struct epoll_event ev = { .events = EPOLLIN, .data.fd = fd };

	if (epoll_ctl(u->epoll_fd, EPOLL_CTL_ADD, fd, &ev) < 0) {
		u->tun_fd = -1;
		return -errno;
	}
	return 0;
}

/* stop the tun queue instead of tail-dropping when the ring is full
 * (Linux 7.3+, ignored by older kernels)
 */
#ifndef IFF_BACKPRESSURE
#define IFF_BACKPRESSURE 0x0080
#endif

static int tun_open(const char *ifname)
{
	struct ifreq ifr;
	int fd = open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);

	if (fd < 0)
		return -errno;

	memset(&ifr, 0, sizeof(ifr));
	ifr.ifr_flags = IFF_TUN | IFF_NO_PI | IFF_BACKPRESSURE;
	strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
	if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
		int err = -errno;

		close(fd);
		return err;
	}

	/* mirror the kernel device's default MTU */
	int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

	if (s >= 0) {
		ifr.ifr_mtu = UDCO_MTU;
		ioctl(s, SIOCSIFMTU, &ifr);
		close(s);
	}
	return fd;
}

int udco_init(struct ldco_context *dco)
{
	struct udco *u = calloc(1, sizeof(*u));

	if (!u)
		return -ENOMEM;
	u->tun_fd = u->epoll_fd = u->timer_fd = -1;
	dco->udco = u;

	if (g_pending_tun_fd >= 0) {
		/* Embedder-provided tun fd (Android VpnService et al.): take
		 * ownership, leave interface config to the embedder, just
		 * ensure non-blocking I/O for the read loop.
		 */
		u->tun_fd = g_pending_tun_fd;
		g_pending_tun_fd = -1;
		int fl = fcntl(u->tun_fd, F_GETFL, 0);

		if (fl >= 0)
			fcntl(u->tun_fd, F_SETFL, fl | O_NONBLOCK);
	} else if (g_defer_tun) {
		/* the embedder will ldco_userspace_attach_tun_fd() later —
		 * until then the engine runs without a tunnel device
		 */
	} else {
		u->tun_fd = tun_open(dco->ifname);
		if (u->tun_fd < 0) {
			fprintf(stderr,
				"libdco: udco: cannot open tun %s: %s\n",
				dco->ifname, strerror(-u->tun_fd));
			goto err;
		}
	}

	u->timer_fd = timerfd_create(CLOCK_MONOTONIC,
				     TFD_NONBLOCK | TFD_CLOEXEC);
	if (u->timer_fd < 0)
		goto err;

	struct itimerspec its = {
		.it_interval = { .tv_sec = 1 },
		.it_value = { .tv_sec = 1 },
	};

	if (timerfd_settime(u->timer_fd, 0, &its, NULL) < 0)
		goto err;

	u->epoll_fd = epoll_create1(EPOLL_CLOEXEC);
	if (u->epoll_fd < 0)
		goto err;

	struct epoll_event ev = { .events = EPOLLIN };

	if (u->tun_fd >= 0) {
		ev.data.fd = u->tun_fd;
		if (epoll_ctl(u->epoll_fd, EPOLL_CTL_ADD, u->tun_fd, &ev) < 0)
			goto err;
	}
	ev.data.fd = u->timer_fd;
	if (epoll_ctl(u->epoll_fd, EPOLL_CTL_ADD, u->timer_fd, &ev) < 0)
		goto err;

	g_engine = dco;
	return 0;

err:
	udco_free(dco);
	return -errno;
}

void udco_free(struct ldco_context *dco)
{
	struct udco *u = dco->udco;

	if (!u)
		return;
	for (int i = 0; i < UDCO_MAX_PEERS; i++) {
		if (u->peers[i].used) {
			key_clear(&u->peers[i].keys[0]);
			key_clear(&u->peers[i].keys[1]);
		}
	}
	if (u->epoll_fd >= 0)
		close(u->epoll_fd);
	if (u->timer_fd >= 0)
		close(u->timer_fd);
	if (u->tun_fd >= 0)
		close(u->tun_fd); /* the tun device vanishes with the fd */
	if (g_engine == dco)
		g_engine = NULL;
	free(u);
	dco->udco = NULL;
}
