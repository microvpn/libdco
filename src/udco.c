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
 * connection's send queue (ldco_tcp_queue()).
 *
 * The data plane runs on threads, in the pipeline of wireguard-go:
 *
 *   TX  a tun reader thread reads a batch of packets, routes each one to
 *       its peer and groups them into one batch per peer.  Under the
 *       peer's TX queue lock it stamps the packet ids and appends the
 *       batch there, then hands it to the shared crypto queue.
 *   RX  ldco_process_events() drains the sockets and groups data packets
 *       by peer and key the same way, into the peer's RX queue and the
 *       crypto queue.
 *
 * One crypto worker per CPU pops batches off the crypto queue and
 * encrypts or decrypts them with cipher contexts of its own.  A batch
 * leaves in its peer's queue order: the worker that completes the batch
 * at the head of a peer's queue drains every completed batch from there
 * (sends them, or runs the replay and source checks and writes them to the
 * tun).  That drain stands in for wireguard-go's per-peer sequential
 * sender and receiver goroutines.
 *
 * Callbacks still fire only from ldco_process_events(): the data plane
 * records a float and the timer reports it, and TCP batches are handed back
 * to the event loop for ldco_tcp_queue().  The peer table, routes and key
 * slots sit under a reader-writer lock, written by the API and read by the
 * data plane.  Peers and keys are reference counted, so a batch in flight
 * keeps what it uses alive across a delete.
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
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/timerfd.h>

#include <openssl/evp.h>

#include "ldco_private.h"

#define UDCO_MAX_PEERS 32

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

/* Packets per batch, the unit the crypto queue and the peer queues carry */
#define UDCO_BATCH 32
/* Batches queued per peer and direction.  Bounds memory, and is the most
 * batches of one peer the workers can crypt at once.
 */
#define UDCO_SEQ_MAX 64
/* Packets queued or in crypto per direction, across every peer.  Bounds
 * memory however many peers are busy (each peer alone may hold
 * UDCO_SEQ_MAX * UDCO_BATCH), at about 33 MiB per direction.
 */
#define UDCO_INFLIGHT_MAX 8192
#define UDCO_MAX_WORKERS 64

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

/*
 * A key slot's key.  Immutable once installed, apart from the counters:
 * tx_ctr is shared by every producer, the replay window belongs to the
 * owning peer's RX drain and swap_notified to the timer.
 */
struct udco_key {
	atomic_int refs;
	uint8_t key_id;
	int nctx;
	EVP_CIPHER_CTX **enc; /* one per crypto worker */
	EVP_CIPHER_CTX **dec;
	uint8_t enc_tail[LDCO_NONCE_TAIL_SIZE];
	uint8_t dec_tail[LDCO_NONCE_TAIL_SIZE];

	_Atomic uint64_t tx_ctr; /* packet ids handed out; id = count */
	bool swap_notified;

	/* replay window: highest id seen + bitmap of the ids below it */
	uint32_t rx_max;
	uint64_t rx_window[UDCO_REPLAY_WINDOW / 64];
};

/*
 * One packet.  TX: the plaintext sits at buf + UDCO_HDR_SIZE and is
 * encrypted in place, the header written in front of it.  RX: the wire
 * packet sits at buf and is decrypted in place to buf + UDCO_HDR_SIZE.
 * len is 0 once the packet is dropped.
 */
struct udco_pkt {
	struct udco_pkt *next; /* free list */
	uint32_t len;
	uint32_t pktid;
	int sockfd; /* RX: the socket it arrived on */
	socklen_t srclen;
	struct sockaddr_storage src;
	uint8_t buf[UDCO_HDR_SIZE + UDCO_MAX_PKT];
};

/* Packets of one peer under one key, one direction */
struct udco_batch {
	struct udco_batch *next; /* crypto queue, TCP hand-back, free list */
	struct udco_batch *seq_next; /* the peer's TX or RX queue */
	struct udco_peer *peer; /* reference */
	struct udco_key *key; /* reference */
	bool tx;
	bool keepalive; /* TX: the keepalive message, not tun traffic */
	atomic_bool done; /* crypto finished */
	int n;
	int charged; /* packets counted against UDCO_INFLIGHT_MAX */
	struct udco_pkt *pkts[UDCO_BATCH];
};

/* A peer's batches in the order they must leave (wireguard-go's per-peer
 * outbound and inbound queues)
 */
struct udco_seq {
	pthread_mutex_t lock;
	pthread_cond_t space; /* TX: the tun reader waits here for room */
	struct udco_batch *head, *tail;
	int count;
	bool draining;
};

struct udco_peer {
	atomic_int refs;
	atomic_bool dead; /* out of the table: its batches are dropped */
	uint32_t peer_id; /* unique local handle */
	uint32_t tx_id; /* stamped on TX */
	uint32_t rx_id; /* matched on RX (per socket) */
	int sockfd;
	struct ldco_socket *sock; /* the owned socket sockfd belongs to */
	bool is_tcp; /* TCP stream peer: TX via its send queue, not sendto() */

	/* Held across a send and while the peer dies, so once dead is set
	 * nothing sends on sockfd any more: its socket may close next.
	 */
	pthread_mutex_t io_lock;

	pthread_mutex_t remote_lock;
	struct sockaddr_storage remote;
	socklen_t remote_len;
	bool float_pending; /* remote changed, not yet reported */

	/* Under udco.lock from here on */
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

	struct udco_key *keys[2]; /* [LDCO_KEY_SLOT_PRIMARY/SECONDARY] */

	int keepalive_interval; /* seconds, 0 = off */
	int keepalive_timeout; /* seconds, 0 = off */

	/* Data plane, atomically */
	int64_t last_tx, last_rx;
	struct ldco_peer_stats stats;

	struct udco_seq txq, rxq;
	/* TX batches handed back to the event loop, under txq.lock: they
	 * count against the queue, so a slow TCP connection holds the tun
	 * reader back as a full queue does
	 */
	int tcp_pending;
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
#define UDCO_MAX_ROUTES 256

struct udco_route {
	bool used;
	uint8_t family; /* AF_INET / AF_INET6 */
	uint8_t addr[16]; /* network, masked to prefixlen */
	uint8_t prefixlen;
	uint32_t peer_id; /* serving peer */
};

struct udco_worker {
	struct udco *u;
	int idx; /* its cipher contexts in each key */
	pthread_t thread;
};

struct udco {
	struct ldco_context *dco;
	atomic_int tun_fd;
	int epoll_fd;
	int timer_fd;
	int wake_fd; /* eventfd: a new tun fd, or stop, for the tun reader */
	int tcp_fd; /* eventfd in epoll_fd: TCP batches wait in tcp_head */

	/* The peer table, routes and key slots */
	pthread_rwlock_t lock;
	struct udco_peer *peers[UDCO_MAX_PEERS];
	struct udco_route routes[UDCO_MAX_ROUTES];

	/* Crypto queue */
	pthread_mutex_t cq_lock;
	pthread_cond_t cq_cond;
	struct udco_batch *cq_head, *cq_tail;
	bool cq_stop; /* workers leave once it is empty */

	pthread_mutex_t pool_lock;
	struct udco_pkt *free_pkts;
	int n_free_pkts;
	struct udco_batch *free_batches;
	int inflight[2]; /* [tx]: packets in submitted batches */
	pthread_cond_t inflight_space; /* the tun reader waits on [1] */

	/* Sent TCP batches, for the event loop to queue on their connection */
	pthread_mutex_t tcp_lock;
	struct udco_batch *tcp_head, *tcp_tail;

	/* Event loop only: RX batches being filled, and spare packets */
	struct udco_batch *rx_open[UDCO_BATCH];
	int n_rx_open;
	struct udco_pkt *rx_spare;

	atomic_bool stopping;
	bool tun_started;
	pthread_t tun_thread;
	int nworkers; /* started */
	int nctx; /* cipher contexts per key */
	struct udco_worker workers[UDCO_MAX_WORKERS];
	bool locks_ready;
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

static void stat_add(uint64_t *field, uint64_t v)
{
	__atomic_fetch_add(field, v, __ATOMIC_RELAXED);
}

static void stats_read(const struct udco_peer *p, struct ldco_peer_stats *out)
{
	out->vpn_rx_bytes = __atomic_load_n(&p->stats.vpn_rx_bytes, __ATOMIC_RELAXED);
	out->vpn_tx_bytes = __atomic_load_n(&p->stats.vpn_tx_bytes, __ATOMIC_RELAXED);
	out->vpn_rx_packets = __atomic_load_n(&p->stats.vpn_rx_packets, __ATOMIC_RELAXED);
	out->vpn_tx_packets = __atomic_load_n(&p->stats.vpn_tx_packets, __ATOMIC_RELAXED);
	out->link_rx_bytes = __atomic_load_n(&p->stats.link_rx_bytes, __ATOMIC_RELAXED);
	out->link_tx_bytes = __atomic_load_n(&p->stats.link_tx_bytes, __ATOMIC_RELAXED);
	out->link_rx_packets = __atomic_load_n(&p->stats.link_rx_packets, __ATOMIC_RELAXED);
	out->link_tx_packets = __atomic_load_n(&p->stats.link_tx_packets, __ATOMIC_RELAXED);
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
	if (srclen < len)
		return;

	pthread_mutex_lock(&p->remote_lock);
	if (!sockaddr_equal((const struct sockaddr *)&p->remote, src)) {
		memset(&p->remote, 0, sizeof(p->remote));
		memcpy(&p->remote, src, len);
		p->remote_len = len;
		p->float_pending = true;
	}
	pthread_mutex_unlock(&p->remote_lock);
}

/* ------------------------------------------------------------------ */
/* Keys and peers: reference counted                                    */
/* ------------------------------------------------------------------ */

static struct udco_key *key_get(struct udco_key *k)
{
	if (k)
		atomic_fetch_add_explicit(&k->refs, 1, memory_order_relaxed);
	return k;
}

static void key_put(struct udco_key *k)
{
	if (!k || atomic_fetch_sub_explicit(&k->refs, 1,
					    memory_order_acq_rel) != 1)
		return;
	for (int i = 0; i < k->nctx; i++) {
		if (k->enc)
			EVP_CIPHER_CTX_free(k->enc[i]);
		if (k->dec)
			EVP_CIPHER_CTX_free(k->dec[i]);
	}
	free(k->enc);
	free(k->dec);
	free(k);
}

static struct udco_peer *peer_get(struct udco_peer *p)
{
	atomic_fetch_add_explicit(&p->refs, 1, memory_order_relaxed);
	return p;
}

static void seq_init(struct udco_seq *q)
{
	pthread_mutex_init(&q->lock, NULL);
	pthread_cond_init(&q->space, NULL);
}

static void seq_destroy(struct udco_seq *q)
{
	pthread_mutex_destroy(&q->lock);
	pthread_cond_destroy(&q->space);
}

static void peer_put(struct udco_peer *p)
{
	if (atomic_fetch_sub_explicit(&p->refs, 1, memory_order_acq_rel) != 1)
		return;
	key_put(p->keys[0]);
	key_put(p->keys[1]);
	pthread_mutex_destroy(&p->io_lock);
	pthread_mutex_destroy(&p->remote_lock);
	seq_destroy(&p->txq);
	seq_destroy(&p->rxq);
	free(p);
}

/* ------------------------------------------------------------------ */
/* Peer table (under udco.lock)                                         */
/* ------------------------------------------------------------------ */

static int peer_slot(struct udco *u, uint32_t peer_id)
{
	for (int i = 0; i < UDCO_MAX_PEERS; i++)
		if (u->peers[i] && u->peers[i]->peer_id == peer_id)
			return i;
	return -1;
}

static struct udco_peer *peer_by_id(struct udco *u, uint32_t peer_id)
{
	int i = peer_slot(u, peer_id);

	return i < 0 ? NULL : u->peers[i];
}

static int peer_count(struct udco *u)
{
	int n = 0;

	for (int i = 0; i < UDCO_MAX_PEERS; i++)
		if (u->peers[i])
			n++;
	return n;
}

/* The lone peer, or NULL if there is not exactly one.  A client/pull
 * tunnel has a single upstream peer that routes every destination beyond
 * the directly-registered VPN addresses (pushed subnets, redirect-gateway
 * traffic, other clients behind the server); a multi-peer mesh has no such
 * default router. */
static struct udco_peer *sole_peer(struct udco *u)
{
	struct udco_peer *only = NULL;

	for (int i = 0; i < UDCO_MAX_PEERS; i++) {
		if (!u->peers[i])
			continue;
		if (only)
			return NULL; /* more than one */
		only = u->peers[i];
	}
	return only;
}

/* ------------------------------------------------------------------ */
/* Inner-IP routing table                                               */
/* ------------------------------------------------------------------ */

/* Is @addr inside the @plen-bit prefix @net? (both @alen bytes long) */
static bool addr_in_prefix(const uint8_t *addr, const uint8_t *net, int plen,
			   int alen)
{
	int full = plen / 8;
	int rem = plen % 8;

	if (full > alen)
		return false;
	if (memcmp(addr, net, full) != 0)
		return false;
	if (rem) {
		uint8_t mask = (uint8_t)(0xFF << (8 - rem));

		if ((addr[full] & mask) != (net[full] & mask))
			return false;
	}
	return true;
}

/* Resolve @addr to the serving peer by longest-prefix match over the
 * routing table plus each peer's implicit VPN-address host route. */
static struct udco_peer *lookup_peer(struct udco *u, int family,
				     const uint8_t *addr)
{
	int alen = family == AF_INET ? 4 : 16;
	int best = -1;
	struct udco_peer *bp = NULL;

	/* implicit host route: a peer's own VPN address (most specific) */
	for (int i = 0; i < UDCO_MAX_PEERS; i++) {
		struct udco_peer *p = u->peers[i];

		if (!p)
			continue;
		if (family == AF_INET && p->has_vpn4 &&
		    memcmp(addr, &p->vpn4, 4) == 0)
			return p; /* /32, cannot be beaten */
		if (family == AF_INET6 && p->has_vpn6 &&
		    memcmp(addr, &p->vpn6, 16) == 0)
			return p; /* /128 */
	}

	for (int i = 0; i < UDCO_MAX_ROUTES; i++) {
		struct udco_route *r = &u->routes[i];

		if (!r->used || r->family != family)
			continue;
		if ((int)r->prefixlen > best &&
		    addr_in_prefix(addr, r->addr, r->prefixlen, alen)) {
			struct udco_peer *p = peer_by_id(u, r->peer_id);

			if (p) {
				best = r->prefixlen;
				bp = p;
			}
		}
	}
	return bp;
}

static void purge_routes(struct udco *u, uint32_t peer_id)
{
	for (int i = 0; i < UDCO_MAX_ROUTES; i++)
		if (u->routes[i].used && u->routes[i].peer_id == peer_id)
			u->routes[i].used = false;
}

/* ------------------------------------------------------------------ */
/* Keys                                                                 */
/* ------------------------------------------------------------------ */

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

/* Bind cipher + key once; per-packet calls only reset the IV */
static EVP_CIPHER_CTX *ctx_new(const EVP_CIPHER *c, const uint8_t *key,
			       bool enc)
{
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();

	if (!ctx)
		return NULL;
	if (EVP_CipherInit_ex(ctx, c, NULL, NULL, NULL, enc) != 1 ||
	    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, UDCO_NONCE_SIZE,
				NULL) != 1 ||
	    EVP_CipherInit_ex(ctx, NULL, NULL, key, NULL, enc) != 1) {
		EVP_CIPHER_CTX_free(ctx);
		return NULL;
	}
	return ctx;
}

/* A key with a cipher context per crypto worker and direction */
static int key_new(struct udco *u, struct udco_key **out, int key_id,
		   ldco_cipher_t cipher, const uint8_t *ekey, size_t eklen,
		   const uint8_t *etail, const uint8_t *dkey, size_t dklen,
		   const uint8_t *dtail)
{
	const EVP_CIPHER *ec = cipher_for(cipher, eklen);
	const EVP_CIPHER *dc = cipher_for(cipher, dklen);
	struct udco_key *k;

	if (!ec || !dc)
		return -EINVAL;
	k = calloc(1, sizeof(*k));
	if (!k)
		return -ENOMEM;
	atomic_init(&k->refs, 1);
	k->nctx = u->nctx;
	k->enc = calloc((size_t)k->nctx, sizeof(*k->enc));
	k->dec = calloc((size_t)k->nctx, sizeof(*k->dec));
	if (!k->enc || !k->dec)
		goto err;
	for (int i = 0; i < k->nctx; i++) {
		k->enc[i] = ctx_new(ec, ekey, true);
		k->dec[i] = ctx_new(dc, dkey, false);
		if (!k->enc[i] || !k->dec[i])
			goto err;
	}
	memcpy(k->enc_tail, etail, LDCO_NONCE_TAIL_SIZE);
	memcpy(k->dec_tail, dtail, LDCO_NONCE_TAIL_SIZE);
	k->key_id = (uint8_t)key_id;
	*out = k;
	return 0;

err:
	key_put(k);
	return -ENOMEM;
}

/* Select the RX key slot whose key_id matches the packet's */
static struct udco_key *key_for_rx(struct udco_peer *p, uint8_t key_id)
{
	for (int s = 0; s < 2; s++)
		if (p->keys[s] && p->keys[s]->key_id == key_id)
			return p->keys[s];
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
/* Packet and batch pools                                               */
/* ------------------------------------------------------------------ */

/* Fill every empty slot of @pkts; false if memory ran out */
static bool pkts_fill(struct udco *u, struct udco_pkt **pkts, int n)
{
	bool ok = true;

	pthread_mutex_lock(&u->pool_lock);
	for (int i = 0; i < n; i++) {
		if (pkts[i])
			continue;
		pkts[i] = u->free_pkts;
		if (pkts[i]) {
			u->free_pkts = pkts[i]->next;
			u->n_free_pkts--;
		}
	}
	pthread_mutex_unlock(&u->pool_lock);

	for (int i = 0; i < n; i++)
		if (!pkts[i] && !(pkts[i] = malloc(sizeof(*pkts[i]))))
			ok = false;
	return ok;
}

/* Free packets the pool keeps; past it a burst's memory goes back */
#define UDCO_POOL_KEEP 4096

static void pkts_put(struct udco *u, struct udco_pkt **pkts, int n)
{
	struct udco_pkt *trim = NULL;

	pthread_mutex_lock(&u->pool_lock);
	for (int i = 0; i < n; i++) {
		if (!pkts[i])
			continue;
		if (u->n_free_pkts >= UDCO_POOL_KEEP) {
			pkts[i]->next = trim;
			trim = pkts[i];
			continue;
		}
		pkts[i]->next = u->free_pkts;
		u->free_pkts = pkts[i];
		u->n_free_pkts++;
	}
	pthread_mutex_unlock(&u->pool_lock);

	while (trim) {
		struct udco_pkt *next = trim->next;

		free(trim);
		trim = next;
	}
}

/* A batch of @p's packets under @k: takes a reference on both */
static struct udco_batch *batch_new(struct udco *u, struct udco_peer *p,
				    struct udco_key *k, bool tx)
{
	pthread_mutex_lock(&u->pool_lock);
	struct udco_batch *b = u->free_batches;

	if (b)
		u->free_batches = b->next;
	pthread_mutex_unlock(&u->pool_lock);
	if (!b && !(b = malloc(sizeof(*b))))
		return NULL;

	b->next = b->seq_next = NULL;
	b->peer = peer_get(p);
	b->key = key_get(k);
	b->tx = tx;
	b->keepalive = false;
	atomic_init(&b->done, false);
	b->n = 0;
	b->charged = 0;
	return b;
}

static void batch_free(struct udco *u, struct udco_batch *b)
{
	pkts_put(u, b->pkts, b->n);
	peer_put(b->peer);
	key_put(b->key);
	pthread_mutex_lock(&u->pool_lock);
	if (b->charged) {
		u->inflight[b->tx] -= b->charged;
		if (b->tx)
			pthread_cond_signal(&u->inflight_space);
	}
	b->next = u->free_batches;
	u->free_batches = b;
	pthread_mutex_unlock(&u->pool_lock);
}

/*
 * Count @b against its direction's UDCO_INFLIGHT_MAX.  With @wait, block
 * until it fits or the engine stops; false means drop it.
 */
static bool inflight_charge(struct udco *u, struct udco_batch *b, bool wait)
{
	int *n = &u->inflight[b->tx];
	bool ok;

	pthread_mutex_lock(&u->pool_lock);
	/* an empty budget always takes a batch, so a waiter cannot stall */
	while (wait && *n && *n + b->n > UDCO_INFLIGHT_MAX &&
	       !atomic_load(&u->stopping))
		pthread_cond_wait(&u->inflight_space, &u->pool_lock);
	ok = !*n || *n + b->n <= UDCO_INFLIGHT_MAX;
	if (ok) {
		*n += b->n;
		b->charged = b->n;
	}
	pthread_mutex_unlock(&u->pool_lock);
	return ok;
}

/* ------------------------------------------------------------------ */
/* Crypto queue and workers (wireguard-go's RoutineEncryption and       */
/* RoutineDecryption)                                                   */
/* ------------------------------------------------------------------ */

static void cq_push(struct udco *u, struct udco_batch *b)
{
	pthread_mutex_lock(&u->cq_lock);
	b->next = NULL;
	if (u->cq_tail)
		u->cq_tail->next = b;
	else
		u->cq_head = b;
	u->cq_tail = b;
	pthread_cond_signal(&u->cq_cond);
	pthread_mutex_unlock(&u->cq_lock);
}

/* The next batch, or NULL once stopped and the queue is empty */
static struct udco_batch *cq_pop(struct udco *u)
{
	pthread_mutex_lock(&u->cq_lock);
	while (!u->cq_head && !u->cq_stop)
		pthread_cond_wait(&u->cq_cond, &u->cq_lock);

	struct udco_batch *b = u->cq_head;

	if (b) {
		u->cq_head = b->next;
		if (!u->cq_head)
			u->cq_tail = NULL;
	}
	pthread_mutex_unlock(&u->cq_lock);
	return b;
}

static void batch_encrypt(struct udco_batch *b, int w)
{
	struct udco_key *k = b->key;
	EVP_CIPHER_CTX *ctx = k->enc[w];
	uint32_t op = ((uint32_t)UDCO_OP_DATA_V2 << 27) |
		      ((uint32_t)k->key_id << 24) | (b->peer->tx_id & 0xFFFFFF);

	for (int i = 0; i < b->n; i++) {
		struct udco_pkt *pkt = b->pkts[i];
		uint8_t iv[UDCO_NONCE_SIZE];
		uint8_t *tag = pkt->buf + UDCO_OP_SIZE + UDCO_PKTID_SIZE;
		uint8_t *pt = pkt->buf + UDCO_HDR_SIZE;
		int outl = 0, finl = 0;

		if (!pkt->len)
			continue;

		/* header: op word + packet id; AAD covers exactly these 8 bytes */
		put_be32(pkt->buf, op);
		put_be32(pkt->buf + UDCO_OP_SIZE, pkt->pktid);

		/* nonce = packet id ‖ enc nonce tail */
		put_be32(iv, pkt->pktid);
		memcpy(iv + UDCO_PKTID_SIZE, k->enc_tail, LDCO_NONCE_TAIL_SIZE);

		if (EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, iv) != 1 ||
		    EVP_EncryptUpdate(ctx, NULL, &outl, pkt->buf,
				      UDCO_OP_SIZE + UDCO_PKTID_SIZE) != 1 ||
		    EVP_EncryptUpdate(ctx, pt, &outl, pt, (int)pkt->len) != 1 ||
		    EVP_EncryptFinal_ex(ctx, pt + outl, &finl) != 1 ||
		    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG,
					UDCO_TAG_SIZE, tag) != 1) {
			pkt->len = 0;
			continue;
		}
		pkt->len += UDCO_HDR_SIZE;
	}
}

static void batch_decrypt(struct udco_batch *b, int w)
{
	struct udco_key *k = b->key;
	EVP_CIPHER_CTX *ctx = k->dec[w];

	for (int i = 0; i < b->n; i++) {
		struct udco_pkt *pkt = b->pkts[i];
		uint8_t iv[UDCO_NONCE_SIZE];
		uint8_t *tag = pkt->buf + UDCO_OP_SIZE + UDCO_PKTID_SIZE;
		uint8_t *ct = pkt->buf + UDCO_HDR_SIZE;
		int ctlen = (int)(pkt->len - UDCO_HDR_SIZE);
		int outl = 0, finl = 0;

		/* nonce = wire packet id ‖ dec nonce tail; AAD = op ‖ packet id */
		memcpy(iv, pkt->buf + UDCO_OP_SIZE, UDCO_PKTID_SIZE);
		memcpy(iv + UDCO_PKTID_SIZE, k->dec_tail, LDCO_NONCE_TAIL_SIZE);

		if (EVP_DecryptInit_ex(ctx, NULL, NULL, NULL, iv) != 1 ||
		    EVP_DecryptUpdate(ctx, NULL, &outl, pkt->buf,
				      UDCO_OP_SIZE + UDCO_PKTID_SIZE) != 1 ||
		    EVP_DecryptUpdate(ctx, ct, &outl, ct, ctlen) != 1 ||
		    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG,
					UDCO_TAG_SIZE, tag) != 1 ||
		    EVP_DecryptFinal_ex(ctx, ct + outl, &finl) != 1) {
			pkt->len = 0; /* authentication failure */
			continue;
		}
		pkt->len = (uint32_t)(outl + finl);
	}
}

/* ------------------------------------------------------------------ */
/* Sequential stage (wireguard-go's RoutineSequentialSender and         */
/* RoutineSequentialReceiver)                                           */
/* ------------------------------------------------------------------ */

/* Send @list (linked by seq_next) to its peer, in order, and free it */
static void seq_send(struct udco *u, struct udco_peer *p,
		     struct udco_batch *list)
{
	/* one sendmmsg() per batch */
	struct mmsghdr msgs[UDCO_BATCH];
	struct iovec iov[UDCO_BATCH];
	struct sockaddr_storage remote;
	socklen_t remote_len;
	struct udco_batch *b, *next;

	pthread_mutex_lock(&p->io_lock);
	if (atomic_load(&p->dead)) {
		pthread_mutex_unlock(&p->io_lock);
		goto out;
	}
	if (p->is_tcp) {
		int n = 0;

		for (b = list; b; b = b->seq_next)
			n++;
		pthread_mutex_lock(&p->txq.lock);
		p->tcp_pending += n;
		pthread_mutex_unlock(&p->txq.lock);

		/* ldco_tcp_queue() belongs to the event loop */
		pthread_mutex_lock(&u->tcp_lock);
		for (b = list; b; b = next) {
			next = b->seq_next;
			b->next = NULL;
			if (u->tcp_tail)
				u->tcp_tail->next = b;
			else
				u->tcp_head = b;
			u->tcp_tail = b;
		}
		pthread_mutex_unlock(&u->tcp_lock);
		pthread_mutex_unlock(&p->io_lock);

		uint64_t one = 1;

		if (write(u->tcp_fd, &one, sizeof(one)) < 0) {
			/* the counter is already non-zero: a wakeup is due */
		}
		return;
	}

	pthread_mutex_lock(&p->remote_lock);
	remote = p->remote;
	remote_len = p->remote_len;
	pthread_mutex_unlock(&p->remote_lock);

	for (b = list; b; b = b->seq_next) {
		uint64_t sent = 0, bytes = 0, vpn_bytes = 0;
		int n = 0;

		for (int i = 0; i < b->n; i++) {
			struct udco_pkt *pkt = b->pkts[i];

			if (!pkt->len)
				continue;
			iov[n].iov_base = pkt->buf;
			iov[n].iov_len = pkt->len;
			memset(&msgs[n], 0, sizeof(msgs[n]));
			msgs[n].msg_hdr.msg_name = &remote;
			msgs[n].msg_hdr.msg_namelen = remote_len;
			msgs[n].msg_hdr.msg_iov = &iov[n];
			msgs[n].msg_hdr.msg_iovlen = 1;
			n++;
		}
		for (int off = 0; off < n;) {
			int r = sendmmsg(p->sockfd, msgs + off,
					 (unsigned int)(n - off), 0);

			if (r <= 0) {
				off++; /* that datagram is lost, not the rest */
				continue;
			}
			for (int i = off; i < off + r; i++) {
				bytes += iov[i].iov_len;
				vpn_bytes += iov[i].iov_len - UDCO_HDR_SIZE;
			}
			sent += (uint64_t)r;
			off += r;
		}
		if (!sent)
			continue;
		stat_add(&p->stats.link_tx_packets, sent);
		stat_add(&p->stats.link_tx_bytes, bytes);
		if (!b->keepalive) {
			stat_add(&p->stats.vpn_tx_packets, sent);
			stat_add(&p->stats.vpn_tx_bytes, vpn_bytes);
		}
		__atomic_store_n(&p->last_tx, (int64_t)now_sec(),
				 __ATOMIC_RELAXED);
	}
	pthread_mutex_unlock(&p->io_lock);

out:
	for (b = list; b; b = next) {
		next = b->seq_next;
		batch_free(u, b);
	}
}

/* Replay-check, source-check and deliver @list to the tun, and free it */
static void seq_receive(struct udco *u, struct udco_peer *p,
			struct udco_batch *list)
{
	struct udco_batch *b, *next;

	pthread_rwlock_rdlock(&u->lock);
	if (atomic_load(&p->dead)) { /* unlinked under the write lock */
		pthread_rwlock_unlock(&u->lock);
		goto out;
	}

	int tun_fd = atomic_load(&u->tun_fd);
	bool mesh = u->dco->mode == LDCO_MODE_MP && peer_count(u) > 1;
	bool mp = u->dco->mode == LDCO_MODE_MP;
	int64_t now = (int64_t)now_sec();

	for (b = list; b; b = b->seq_next) {
		struct udco_key *k = b->key;
		struct udco_pkt *from = NULL;
		bool authed = false;

		for (int i = 0; i < b->n; i++) {
			struct udco_pkt *pkt = b->pkts[i];
			uint8_t *plain = pkt->buf + UDCO_HDR_SIZE;
			size_t plen = pkt->len;

			if (!pkt->len)
				continue; /* failed authentication */
			if (replay_check(k, pkt->pktid) < 0)
				continue;

			/* any authenticated packet refreshes the keepalive
			 * deadline; TX goes out of the peer's socket, so
			 * only a source seen on that one is followed
			 */
			authed = true;
			if (pkt->sockfd == p->sockfd)
				from = pkt;
			stat_add(&p->stats.link_rx_packets, 1);
			stat_add(&p->stats.link_rx_bytes,
				 plen + UDCO_HDR_SIZE);

			/* keepalive: consumed here, never delivered to the tun */
			if (plen == UDCO_KEEPALIVE_SIZE &&
			    memcmp(plain, udco_keepalive_msg,
				   UDCO_KEEPALIVE_SIZE) == 0)
				continue;
			if (plen < 1)
				continue;

			/* Reverse-path check.  In a multi-peer mesh the inner
			 * source must belong to the peer it arrived on
			 * (anti-spoof): reject a source claimed by a
			 * different peer, and — with more than one peer —
			 * reject an unknown source too.  A single upstream
			 * peer (client/pull) is the router for every source
			 * (pushed subnets, the internet under
			 * redirect-gateway), so any source that is not
			 * another peer's address is legitimately forwarded
			 * by it and is accepted.
			 */
			uint8_t ver = plain[0] >> 4;
			struct udco_peer *owner;

			if (ver == 4 && plen >= 20)
				owner = lookup_peer(u, AF_INET, plain + 12);
			else if (ver == 6 && plen >= 40)
				owner = lookup_peer(u, AF_INET6, plain + 8);
			else
				continue;
			if (mp && owner && owner != p)
				continue; /* source served by a different peer */
			if (mesh && !owner)
				continue; /* mesh: unroutable source */

			if (tun_fd < 0)
				continue; /* no tun attached (yet) */

			snat_rx(p, plain, plen);
			if (write(tun_fd, plain, plen) < 0)
				continue;

			stat_add(&p->stats.vpn_rx_packets, 1);
			stat_add(&p->stats.vpn_rx_bytes, plen);
		}
		if (authed)
			__atomic_store_n(&p->last_rx, now, __ATOMIC_RELAXED);
		if (from)
			peer_update_remote(p, (struct sockaddr *)&from->src,
					   from->srclen);
	}
	pthread_rwlock_unlock(&u->lock);

out:
	for (b = list; b; b = next) {
		next = b->seq_next;
		batch_free(u, b);
	}
}

/*
 * Drain the completed batches at the head of @q.  Run by whichever worker
 * completes a batch: only one drains a queue at a time, and one that finds
 * another draining leaves it to that one, which looks at the head again
 * before it stops.
 */
static void seq_drain(struct udco *u, struct udco_peer *p,
		      struct udco_seq *q, bool tx)
{
	pthread_mutex_lock(&q->lock);
	if (q->draining) {
		pthread_mutex_unlock(&q->lock);
		return;
	}
	q->draining = true;
	for (;;) {
		struct udco_batch *first = q->head, *last = NULL, *b;
		int n = 0;

		for (b = q->head;
		     b && atomic_load_explicit(&b->done, memory_order_acquire);
		     b = b->seq_next) {
			last = b;
			n++;
		}
		if (!n)
			break;
		q->head = last->seq_next;
		if (!q->head)
			q->tail = NULL;
		last->seq_next = NULL;
		q->count -= n;
		pthread_cond_broadcast(&q->space);
		pthread_mutex_unlock(&q->lock);

		if (tx)
			seq_send(u, p, first);
		else
			seq_receive(u, p, first);

		pthread_mutex_lock(&q->lock);
	}
	q->draining = false;
	pthread_mutex_unlock(&q->lock);
}

static void *crypto_worker(void *arg)
{
	struct udco_worker *w = arg;
	struct udco *u = w->u;
	struct udco_batch *b;

	while ((b = cq_pop(u))) {
		struct udco_peer *p = peer_get(b->peer);
		bool tx = b->tx;

		if (tx)
			batch_encrypt(b, w->idx);
		else
			batch_decrypt(b, w->idx);
		/* from here on the batch belongs to the drain */
		atomic_store_explicit(&b->done, true, memory_order_release);
		seq_drain(u, p, tx ? &p->txq : &p->rxq, tx);
		peer_put(p);
	}
	return NULL;
}

/* ------------------------------------------------------------------ */
/* Producers: into a peer's queue and the crypto queue                  */
/* ------------------------------------------------------------------ */

/*
 * Stamp the packet ids of TX batch @b and queue it.  With @wait the tun
 * reader waits for room, as wireguard-go's channels make it; the timer
 * does not wait, and a keepalive is moot when the queue is full anyway.
 */
static void tx_submit(struct udco *u, struct udco_batch *b, bool wait)
{
	struct udco_peer *p = b->peer;
	struct udco_seq *q = &p->txq;

	if (!inflight_charge(u, b, wait)) {
		batch_free(u, b);
		return;
	}
	pthread_mutex_lock(&q->lock);
	while (wait && q->count + p->tcp_pending >= UDCO_SEQ_MAX &&
	       !atomic_load(&p->dead) && !atomic_load(&u->stopping))
		pthread_cond_wait(&q->space, &q->lock);
	if (atomic_load(&p->dead) || q->count + p->tcp_pending >= UDCO_SEQ_MAX) {
		pthread_mutex_unlock(&q->lock);
		batch_free(u, b);
		return;
	}

	/* ids in queue order, so they leave in order; 32-bit space spent:
	 * the key is dead
	 */
	uint64_t id = atomic_fetch_add(&b->key->tx_ctr, (uint64_t)b->n);

	for (int i = 0; i < b->n; i++) {
		if (++id > UINT32_MAX)
			b->pkts[i]->len = 0;
		else
			b->pkts[i]->pktid = (uint32_t)id;
	}

	if (q->tail)
		q->tail->seq_next = b;
	else
		q->head = b;
	q->tail = b;
	q->count++;
	pthread_mutex_unlock(&q->lock);
	cq_push(u, b);
}

/* Queue RX batch @b; dropped if its peer is gone, too far behind, or the
 * engine holds UDCO_INFLIGHT_MAX received packets
 */
static void rx_submit(struct udco *u, struct udco_batch *b)
{
	struct udco_peer *p = b->peer;
	struct udco_seq *q = &p->rxq;

	if (!inflight_charge(u, b, false)) {
		batch_free(u, b);
		return;
	}
	pthread_mutex_lock(&q->lock);
	if (atomic_load(&p->dead) || q->count >= UDCO_SEQ_MAX) {
		pthread_mutex_unlock(&q->lock);
		batch_free(u, b);
		return;
	}
	if (q->tail)
		q->tail->seq_next = b;
	else
		q->head = b;
	q->tail = b;
	q->count++;
	pthread_mutex_unlock(&q->lock);
	cq_push(u, b);
}

/* ------------------------------------------------------------------ */
/* TX: the tun reader thread (wireguard-go's RoutineReadFromTUN)        */
/* ------------------------------------------------------------------ */

/*
 * Route @n packets read from the tun to their peers, one batch per peer,
 * and submit the batches.  A packet with no route stays in @pkts for the
 * next read; the others leave it NULL.
 */
static void tx_stage(struct udco *u, struct udco_pkt **pkts, int n)
{
	/* one batch per peer, so at most one per packet */
	struct udco_batch *open[UDCO_BATCH];
	int nopen = 0;

	pthread_rwlock_rdlock(&u->lock);
	for (int i = 0; i < n; i++) {
		struct udco_pkt *pkt = pkts[i];
		uint8_t *ip = pkt->buf + UDCO_HDR_SIZE;
		struct udco_peer *p = NULL;
		struct udco_batch *b = NULL;

		/* Route on the inner destination via the routing table (a
		 * peer's own VPN address, a pushed subnet, a network behind
		 * a mesh peer, or the default route under redirect-gateway).
		 * As a last resort, when no route matches and there is a
		 * single upstream peer (client/pull), it is the implicit
		 * router; with several peers and no match there is no
		 * default, so the packet is dropped.
		 */
		uint8_t ver = ip[0] >> 4;

		if (ver == 4 && pkt->len >= 20)
			p = lookup_peer(u, AF_INET, ip + 16);
		else if (ver == 6 && pkt->len >= 40)
			p = lookup_peer(u, AF_INET6, ip + 24);
		if (!p)
			p = sole_peer(u);
		if (!p || !p->keys[LDCO_KEY_SLOT_PRIMARY])
			continue; /* no route to a peer, or no key: drop */

		for (int j = 0; j < nopen; j++)
			if (open[j]->peer == p)
				b = open[j];
		if (!b) {
			b = batch_new(u, p, p->keys[LDCO_KEY_SLOT_PRIMARY],
				      true);
			if (!b)
				continue;
			open[nopen++] = b;
		}

		snat_tx(p, ip, pkt->len);
		b->pkts[b->n++] = pkt;
		pkts[i] = NULL;
	}
	pthread_rwlock_unlock(&u->lock);

	for (int j = 0; j < nopen; j++)
		tx_submit(u, open[j], true);
}

static void *tun_reader(void *arg)
{
	struct udco *u = arg;
	struct udco_pkt *pkts[UDCO_BATCH] = { 0 };

	while (!atomic_load(&u->stopping)) {
		int fd = atomic_load(&u->tun_fd);
		struct pollfd pfd[2] = {
			{ .fd = u->wake_fd, .events = POLLIN },
			{ .fd = fd, .events = POLLIN },
		};

		if (!pkts_fill(u, pkts, UDCO_BATCH)) {
			poll(pfd, 1, 100); /* out of memory: wait a little */
			continue;
		}
		if (poll(pfd, fd >= 0 ? 2 : 1, -1) < 0)
			continue; /* EINTR */
		if (pfd[0].revents & POLLIN) {
			uint64_t v;

			if (read(u->wake_fd, &v, sizeof(v)) < 0) {
				/* another wakeup took it */
			}
			continue; /* stopping, or a new tun fd */
		}
		if (pfd[1].revents & (POLLERR | POLLHUP | POLLNVAL) &&
		    !(pfd[1].revents & POLLIN)) {
			poll(pfd, 1, 100); /* a broken tun: no busy loop */
			continue;
		}

		int n = 0;

		while (n < UDCO_BATCH) {
			ssize_t len = read(fd, pkts[n]->buf + UDCO_HDR_SIZE,
					   UDCO_MAX_PKT);

			if (len <= 0)
				break;
			pkts[n++]->len = (uint32_t)len;
		}
		if (n)
			tx_stage(u, pkts, n);
	}
	pkts_put(u, pkts, UDCO_BATCH);
	return NULL;
}

/* ------------------------------------------------------------------ */
/* RX: data packets handed in by the event loop                         */
/* ------------------------------------------------------------------ */

static struct udco_pkt *rx_pkt(struct udco *u)
{
	if (!u->rx_spare) {
		struct udco_pkt *pkts[UDCO_BATCH] = { 0 };

		pkts_fill(u, pkts, UDCO_BATCH);
		for (int i = 0; i < UDCO_BATCH; i++) {
			if (!pkts[i])
				continue;
			pkts[i]->next = u->rx_spare;
			u->rx_spare = pkts[i];
		}
		if (!u->rx_spare)
			return NULL;
	}

	struct udco_pkt *pkt = u->rx_spare;

	u->rx_spare = pkt->next;
	return pkt;
}

/* Submit the batch in rx_open[@i] and close it */
static void rx_close(struct udco *u, int i)
{
	rx_submit(u, u->rx_open[i]);
	u->rx_open[i] = u->rx_open[--u->n_rx_open];
}

/*
 * Stage one P_DATA datagram into its peer's open batch.  Called with
 * udco.lock held for reading, on the event loop.
 */
static int rx_stage(struct udco *u, int socket_fd, const uint8_t *pkt,
		    size_t len, const struct sockaddr *src, socklen_t srclen)
{
	if (len < UDCO_HDR_SIZE || len - UDCO_HDR_SIZE > UDCO_MAX_PKT)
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
	struct udco_peer *p = NULL;
	int candidates = 0;

	for (int i = 0; i < UDCO_MAX_PEERS; i++) {
		struct udco_peer *t = u->peers[i];

		if (!t || t->rx_id != rx_id)
			continue;
		candidates++;
		if (t->sockfd == socket_fd) {
			p = t;
			break;
		}
		if (!p)
			p = t;
	}
	if (!p || (candidates > 1 && p->sockfd != socket_fd))
		return -ENOENT;

	struct udco_key *k = key_for_rx(p, key_id);

	if (!k)
		return -ENOENT;

	struct udco_batch *b = NULL;

	for (int i = 0; i < u->n_rx_open; i++) {
		if (u->rx_open[i]->peer != p)
			continue;
		if (u->rx_open[i]->key == k && u->rx_open[i]->n < UDCO_BATCH)
			b = u->rx_open[i];
		else
			rx_close(u, i); /* full, or a new key: keep the order */
		break;
	}
	if (!b) {
		/* more peers in this pass than slots: submit one early */
		if (u->n_rx_open == UDCO_BATCH)
			rx_close(u, 0);
		b = batch_new(u, p, k, false);
		if (!b)
			return -ENOMEM;
		u->rx_open[u->n_rx_open++] = b;
	}

	struct udco_pkt *pk = rx_pkt(u);

	if (!pk)
		return -ENOMEM;
	memcpy(pk->buf, pkt, len);
	pk->len = (uint32_t)len;
	pk->pktid = get_be32(pkt + UDCO_OP_SIZE);
	pk->sockfd = socket_fd;
	pk->srclen = 0;
	if (src && srclen <= sizeof(pk->src)) {
		memcpy(&pk->src, src, srclen);
		pk->srclen = srclen;
	}
	b->pkts[b->n++] = pk;
	return 0;
}

int udco_rx(struct ldco_context *dco, int socket_fd, const uint8_t *pkt,
	    size_t len, const struct sockaddr *src, socklen_t srclen)
{
	struct udco *u = dco->udco;

	pthread_rwlock_rdlock(&u->lock);
	int ret = rx_stage(u, socket_fd, pkt, len, src, srclen);

	pthread_rwlock_unlock(&u->lock);
	return ret;
}

void udco_rx_flush(struct ldco_context *dco)
{
	struct udco *u = dco->udco;

	while (u->n_rx_open)
		rx_close(u, u->n_rx_open - 1);
}

/*
 * Batched socket drain + data/control demux (the userspace RX fast path).
 * Reading the socket one datagram per event-loop wakeup is a real
 * throughput limiter; batching with recvmmsg here keeps that hot loop
 * identical and optimal across every consumer.  Data packets are staged
 * for the crypto workers (udco_rx_flush() submits what is left at the end
 * of the event pass); the rare control packets are handed back to the
 * caller.
 */
#define UDCO_RX_BATCH 16
#define UDCO_RX_CAP 1024 /* max datagrams processed per call (fairness) */

int udco_rx_socket(struct ldco_context *dco, int socket_fd,
		   udco_control_cb on_control, void *user_data)
{
	static uint8_t bufs[UDCO_RX_BATCH][UDCO_HDR_SIZE + UDCO_MAX_PKT];
	static struct iovec iov[UDCO_RX_BATCH];
	static struct mmsghdr msgs[UDCO_RX_BATCH];
	static struct sockaddr_storage srcs[UDCO_RX_BATCH];
	struct udco *u = dco->udco;
	bool locked = false;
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

		if (n < 0) {
			if (errno != EAGAIN && errno != EWOULDBLOCK)
				total = -errno;
			break;
		}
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
				/* kernel backend: data never surfaces here */
				if (!u)
					continue;
				if (!locked) {
					pthread_rwlock_rdlock(&u->lock);
					locked = true;
				}
				rx_stage(u, socket_fd, pkt, len, src, srclen);
			} else if (on_control) {
				/* the callback may call back into the API */
				if (locked) {
					pthread_rwlock_unlock(&u->lock);
					locked = false;
				}
				on_control(socket_fd, pkt, len, src, srclen,
					   user_data);
			}
		}

		total += n;
		if (n < UDCO_RX_BATCH)
			break; /* socket drained */
	}
	if (locked)
		pthread_rwlock_unlock(&u->lock);

	return total;
}

/* ------------------------------------------------------------------ */
/* Peer removal                                                         */
/* ------------------------------------------------------------------ */

/*
 * Take the peer in slot @i out of the table, under udco.lock for writing.
 * Once this returns nothing sends for it; its batches in flight are
 * dropped.  The table's reference passes to the caller.
 */
static struct udco_peer *peer_unlink(struct udco *u, int i)
{
	struct udco_peer *p = u->peers[i];

	u->peers[i] = NULL;
	purge_routes(u, p->peer_id);

	pthread_mutex_lock(&p->io_lock); /* waits out a send in progress */
	atomic_store(&p->dead, true);
	pthread_mutex_unlock(&p->io_lock);

	pthread_mutex_lock(&p->txq.lock); /* release a waiting tun reader */
	pthread_cond_broadcast(&p->txq.space);
	pthread_mutex_unlock(&p->txq.lock);

	key_put(p->keys[0]);
	key_put(p->keys[1]);
	p->keys[0] = p->keys[1] = NULL;
	return p;
}

/* ------------------------------------------------------------------ */
/* Timers: keepalive TX + peer expiry                                   */
/* ------------------------------------------------------------------ */

static void udco_timer_tick(struct ldco_context *dco)
{
	struct udco *u = dco->udco;
	time_t now = now_sec();

	/* A read lock: the data plane runs on, and the timer is the only
	 * writer of what it changes here (swap_notified; float under
	 * remote_lock).  Only an expiry takes the write lock.
	 */
	for (int i = 0; i < UDCO_MAX_PEERS; i++) {
		pthread_rwlock_rdlock(&u->lock);

		struct udco_peer *p = u->peers[i];

		if (!p) {
			pthread_rwlock_unlock(&u->lock);
			continue;
		}

		uint32_t peer_id = p->peer_id;

		if (p->keepalive_timeout > 0 &&
		    now - __atomic_load_n(&p->last_rx, __ATOMIC_RELAXED) >=
			    p->keepalive_timeout) {
			pthread_rwlock_unlock(&u->lock);
			/* the API runs on this thread: the slot still holds p */
			pthread_rwlock_wrlock(&u->lock);
			/* out of the table BEFORE the callback, like the
			 * kernel, whose notification also follows removal
			 */
			peer_unlink(u, i);
			pthread_rwlock_unlock(&u->lock);
			peer_put(p);
			ldco_sock_peer_gone(dco, peer_id);
			if (dco->cbs.peer_del)
				dco->cbs.peer_del(peer_id,
						  LDCO_DEL_PEER_REASON_EXPIRED,
						  dco->user_data);
			continue;
		}

		/* Collected under the lock, reported without it: a callback
		 * may rekey or delete the peer.
		 */
		struct sockaddr_storage addr;
		socklen_t addrlen = 0;

		pthread_mutex_lock(&p->remote_lock);
		if (p->float_pending) {
			p->float_pending = false;
			addr = p->remote;
			addrlen = p->remote_len;
		}
		pthread_mutex_unlock(&p->remote_lock);

		struct udco_key *k = p->keys[LDCO_KEY_SLOT_PRIMARY];
		bool swap = false;
		uint8_t key_id = 0;

		if (k && atomic_load(&k->tx_ctr) >= UDCO_PKTID_WARN &&
		    !k->swap_notified && dco->cbs.key_swap_needed) {
			k->swap_notified = true;
			swap = true;
			key_id = k->key_id;
		}

		struct udco_batch *ka = NULL;

		if (k && p->keepalive_interval > 0 &&
		    now - __atomic_load_n(&p->last_tx, __ATOMIC_RELAXED) >=
			    p->keepalive_interval) {
			struct udco_pkt *pkt = rx_pkt(u);

			ka = pkt ? batch_new(u, p, k, true) : NULL;
			if (ka) {
				memcpy(pkt->buf + UDCO_HDR_SIZE,
				       udco_keepalive_msg, UDCO_KEEPALIVE_SIZE);
				pkt->len = UDCO_KEEPALIVE_SIZE;
				ka->pkts[ka->n++] = pkt;
				ka->keepalive = true;
			} else if (pkt) {
				pkts_put(u, &pkt, 1);
			}
		}
		pthread_rwlock_unlock(&u->lock);

		if (addrlen && dco->cbs.peer_float)
			dco->cbs.peer_float(peer_id, (struct sockaddr *)&addr,
					    addrlen, dco->user_data);
		if (swap && dco->cbs.key_swap_needed)
			dco->cbs.key_swap_needed(peer_id, key_id,
						 dco->user_data);
		if (ka)
			tx_submit(u, ka, false); /* dropped if the peer went */
	}
}

/* ------------------------------------------------------------------ */
/* Event loop integration                                               */
/* ------------------------------------------------------------------ */

int udco_get_fd(struct ldco_context *dco)
{
	return dco->udco->epoll_fd;
}

/* TCP batches the workers sent: onto their connections' send queues */
static void tcp_hand_back(struct udco *u)
{
	pthread_mutex_lock(&u->tcp_lock);
	struct udco_batch *b = u->tcp_head, *next;

	u->tcp_head = u->tcp_tail = NULL;
	pthread_mutex_unlock(&u->tcp_lock);

	for (; b; b = next) {
		struct udco_peer *p = b->peer;

		next = b->next;
		/* ldco_del_peer() runs on this thread: a live peer's socket
		 * is still open
		 */
		for (int i = 0; i < b->n && !atomic_load(&p->dead); i++) {
			struct udco_pkt *pkt = b->pkts[i];

			if (!pkt->len)
				continue;
			/* Framed onto the connection's send queue, which
			 * control packets share, so frames never interleave
			 */
			if (ldco_tcp_queue(p->sock, pkt->buf, pkt->len) < 0)
				continue;
			stat_add(&p->stats.link_tx_packets, 1);
			stat_add(&p->stats.link_tx_bytes, pkt->len);
			if (!b->keepalive) {
				stat_add(&p->stats.vpn_tx_packets, 1);
				stat_add(&p->stats.vpn_tx_bytes,
					 pkt->len - UDCO_HDR_SIZE);
			}
			__atomic_store_n(&p->last_tx, (int64_t)now_sec(),
					 __ATOMIC_RELAXED);
		}
		pthread_mutex_lock(&p->txq.lock);
		p->tcp_pending--;
		pthread_cond_broadcast(&p->txq.space);
		pthread_mutex_unlock(&p->txq.lock);
		batch_free(u, b);
	}
}

int udco_process_events(struct ldco_context *dco)
{
	struct udco *u = dco->udco;
	struct epoll_event evs[8];
	int n;

	while ((n = epoll_wait(u->epoll_fd, evs, 8, 0)) > 0) {
		for (int e = 0; e < n; e++) {
			uint64_t count;

			if (read(evs[e].data.fd, &count, sizeof(count)) <= 0)
				continue;
			if (evs[e].data.fd == u->timer_fd)
				udco_timer_tick(dco);
			else if (evs[e].data.fd == u->tcp_fd)
				tcp_hand_back(u);
		}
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
	int socket_fd = sock->fd;
	int slot = -1;
	struct udco_peer *p = calloc(1, sizeof(*p));

	if (!p)
		return -ENOMEM;

	/* A TCP peer is sent through its connection's send queue and needs
	 * no remote address; a UDP peer is sent with sendto() and must have
	 * one (ldco_new_peer() checked both).
	 */
	atomic_init(&p->refs, 1);
	atomic_init(&p->dead, false);
	p->peer_id = peer_id;
	p->tx_id = tx_id & 0xFFFFFF;
	p->rx_id = rx_id & 0xFFFFFF;
	p->sockfd = socket_fd;
	p->sock = sock;
	p->is_tcp = sock->kind == LDCO_SOCK_TCP;
	pthread_mutex_init(&p->io_lock, NULL);
	pthread_mutex_init(&p->remote_lock, NULL);
	seq_init(&p->txq);
	seq_init(&p->rxq);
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
	p->last_tx = p->last_rx = (int64_t)now_sec();

	int ret = 0;

	pthread_rwlock_wrlock(&u->lock);
	if (peer_by_id(u, peer_id))
		ret = -EEXIST;
	for (int i = 0; i < UDCO_MAX_PEERS && !ret; i++) {
		struct udco_peer *t = u->peers[i];

		/* same (rx_id, socket) as an existing peer would make one
		 * of the two unreachable — reject, like the kernel
		 */
		if (t && t->rx_id == p->rx_id && t->sockfd == socket_fd)
			ret = -EEXIST;
		if (!t && slot < 0)
			slot = i;
	}
	if (!ret && slot < 0)
		ret = -ENOSPC;
	if (!ret)
		u->peers[slot] = p;
	pthread_rwlock_unlock(&u->lock);

	if (ret)
		peer_put(p);
	return ret;
}

int udco_set_peer(struct ldco_context *dco, uint32_t peer_id,
		  int keepalive_interval, int keepalive_timeout)
{
	struct udco *u = dco->udco;
	int ret = 0;

	pthread_rwlock_wrlock(&u->lock);
	struct udco_peer *p = peer_by_id(u, peer_id);

	if (!p) {
		ret = -ENOENT;
	} else {
		if (keepalive_interval >= 0)
			p->keepalive_interval = keepalive_interval;
		if (keepalive_timeout >= 0)
			p->keepalive_timeout = keepalive_timeout;
	}
	pthread_rwlock_unlock(&u->lock);
	return ret;
}

int udco_del_peer(struct ldco_context *dco, uint32_t peer_id)
{
	struct udco *u = dco->udco;
	struct udco_peer *p = NULL;

	pthread_rwlock_wrlock(&u->lock);
	int i = peer_slot(u, peer_id);

	if (i >= 0)
		p = peer_unlink(u, i);
	pthread_rwlock_unlock(&u->lock);

	if (!p)
		return -ENOENT;
	peer_put(p);
	return 0;
}

int udco_route_add(struct ldco_context *dco, uint32_t peer_id, int family,
		   const uint8_t *addr, int prefixlen)
{
	struct udco *u = dco->udco;
	int alen = family == AF_INET ? 4 : 16;
	uint8_t net[16] = { 0 };
	int free_slot = -1;
	int ret = 0;

	if ((family != AF_INET && family != AF_INET6) || prefixlen < 0 ||
	    prefixlen > alen * 8)
		return -EINVAL;

	/* store the address masked to the prefix */
	memcpy(net, addr, alen);
	int full = prefixlen / 8, rem = prefixlen % 8;

	if (rem)
		net[full++] &= (uint8_t)(0xFF << (8 - rem));
	for (int i = full; i < alen; i++)
		net[i] = 0;

	pthread_rwlock_wrlock(&u->lock);
	if (!peer_by_id(u, peer_id)) {
		ret = -ENOENT;
		goto out;
	}

	/* replace an existing identical prefix, else take a free slot */
	for (int i = 0; i < UDCO_MAX_ROUTES; i++) {
		struct udco_route *r = &u->routes[i];

		if (r->used && r->family == family &&
		    r->prefixlen == prefixlen &&
		    memcmp(r->addr, net, alen) == 0) {
			r->peer_id = peer_id;
			goto out;
		}
		if (!r->used && free_slot < 0)
			free_slot = i;
	}
	if (free_slot < 0) {
		ret = -ENOSPC;
		goto out;
	}

	struct udco_route *r = &u->routes[free_slot];

	r->used = true;
	r->family = (uint8_t)family;
	memcpy(r->addr, net, alen);
	r->prefixlen = (uint8_t)prefixlen;
	r->peer_id = peer_id;
out:
	pthread_rwlock_unlock(&u->lock);
	return ret;
}

int udco_peer_set_snat(struct ldco_context *dco, uint32_t peer_id, int family,
		       const uint8_t *local, const uint8_t *peer)
{
	struct udco *u = dco->udco;
	int ret = 0;

	if (family != AF_INET && family != AF_INET6)
		return -EINVAL;

	pthread_rwlock_wrlock(&u->lock);
	struct udco_peer *p = peer_by_id(u, peer_id);

	if (!p) {
		ret = -ENOENT;
	} else if (family == AF_INET) {
		if (!local || !peer) {
			p->snat4 = false;
		} else {
			memcpy(&p->snat4_local, local, 4);
			memcpy(&p->snat4_peer, peer, 4);
			p->snat4 = memcmp(local, peer, 4) != 0;
		}
	} else {
		if (!local || !peer) {
			p->snat6 = false;
		} else {
			memcpy(&p->snat6_local, local, 16);
			memcpy(&p->snat6_peer, peer, 16);
			p->snat6 = memcmp(local, peer, 16) != 0;
		}
	}
	pthread_rwlock_unlock(&u->lock);
	return ret;
}

int udco_get_peer_stats(struct ldco_context *dco, uint32_t peer_id)
{
	struct udco *u = dco->udco;
	struct ldco_peer_stats st;

	pthread_rwlock_rdlock(&u->lock);
	struct udco_peer *p = peer_by_id(u, peer_id);

	if (p)
		stats_read(p, &st);
	pthread_rwlock_unlock(&u->lock);

	if (!p)
		return -ENOENT;
	if (dco->cbs.peer_stats)
		dco->cbs.peer_stats(peer_id, &st, dco->user_data);
	return 0;
}

int udco_get_all_peer_stats(struct ldco_context *dco)
{
	struct udco *u = dco->udco;
	struct ldco_peer_stats st[UDCO_MAX_PEERS];
	uint32_t ids[UDCO_MAX_PEERS];
	int n = 0;

	pthread_rwlock_rdlock(&u->lock);
	for (int i = 0; i < UDCO_MAX_PEERS; i++) {
		if (!u->peers[i])
			continue;
		ids[n] = u->peers[i]->peer_id;
		stats_read(u->peers[i], &st[n]);
		n++;
	}
	pthread_rwlock_unlock(&u->lock);

	for (int i = 0; i < n && dco->cbs.peer_stats; i++)
		dco->cbs.peer_stats(ids[i], &st[i], dco->user_data);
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
	struct udco *u = dco->udco;
	struct udco_key *k = NULL, *old = NULL;

	if (slot != LDCO_KEY_SLOT_PRIMARY && slot != LDCO_KEY_SLOT_SECONDARY)
		return -EINVAL;

	/* the contexts are made outside the lock: one per worker */
	int ret = key_new(u, &k, key_id, cipher, encrypt_key, encrypt_key_len,
			  encrypt_nonce_tail, decrypt_key, decrypt_key_len,
			  decrypt_nonce_tail);

	if (ret)
		return ret;

	pthread_rwlock_wrlock(&u->lock);
	struct udco_peer *p = peer_by_id(u, peer_id);

	if (p) {
		old = p->keys[slot];
		p->keys[slot] = k;
		k = NULL;
	}
	pthread_rwlock_unlock(&u->lock);

	key_put(old);
	key_put(k);
	return p ? 0 : -ENOENT;
}

int udco_swap_keys(struct ldco_context *dco, uint32_t peer_id)
{
	struct udco *u = dco->udco;

	pthread_rwlock_wrlock(&u->lock);
	struct udco_peer *p = peer_by_id(u, peer_id);

	if (p) {
		struct udco_key *tmp = p->keys[LDCO_KEY_SLOT_PRIMARY];

		p->keys[LDCO_KEY_SLOT_PRIMARY] = p->keys[LDCO_KEY_SLOT_SECONDARY];
		p->keys[LDCO_KEY_SLOT_SECONDARY] = tmp;
	}
	pthread_rwlock_unlock(&u->lock);
	return p ? 0 : -ENOENT;
}

int udco_del_key(struct ldco_context *dco, uint32_t peer_id,
		 ldco_key_slot_t slot)
{
	struct udco *u = dco->udco;
	struct udco_key *old = NULL;

	if (slot != LDCO_KEY_SLOT_PRIMARY && slot != LDCO_KEY_SLOT_SECONDARY)
		return -EINVAL;

	pthread_rwlock_wrlock(&u->lock);
	struct udco_peer *p = peer_by_id(u, peer_id);

	if (p) {
		old = p->keys[slot];
		p->keys[slot] = NULL;
	}
	pthread_rwlock_unlock(&u->lock);

	key_put(old);
	return p ? 0 : -ENOENT;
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

static void wake_tun_reader(struct udco *u)
{
	uint64_t one = 1;

	if (write(u->wake_fd, &one, sizeof(one)) < 0) {
		/* the counter is already non-zero: a wakeup is due */
	}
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

	int cur = atomic_load(&u->tun_fd);

	if (cur == fd)
		return 0;
	if (cur >= 0) {
		/* the threads keep using the same number, now for the new
		 * device; the old one goes once the reader leaves its poll
		 */
		if (dup3(fd, cur, O_CLOEXEC) < 0)
			return -errno;
		close(fd);
	} else {
		atomic_store(&u->tun_fd, fd);
	}
	wake_tun_reader(u);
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


/* One crypto worker per CPU, like wireguard-go; LIBDCO_THREADS overrides */
static int udco_worker_count(void)
{
	const char *env = getenv("LIBDCO_THREADS");
	long n = env ? strtol(env, NULL, 10) : sysconf(_SC_NPROCESSORS_ONLN);

	if (n < 1)
		n = 1;
	if (n > UDCO_MAX_WORKERS)
		n = UDCO_MAX_WORKERS;
	return (int)n;
}

/* Start the tun reader and the crypto workers.  They block every signal:
 * the consumer's handlers belong to its own thread.
 */
static int udco_start_threads(struct udco *u)
{
	sigset_t all, old;
	int ret = 0;

	sigfillset(&all);
	pthread_sigmask(SIG_SETMASK, &all, &old);

	for (int i = 0; i < u->nctx; i++) {
		struct udco_worker *w = &u->workers[i];
		char name[16];

		w->u = u;
		w->idx = i;
		ret = -pthread_create(&w->thread, NULL, crypto_worker, w);
		if (ret)
			goto out;
		snprintf(name, sizeof(name), "udco-crypto%d", i);
		pthread_setname_np(w->thread, name);
		u->nworkers++;
	}
	ret = -pthread_create(&u->tun_thread, NULL, tun_reader, u);
	if (ret)
		goto out;
	pthread_setname_np(u->tun_thread, "udco-tun");
	u->tun_started = true;
out:
	pthread_sigmask(SIG_SETMASK, &old, NULL);
	return ret;
}

int udco_init(struct ldco_context *dco)
{
	struct udco *u = calloc(1, sizeof(*u));
	int ret = -ENOMEM;

	if (!u)
		return -ENOMEM;
	u->dco = dco;
	atomic_init(&u->tun_fd, -1);
	u->epoll_fd = u->timer_fd = u->wake_fd = u->tcp_fd = -1;
	u->nctx = udco_worker_count();
	dco->udco = u;

	pthread_rwlockattr_t attr;

	pthread_rwlockattr_init(&attr);
#ifdef __GLIBC__
	/* the API's writes must not starve behind a busy data plane */
	pthread_rwlockattr_setkind_np(
		&attr, PTHREAD_RWLOCK_PREFER_WRITER_NONRECURSIVE_NP);
#endif
	pthread_rwlock_init(&u->lock, &attr);
	pthread_rwlockattr_destroy(&attr);
	pthread_mutex_init(&u->cq_lock, NULL);
	pthread_cond_init(&u->cq_cond, NULL);
	pthread_mutex_init(&u->pool_lock, NULL);
	pthread_cond_init(&u->inflight_space, NULL);
	pthread_mutex_init(&u->tcp_lock, NULL);
	u->locks_ready = true;

	int tun_fd = -1;

	if (g_pending_tun_fd >= 0) {
		/* Embedder-provided tun fd (Android VpnService et al.): take
		 * ownership, leave interface config to the embedder, just
		 * ensure non-blocking I/O for the read loop.
		 */
		tun_fd = g_pending_tun_fd;
		g_pending_tun_fd = -1;
		int fl = fcntl(tun_fd, F_GETFL, 0);

		if (fl >= 0)
			fcntl(tun_fd, F_SETFL, fl | O_NONBLOCK);
	} else if (g_defer_tun) {
		/* the embedder will ldco_userspace_attach_tun_fd() later —
		 * until then the engine runs without a tunnel device
		 */
	} else {
		tun_fd = tun_open(dco->ifname);
		if (tun_fd < 0) {
			fprintf(stderr,
				"libdco: udco: cannot open tun %s: %s\n",
				dco->ifname, strerror(-tun_fd));
			ret = tun_fd;
			goto err;
		}
	}
	atomic_store(&u->tun_fd, tun_fd);

	u->timer_fd = timerfd_create(CLOCK_MONOTONIC,
				     TFD_NONBLOCK | TFD_CLOEXEC);
	u->wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	u->tcp_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	u->epoll_fd = epoll_create1(EPOLL_CLOEXEC);
	if (u->timer_fd < 0 || u->wake_fd < 0 || u->tcp_fd < 0 ||
	    u->epoll_fd < 0)
		goto err_errno;

	struct itimerspec its = {
		.it_interval = { .tv_sec = 1 },
		.it_value = { .tv_sec = 1 },
	};

	if (timerfd_settime(u->timer_fd, 0, &its, NULL) < 0)
		goto err_errno;

	struct epoll_event ev = { .events = EPOLLIN };

	ev.data.fd = u->timer_fd;
	if (epoll_ctl(u->epoll_fd, EPOLL_CTL_ADD, u->timer_fd, &ev) < 0)
		goto err_errno;
	ev.data.fd = u->tcp_fd;
	if (epoll_ctl(u->epoll_fd, EPOLL_CTL_ADD, u->tcp_fd, &ev) < 0)
		goto err_errno;

	ret = udco_start_threads(u);
	if (ret)
		goto err;

	g_engine = dco;
	return 0;

err_errno:
	ret = -errno;
err:
	udco_free(dco);
	return ret;
}

/*
 * Stop the data plane: once this returns no thread sends or writes, so the
 * owned sockets may close.  In pipeline order: no more packets in, then the
 * workers finish what is queued (the peers are dead, so the drains drop
 * it), and nothing is left in flight.
 */
void udco_stop(struct ldco_context *dco)
{
	struct udco *u = dco->udco;

	if (!u || !u->locks_ready || atomic_load(&u->stopping))
		return;

	udco_rx_flush(dco);
	pthread_rwlock_wrlock(&u->lock);
	for (int i = 0; i < UDCO_MAX_PEERS; i++)
		if (u->peers[i])
			peer_put(peer_unlink(u, i));
	pthread_rwlock_unlock(&u->lock);

	atomic_store(&u->stopping, true);
	/* the tun reader may wait for TCP batches only this thread frees */
	pthread_mutex_lock(&u->pool_lock);
	pthread_cond_broadcast(&u->inflight_space);
	pthread_mutex_unlock(&u->pool_lock);
	if (u->tun_started) {
		wake_tun_reader(u);
		pthread_join(u->tun_thread, NULL);
	}
	pthread_mutex_lock(&u->cq_lock);
	u->cq_stop = true;
	pthread_cond_broadcast(&u->cq_cond);
	pthread_mutex_unlock(&u->cq_lock);
	for (int i = 0; i < u->nworkers; i++)
		pthread_join(u->workers[i].thread, NULL);
	tcp_hand_back(u); /* the peers are dead: frees them */
}

void udco_free(struct ldco_context *dco)
{
	struct udco *u = dco->udco;

	if (!u)
		return;

	if (u->locks_ready) {
		udco_stop(dco);
		while (u->rx_spare) {
			struct udco_pkt *pkt = u->rx_spare;

			u->rx_spare = pkt->next;
			free(pkt);
		}
		while (u->free_pkts) {
			struct udco_pkt *pkt = u->free_pkts;

			u->free_pkts = pkt->next;
			free(pkt);
		}
		while (u->free_batches) {
			struct udco_batch *b = u->free_batches;

			u->free_batches = b->next;
			free(b);
		}
		pthread_rwlock_destroy(&u->lock);
		pthread_mutex_destroy(&u->cq_lock);
		pthread_cond_destroy(&u->cq_cond);
		pthread_mutex_destroy(&u->pool_lock);
		pthread_cond_destroy(&u->inflight_space);
		pthread_mutex_destroy(&u->tcp_lock);
	}

	if (u->epoll_fd >= 0)
		close(u->epoll_fd);
	if (u->timer_fd >= 0)
		close(u->timer_fd);
	if (u->wake_fd >= 0)
		close(u->wake_fd);
	if (u->tcp_fd >= 0)
		close(u->tcp_fd);
	int tun_fd = atomic_load(&u->tun_fd);

	if (tun_fd >= 0)
		close(tun_fd); /* the tun device vanishes with the fd */
	if (g_engine == dco)
		g_engine = NULL;
	free(u);
	dco->udco = NULL;
}
