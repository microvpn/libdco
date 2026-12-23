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
 * and the socket drain are the platform's (udco_os.h): udco_linux.c,
 * udco_darwin.c and udco_win.c.
 *
 * Packets travel in batches of one peer's.  By default a batch is encrypted
 * and sent, or decrypted and delivered, where it is submitted, on the
 * caller's thread, and only one is open at a time, so the order is that of
 * one packet after the other.  With crypto workers (udco_pool.c) the same
 * steps run on their threads.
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

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include "udco_int.h"
#include "udco_pool.h"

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

static int peer_slot(const struct udco *u, uint32_t peer_id)
{
	for (int i = 0; i < UDCO_MAX_PEERS; i++)
		if (u->peers[i] && u->peers[i]->peer_id == peer_id)
			return i;
	return -1;
}

static struct udco_peer *peer_by_id(const struct udco *u, uint32_t peer_id)
{
	int i = peer_slot(u, peer_id);

	return i < 0 ? NULL : u->peers[i];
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

bool sockaddr_equal(const struct sockaddr *a, const struct sockaddr *b)
{
	const uint8_t *aip = NULL, *bip = NULL;
	in_port_t aport = 0, bport = 0;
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

	pool_remote_lock(p);
	if (!sockaddr_equal((const struct sockaddr *)&p->remote, src)) {
		memset(&p->remote, 0, sizeof(p->remote));
		memcpy(&p->remote, src, len);
		p->remote_len = len;
		p->float_pending = true;
	}
	pool_remote_unlock(p);
}

/* The lone peer, or NULL if there is not exactly one or it is no router.
 * A client/pull tunnel has a single upstream peer that routes every
 * destination beyond the directly-registered VPN addresses (pushed
 * subnets, redirect-gateway traffic, other clients behind the server); a
 * mesh peer, alone or not, is no such default router. */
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
	return only && only->router ? only : NULL;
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
		const struct udco_route *r = &u->routes[i];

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
/* Key slots                                                            */
/* ------------------------------------------------------------------ */

struct udco_key *key_get(struct udco_key *k)
{
	at_add(&k->refs, 1);
	return k;
}

/* Free what is secret of @k, wiping it */
static void key_wipe(struct udco_key *k)
{
	for (int i = 0; i < k->nctx; i++) {
		if (k->enc)
			EVP_CIPHER_CTX_free(k->enc[i]);
		if (k->dec)
			EVP_CIPHER_CTX_free(k->dec[i]);
	}
	free(k->enc);
	free(k->dec);
	OPENSSL_cleanse(k, sizeof(*k)); /* the nonce tails */
}

static void key_put(struct udco_key *k)
{
	if (!k || at_drop(&k->refs, 1) != 1)
		return;
	key_wipe(k);
	free(k);
}

struct udco_peer *peer_get(struct udco_peer *p)
{
	at_add(&p->refs, 1);
	return p;
}

void peer_put(struct udco_peer *p)
{
	if (at_drop(&p->refs, 1) != 1)
		return;
	key_put(p->keys[0]);
	key_put(p->keys[1]);
	pool_peer_free(p);
	free(p);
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

/* Bind cipher + key once; per-packet calls only reset the IV */
static EVP_CIPHER_CTX *ctx_new(const EVP_CIPHER *c, const uint8_t *key,
			       int enc)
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

static int key_new(struct udco_key **out, int nctx, int key_id,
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
	k->refs = 1;
	k->nctx = nctx;
	k->enc = calloc((size_t)nctx, sizeof(*k->enc));
	k->dec = calloc((size_t)nctx, sizeof(*k->dec));
	if (!k->enc || !k->dec)
		goto err;
	for (int i = 0; i < nctx; i++) {
		k->enc[i] = ctx_new(ec, ekey, 1);
		k->dec[i] = ctx_new(dc, dkey, 0);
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
/* Packets and batches                                                  */
/* ------------------------------------------------------------------ */

bool pkts_fill(struct udco *u, struct udco_pkt **pkts, int n)
{
	bool ok = true;

	pool_mem_lock(u);
	for (int i = 0; i < n && u->free_pkts; i++) {
		if (pkts[i])
			continue;
		pkts[i] = u->free_pkts;
		u->free_pkts = pkts[i]->next;
		u->n_free_pkts--;
	}
	if (u->n_free_pkts < u->idle_pkts)
		u->idle_pkts = u->n_free_pkts;
	pool_mem_unlock(u);

	for (int i = 0; i < n; i++)
		if (!pkts[i] && !(pkts[i] = malloc(sizeof(*pkts[i]))))
			ok = false;
	return ok;
}

/* Wipe and free the packets in @list */
static void pkts_free(struct udco_pkt *list)
{
	while (list) {
		struct udco_pkt *next = list->next;

		OPENSSL_cleanse(list, sizeof(*list));
		free(list);
		list = next;
	}
}

/* Free packets kept; past it a burst's memory goes back at once, and what
 * is not used for a second with pkts_trim()
 */
#define UDCO_PKTS_KEEP 4096

void pkts_put(struct udco *u, struct udco_pkt **pkts, int n)
{
	struct udco_pkt *trim = NULL;

	pool_mem_lock(u);
	for (int i = 0; i < n; i++) {
		struct udco_pkt **list = &u->free_pkts;

		if (!pkts[i])
			continue;
		if (u->n_free_pkts >= UDCO_PKTS_KEEP)
			list = &trim;
		else
			u->n_free_pkts++;
		pkts[i]->next = *list;
		*list = pkts[i];
	}
	pool_mem_unlock(u);

	pkts_free(trim);
}

static void batches_free(struct udco_batch *list)
{
	while (list) {
		struct udco_batch *next = list->next;

		free(list);
		list = next;
	}
}

/* Free the packets, and once all go the batches, unused since the last tick */
static void pkts_trim(struct udco *u)
{
	struct udco_batch *batches = NULL;
	struct udco_pkt *trim = NULL;

	pool_mem_lock(u);
	for (; u->idle_pkts > 0; u->idle_pkts--) {
		struct udco_pkt *pkt = u->free_pkts;

		u->free_pkts = pkt->next;
		u->n_free_pkts--;
		pkt->next = trim;
		trim = pkt;
	}
	u->idle_pkts = u->n_free_pkts;
	if (!u->free_pkts) {
		batches = u->free_batches;
		u->free_batches = NULL;
	}
	pool_mem_unlock(u);

	pkts_free(trim);
	batches_free(batches);
}

/* A packet for the caller's thread, or NULL */
static struct udco_pkt *pkt_get(struct udco *u)
{
	struct udco_pkt *pkt;

	if (!u->spare) {
		struct udco_pkt *pkts[UDCO_BATCH] = { 0 };

		pkts_fill(u, pkts, UDCO_BATCH);
		for (int i = 0; i < UDCO_BATCH; i++) {
			if (!pkts[i])
				continue;
			pkts[i]->next = u->spare;
			u->spare = pkts[i];
		}
	}
	pkt = u->spare;
	if (pkt)
		u->spare = pkt->next;
	return pkt;
}

static void pkt_unget(struct udco *u, struct udco_pkt *pkt)
{
	pkt->next = u->spare;
	u->spare = pkt;
}

/* An empty batch for @p under @k, which may come later: takes a reference on
 * both
 */
static struct udco_batch *batch_new(struct udco *u, struct udco_peer *p,
				    struct udco_key *k, bool tx)
{
	struct udco_batch *b;

	pool_mem_lock(u);
	b = u->free_batches;
	if (b)
		u->free_batches = b->next;
	pool_mem_unlock(u);
	if (!b && !(b = malloc(sizeof(*b))))
		return NULL;
	*b = (struct udco_batch){ .peer = peer_get(p),
				  .key = k ? key_get(k) : NULL, .tx = tx };
	return b;
}

void batch_unkey(struct udco_batch *b)
{
	key_put(b->key);
	key_put(b->key2);
	b->key = b->key2 = NULL;
}

void batch_free(struct udco *u, struct udco_batch *b)
{
	bool kick;

	pkts_put(u, b->pkts, b->n);
	batch_unkey(b);
	peer_put(b->peer);
	pool_mem_lock(u);
	kick = pool_uncharge(u, b);
	b->next = u->free_batches;
	u->free_batches = b;
	pool_mem_unlock(u);
	if (kick)
		pool_kick(u);
}

/* To the workers, or all of its way here */
static void batch_submit(struct udco *u, struct udco_batch *b)
{
	if (u->pool) {
		pool_submit(u, b);
		return;
	}
	if (b->tx) {
		batch_stamp(b);
		batch_crypt(b, 0);
		batch_send(u, b);
	} else {
		batch_crypt(b, 0);
		batch_receive(u, b, false);
	}
	batch_free(u, b);
}

/* Close and submit the batch opened @i-th.  It leaves @st first: a callback
 * may come back here
 */
static void stage_submit(struct udco *u, struct udco_stage *st, int i)
{
	struct udco_batch *b = st->open[i];

	st->n--;
	memmove(&st->open[i], &st->open[i + 1],
		(size_t)(st->n - i) * sizeof(st->open[0]));
	batch_submit(u, b);
}

static void stage_flush(struct udco *u, struct udco_stage *st)
{
	while (st->n)
		stage_submit(u, st, 0);
}

/* The open batch of @st that @p's next packet, under @k, joins; NULL if out
 * of memory.  A full one is submitted, and so is the oldest when there is no
 * room for one more: with room for one, packets of all peers keep their order
 */
static struct udco_batch *stage_batch(struct udco *u, struct udco_stage *st,
				      struct udco_peer *p, struct udco_key *k,
				      bool tx)
{
	struct udco_batch *b;

	for (int i = 0; i < st->n; i++) {
		b = st->open[i];
		if (b->peer != p)
			continue;
		if (b->n < UDCO_BATCH &&
		    (b->key == k || (!tx && (!b->key2 || b->key2 == k))))
			return b;
		stage_submit(u, st, i);
		break;
	}
	if (st->n == st->max)
		stage_submit(u, st, 0);
	b = batch_new(u, p, k, tx);
	if (b)
		st->open[st->n++] = b;
	return b;
}

void batch_stamp(struct udco_batch *b)
{
	uint64_t id = at_take(&b->key->tx_ctr, (uint64_t)b->n);

	for (int i = 0; i < b->n; i++) {
		/* 32-bit id space exhausted: the key is dead */
		if (++id > UINT32_MAX)
			b->pkts[i]->len = -1;
		b->pkts[i]->pktid = (uint32_t)id;
	}
}

/* ------------------------------------------------------------------ */
/* Crypto                                                               */
/* ------------------------------------------------------------------ */

/* cppcheck-suppress constParameterPointer ; in place */
static int pkt_encrypt(const struct udco_key *k, int w, uint32_t tx_id,
		       struct udco_pkt *pkt)
{
	EVP_CIPHER_CTX *ctx = k->enc[w];
	uint8_t *out = pkt_wire(pkt), *pt = pkt_plain(pkt);
	uint8_t *tag = out + UDCO_OP_SIZE + UDCO_PKTID_SIZE;
	uint8_t iv[UDCO_NONCE_SIZE];
	int outl = 0, finl = 0;

	/* header: op word + packet id; AAD covers exactly these 8 bytes */
	put_be32(out, ((uint32_t)UDCO_OP_DATA_V2 << 27) |
			      ((uint32_t)k->key_id << 24) | (tx_id & 0xFFFFFF));
	put_be32(out + UDCO_OP_SIZE, pkt->pktid);

	/* nonce = packet id ‖ enc nonce tail */
	put_be32(iv, pkt->pktid);
	memcpy(iv + UDCO_PKTID_SIZE, k->enc_tail, LDCO_NONCE_TAIL_SIZE);

	if (EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, iv) != 1 ||
	    EVP_EncryptUpdate(ctx, NULL, &outl, out,
			      UDCO_OP_SIZE + UDCO_PKTID_SIZE) != 1 ||
	    EVP_EncryptUpdate(ctx, pt, &outl, pt, pkt->len) != 1 ||
	    EVP_EncryptFinal_ex(ctx, pt + outl, &finl) != 1 ||
	    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, UDCO_TAG_SIZE,
				tag) != 1)
		return -1;
	return pkt->len + UDCO_HDR_SIZE;
}

/* cppcheck-suppress constParameterPointer ; in place */
static int pkt_decrypt(const struct udco_key *k, int w, struct udco_pkt *pkt)
{
	EVP_CIPHER_CTX *ctx = k->dec[w];
	uint8_t *in = pkt_wire(pkt), *ct = pkt_plain(pkt);
	uint8_t *tag = in + UDCO_OP_SIZE + UDCO_PKTID_SIZE;
	uint8_t iv[UDCO_NONCE_SIZE];
	int outl = 0, finl = 0;

	/* nonce = wire packet id ‖ dec nonce tail; AAD = op ‖ packet id */
	memcpy(iv, in + UDCO_OP_SIZE, UDCO_PKTID_SIZE);
	memcpy(iv + UDCO_PKTID_SIZE, k->dec_tail, LDCO_NONCE_TAIL_SIZE);

	if (EVP_DecryptInit_ex(ctx, NULL, NULL, NULL, iv) != 1 ||
	    EVP_DecryptUpdate(ctx, NULL, &outl, in,
			      UDCO_OP_SIZE + UDCO_PKTID_SIZE) != 1 ||
	    EVP_DecryptUpdate(ctx, ct, &outl, ct, pkt->len - UDCO_HDR_SIZE) !=
		    1 ||
	    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, UDCO_TAG_SIZE,
				tag) != 1 ||
	    EVP_DecryptFinal_ex(ctx, ct + outl, &finl) != 1)
		return -1; /* authentication failure */
	return outl + finl;
}

void batch_crypt(struct udco_batch *b, int w)
{
	for (int i = 0; i < b->n; i++) {
		struct udco_pkt *pkt = b->pkts[i];

		if (pkt->len < 0)
			continue;
		pkt->len = b->tx ? pkt_encrypt(b->key, w, b->peer->tx_id, pkt) :
				   pkt_decrypt(pkt->alt ? b->key2 : b->key, w,
					       pkt);
	}
}

/* ------------------------------------------------------------------ */
/* TX path: send encrypted packets to a peer                            */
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
		at_add(&p->stats.link_tx_packets, 1);
		at_add(&p->stats.link_tx_bytes, (uint64_t)len);
	}
	return 0;
}

/* cppcheck-suppress constParameterPointer ; a filter may change it */
static int pkt_xmit(struct udco_peer *p, struct udco_pkt *pkt)
{
	struct ldco_socket *s = p->sock;
	uint8_t *out = pkt_wire(pkt);
	size_t outlen = (size_t)pkt->len;
	struct sockaddr_storage remote;
	struct ldco_wire_pkt wp;

	pool_remote_lock(p);
	socklen_t dstlen = p->remote_len;

	memcpy(&remote, &p->remote, dstlen);
	pool_remote_unlock(p);

	const struct sockaddr *dst = (const struct sockaddr *)&remote;

	s->carried = true;
	if (s->wire.tx) {
		memset(&wp, 0, sizeof(wp));
		wp.data = out;
		wp.len = outlen;
		wp.headroom = LDCO_WIRE_MAX_OVERHEAD;
		wp.tailroom = sizeof(pkt->buf) - LDCO_WIRE_MAX_OVERHEAD - outlen;
		memcpy(&wp.addr, &remote, dstlen);
		wp.addrlen = dstlen;
		wp.sock = s;
		wp.is_data = 1;
		wp.peer_id = p->peer_id;
		switch (wire_tx(s, &wp, pkt->buf, sizeof(pkt->buf), outlen)) {
		case LDCO_WIRE_PASS:
			out = wp.data;
			outlen = wp.len;
			dst = (const struct sockaddr *)&wp.addr;
			dstlen = wp.addrlen;
			break;
		case LDCO_WIRE_STOLEN:
			/* counted when the filter sends it */
			at_store(&p->last_tx, now_sec());
			return 0;
		default:
			return -ENOBUFS;
		}
	}

	/* over TCP, onto the send queue control packets share */
	if (udco_wire_xmit(s->dco, s, p->peer_id, out, outlen, dst, dstlen) < 0)
		return -ENOBUFS;
	at_store(&p->last_tx, now_sec());
	return 0;
}

void batch_send(struct udco *u, struct udco_batch *b)
{
	struct udco_peer *p = b->peer;
	bool dead = at_load(&p->dead);

	(void)u;
	/* no further once a filter's tx deletes the peer */
	for (int i = 0; i < b->n && at_load(&p->dead) == dead; i++) {
		struct udco_pkt *pkt = b->pkts[i];

		if (pkt->len < 0 || pkt_xmit(p, pkt) < 0 || b->keepalive)
			continue;
		at_add(&p->stats.vpn_tx_packets, 1);
		at_add(&p->stats.vpn_tx_bytes,
		       (uint64_t)(pkt->len - UDCO_HDR_SIZE));
	}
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

struct udco_peer *tx_route(struct udco *u, const uint8_t *pkt, size_t len)
{
	struct udco_peer *p = NULL;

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
	return p ? p : sole_peer(u);
}

/* The key a TX batch of @p starts with.  The workers' queue gives it one, so
 * that a key deleted before that is not in use
 */
static struct udco_key *tx_key(const struct udco *u, const struct udco_peer *p)
{
	return u->pool ? NULL : p->keys[LDCO_KEY_SLOT_PRIMARY];
}

bool tx_stage(struct udco *u, struct udco_stage *st, struct udco_peer *p,
	      struct udco_pkt *pkt)
{
	struct udco_batch *b = stage_batch(u, st, p, tx_key(u, p), true);

	if (!b)
		return false;
	snat_tx(p, pkt_plain(pkt), (size_t)pkt->len);
	b->pkts[b->n++] = pkt;
	return true;
}

void udco_tun_tx(struct ldco_context *dco, const uint8_t *data, size_t len)
{
	struct udco *u = dco->udco;
	struct udco_peer *p;
	struct udco_pkt *pkt;

	if (len < 1 || len > UDCO_MAX_PKT)
		return;
	p = tx_route(u, data, len);
	if (!p || !p->keys[LDCO_KEY_SLOT_PRIMARY])
		return; /* no route to a peer, or no key: drop */
	pkt = pkt_get(u);
	if (!pkt)
		return;
	memcpy(pkt_plain(pkt), data, len);
	pkt->len = (int)len;

	/* what a filter does may change where the next packet goes */
	bool now = p->sock->wire.tx && !u->pool;

	if (!tx_stage(u, &u->tx, p, pkt))
		pkt_unget(u, pkt);
	else if (now)
		stage_flush(u, &u->tx);
}

void udco_tun_tx_end(struct ldco_context *dco)
{
	stage_flush(dco->udco, &dco->udco->tx);
}

/* ------------------------------------------------------------------ */
/* RX path: one P_DATA datagram handed in by the API consumer           */
/* ------------------------------------------------------------------ */

int udco_rx(struct ldco_context *dco, int socket_fd, const uint8_t *data,
	    size_t len, const struct sockaddr *src, socklen_t srclen)
{
	struct udco *u = dco->udco;

	if (len < UDCO_HDR_SIZE || len - UDCO_HDR_SIZE > UDCO_MAX_PKT)
		return -EINVAL;

	uint32_t op = get_be32(data);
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

	struct udco_pkt *pkt = pkt_get(u);

	if (!pkt)
		return -ENOMEM;

	struct udco_batch *b = stage_batch(u, &u->rx, p, k, false);

	if (!b) {
		pkt_unget(u, pkt);
		return -ENOMEM;
	}
	memcpy(pkt_wire(pkt), data, len);
	pkt->len = (int)len;
	pkt->pktid = get_be32(data + UDCO_OP_SIZE);
	pkt->sockfd = socket_fd;
	pkt->srclen = 0;
	if (src && (size_t)srclen <= sizeof(pkt->src)) {
		memcpy(&pkt->src, src, srclen);
		pkt->srclen = srclen;
	}
	pkt->alt = b->key != k;
	if (pkt->alt && !b->key2)
		b->key2 = key_get(k);
	b->pkts[b->n++] = pkt;
	/* the packet interface's callback comes before the next packet */
	if (!u->pool && udco_os_tun_sync(u->os))
		stage_flush(u, &u->rx);
	return 0;
}

void udco_rx_flush(struct ldco_context *dco)
{
	stage_flush(dco->udco, &dco->udco->rx);
}

void udco_sock_settle(struct ldco_context *dco, const struct ldco_socket *s)
{
	udco_rx_flush(dco);
	pool_settle_sock(dco->udco, s, NULL);
}

bool udco_ctl_settle(struct ldco_context *dco, const struct ldco_socket *s,
		     const struct sockaddr *src)
{
	udco_rx_flush(dco);
	pool_settle_sock(dco->udco, s, src);
	return !s->closing; /* a packet interface callback may close it */
}

/* Whether decrypted @pkt of @p, under @k, goes on to the tun */
static bool rx_accept(struct udco *u, struct udco_peer *p, struct udco_key *k,
		      struct udco_pkt *pkt, time_t now)
{
	uint8_t *plain = pkt_plain(pkt);
	size_t plen = (size_t)pkt->len;

	if (replay_check(k, pkt->pktid) < 0)
		return false;

	/* any authenticated packet refreshes the keepalive deadline */
	at_store(&p->last_rx, now);
	/* TX goes out of the peer's socket: ignore sources seen on another */
	if (pkt->sockfd == p->sockfd && pkt->srclen)
		peer_update_remote(p, (const struct sockaddr *)&pkt->src,
				   pkt->srclen);
	at_add(&p->stats.link_rx_packets, 1);
	at_add(&p->stats.link_rx_bytes, plen + UDCO_HDR_SIZE);

	/* keepalive: consumed here, never delivered to the tun */
	if (plen == UDCO_KEEPALIVE_SIZE &&
	    memcmp(plain, udco_keepalive_msg, UDCO_KEEPALIVE_SIZE) == 0)
		return false;

	if (plen < 1)
		return false;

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
		return false;
	if (u->dco->mode == LDCO_MODE_MP) {
		if (owner && owner != p)
			return false; /* source served by a different peer */
		if (!owner && sole_peer(u) != p)
			return false; /* mesh: unroutable source */
	}

	if (!udco_os_tun_up(u->os))
		return false; /* no tun attached (yet) */

	snat_rx(p, plain, plen);
	return true;
}

static void rx_write(struct udco *u, struct udco_peer *p, struct udco_pkt *pkt)
{
	if (udco_os_tun_write(u->os, pkt_plain(pkt), (size_t)pkt->len) < 0)
		return;
	at_add(&p->stats.vpn_rx_packets, 1);
	at_add(&p->stats.vpn_rx_bytes, (uint64_t)pkt->len);
}

void batch_receive(struct udco *u, struct udco_batch *b, bool hold)
{
	time_t now = now_sec();

	for (int i = 0; i < b->n; i++) {
		struct udco_pkt *pkt = b->pkts[i];

		if (pkt->len < 0)
			continue;
		if (!rx_accept(u, b->peer, pkt->alt ? b->key2 : b->key, pkt,
			       now))
			pkt->len = -1;
		else if (!hold)
			rx_write(u, b->peer, pkt);
	}
}

void batch_deliver(struct udco *u, struct udco_batch *b)
{
	struct udco_peer *p = b->peer;

	/* a packet interface callback may delete the peer */
	for (int i = 0; i < b->n && (b->keep || !at_load(&p->dead)); i++)
		if (b->pkts[i]->len >= 0)
			rx_write(u, p, b->pkts[i]);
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

/* Hold back the workers from the peer table and what it leads to, to change
 * it.  What came in before the change is judged before it.
 */
static void table_lock(struct udco *u)
{
	stage_flush(u, &u->rx);
	pool_rx_wait(u);
	pool_wrlock(u);
}

static void table_unlock(struct udco *u)
{
	pool_wrunlock(u);
}

/* Take the peer in slot @i out: its keys, and the routes that point to it.
 * What is queued for it goes out, if need be after a @wait for its socket.
 */
static void peer_release(struct udco *u, int i, bool wait)
{
	struct udco_peer *p = u->peers[i];

	table_lock(u);
	u->peers[i] = NULL;
	purge_routes(u, p->peer_id);
	at_store(&p->dead, true);
	table_unlock(u);
	pool_peer_gone(u, p, wait);
	peer_put(p);
}

static bool peer_expired(const struct udco_peer *p, time_t now)
{
	return p->keepalive_timeout > 0 &&
	       now - at_load(&p->last_rx) >= p->keepalive_timeout;
}

static void keepalive_send(struct udco *u, struct udco_peer *p)
{
	struct udco_pkt *pkt = pkt_get(u);
	struct udco_batch *b;

	if (!pkt)
		return;
	b = batch_new(u, p, tx_key(u, p), true);
	if (!b) {
		pkt_unget(u, pkt);
		return;
	}
	memcpy(pkt_plain(pkt), udco_keepalive_msg, UDCO_KEEPALIVE_SIZE);
	pkt->len = UDCO_KEEPALIVE_SIZE;
	b->pkts[b->n++] = pkt;
	b->keepalive = true;
	batch_submit(u, b);
}

/* The tick of @p, in slot @i, which the caller holds a reference on */
static void peer_tick(struct udco *u, int i, struct udco_peer *p, time_t now)
{
	struct ldco_context *dco = u->dco;

	if (peer_expired(p, now)) {
		uint32_t peer_id = p->peer_id;

		/* what the workers have of it may be news from the peer */
		pool_settle(u, p, true);
		if (p->dead || !peer_expired(p, now))
			return;

		/* clear the slot BEFORE the callback, like the
		 * kernel, whose notification also follows removal
		 */
		peer_release(u, i, false);
		ldco_sock_peer_gone(dco, peer_id);
		if (dco->cbs.peer_del)
			dco->cbs.peer_del(peer_id, LDCO_DEL_PEER_REASON_EXPIRED,
					  dco->user_data);
		return;
	}

	/* Reported here, as callbacks only fire from event
	 * processing and RX runs outside it.
	 */
	struct sockaddr_storage addr;
	socklen_t addrlen = 0;

	pool_remote_lock(p);
	if (p->float_pending) {
		p->float_pending = false;
		addr = p->remote;
		addrlen = p->remote_len;
	}
	pool_remote_unlock(p);
	if (addrlen && dco->cbs.peer_float) {
		pool_settle(u, p, true); /* the callback may delete it */
		if (p->dead)
			return;
		dco->cbs.peer_float(p->peer_id, (struct sockaddr *)&addr,
				    addrlen, dco->user_data);
		if (p->dead)
			return;
	}

	/* Fired from the timer so the callback may rekey or delete
	 * the peer.
	 */
	struct udco_key *k = p->keys[LDCO_KEY_SLOT_PRIMARY];

	if (k && at_load(&k->tx_ctr) >= UDCO_PKTID_WARN && !k->swap_notified &&
	    dco->cbs.key_swap_needed) {
		uint8_t key_id = k->key_id;

		k->swap_notified = true;
		pool_settle(u, p, true);
		if (p->dead)
			return;
		dco->cbs.key_swap_needed(p->peer_id, key_id, dco->user_data);
		if (p->dead)
			return;
	}

	if (p->keepalive_interval > 0 && p->keys[LDCO_KEY_SLOT_PRIMARY] &&
	    now - at_load(&p->last_tx) >= p->keepalive_interval)
		keepalive_send(u, p);
}

void udco_timer_tick(struct ldco_context *dco)
{
	struct udco *u = dco->udco;
	time_t now = now_sec();

	pkts_trim(u);
	udco_rx_flush(dco); /* it may be news from a peer that is due */
	for (int i = 0; i < UDCO_MAX_PEERS; i++) {
		struct udco_peer *p = u->peers[i];

		if (!p)
			continue;
		peer_get(p);
		peer_tick(u, i, p, now);
		peer_put(p);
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

/* 0, or -ECHILD in a fork()ed child: the workers stayed with its parent, and
 * so did whoever holds the locks
 */
int udco_usable(const struct ldco_context *dco)
{
	return dco->udco && pool_forked(dco->udco) ? -ECHILD : 0;
}

int udco_new_peer(struct ldco_context *dco, uint32_t peer_id, uint32_t tx_id,
		  uint32_t rx_id, struct ldco_socket *sock,
		  const struct sockaddr *remote,
		  const struct in_addr *vpn_ipv4, const struct in6_addr *vpn_ipv6)
{
	struct udco *u = dco->udco;
	struct udco_peer *p;
	int socket_fd = sock->fd;
	int slot = -1, ret = udco_usable(dco);

	if (ret < 0)
		return ret;
	if (peer_by_id(u, peer_id))
		return -EEXIST;

	for (int i = 0; i < UDCO_MAX_PEERS; i++) {
		const struct udco_peer *t = u->peers[i];

		/* same (rx_id, socket) as an existing peer would make one
		 * of the two unreachable — reject, like the kernel
		 */
		if (t && t->rx_id == rx_id && t->sockfd == socket_fd)
			return -EEXIST;
		if (!t && slot < 0)
			slot = i;
	}
	if (slot < 0)
		return -ENOSPC;

	p = calloc(1, sizeof(*p));
	if (!p)
		return -ENOMEM;

	/* A TCP peer is sent through its connection's send queue and needs
	 * no remote address; a UDP peer is sent with sendto() and must have
	 * one (ldco_new_peer() checked both).
	 */
	p->refs = 1;
	p->peer_id = peer_id;
	p->tx_id = tx_id & 0xFFFFFF;
	p->rx_id = rx_id & 0xFFFFFF;
	p->sockfd = socket_fd;
	p->sock = sock;
	p->is_tcp = sock->kind == LDCO_SOCK_TCP;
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
	ret = pool_peer_new(u, p);
	if (ret < 0) {
		free(p);
		return ret;
	}
	table_lock(u);
	u->peers[slot] = p;
	table_unlock(u);
	return 0;
}

/* cppcheck-suppress constParameterPointer ; it changes @dco's peer */
int udco_set_peer(struct ldco_context *dco, uint32_t peer_id,
		  int keepalive_interval, int keepalive_timeout)
{
	struct udco_peer *p = peer_by_id(dco->udco, peer_id);

	if (udco_usable(dco) < 0)
		return -ECHILD;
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
	struct udco *u = dco->udco;
	struct udco_peer *p = peer_by_id(u, peer_id);

	if (udco_usable(dco) < 0)
		return -ECHILD;
	if (!p)
		return -ENOENT;
	udco_rx_flush(dco); /* what it received comes first */
	pool_settle(u, p, false);
	peer_release(u, peer_slot(u, peer_id), true);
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
	memcpy(net, addr, alen);
	int full = prefixlen / 8, rem = prefixlen % 8;

	if (rem)
		net[full++] &= (uint8_t)(0xFF << (8 - rem));
	for (int i = full; i < alen; i++)
		net[i] = 0;
	return 0;
}

static bool route_is(const struct udco_route *r, int family,
		     const uint8_t *net, int prefixlen)
{
	return r->used && r->family == family && r->prefixlen == prefixlen &&
	       memcmp(r->addr, net, family == AF_INET ? 4 : 16) == 0;
}

int udco_route_add(struct ldco_context *dco, uint32_t peer_id, int family,
		   const uint8_t *addr, int prefixlen)
{
	struct udco *u = dco->udco;
	int alen = family == AF_INET ? 4 : 16;
	uint8_t net[16];
	int free_slot = -1, ret = udco_usable(dco);

	if (ret < 0)
		return ret;
	if (!peer_by_id(u, peer_id))
		return -ENOENT;
	ret = route_net(family, addr, prefixlen, net);
	if (ret)
		return ret;

	/* replace an existing identical prefix, else take a free slot */
	for (int i = 0; i < UDCO_MAX_ROUTES; i++) {
		struct udco_route *r = &u->routes[i];

		if (route_is(r, family, net, prefixlen)) {
			table_lock(u);
			r->peer_id = peer_id;
			table_unlock(u);
			return 0;
		}
		if (!r->used && free_slot < 0)
			free_slot = i;
	}
	if (free_slot < 0)
		return -ENOSPC;

	struct udco_route *r = &u->routes[free_slot];

	table_lock(u);
	r->used = true;
	r->family = (uint8_t)family;
	memcpy(r->addr, net, alen);
	r->prefixlen = (uint8_t)prefixlen;
	r->peer_id = peer_id;
	table_unlock(u);
	return 0;
}

int udco_route_del(struct ldco_context *dco, uint32_t peer_id, int family,
		   const uint8_t *addr, int prefixlen)
{
	struct udco *u = dco->udco;
	uint8_t net[16];
	int ret = udco_usable(dco);

	if (!ret)
		ret = route_net(family, addr, prefixlen, net);
	if (ret)
		return ret;
	/* only @peer_id's: the prefix may serve another peer by now */
	for (int i = 0; i < UDCO_MAX_ROUTES; i++) {
		struct udco_route *r = &u->routes[i];

		if (route_is(r, family, net, prefixlen) &&
		    r->peer_id == peer_id) {
			table_lock(u);
			r->used = false;
			table_unlock(u);
			return 0;
		}
	}
	return -ENOENT;
}

int udco_peer_set_router(struct ldco_context *dco, uint32_t peer_id,
			 bool router)
{
	struct udco_peer *p = peer_by_id(dco->udco, peer_id);

	if (udco_usable(dco) < 0)
		return -ECHILD;
	if (!p)
		return -ENOENT;
	table_lock(dco->udco);
	p->router = router;
	table_unlock(dco->udco);
	return 0;
}

int udco_peer_set_snat(struct ldco_context *dco, uint32_t peer_id, int family,
		       const uint8_t *local, const uint8_t *peer)
{
	struct udco_peer *p = peer_by_id(dco->udco, peer_id);
	size_t alen = family == AF_INET ? 4 : 16;

	if (udco_usable(dco) < 0)
		return -ECHILD;
	if (!p)
		return -ENOENT;
	if (family != AF_INET && family != AF_INET6)
		return -EINVAL;

	bool on = local && peer && memcmp(local, peer, alen) != 0;

	table_lock(dco->udco);
	if (family == AF_INET) {
		p->snat4 = on;
		if (on) {
			memcpy(&p->snat4_local, local, alen);
			memcpy(&p->snat4_peer, peer, alen);
		}
	} else {
		p->snat6 = on;
		if (on) {
			memcpy(&p->snat6_local, local, alen);
			memcpy(&p->snat6_peer, peer, alen);
		}
	}
	table_unlock(dco->udco);
	return 0;
}

static void stats_report(struct ldco_context *dco, const struct udco_peer *p)
{
	const struct ldco_peer_stats *from = &p->stats;
	const struct ldco_peer_stats st = {
		.link_rx_bytes = at_load(&from->link_rx_bytes),
		.link_tx_bytes = at_load(&from->link_tx_bytes),
		.link_rx_packets = at_load(&from->link_rx_packets),
		.link_tx_packets = at_load(&from->link_tx_packets),
		.vpn_rx_bytes = at_load(&from->vpn_rx_bytes),
		.vpn_tx_bytes = at_load(&from->vpn_tx_bytes),
		.vpn_rx_packets = at_load(&from->vpn_rx_packets),
		.vpn_tx_packets = at_load(&from->vpn_tx_packets),
	};

	if (dco->cbs.peer_stats)
		dco->cbs.peer_stats(p->peer_id, &st, dco->user_data);
}

int udco_get_peer_stats(struct ldco_context *dco, uint32_t peer_id)
{
	const struct udco_peer *p = peer_by_id(dco->udco, peer_id);

	if (udco_usable(dco) < 0)
		return -ECHILD;
	if (!p)
		return -ENOENT;
	udco_rx_flush(dco);
	stats_report(dco, p);
	return 0;
}

int udco_get_all_peer_stats(struct ldco_context *dco)
{
	const struct udco *u = dco->udco;

	if (udco_usable(dco) < 0)
		return -ECHILD;
	udco_rx_flush(dco);
	for (int i = 0; i < UDCO_MAX_PEERS; i++)
		if (u->peers[i])
			stats_report(dco, u->peers[i]);
	return 0;
}

/* ------------------------------------------------------------------ */
/* Key management                                                       */
/* ------------------------------------------------------------------ */

/* Put @k, or NULL, in @p's @slot.  The key there is wiped on return, once what
 * came before is decrypted or sent under it.
 */
static void key_replace(struct udco *u, struct udco_peer *p,
			ldco_key_slot_t slot, struct udco_key *k)
{
	struct udco_key *old = p->keys[slot];

	stage_flush(u, &u->rx);
	pool_tx_lock(p);
	p->keys[slot] = k;
	pool_tx_unlock(p);
	pool_key_gone(u, p, old);
	key_put(old);
}

int udco_new_key(struct ldco_context *dco, uint32_t peer_id, int key_id,
		 ldco_key_slot_t slot, ldco_cipher_t cipher,
		 const uint8_t *encrypt_key, size_t encrypt_key_len,
		 const uint8_t *encrypt_nonce_tail, const uint8_t *decrypt_key,
		 size_t decrypt_key_len, const uint8_t *decrypt_nonce_tail)
{
	struct udco *u = dco->udco;
	struct udco_peer *p = peer_by_id(u, peer_id);
	struct udco_key *k;
	int ret = udco_usable(dco);

	if (ret < 0)
		return ret;
	if (!p)
		return -ENOENT;
	if (slot != LDCO_KEY_SLOT_PRIMARY && slot != LDCO_KEY_SLOT_SECONDARY)
		return -EINVAL;
	ret = key_new(&k, u->nctx, key_id, cipher, encrypt_key, encrypt_key_len,
		      encrypt_nonce_tail, decrypt_key, decrypt_key_len,
		      decrypt_nonce_tail);
	if (ret < 0)
		return ret;
	key_replace(u, p, slot, k);
	return 0;
}

/* cppcheck-suppress constParameterPointer ; it changes @dco's peer */
int udco_swap_keys(struct ldco_context *dco, uint32_t peer_id)
{
	struct udco_peer *p = peer_by_id(dco->udco, peer_id);
	struct udco_key *tmp;

	if (udco_usable(dco) < 0)
		return -ECHILD;
	if (!p)
		return -ENOENT;
	pool_tx_lock(p);
	tmp = p->keys[LDCO_KEY_SLOT_PRIMARY];
	p->keys[LDCO_KEY_SLOT_PRIMARY] = p->keys[LDCO_KEY_SLOT_SECONDARY];
	p->keys[LDCO_KEY_SLOT_SECONDARY] = tmp;
	pool_tx_unlock(p);
	return 0;
}

int udco_del_key(struct ldco_context *dco, uint32_t peer_id,
		 ldco_key_slot_t slot)
{
	struct udco_peer *p = peer_by_id(dco->udco, peer_id);

	if (udco_usable(dco) < 0)
		return -ECHILD;
	if (!p)
		return -ENOENT;
	if (slot != LDCO_KEY_SLOT_PRIMARY && slot != LDCO_KEY_SLOT_SECONDARY)
		return -EINVAL;
	key_replace(dco->udco, p, slot, NULL);
	return 0;
}

/* ------------------------------------------------------------------ */
/* Lifecycle                                                            */
/* ------------------------------------------------------------------ */

struct udco_os *udco_os_of(const struct ldco_context *dco)
{
	return dco->udco->os;
}

bool udco_threaded(const struct ldco_context *dco)
{
	return dco->udco->pool != NULL;
}

int udco_init(struct ldco_context *dco)
{
	struct udco *u = calloc(1, sizeof(*u));
	int ret;

	if (!u)
		return -ENOMEM;
	dco->udco = u;
	u->dco = dco;
	u->nctx = u->tx.max = u->rx.max = 1;
	u->txb = calloc(1, sizeof(*u->txb));
	ret = u->txb ? pool_new(u) : -ENOMEM;
	if (ret == 0)
		ret = udco_os_init(dco, &u->os);
	if (ret == 0) {
		u->next_tick = u->armed = os_now_ms() + 1000;
		udco_os_arm(u->os, 1000);
		ret = pool_start(u);
	}
	if (ret < 0)
		udco_free(dco);
	return ret;
}

void udco_stop(struct ldco_context *dco)
{
	pool_stop(dco->udco);
}

void udco_free(struct ldco_context *dco)
{
	struct udco *u = dco->udco;

	if (!u)
		return;
	pool_stop(u);
	udco_os_free(dco, u->os);
	dco->udco = NULL;
	if (pool_forked(u)) {
		/* a worker may have been half-way through anything else */
		for (int i = 0; i < UDCO_MAX_PEERS; i++)
			for (int k = 0; u->peers[i] && k < 2; k++)
				if (u->peers[i]->keys[k])
					key_wipe(u->peers[i]->keys[k]);
		return;
	}
	for (int i = 0; i < UDCO_MAX_PEERS; i++)
		if (u->peers[i])
			peer_put(u->peers[i]);
	pool_free(u);
	pkts_free(u->spare);
	pkts_free(u->free_pkts);
	batches_free(u->free_batches);
	free(u->txb);
	free(u);
}

void udco_flush(struct ldco_context *dco)
{
	udco_tun_tx_end(dco);
	udco_rx_flush(dco);
	udp_batch_flush(dco->udco->txb);
	udco_os_flush(dco->udco->os);
}
