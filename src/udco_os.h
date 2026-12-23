/* SPDX-License-Identifier: MPL-2.0 */
/*
 * libdco — udco's platform half (udco_linux.c, udco_darwin.c,
 * udco_win.c): the tun, the timer and the socket drain, and what udco.c
 * gives it back
 *
 * Copyright (C) 2025-2026 Clavenza Srl
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Antonio Quartulli <antonio@clavenza.it>
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#ifndef UDCO_OS_H
#define UDCO_OS_H

#include "ldco_private.h"

/* DATA_V2 header (mirrors drivers/net/ovpn/proto.h) */
#define UDCO_OP_SIZE 4
#define UDCO_PKTID_SIZE 4
#define UDCO_TAG_SIZE 16
#define UDCO_HDR_SIZE (UDCO_OP_SIZE + UDCO_PKTID_SIZE + UDCO_TAG_SIZE)

/* Tunnel MTU: mirrors the kernel device default, 1500 minus the DATA_V2
 * AEAD header and the worst-case outer encapsulation (UDP/TCP + IPv4/v6).
 */
#define UDCO_MTU (1500 - (UDCO_HDR_SIZE + 20 + 40))

#define UDCO_MAX_PKT 4096
/* Cap per process_events() call so one busy tun cannot starve the caller */
#define UDCO_TX_BURST 256
/* Most datagrams one udco_rx_socket() call takes (fairness) */
#define UDCO_RX_CAP 1024

/* The platform's state, set up by udco_os_init() */
struct udco_os;

int udco_os_init(struct ldco_context *dco, struct udco_os **os);
void udco_os_free(const struct ldco_context *dco, struct udco_os *os);
/* Whether a tun is attached to take packets */
bool udco_os_tun_up(const struct udco_os *os);
/* Hand one packet to the OS: 0, or negative errno */
int udco_os_tun_write(struct udco_os *os, const uint8_t *pkt, size_t len);
/* Send what tun writes the pass queued */
void udco_os_flush(const struct udco_os *os);
/* Fire the timer once, @ms (at least 1) from now, instead of when it was */
void udco_os_arm(struct udco_os *os, int64_t ms);
/* Whether tun writes are the packet interface's callback, which belongs to
 * the caller's thread
 */
bool udco_os_tun_sync(const struct udco_os *os);
#ifndef _WIN32
/* For the crypto workers (udco_pool.c) */
/* Sleep until the tun has packets: true.  False once woken, and after 100 ms
 * on a tun that is broken or, without @tun, not looked at
 */
bool udco_os_tun_wait(struct udco_os *os, bool tun);
/* The next packet off the tun into @buf: its length, or 0 if none waits */
size_t udco_os_tun_read(struct udco_os *os, uint8_t *buf, size_t cap);
/* Wake udco_os_tun_wait() */
void udco_os_tun_wake(const struct udco_os *os);
/* Have the caller's thread call udco_hand_back() */
void udco_os_kick(const struct udco_os *os);
/* Name the calling thread, in at most 15 characters */
void udco_os_thread_name(const char *name);
#endif

/* udco.c, for the platform half */
struct udco_os *udco_os_of(const struct ldco_context *dco);
/* One packet off the tun: route, encrypt, send, the last two at the latest
 * at the udco_tun_tx_end() that ends a burst
 */
void udco_tun_tx(struct ldco_context *dco, const uint8_t *pkt, size_t len);
void udco_tun_tx_end(struct ldco_context *dco);
/* Whether crypto workers run: they read the tun */
bool udco_threaded(const struct ldco_context *dco);
#ifndef _WIN32
/* Take what the crypto workers left for the caller's thread */
void udco_hand_back(struct ldco_context *dco);
/* Whether there is room for more packets.  If not, the caller's thread is
 * kicked once there is
 */
bool udco_tx_room(struct ldco_context *dco);
#endif
/* Once a second: keepalives and peer expiry */
void udco_timer_tick(struct ldco_context *dco);
/* The timer fired (@fired), or maybe: run what is due and re-arm it */
void udco_timers(struct ldco_context *dco, bool fired);
/* One receive of @n bytes: datagrams of @seg bytes but the last, which may
 * be shorter.  How many */
int udco_rx_split(struct ldco_socket *s, uint8_t *buf, size_t n, size_t seg,
		  const struct sockaddr *src, socklen_t srclen);

#endif /* UDCO_OS_H */
