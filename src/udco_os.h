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
/* Hand one packet to the OS: 0, or negative errno.  1 if it is held: then it
 * is counted in @stats when written, at the latest by udco_os_tun_sync()
 */
int udco_os_tun_write(struct udco_os *os, const uint8_t *pkt, size_t len,
		      struct ldco_peer_stats *stats);
/*
 * Write the packets held.  To be called before a peer's vpn_rx counters are
 * read or its slot is freed, and before each callback to the embedder, which
 * may do either and expects the packets that came before it on the tun.
 * Only a wire filter's callbacks are exempt: they run for every packet, and
 * nothing could be held.
 */
void udco_os_tun_sync(struct udco_os *os);
/* Send what tun writes the pass queued, but for those held */
void udco_os_flush(const struct udco_os *os);
/* Fire the timer once, @ms (at least 1) from now, instead of when it was */
void udco_os_arm(struct udco_os *os, int64_t ms);

/* udco.c, for the platform half */
struct udco_os *udco_os_of(const struct ldco_context *dco);
/* One packet off the tun: route, encrypt, send */
void udco_tun_tx(struct ldco_context *dco, uint8_t *pkt, size_t len);
/* Once a second: keepalives and peer expiry */
void udco_timer_tick(struct ldco_context *dco);
/* The timer fired (@fired), or maybe: run what is due and re-arm it */
void udco_timers(struct ldco_context *dco, bool fired);
/* One receive of @n bytes: datagrams of @seg bytes but the last, which may
 * be shorter.  How many */
int udco_rx_split(struct ldco_socket *s, uint8_t *buf, size_t n, size_t seg,
		  const struct sockaddr *src, socklen_t srclen);

#endif /* UDCO_OS_H */
