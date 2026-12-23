/* SPDX-License-Identifier: MPL-2.0 */
/*
 * libdco — udco's packet interface: the embedder's callbacks in place of a
 * tun device, for the platform halves that offer it (udco_linux.c,
 * udco_darwin.c)
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#ifndef UDCO_PKTIO_H
#define UDCO_PKTIO_H

#include "udco_os.h"

/* Whether the next engine is to use the packet interface */
bool pktio_wanted(void);
/*
 * An engine is up on the packet interface, with the callbacks set now:
 * ldco_userspace_tx() takes packets from now on and calls @wake(@arg), from
 * any thread, when its queue stops being empty.  With crypto @workers it
 * refuses them in a fork()ed child.  0, -EBUSY if another engine is up on it,
 * or another negative errno
 */
int pktio_open(void (*wake)(void *arg), void *arg, bool workers);
/* The engine goes: no packet is taken, nor @wake called, past this */
void pktio_close(void);
/* A decrypted packet for the embedder */
void pktio_rx(const uint8_t *pkt, size_t len);
/* The pass is over: tell the embedder, if it got packets */
void pktio_rx_done(void);
/* After a wake-up: encrypt and send what the embedder queued */
void pktio_drain(struct ldco_context *dco);

#endif /* UDCO_PKTIO_H */
