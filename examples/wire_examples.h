/* SPDX-License-Identifier: MPL-2.0 */
/*
 * libdco — example wire filters (see "Wire filters" in libdco.h)
 *
 * Each is a struct ldco_wire_ops and a state to hand
 * ldco_socket_set_wire().  They need nothing but libdco.h: no symbol of
 * libdco, so they also work as plugins given ldco_wire_host().
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#ifndef WIRE_EXAMPLES_H
#define WIRE_EXAMPLES_H

#include "libdco.h"

/*
 * XOR with a repeating key, 1 to 32 bytes: a demo, not security.  Anyone
 * who looks sees through it.  Both ends need the same key.
 */
struct wire_xor;
extern const struct ldco_wire_ops wire_xor_ops;
struct wire_xor *wire_xor_new(const uint8_t *key, size_t len);
void wire_xor_free(struct wire_xor *x);

/*
 * Padding to a multiple of @block bytes (2 to 254), a 2-byte trailer
 * saying how much: packet sizes tell less, and data packets of one size
 * keep UDP batches whole.  Both ends need it; @block may differ.
 */
struct wire_pad;
extern const struct ldco_wire_ops wire_pad_ops;
struct wire_pad *wire_pad_new(unsigned int block);
void wire_pad_free(struct wire_pad *p);

/*
 * Redirection, UDP only: packets for @peer go to @relay instead, and
 * packets from @relay are taken as from @peer.  The relay forwards both
 * ways; the far end needs no filter.
 */
struct wire_relay;
extern const struct ldco_wire_ops wire_relay_ops;
struct wire_relay *wire_relay_new(const struct sockaddr *peer,
				  socklen_t peerlen,
				  const struct sockaddr *relay,
				  socklen_t relaylen);
void wire_relay_free(struct wire_relay *r);

#endif /* WIRE_EXAMPLES_H */
