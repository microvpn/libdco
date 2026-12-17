// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — example wire filter: padding to a multiple of a block size
 *
 *   [ packet ][ pad: zeros ][ pad length, 2 bytes big endian ]
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#include <stdlib.h>
#include <string.h>

#include "wire_examples.h"

#define TRAILER 2

struct wire_pad {
	size_t block;
};

/* cppcheck-suppress constParameterCallback ; the ops' signature */
static enum ldco_wire_verdict pad_tx(struct ldco_wire_pkt *p, void *user)
{
	const struct wire_pad *w = user;
	size_t pad = w->block - (p->len + TRAILER) % w->block;

	if (pad == w->block)
		pad = 0;
	if (p->tailroom < pad + TRAILER)
		return LDCO_WIRE_DROP; /* libdco offers max_overhead: never */
	memset(p->data + p->len, 0, pad);
	p->data[p->len + pad] = (uint8_t)(pad >> 8);
	p->data[p->len + pad + 1] = (uint8_t)pad;
	p->len += pad + TRAILER;
	return LDCO_WIRE_PASS;
}

/* Anyone may send anything: check before trusting the trailer */
static enum ldco_wire_verdict pad_rx(struct ldco_wire_pkt *p, void *user)
{
	size_t pad;

	(void)user;
	if (p->len < TRAILER + 1)
		return LDCO_WIRE_DROP;
	pad = ((size_t)p->data[p->len - 2] << 8) | p->data[p->len - 1];
	if (pad > p->len - TRAILER - 1)
		return LDCO_WIRE_DROP;
	p->len -= pad + TRAILER;
	return LDCO_WIRE_PASS;
}

const struct ldco_wire_ops wire_pad_ops = {
	.size = sizeof(struct ldco_wire_ops),
	/* the largest block: up to 253 bytes of pad, and the trailer */
	.max_overhead = 254 - 1 + TRAILER,
	.tx = pad_tx,
	.rx = pad_rx,
};

struct wire_pad *wire_pad_new(unsigned int block)
{
	struct wire_pad *w;

	if (block < 2 || block > 254)
		return NULL;
	w = calloc(1, sizeof(*w));
	if (w)
		w->block = block;
	return w;
}

void wire_pad_free(struct wire_pad *w)
{
	free(w);
}
