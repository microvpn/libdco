// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — example wire filter: XOR with a repeating key
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#include <stdlib.h>
#include <string.h>

#include "wire_examples.h"

struct wire_xor {
	size_t len;
	uint8_t key[32];
};

/* The same both ways; one state for every socket that uses it */
/* cppcheck-suppress constParameterCallback ; the ops' signature */
static enum ldco_wire_verdict xor_pkt(struct ldco_wire_pkt *p, void *user)
{
	const struct wire_xor *x = user;

	for (size_t i = 0; i < p->len; i++)
		p->data[i] ^= x->key[i % x->len];
	return LDCO_WIRE_PASS;
}

const struct ldco_wire_ops wire_xor_ops = {
	.size = sizeof(struct ldco_wire_ops),
	.tx = xor_pkt,
	.rx = xor_pkt,
};

struct wire_xor *wire_xor_new(const uint8_t *key, size_t len)
{
	struct wire_xor *x;

	if (!key || len < 1 || len > sizeof(x->key))
		return NULL;
	x = calloc(1, sizeof(*x));
	if (!x)
		return NULL;
	memcpy(x->key, key, len);
	x->len = len;
	return x;
}

void wire_xor_free(struct wire_xor *x)
{
	free(x);
}
