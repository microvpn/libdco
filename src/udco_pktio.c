// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — udco's packet interface
 *
 * For an embedder whose system hands it packets, not a descriptor: a
 * NetworkExtension packet tunnel provider on Darwin.  Decrypted packets go
 * to a callback, and a second one ends each pass that delivered some.  The
 * embedder's packets come in through ldco_userspace_tx(), from a thread of
 * its own, into a queue the engine swaps for an empty buffer of its own on
 * its next pass, and sends from without the lock.  So the lock is held for
 * a copy at most.  Process-global, like the tun fd: one engine per process,
 * which keeps its own copy of the callbacks.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#define _GNU_SOURCE

#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "udco_pktio.h"

/* Bytes of packets, each behind its two-byte length, that may wait for the
 * engine: a burst of full-size ones
 */
#define TXQ_SIZE (256 * 1024)

/* What the next engine is to use */
static struct ldco_packet_io g_io;
static void *g_io_data;
static bool g_io_set;

/* The engine's: its copy of the callbacks, and the buffer it sends from */
static struct ldco_packet_io e_io;
static void *e_io_data;
static bool e_rx_pending; /* rx was called since the last rx_done */
static uint8_t *e_drain;
static size_t e_len, e_off; /* its bytes, and those already sent */
static bool e_refused; /* tx_ready is owed once those are sent */

static struct {
	pthread_mutex_t lock;
	void (*wake)(void *arg); /* NULL while no engine takes packets */
	void *wake_arg;
	uint8_t *fill;
	size_t fill_len;
	bool refused; /* a packet did not fit: tx_ready is owed */
	pid_t pid; /* whose crypto workers the engine has, or 0; atomic */
} g_txq = { .lock = PTHREAD_MUTEX_INITIALIZER };

void ldco_userspace_set_packet_io(const struct ldco_packet_io *io,
				  void *user_data)
{
	g_io_set = io && io->rx;
	if (g_io_set)
		g_io = *io;
	else
		memset(&g_io, 0, sizeof(g_io));
	g_io_data = user_data;
}

int ldco_userspace_tx(const uint8_t *pkt, size_t len)
{
	pid_t pid = __atomic_load_n(&g_txq.pid, __ATOMIC_ACQUIRE);
	int ret = 0;

	if (!pkt || len < 1)
		return -EINVAL;
	if (len > UDCO_MAX_PKT)
		return -EMSGSIZE;
	if (pid && pid != getpid())
		return -ECHILD;

	pthread_mutex_lock(&g_txq.lock);
	if (!g_txq.wake) {
		ret = -ENODEV;
	} else if (g_txq.fill_len + 2 + len > TXQ_SIZE) {
		g_txq.refused = true;
		ret = -EAGAIN;
	} else {
		uint8_t *p = g_txq.fill + g_txq.fill_len;

		p[0] = (uint8_t)(len >> 8);
		p[1] = (uint8_t)len;
		memcpy(p + 2, pkt, len);
		/* the engine knows already unless the queue was empty */
		if (g_txq.fill_len == 0)
			g_txq.wake(g_txq.wake_arg);
		g_txq.fill_len += 2 + len;
	}
	pthread_mutex_unlock(&g_txq.lock);
	return ret;
}

bool pktio_wanted(void)
{
	return g_io_set;
}

int pktio_open(void (*wake)(void *arg), void *arg, bool workers)
{
	uint8_t *fill, *drain;

	if (e_drain)
		return -EBUSY; /* another engine has the queue */
	fill = malloc(TXQ_SIZE);
	drain = malloc(TXQ_SIZE);
	if (!fill || !drain) {
		free(fill);
		free(drain);
		return -ENOMEM;
	}
	e_drain = drain;
	e_io = g_io;
	e_io_data = g_io_data;
	e_rx_pending = false;
	e_len = e_off = 0;
	e_refused = false;
	pthread_mutex_lock(&g_txq.lock);
	g_txq.fill = fill;
	g_txq.fill_len = 0;
	g_txq.refused = false;
	g_txq.wake_arg = arg;
	g_txq.wake = wake;
	__atomic_store_n(&g_txq.pid, workers ? getpid() : 0, __ATOMIC_RELEASE);
	pthread_mutex_unlock(&g_txq.lock);
	return 0;
}

void pktio_close(void)
{
	pthread_mutex_lock(&g_txq.lock);
	g_txq.wake = NULL;
	__atomic_store_n(&g_txq.pid, 0, __ATOMIC_RELEASE);
	free(g_txq.fill);
	g_txq.fill = NULL;
	g_txq.fill_len = 0;
	pthread_mutex_unlock(&g_txq.lock);
	free(e_drain);
	e_drain = NULL;
}

void pktio_rx(const uint8_t *pkt, size_t len)
{
	e_io.rx(pkt, len, e_io_data);
	e_rx_pending = true;
}

void pktio_rx_done(void)
{
	if (!e_rx_pending)
		return;
	e_rx_pending = false;
	if (e_io.rx_done)
		e_io.rx_done(e_io_data);
}

void pktio_drain(struct ldco_context *dco)
{
	bool resumed = e_off < e_len;

	if (!resumed) {
		uint8_t *buf = e_drain;

		pthread_mutex_lock(&g_txq.lock);
		e_drain = g_txq.fill;
		g_txq.fill = buf;
		e_len = g_txq.fill_len;
		g_txq.fill_len = 0;
		e_refused = g_txq.refused;
		g_txq.refused = false;
		pthread_mutex_unlock(&g_txq.lock);
		e_off = 0;
	}

	for (int n = 0; e_off < e_len; n++) {
		const uint8_t *p = e_drain + e_off;
		size_t plen = ((size_t)p[0] << 8) | p[1];

		/* the crypto workers are behind: called again once they are
		 * not, and meanwhile the queue fills
		 */
		if (n % 32 == 0 && !udco_tx_room(dco)) {
			udco_tun_tx_end(dco);
			return;
		}
		udco_tun_tx(dco, p + 2, plen);
		e_off += 2 + plen;
	}
	udco_tun_tx_end(dco);
	if (resumed) {
		/* the wake-up for what was queued meanwhile was used up */
		pthread_mutex_lock(&g_txq.lock);
		if (g_txq.fill_len)
			g_txq.wake(g_txq.wake_arg);
		pthread_mutex_unlock(&g_txq.lock);
	}
	if (e_refused && e_io.tx_ready) {
		e_refused = false;
		e_io.tx_ready(e_io_data);
	}
}
