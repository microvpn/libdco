// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — udco's Windows half: the tun is an ovpn-dco-win device in packet
 * mode (udco_tun_win.c), the tick a threadpool timer, and the socket drain
 * one recvmsg() at a time, which URO may fill with several datagrams
 *
 * The timer sets dco->ev, the context's event, and the device its own read
 * event, which udco_wait_handles() adds: there is no backend fd.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#include <errno.h>
#include <stdlib.h>

#include "udco_os.h"
#include "udco_tun_win.h"
#include "udco_udp.h"

struct udco_os {
	/* The timer fires by setting the context's event (dco->ev) */
	PTP_TIMER timer;
	HANDLE ev;
	volatile LONG fired;
	struct pkt_dev *pkt; /* the tun: ovpn-dco-win in packet mode */
};

/* Windows has no tun fd */
void ldco_userspace_set_tun_fd(int fd)
{
	(void)fd;
}

void ldco_userspace_defer_tun(void)
{
}

int ldco_userspace_attach_tun_fd(int fd)
{
	(void)fd;
	return -EOPNOTSUPP;
}

/* Nor crypto workers */
int ldco_userspace_set_workers(int n)
{
	if (n < 0 || n > 64)
		return -EINVAL;
	return n ? -EOPNOTSUPP : 0;
}

static VOID CALLBACK timer_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx,
			      PTP_TIMER timer)
{
	struct udco_os *o = ctx;

	(void)inst;
	(void)timer;
	InterlockedExchange(&o->fired, 1);
	SetEvent(o->ev);
}

/* dco->ev is up: ldco_events_init() runs first on Windows */
int udco_os_init(struct ldco_context *dco, struct udco_os **os)
{
	struct udco_os *o = calloc(1, sizeof(*o));

	if (!o)
		return -ENOMEM;
	o->ev = dco->ev;
	o->timer = CreateThreadpoolTimer(timer_cb, o, NULL);
	if (!o->timer) {
		free(o);
		return -ENOMEM;
	}
	*os = o;
	return 0;
}

void udco_os_arm(struct udco_os *o, int64_t ms)
{
	FILETIME due;
	ULARGE_INTEGER t;

	/* negative: relative, in 100 ns; read through the other union member */
	/* cppcheck-suppress unreadVariable */
	t.QuadPart = (ULONGLONG)(-ms * 10000LL);
	due.dwLowDateTime = t.LowPart;
	due.dwHighDateTime = t.HighPart;
	SetThreadpoolTimer(o->timer, &due, 0, 0);
}

void udco_os_free(const struct ldco_context *dco, struct udco_os *o)
{
	(void)dco;
	if (!o)
		return;
	SetThreadpoolTimer(o->timer, NULL, 0, 0);
	WaitForThreadpoolTimerCallbacks(o->timer, TRUE);
	CloseThreadpoolTimer(o->timer);
	pkt_close(o->pkt);
	free(o);
}

bool udco_os_tun_up(const struct udco_os *o)
{
	return o->pkt && pkt_alive(o->pkt);
}

int udco_os_tun_write(struct udco_os *o, const uint8_t *pkt, size_t len)
{
	return pkt_write(o->pkt, pkt, len);
}

bool udco_os_tun_sync(const struct udco_os *o)
{
	(void)o;
	return false;
}

void udco_os_flush(const struct udco_os *o)
{
	if (o->pkt)
		pkt_flush(o->pkt);
}

int udco_get_fd(const struct ldco_context *dco)
{
	(void)dco;
	return -1; /* the backend sets dco->ev instead */
}

/* cppcheck-suppress constParameterPointer ; it changes @dco's adapter */
int udco_attach_dev(struct ldco_context *dco, HANDLE dev)
{
	struct udco_os *o = udco_os_of(dco);

	pkt_close(o->pkt);
	o->pkt = pkt_open(dev);
	return o->pkt ? 0 : -errno;
}

int udco_wait_handles(const struct ldco_context *dco, HANDLE *h, int max)
{
	const struct udco_os *o = udco_os_of(dco);

	return o->pkt ? pkt_handles(o->pkt, h, max) : 0;
}

int udco_process_events(struct ldco_context *dco)
{
	struct udco_os *o = udco_os_of(dco);
	uint8_t pkt[UDCO_MAX_PKT];
	size_t len;
	int burst = 0;

	while (burst++ < UDCO_TX_BURST && o->pkt &&
	       (len = pkt_read(o->pkt, pkt, sizeof(pkt))) > 0)
		udco_tun_tx(dco, pkt, len);
	udco_tun_tx_end(dco);
	/* a burst left more: come back */
	if (burst > UDCO_TX_BURST)
		SetEvent(dco->ev);

	udco_timers(dco, InterlockedExchange(&o->fired, 0) != 0);
	if (o->pkt && !pkt_alive(o->pkt))
		return -ENODEV; /* the device is gone: no tunnel any more */
	return 0;
}

/* Winsock has no recvmmsg(); URO may coalesce datagrams instead */
int udco_rx_socket(struct ldco_socket *s)
{
	const int socket_fd = s->fd;

	static uint8_t buf[UDP_RECV_MAX];
	int total = 0;

	while (total < UDCO_RX_CAP) {
		struct sockaddr_storage src;
		socklen_t srclen = sizeof(src);
		size_t seg;
		ssize_t n = udp_recv(socket_fd, buf, sizeof(buf),
				     (struct sockaddr *)&src, &srclen, &seg);

		if (n < 0) {
			/* a datagram larger than buf: dropped, go on */
			if (errno == EMSGSIZE) {
				total++;
				continue;
			}
			return errno == EWOULDBLOCK ? total : -errno;
		}
		total += udco_rx_split(s, buf, (size_t)n, seg,
				       (struct sockaddr *)&src, srclen);
	}
	return total;
}
