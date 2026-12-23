// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — udco's Darwin half: a 1 s kqueue timer, the packet interface
 * (udco_pktio.c) in place of a tun, and a recvfrom() socket drain
 *
 * The timer and the packet interface's wake-up sit in udco's own kqueue,
 * which udco_get_fd() hands to socket.c's event loop as the backend's fd.
 * There is no tun fd: a NetworkExtension provider gets packets, not a
 * descriptor.  Without the packet interface the engine runs tunnel-less.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/event.h>
#include <sys/time.h>

#include "udco_os.h"
#include "udco_pktio.h"
#include "udco_udp.h"

/* The kevents in udco's kqueue, by ident and user data alike */
#define EV_TIMER 1
#define EV_PKTIO 2
#define EV_BACK 3 /* udco_hand_back() has work */

struct udco_os {
	int kq;
	bool pktio; /* the packet interface is the tun */
};

/* Darwin has no tun fd to take */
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

static int kev_change(int kq, uintptr_t ident, int16_t filter, uint16_t flags,
		      uint32_t fflags, intptr_t data)
{
	struct kevent kev;
	int ret;

	EV_SET(&kev, ident, filter, flags, fflags, data, (void *)ident);
	do {
		ret = kevent(kq, &kev, 1, NULL, 0, NULL);
	} while (ret < 0 && errno == EINTR);
	return ret < 0 ? -errno : 0;
}

static void pktio_wake(void *arg)
{
	/* cppcheck-suppress constVariablePointer ; it wakes @o's kqueue */
	struct udco_os *o = arg;

	kev_change(o->kq, EV_PKTIO, EVFILT_USER, 0, NOTE_TRIGGER, 0);
}

int udco_os_init(struct ldco_context *dco, struct udco_os **os)
{
	struct udco_os *o = calloc(1, sizeof(*o));
	int err;

	if (!o)
		return -ENOMEM;
	o->kq = kqueue();
	if (o->kq < 0) {
		err = -errno;
		goto err;
	}
	if (fcntl(o->kq, F_SETFD, FD_CLOEXEC) < 0) {
		err = -errno;
		goto err;
	}
	err = kev_change(o->kq, EV_BACK, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0);
	if (err < 0)
		goto err;
	if (pktio_wanted()) {
		err = kev_change(o->kq, EV_PKTIO, EVFILT_USER,
				 EV_ADD | EV_CLEAR, 0, 0);
		if (err == 0)
			err = pktio_open(pktio_wake, o, udco_threaded(dco));
		if (err < 0)
			goto err;
		o->pktio = true;
	}
	*os = o;
	return 0;

err:
	udco_os_free(dco, o);
	return err;
}

void udco_os_free(const struct ldco_context *dco, struct udco_os *o)
{
	(void)dco;
	if (!o)
		return;
	if (o->pktio)
		pktio_close(); /* before the kqueue it wakes goes */
	if (o->kq >= 0)
		close(o->kq);
	free(o);
}

bool udco_os_tun_up(const struct udco_os *o)
{
	return o->pktio;
}

int udco_os_tun_write(struct udco_os *o, const uint8_t *pkt, size_t len)
{
	(void)o;
	pktio_rx(pkt, len);
	return 0;
}

/* no tun: the crypto workers need no reader thread */
bool udco_os_tun_sync(const struct udco_os *o)
{
	(void)o;
	return true;
}

bool udco_os_tun_wait(struct udco_os *o, bool tun)
{
	(void)o;
	(void)tun;
	return false;
}

size_t udco_os_tun_read(struct udco_os *o, uint8_t *buf, size_t cap)
{
	(void)o;
	(void)buf;
	(void)cap;
	return 0;
}

void udco_os_tun_wake(const struct udco_os *o)
{
	(void)o;
}

void udco_os_kick(const struct udco_os *o)
{
	kev_change(o->kq, EV_BACK, EVFILT_USER, 0, NOTE_TRIGGER, 0);
}

void udco_os_thread_name(const char *name)
{
	pthread_setname_np(name);
}

void udco_os_flush(const struct udco_os *o)
{
	if (o->pktio)
		pktio_rx_done();
}

void udco_os_arm(struct udco_os *o, int64_t ms)
{
	/* re-adding changes it; in milliseconds.  Coalescing would hold a
	 * filter's short deadlines for 100 ms or more, so not under 1 s */
	kev_change(o->kq, EV_TIMER, EVFILT_TIMER, EV_ADD | EV_ONESHOT,
		   ms < 1000 ? NOTE_CRITICAL : 0, (intptr_t)ms);
}

int udco_get_fd(const struct ldco_context *dco)
{
	return udco_os_of(dco)->kq;
}

int udco_process_events(struct ldco_context *dco)
{
	static const struct timespec now;
	struct udco_os *o = udco_os_of(dco);
	struct kevent evs[4];
	int n;

	while ((n = kevent(o->kq, NULL, 0, evs, 4, &now)) > 0) {
		for (int e = 0; e < n; e++) {
			if (evs[e].ident == EV_TIMER)
				udco_timers(dco, true);
			else if (evs[e].ident == EV_PKTIO)
				pktio_drain(dco);
			else if (evs[e].ident == EV_BACK) {
				udco_hand_back(dco);
				if (o->pktio)
					pktio_drain(dco);
			}
		}
		if (n < 4)
			break;
	}
	return 0;
}

/*
 * The socket drain: Darwin has no recvmmsg() and coalesces no datagrams,
 * so one recvfrom() a datagram.  Data packets are decrypted and delivered
 * in-library; the rare control packets are handed back to the caller.
 */
int udco_rx_socket(struct ldco_socket *s)
{
	const int socket_fd = s->fd;

	static uint8_t buf[UDP_RECV_MAX];
	int total = 0;

	while (total < UDCO_RX_CAP) {
		struct sockaddr_storage src;
		socklen_t srclen = sizeof(src);
		ssize_t n = os_recvfrom(socket_fd, buf, sizeof(buf),
					(struct sockaddr *)&src, &srclen);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return (errno == EAGAIN || errno == EWOULDBLOCK) ? total
									 : -errno;
		}
		total += udco_rx_split(s, buf, (size_t)n, (size_t)n,
				       (struct sockaddr *)&src, srclen);
	}
	return total;
}
