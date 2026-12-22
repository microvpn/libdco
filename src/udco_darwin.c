// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — udco's Darwin half: a 1 s kqueue timer, the tunnel (the
 * packet interface of udco_pktio.c, or an embedder's utun fd), and a
 * recvfrom() socket drain
 *
 * The timer, the packet interface's wake-up and the utun fd sit in udco's
 * own kqueue, which udco_get_fd() hands to socket.c's event loop as the
 * backend's fd.  A NetworkExtension provider gets packets, not a
 * descriptor, and uses the packet interface.  A privileged process outside
 * NetworkExtension opens a utun device and hands its fd over with
 * ldco_userspace_set_tun_fd().  With neither, the engine runs tunnel-less.
 *
 * A utun packet carries its address family, 4 bytes in network order,
 * ahead of the IP header: stripped on read, added on write.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <netinet/in.h>

#include "udco_os.h"
#include "udco_pktio.h"
#include "udco_udp.h"

/* The kevents in udco's kqueue, by ident and user data alike; told apart
 * by their filter, as a descriptor's kevent may share one of these idents
 */
#define EV_TIMER 1
#define EV_PKTIO 2

struct udco_os {
	int kq;
	int tun_fd; /* an embedder's utun; -1: none */
	bool pktio; /* the packet interface is the tun */
};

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

/*
 * The embedder's utun fd for the next udco_os_init(), and the engine one
 * may be attached to at runtime.  Process-global like LIBDCO_BACKEND: one
 * engine a process.
 */
static int g_pending_tun_fd = -1;
static struct ldco_context *g_engine;

/* Take ownership of @fd as the tun: non-blocking, in the kqueue */
static int tun_take(struct udco_os *o, int fd)
{
	int fl = fcntl(fd, F_GETFL, 0);
	int err;

	if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0 ||
	    fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {
		err = -errno;
		close(fd);
		return err;
	}
	/* level-triggered: a capped tun burst re-arms by itself */
	err = kev_change(o->kq, (uintptr_t)fd, EVFILT_READ, EV_ADD, 0, 0);
	if (err < 0) {
		close(fd);
		return err;
	}
	o->tun_fd = fd;
	return 0;
}

void ldco_userspace_set_tun_fd(int fd)
{
	g_pending_tun_fd = fd;
}

/* Nothing to defer: without an fd there is no tun on Darwin */
void ldco_userspace_defer_tun(void)
{
}

int ldco_userspace_attach_tun_fd(int fd)
{
	struct udco_os *o;

	if (fd < 0)
		return -EINVAL;
	if (!g_engine) {
		/* the engine is not up yet: udco_os_init() takes it */
		g_pending_tun_fd = fd;
		return 0;
	}
	o = udco_os_of(g_engine);
	if (o->pktio)
		return -EBUSY; /* the packet interface takes the tun's place */
	if (o->tun_fd >= 0)
		close(o->tun_fd); /* its kevent goes with it */
	o->tun_fd = -1;
	return tun_take(o, fd);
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
	o->tun_fd = -1;
	o->kq = kqueue();
	if (o->kq < 0) {
		err = -errno;
		goto err;
	}
	if (fcntl(o->kq, F_SETFD, FD_CLOEXEC) < 0) {
		err = -errno;
		goto err;
	}
	if (pktio_wanted()) {
		err = kev_change(o->kq, EV_PKTIO, EVFILT_USER,
				 EV_ADD | EV_CLEAR, 0, 0);
		if (err == 0)
			err = pktio_open(pktio_wake, o);
		if (err < 0)
			goto err;
		o->pktio = true;
	} else if (g_pending_tun_fd >= 0) {
		/* the embedder's utun: it configures the interface */
		err = tun_take(o, g_pending_tun_fd);
		g_pending_tun_fd = -1;
		if (err < 0)
			goto err;
	}
	*os = o;
	g_engine = dco;
	return 0;

err:
	udco_os_free(dco, o);
	return err;
}

void udco_os_free(const struct ldco_context *dco, struct udco_os *o)
{
	if (!o)
		return;
	if (o->pktio)
		pktio_close(); /* before the kqueue it wakes goes */
	if (o->tun_fd >= 0)
		close(o->tun_fd); /* its kevent goes with it */
	if (o->kq >= 0)
		close(o->kq);
	if (g_engine == dco)
		g_engine = NULL;
	free(o);
}

bool udco_os_tun_up(const struct udco_os *o)
{
	return o->pktio || o->tun_fd >= 0;
}

int udco_os_tun_write(struct udco_os *o, const uint8_t *pkt, size_t len)
{
	uint32_t af;
	struct iovec iov[2];

	if (o->pktio) {
		pktio_rx(pkt, len);
		return 0;
	}
	switch (len ? pkt[0] >> 4 : 0) {
	case 4:
		af = htonl(AF_INET);
		break;
	case 6:
		af = htonl(AF_INET6);
		break;
	default:
		return -EAFNOSUPPORT;
	}
	iov[0].iov_base = &af;
	iov[0].iov_len = sizeof(af);
	iov[1].iov_base = (void *)pkt;
	iov[1].iov_len = len;
	return writev(o->tun_fd, iov, 2) < 0 ? -errno : 0;
}

/* The next packet off the tun into @buf, without its address family: its
 * length, 0 if none waits or the one read was dropped (it does not fit
 * @buf, or carries no more than the family), or -1 if the tun failed for
 * good.  One read a call, so a dropped packet still counts in a burst.
 */
static ssize_t tun_read(const struct udco_os *o, uint8_t *buf, size_t cap)
{
	uint32_t af;
	struct iovec iov[2] = {
		{ .iov_base = &af, .iov_len = sizeof(af) },
		{ .iov_base = buf, .iov_len = cap },
	};
	struct msghdr msg = { .msg_iov = iov, .msg_iovlen = 2 };
	ssize_t n;

	do {
		n = recvmsg(o->tun_fd, &msg, 0);
	} while (n < 0 && errno == EINTR);
	if (n < 0)
		return errno == EAGAIN ? 0 : -1;
	if (n == 0)
		return -1; /* the far end is gone */
	if ((msg.msg_flags & MSG_TRUNC) || n <= (ssize_t)sizeof(af))
		return 0;
	return n - (ssize_t)sizeof(af);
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
			if (evs[e].filter == EVFILT_TIMER)
				udco_timers(dco, true);
			else if (evs[e].filter == EVFILT_USER)
				pktio_drain(dco);
			else if (evs[e].filter == EVFILT_READ &&
				 (int)evs[e].ident == o->tun_fd) {
				uint8_t pkt[UDCO_MAX_PKT];
				ssize_t len = 0;
				int burst = 0;

				while (burst++ < UDCO_TX_BURST &&
				       (len = tun_read(o, pkt, sizeof(pkt))) > 0)
					udco_tun_tx(dco, pkt, (size_t)len);
				/* a failed tun would fire on every pass: stop
				 * reading it, ldco_free() closes it
				 */
				if (len < 0)
					kev_change(o->kq, (uintptr_t)o->tun_fd,
						   EVFILT_READ, EV_DELETE, 0, 0);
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
