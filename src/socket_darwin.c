// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — socket.c's Darwin half: the kqueue event loop
 *
 * ev_fd is the kqueue ldco_get_fd() returns.  It holds the backend's own fd
 * (udco's kqueue), a user event that wakes the consumer when a TCP
 * connection dies outside a pass, and every owned socket, each with a read
 * filter and a write filter enabled only while writing is wanted.
 *
 * Like epoll, kqueue reports a descriptor for as long as it is ready.  But
 * poll() may find the kqueue readable once more after its last event was
 * taken: it only notices that nothing is pending on the next wait.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#include <errno.h>
#include <poll.h>
#include <sys/types.h>
#include <sys/event.h>
#include <sys/time.h>

#include "ldco_private.h"

/* kevent user data: the backend, the wake-up, and i + EV_SOCK for socks[i] */
#define EV_BACKEND 0
#define EV_NOTIFY 1
#define EV_SOCK 2

/* The one user event of the kqueue */
#define NOTIFY_IDENT 0

static void kev_set(struct kevent *kev, uintptr_t ident, int16_t filter,
		    uint16_t flags, uint32_t fflags, uint64_t id)
{
	EV_SET(kev, ident, filter, flags, fflags, 0, (void *)(uintptr_t)id);
}

/* One change: 0, or -1 with errno set */
static int kev_change(int kq, const struct kevent *kev)
{
	int ret;

	do {
		ret = kevent(kq, kev, 1, NULL, 0, NULL);
	} while (ret < 0 && errno == EINTR);
	return ret < 0 ? -1 : 0;
}

int ldco_events_init(struct ldco_context *dco, int backend_fd)
{
	struct kevent kev;
	int err;

	dco->notify_fd = -1; /* the wake-up is a user event, not a descriptor */
	dco->ev_fd = kqueue();
	if (dco->ev_fd < 0)
		return -errno;
	if (fcntl(dco->ev_fd, F_SETFD, FD_CLOEXEC) < 0)
		goto err;
	kev_set(&kev, (uintptr_t)backend_fd, EVFILT_READ, EV_ADD, 0,
		EV_BACKEND);
	if (kev_change(dco->ev_fd, &kev) < 0)
		goto err;
	kev_set(&kev, NOTIFY_IDENT, EVFILT_USER, EV_ADD | EV_CLEAR, 0,
		EV_NOTIFY);
	if (kev_change(dco->ev_fd, &kev) < 0)
		goto err;
	return 0;

err:
	err = -errno;
	close(dco->ev_fd);
	dco->ev_fd = -1;
	return err;
}

void ev_free(struct ldco_context *dco)
{
	if (dco->ev_fd >= 0)
		close(dco->ev_fd);
	if (dco->spare_fd >= 0)
		close(dco->spare_fd);
	dco->ev_fd = dco->spare_fd = -1;
}

int ev_watch(struct ldco_context *dco, const struct ldco_socket *s, int fd,
	     uint32_t events)
{
	uint64_t id = (uint64_t)(s - dco->socks) + EV_SOCK;
	struct kevent kev;

	kev_set(&kev, (uintptr_t)fd, EVFILT_READ, EV_ADD, 0, id);
	if (kev_change(dco->ev_fd, &kev) < 0)
		return -1;
	kev_set(&kev, (uintptr_t)fd, EVFILT_WRITE,
		EV_ADD | (events & EPOLLOUT ? EV_ENABLE : EV_DISABLE), 0, id);
	if (kev_change(dco->ev_fd, &kev) < 0) {
		int err = errno;

		ev_unwatch(dco, fd);
		errno = err;
		return -1;
	}
	return 0;
}

/* cppcheck-suppress constParameterPointer ; it changes what @dco watches */
void ev_unwatch(struct ldco_context *dco, int fd)
{
	struct kevent kev;

	kev_set(&kev, (uintptr_t)fd, EVFILT_READ, EV_DELETE, 0, 0);
	kev_change(dco->ev_fd, &kev);
	kev_set(&kev, (uintptr_t)fd, EVFILT_WRITE, EV_DELETE, 0, 0);
	kev_change(dco->ev_fd, &kev);
}

/* cppcheck-suppress constParameterPointer ; it changes what @s is watched for */
int ev_set_write(struct ldco_socket *s, bool want)
{
	struct kevent kev;

	kev_set(&kev, (uintptr_t)s->fd, EVFILT_WRITE,
		want ? EV_ENABLE : EV_DISABLE, 0,
		(uint64_t)(s - s->dco->socks) + EV_SOCK);
	return kev_change(s->dco->ev_fd, &kev);
}

/* cppcheck-suppress constParameterPointer ; it wakes @dco */
void ev_wake(struct ldco_context *dco)
{
	struct kevent kev;

	/* a change replaces the event's user data: give it again */
	kev_set(&kev, NOTIFY_IDENT, EVFILT_USER, 0, NOTE_TRIGGER, EV_NOTIFY);
	kev_change(dco->ev_fd, &kev);
}

void ev_read_more(struct ldco_socket *s)
{
	(void)s; /* level-triggered: kqueue reports the rest next pass */
}

int ev_poll(struct ldco_context *dco, struct ldco_ev *out, bool *backend)
{
	/* a socket may come twice: readable and writable */
	struct kevent evs[2 * LDCO_MAX_SOCKETS + EV_SOCK];
	static const struct timespec now;
	int n = kevent(dco->ev_fd, NULL, 0, evs,
		       (int)(sizeof(evs) / sizeof(evs[0])), &now);
	int k = 0;

	if (n < 0)
		return errno == EINTR ? 0 : -errno;
	for (int i = 0; i < n; i++) {
		uint64_t id = (uint64_t)(uintptr_t)evs[i].udata;
		uint32_t events;
		int j;

		if (id == EV_BACKEND) {
			*backend = true;
			continue;
		}
		if (id == EV_NOTIFY || id - EV_SOCK >= LDCO_MAX_SOCKETS)
			continue;

		events = evs[i].filter == EVFILT_WRITE ? EPOLLOUT : EPOLLIN;
		/* the end of a stream, or of a connection attempt */
		if (evs[i].flags & EV_EOF)
			events |= EPOLLHUP;
		if (evs[i].flags & EV_ERROR)
			events |= EPOLLERR;

		for (j = 0; j < k && out[j].s != &dco->socks[id - EV_SOCK]; j++)
			;
		if (j == k) {
			out[k].s = &dco->socks[id - EV_SOCK];
			out[k++].events = 0;
		}
		out[j].events |= events;
	}
	return k;
}

int ev_connect_err(const struct ldco_socket *s)
{
	int err = 0;
	socklen_t el = sizeof(err);

	if (os_getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &err, &el) < 0)
		err = errno;
	return err;
}

ldco_wait_handle_t ldco_get_wait_handle(const ldco_context_t *dco)
{
	return ldco_get_fd(dco);
}

int ev_wait_handles(const struct ldco_context *dco, ldco_wait_handle_t *h,
		    int max)
{
	(void)dco;
	(void)h;
	(void)max;
	return 0; /* the backend is in the kqueue */
}

static void spare_open(struct ldco_context *dco)
{
	if (dco->spare_fd < 0)
		dco->spare_fd = os_adopt(open("/dev/null", O_RDONLY), 0);
}

void sock_listening(struct ldco_context *dco)
{
	spare_open(dco);
}

/*
 * Out of descriptors: accept a pending connection on the spare's number
 * and close it, or the listener stays readable and the loop spins
 */
bool sock_refuse_one(struct ldco_socket *l)
{
	struct ldco_context *dco = l->dco;
	int fd;

	spare_open(dco);
	if (dco->spare_fd < 0)
		return false;
	close(dco->spare_fd);
	fd = accept(l->fd, NULL, NULL);
	if (fd >= 0)
		close(fd);
	dco->spare_fd = -1;
	spare_open(dco);
	return fd >= 0;
}

void sock_set_buffers(int fd, int size)
{
	if (size <= 0)
		return;
	setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
	setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
}

void sock_udp_setup(const struct ldco_context *dco, int fd)
{
	(void)dco;
	(void)fd; /* the stack coalesces no datagrams */
}

int sock_wait_writable(int fd, int ms)
{
	struct pollfd pfd = { .fd = fd, .events = POLLOUT };

	if (poll(&pfd, 1, ms) < 0 && errno != EINTR)
		return -errno;
	return 0;
}

unsigned int sock_ifindex(const char *ifname)
{
	return if_nametoindex(ifname);
}
