// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — udco's Linux half: the tun device, a 1 s timerfd and the
 * recvmmsg() socket drain
 *
 * The tun and the timer sit in udco's own epoll set, which udco_get_fd()
 * hands to socket.c's event loop as the backend's fd.  With the packet
 * interface (udco_pktio.c) there is no tun: an eventfd in the set tells of
 * packets the embedder queued.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#define _GNU_SOURCE

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <linux/if_tun.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/timerfd.h>

#include "udco_os.h"
#include "udco_pktio.h"
#include "udco_tun_linux.h"
#include "udco_udp.h"

/* Offload, on a tun udco opened itself */
struct tun_offload {
	struct tun_split in;
	struct tun_merge out;
	bool resume; /* the tun is watched for writing too, see tun_resume() */
	size_t held; /* bytes of the packets @out refers to, in buf[] */
	uint8_t buf[256 * 1024];
};

struct udco_os {
	int tun_fd;
	struct tun_offload *offload; /* NULL: none, tun_fd has bare packets */
	int epoll_fd;
	int timer_fd;
	int pktio_fd; /* eventfd: the packet interface has packets queued */
};

/*
 * Externally-supplied tun fd (e.g. Android VpnService.establish()).  When
 * set, udco_init() runs the data plane over it instead of opening
 * /dev/net/tun itself, and the embedder owns interface configuration
 * (addresses/routes/MTU) — udco only reads and writes packets.  Set via
 * ldco_userspace_set_tun_fd() before ldco_new(); consumed (reset to -1) by
 * the next udco_init().  Process-global, like the LIBDCO_BACKEND backend
 * selection: one tunnel engine per process — g_engine tracks the live
 * instance so a tun fd can also be attached (or replaced) while the
 * engine is running, which is how the Android flow works: the fd only
 * exists after VpnService.establish(), i.e. mid-handshake, long after
 * ldco_new().
 */
static int g_pending_tun_fd = -1;
static bool g_defer_tun;
static struct ldco_context *g_engine;

void ldco_userspace_set_tun_fd(int fd)
{
	g_pending_tun_fd = fd;
}

void ldco_userspace_defer_tun(void)
{
	g_defer_tun = true;
}

/* Close the tun, after the packets held.  One we made vanishes with the fd,
 * but a persistent one would keep the offload for whoever opens it next
 */
static void tun_close(struct udco_os *o)
{
	udco_os_tun_sync(o);
	if (o->offload)
		ioctl(o->tun_fd, TUNSETOFFLOAD, 0);
	free(o->offload);
	o->offload = NULL;
	close(o->tun_fd);
}

int ldco_userspace_attach_tun_fd(int fd)
{
	if (fd < 0)
		return -EINVAL;

	if (!g_engine) {
		/* engine not up yet: queue for udco_init() */
		g_pending_tun_fd = fd;
		return 0;
	}

	struct udco_os *o = udco_os_of(g_engine);

	if (o->pktio_fd >= 0)
		return -EBUSY; /* the packet interface takes the tun's place */

	int fl = fcntl(fd, F_GETFL, 0);

	if (fl >= 0)
		fcntl(fd, F_SETFL, fl | O_NONBLOCK);

	if (o->tun_fd >= 0) {
		epoll_ctl(o->epoll_fd, EPOLL_CTL_DEL, o->tun_fd, NULL);
		tun_close(o);
	}
	o->tun_fd = fd;

	struct epoll_event ev = { .events = EPOLLIN, .data.fd = fd };

	if (epoll_ctl(o->epoll_fd, EPOLL_CTL_ADD, fd, &ev) < 0) {
		o->tun_fd = -1;
		return -errno;
	}
	return 0;
}

/* stop the tun queue instead of tail-dropping when the ring is full
 * (Linux 7.3+, ignored by older kernels)
 */
#ifndef IFF_BACKPRESSURE
#define IFF_BACKPRESSURE 0x0080
#endif

#ifndef TUN_F_USO4 /* linux/if_tun.h, 6.2 */
#define TUN_F_USO4 0x20
#define TUN_F_USO6 0x40
#endif

static int tun_create(const char *ifname, int flags)
{
	struct ifreq ifr;
	int fd = open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);

	if (fd < 0)
		return -errno;

	memset(&ifr, 0, sizeof(ifr));
	ifr.ifr_flags = (short)(IFF_TUN | IFF_NO_PI | IFF_BACKPRESSURE | flags);
	strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
	if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
		int err = -errno;

		close(fd);
		return err;
	}

	/* mirror the kernel device's default MTU */
	int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

	if (s >= 0) {
		ifr.ifr_mtu = UDCO_MTU;
		ioctl(s, SIOCSIFMTU, &ifr);
		close(s);
	}
	return fd;
}

/* Open @ifname with offload: a tun fd, or negative errno */
static int tun_open_offload(struct udco_os *o, const char *ifname)
{
	const unsigned int tcp = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6;
	int hdr = TUN_VNET_LEN;
	int fd = tun_create(ifname, IFF_VNET_HDR);

	if (fd < 0)
		return fd;
	o->offload = calloc(1, sizeof(*o->offload));
	/* a persistent device keeps the header size it was last given */
	if (!o->offload || ioctl(fd, TUNSETVNETHDRSZ, &hdr) < 0 ||
	    ioctl(fd, TUNSETOFFLOAD, tcp) < 0) {
		int err = o->offload ? -errno : -ENOMEM;

		free(o->offload);
		o->offload = NULL;
		close(fd);
		return err;
	}
	tun_merge_init(&o->offload->out, fd,
		       ioctl(fd, TUNSETOFFLOAD,
			     tcp | TUN_F_USO4 | TUN_F_USO6) == 0);
	return fd;
}

static int tun_open(struct udco_os *o, const char *ifname)
{
	int fd = tun_open_offload(o, ifname);

	if (fd >= 0)
		return fd;
	fd = tun_create(ifname, 0);
	if (fd >= 0)
		ioctl(fd, TUNSETOFFLOAD, 0); /* see tun_close() */
	return fd;
}

static void pktio_wake(void *arg)
{
	struct udco_os *o = arg;
	uint64_t one = 1;

	if (write(o->pktio_fd, &one, sizeof(one)) < 0) {
		/* the counter is saturated: a wake-up is pending */
	}
}

int udco_os_init(struct ldco_context *dco, struct udco_os **os)
{
	struct udco_os *o = calloc(1, sizeof(*o));
	int err;

	if (!o)
		return -ENOMEM;
	o->tun_fd = o->epoll_fd = o->timer_fd = o->pktio_fd = -1;

	if (pktio_wanted()) {
		/* the embedder moves the packets: no tun at all */
		o->pktio_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		if (o->pktio_fd < 0)
			goto err;
	} else if (g_pending_tun_fd >= 0) {
		/* Embedder-provided tun fd (Android VpnService et al.): take
		 * ownership, leave interface config to the embedder, just
		 * ensure non-blocking I/O for the read loop.
		 */
		o->tun_fd = g_pending_tun_fd;
		g_pending_tun_fd = -1;
		int fl = fcntl(o->tun_fd, F_GETFL, 0);

		if (fl >= 0)
			fcntl(o->tun_fd, F_SETFL, fl | O_NONBLOCK);
	} else if (g_defer_tun) {
		/* the embedder will ldco_userspace_attach_tun_fd() later —
		 * until then the engine runs without a tunnel device
		 */
	} else {
		o->tun_fd = tun_open(o, dco->ifname);
		if (o->tun_fd < 0) {
			fprintf(stderr,
				"libdco: udco: cannot open tun %s: %s\n",
				dco->ifname, strerror(-o->tun_fd));
			errno = -o->tun_fd;
			goto err;
		}
	}

	o->timer_fd = timerfd_create(CLOCK_MONOTONIC,
				     TFD_NONBLOCK | TFD_CLOEXEC);
	if (o->timer_fd < 0)
		goto err;

	o->epoll_fd = epoll_create1(EPOLL_CLOEXEC);
	if (o->epoll_fd < 0)
		goto err;

	struct epoll_event ev = { .events = EPOLLIN };

	if (o->tun_fd >= 0) {
		ev.data.fd = o->tun_fd;
		if (epoll_ctl(o->epoll_fd, EPOLL_CTL_ADD, o->tun_fd, &ev) < 0)
			goto err;
	}
	ev.data.fd = o->timer_fd;
	if (epoll_ctl(o->epoll_fd, EPOLL_CTL_ADD, o->timer_fd, &ev) < 0)
		goto err;
	if (o->pktio_fd >= 0) {
		ev.data.fd = o->pktio_fd;
		if (epoll_ctl(o->epoll_fd, EPOLL_CTL_ADD, o->pktio_fd, &ev) < 0)
			goto err;
		err = pktio_open(pktio_wake, o);
		if (err < 0) {
			close(o->pktio_fd); /* not open: not to be closed */
			o->pktio_fd = -1;
			errno = -err;
			goto err;
		}
	}

	*os = o;
	g_engine = dco;
	return 0;

err:
	err = -errno;
	udco_os_free(dco, o);
	return err;
}

void udco_os_free(const struct ldco_context *dco, struct udco_os *o)
{
	if (!o)
		return;
	if (o->pktio_fd >= 0) {
		pktio_close(); /* before the eventfd it writes to goes */
		close(o->pktio_fd);
	}
	if (o->epoll_fd >= 0)
		close(o->epoll_fd);
	if (o->timer_fd >= 0)
		close(o->timer_fd);
	if (o->tun_fd >= 0)
		tun_close(o);
	if (g_engine == dco)
		g_engine = NULL;
	free(o);
}

bool udco_os_tun_up(const struct udco_os *o)
{
	return o->tun_fd >= 0 || o->pktio_fd >= 0;
}

void udco_os_tun_sync(struct udco_os *o)
{
	if (o->offload && o->offload->held) {
		tun_merge_flush(&o->offload->out);
		o->offload->held = 0;
	}
}

int udco_os_tun_write(struct udco_os *o, const uint8_t *pkt, size_t len,
		      struct ldco_peer_stats *stats)
{
	struct tun_offload *of = o->offload;

	if (o->pktio_fd >= 0) {
		pktio_rx(pkt, len);
		return 0;
	}
	if (!of)
		return write(o->tun_fd, pkt, len) < 0 ? -errno : 0;
	if (of->held + len > sizeof(of->buf))
		udco_os_tun_sync(o);
	memcpy(of->buf + of->held, pkt, len);
	tun_merge_add(&of->out, of->buf + of->held, len, stats);
	of->held += len;
	return 1;
}

void udco_os_flush(const struct udco_os *o)
{
	/* tun writes go out one at a time, or are held */
	if (o->pktio_fd >= 0)
		pktio_rx_done();
}

/* The next packet from the OS into @buf: its length, or 0 if none waits */
static size_t tun_read(struct udco_os *o, uint8_t *buf, size_t cap)
{
	if (o->offload)
		return tun_split_read(&o->offload->in, o->tun_fd, buf, cap);

	ssize_t n = read(o->tun_fd, buf, cap);

	return n > 0 ? (size_t)n : 0;
}

/* The burst may end inside a large read, and the tun does not turn readable
 * for the rest of it.  Until that is sent have it reported as writable, which
 * it is while the interface is up
 */
static void tun_resume(const struct udco_os *o)
{
	struct tun_offload *of = o->offload;

	if (!of || of->resume == of->in.left)
		return;

	struct epoll_event ev = {
		.events = EPOLLIN | (of->in.left ? EPOLLOUT : 0),
		.data.fd = o->tun_fd,
	};

	of->resume = of->in.left;
	epoll_ctl(o->epoll_fd, EPOLL_CTL_MOD, o->tun_fd, &ev);
}

void udco_os_arm(struct udco_os *o, int64_t ms)
{
	struct itimerspec its = {
		.it_value = { .tv_sec = ms / 1000,
			      .tv_nsec = (ms % 1000) * 1000000 },
	};

	timerfd_settime(o->timer_fd, 0, &its, NULL);
}

int udco_get_fd(const struct ldco_context *dco)
{
	return udco_os_of(dco)->epoll_fd;
}

int udco_process_events(struct ldco_context *dco)
{
	struct udco_os *o = udco_os_of(dco);
	struct epoll_event evs[8];
	int n;

	while ((n = epoll_wait(o->epoll_fd, evs, 8, 0)) > 0) {
		for (int e = 0; e < n; e++) {
			if (evs[e].data.fd == o->tun_fd) {
				uint8_t pkt[UDCO_MAX_PKT];
				size_t len;
				int burst = 0;

				while (burst++ < UDCO_TX_BURST &&
				       (len = tun_read(o, pkt, sizeof(pkt))) > 0)
					udco_tun_tx(dco, pkt, len);
				tun_resume(o);
			} else if (evs[e].data.fd == o->timer_fd) {
				uint64_t ticks;

				if (read(o->timer_fd, &ticks,
					 sizeof(ticks)) > 0)
					udco_timers(dco, true);
			} else if (evs[e].data.fd == o->pktio_fd) {
				uint64_t count;

				if (read(o->pktio_fd, &count,
					 sizeof(count)) > 0)
					pktio_drain(dco);
			}
		}
		/* level-triggered: a capped tun burst re-arms by itself */
		if (n < (int)(sizeof(evs) / sizeof(evs[0])))
			break;
	}
	return 0;
}

/*
 * Batched socket drain + data/control demux (the userspace RX fast path).
 * Reading the socket one datagram per event-loop wakeup is a real
 * throughput limiter; batching with recvmmsg here keeps that hot loop
 * identical and optimal across every consumer.  Data packets are decrypted
 * and delivered to the tun in-library; the rare control packets are handed
 * back to the caller.
 */
#define UDCO_RX_BATCH 16

int udco_rx_socket(struct ldco_socket *s)
{
	const int socket_fd = s->fd;

	/* each may hold datagrams UDP_GRO coalesced */
	static uint8_t bufs[UDCO_RX_BATCH][UDP_RECV_MAX];
	static union {
		struct cmsghdr h;
		uint8_t b[UDP_GRO_CTRL];
	} ctrl[UDCO_RX_BATCH];
	static struct iovec iov[UDCO_RX_BATCH];
	static struct mmsghdr msgs[UDCO_RX_BATCH];
	static struct sockaddr_storage srcs[UDCO_RX_BATCH];
	int total = 0;

	while (total < UDCO_RX_CAP) {
		for (int i = 0; i < UDCO_RX_BATCH; i++) {
			iov[i].iov_base = bufs[i];
			iov[i].iov_len = sizeof(bufs[i]);
			memset(&msgs[i].msg_hdr, 0, sizeof(msgs[i].msg_hdr));
			msgs[i].msg_hdr.msg_iov = &iov[i];
			msgs[i].msg_hdr.msg_iovlen = 1;
			msgs[i].msg_hdr.msg_name = &srcs[i];
			msgs[i].msg_hdr.msg_namelen = sizeof(srcs[i]);
			msgs[i].msg_hdr.msg_control = &ctrl[i];
			msgs[i].msg_hdr.msg_controllen = sizeof(ctrl[i].b);
		}

		int n = recvmmsg(socket_fd, msgs, UDCO_RX_BATCH, MSG_DONTWAIT, NULL);

		if (n < 0)
			return (errno == EAGAIN || errno == EWOULDBLOCK) ? total
									 : -errno;
		if (n == 0)
			break;

		for (int i = 0; i < n; i++) {
			size_t len = msgs[i].msg_len;

			total += udco_rx_split(s, bufs[i], len,
					       udp_gro_seg(&msgs[i].msg_hdr, len),
					       (struct sockaddr *)&srcs[i],
					       msgs[i].msg_hdr.msg_namelen);
		}
		if (n < UDCO_RX_BATCH)
			break; /* socket drained */
	}

	return total;
}
