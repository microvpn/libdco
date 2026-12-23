// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — udco's UDP offload on Linux: GSO (UDP_SEGMENT) on send, UDP_GRO
 * on receive
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#define _GNU_SOURCE /* before any system header */

#include <string.h>

#include "udco_udp.h"

#ifndef SOL_UDP
#define SOL_UDP 17
#endif
#ifndef UDP_SEGMENT /* linux/udp.h, 4.18 */
#define UDP_SEGMENT 103
#endif

/* Unknown until the first batch, 0 once refused; the crypto workers share it */
static int gso = -1;

/* A kernel before 4.18 ignores UDP_SEGMENT and would send the whole batch
 * as one datagram: ask it first */
int udp_can_segment(int fd)
{
	int on = __atomic_load_n(&gso, __ATOMIC_RELAXED);

	if (on < 0) {
		int v, unknown = -1;
		socklen_t l = sizeof(v);

		on = getsockopt(fd, SOL_UDP, UDP_SEGMENT, &v, &l) == 0;
		/* not over a refusal meanwhile */
		__atomic_compare_exchange_n(&gso, &unknown, on, 0,
					    __ATOMIC_RELAXED, __ATOMIC_RELAXED);
	}
	return on;
}

void udp_segment_off(void)
{
	__atomic_store_n(&gso, 0, __ATOMIC_RELAXED);
}

/* @iov's @n datagrams of @seg bytes, the last maybe shorter, in one send:
 * 0; -1 or -2 as udp_send_segmented()
 */
static int send_segmented(int fd, const struct sockaddr *dst, socklen_t dstlen,
			  struct iovec *iov, int n, size_t size, int flags)
{
	union {
		struct cmsghdr h;
		char b[CMSG_SPACE(sizeof(uint16_t))];
	} ctrl = { 0 };
	struct msghdr msg = {
		.msg_name = (void *)(uintptr_t)dst,
		.msg_namelen = dstlen,
		.msg_iov = iov,
		.msg_iovlen = (size_t)n,
		.msg_control = &ctrl,
		.msg_controllen = sizeof(ctrl.b),
	};
	struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
	uint16_t seg = (uint16_t)size;

	c->cmsg_level = SOL_UDP;
	c->cmsg_type = UDP_SEGMENT;
	c->cmsg_len = CMSG_LEN(sizeof(seg));
	memcpy(CMSG_DATA(c), &seg, sizeof(seg));
	if (sendmsg(fd, &msg, flags) >= 0)
		return 0;
	if (errno == EIO) { /* no checksum offload on the route */
		udp_segment_off();
		return -1;
	}
	/* datagrams over the path MTU, or something else wrong */
	return errno == EINVAL || errno == EMSGSIZE ? -2 : -1;
}

int udp_send_segmented(struct udp_batch *b)
{
	struct iovec iov = { .iov_base = b->buf, .iov_len = b->len };

	/* blocks, as sendto() does */
	return send_segmented(b->fd, (struct sockaddr *)&b->dst, b->dstlen,
			      &iov, 1, b->seg, 0);
}

int udp_send_iov(int fd, int family, const struct sockaddr *dst,
		 socklen_t dstlen, struct iovec *iov, int n)
{
	size_t seg = iov[0].iov_len, len = seg;
	int run = 1, sent = 0, r = -1;

	(void)family; /* Linux takes any address as it is */
	while (run < n && iov[run - 1].iov_len == seg &&
	       iov[run].iov_len <= seg && run < UDP_BATCH_SEGS &&
	       len + iov[run].iov_len <= UDP_BATCH_MAX)
		len += iov[run++].iov_len;
	if (run > 1 && udp_can_segment(fd)) {
		r = send_segmented(fd, dst, dstlen, iov, run, seg,
				   MSG_DONTWAIT);
		if (r == 0)
			return run;
		if (errno == EAGAIN || errno == EWOULDBLOCK)
			return -EAGAIN;
	}
	while (sent < run && sendto(fd, iov[sent].iov_base, iov[sent].iov_len,
				    MSG_DONTWAIT, dst, dstlen) >= 0)
		sent++;
	if (r == -2 && sent == run)
		udp_segment_off(); /* as udp_batch_flush() */
	return sent ? sent : errno == EWOULDBLOCK ? -EAGAIN : -errno;
}

#ifndef UDP_GRO /* linux/udp.h, 5.0 */
#define UDP_GRO 104
#endif

int udp_enable_gro(int fd)
{
	int on = 1;

	/* refused before 5.0: receives stay one datagram each */
	return setsockopt(fd, SOL_UDP, UDP_GRO, &on, sizeof(on)) == 0 ? 0 : -1;
}

size_t udp_gro_seg(const struct msghdr *m, size_t n)
{
	for (struct cmsghdr *c = CMSG_FIRSTHDR((struct msghdr *)m); c;
	     c = CMSG_NXTHDR((struct msghdr *)m, c)) {
		int size;

		if (c->cmsg_level != SOL_UDP || c->cmsg_type != UDP_GRO)
			continue;
		memcpy(&size, CMSG_DATA(c), sizeof(size));
		if (size > 0 && (size_t)size < n)
			return (size_t)size;
	}
	return n;
}
