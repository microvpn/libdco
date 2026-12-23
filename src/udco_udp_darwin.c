// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — udco's UDP batching on Darwin: the stack segments no sends and
 * coalesces no receives, so a batch goes out one datagram a send and each
 * receive holds one datagram
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#include "udco_udp.h"

int udp_can_segment(int fd)
{
	(void)fd;
	return 0;
}

int udp_send_segmented(struct udp_batch *b)
{
	(void)b;
	return -1;
}

void udp_segment_off(void)
{
}

int udp_enable_gro(int fd)
{
	(void)fd;
	return -1;
}

size_t udp_gro_seg(const struct msghdr *m, size_t n)
{
	(void)m;
	return n;
}

int udp_send_iov(int fd, int family, const struct sockaddr *dst,
		 socklen_t dstlen, struct iovec *iov, int n)
{
	struct sockaddr_in6 m6;

	(void)n;
	dst = os_dst(family, dst, &dstlen, &m6);
	return sendto(fd, iov->iov_base, iov->iov_len, MSG_DONTWAIT, dst,
		      dstlen) < 0 ? -errno : 1;
}
