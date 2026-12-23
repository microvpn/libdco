/* SPDX-License-Identifier: MPL-2.0 */
/*
 * libdco — udco's tun offload on Linux: large reads cut into packets,
 * packets of one flow merged into large writes
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Pablo Renero <pablo.renero@cipherscale.com>
 */

#ifndef UDCO_TUN_LINUX_H
#define UDCO_TUN_LINUX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/uio.h>

#include <linux/virtio_net.h>

#include "libdco.h"

/* What precedes each packet on a tun opened with IFF_VNET_HDR */
#define TUN_VNET_LEN sizeof(struct virtio_net_hdr)
/* The largest packet behind it */
#define TUN_READ_MAX 0x10000

/* A large read, handed out a packet at a time */
struct tun_split {
	size_t len, off; /* bytes read, and where the next payload starts */
	size_t th, hlen; /* offsets of the transport header and the payload */
	size_t seg; /* payload bytes a packet */
	unsigned int n; /* packets handed out */
	bool left; /* packets are left */
	bool v6, udp;
	bool partial; /* the checksum holds the pseudo header's sum */
	uint8_t buf[TUN_READ_MAX];
};

/*
 * The next packet of tun @fd into @buf, which takes @cap bytes: its length,
 * or 0 if none waits or one was dropped, being malformed or larger than @cap.
 * Not reading on then keeps a flood of those from holding the caller.
 */
size_t tun_split_read(struct tun_split *s, int fd, uint8_t *buf, size_t cap);

/* Flows merged at a time, and packets in one write */
#define TUN_MERGE_FLOWS 8
#define TUN_MERGE_SEGS 64

/* Packets of one flow that go out in one write */
struct tun_flow {
	size_t th, hlen; /* offsets of the transport header and the payload */
	size_t seg; /* payload of all packets but the last */
	size_t len; /* of the merged packet */
	uint32_t seq; /* TCP: the next packet's */
	int n; /* packets, 0: the slot is free */
	struct ldco_peer_stats *stats; /* of the peer they came from */
	bool v6, udp;
	bool checked; /* the first packet's checksums are right */
	bool full; /* ends in PSH or a short packet */
	/* the payloads, each in its packet; iov[0] is for the headers */
	struct iovec iov[1 + TUN_MERGE_SEGS];
};

/* One pass's writes to a tun opened with IFF_VNET_HDR */
struct tun_merge {
	int fd;
	bool udp; /* the tun takes UDP segments */
	unsigned int evict; /* the slot to reuse next when all are taken */
	struct tun_flow flows[TUN_MERGE_FLOWS];
};

void tun_merge_init(struct tun_merge *m, int fd, bool udp);
/*
 * Write @pkt, now or by tun_merge_flush(), and count it in @stats if that
 * succeeds.  Both have to stay until then.  Packets of one flow are written
 * in order.
 */
void tun_merge_add(struct tun_merge *m, const uint8_t *pkt, size_t len,
		   struct ldco_peer_stats *stats);
void tun_merge_flush(struct tun_merge *m);

#endif /* UDCO_TUN_LINUX_H */
