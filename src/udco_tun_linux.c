// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — udco's tun offload on Linux
 *
 * A tun opened with IFF_VNET_HDR puts a struct virtio_net_hdr before each
 * packet, in host byte order.  With TUNSETOFFLOAD the kernel leaves
 * checksums to the reader and hands over up to 64 KB of one TCP or UDP flow
 * as a single packet, which has to be cut into packets of gso_size.  The
 * other way, one write may carry such a packet.
 *
 * What is merged comes from peers: authenticated, but not to be trusted.
 * The kernel takes a merged packet's checksums as right, so they are
 * verified first.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Pablo Renero <pablo.renero@cipherscale.com>
 */

#define _GNU_SOURCE

#include <errno.h>
#include <string.h>

#include "udco_tun_linux.h"

#ifndef VIRTIO_NET_HDR_GSO_UDP_L4 /* linux/virtio_net.h, 6.2 */
#define VIRTIO_NET_HDR_GSO_UDP_L4 5
#endif

#define IP4_LEN 20
#define IP6_LEN 40
#define TCP_LEN 20
#define UDP_LEN 8
#define PROTO_TCP 6
#define PROTO_UDP 17
#define TCP_CSUM 16 /* offsets in the transport header */
#define UDP_CSUM 6
#define TCP_FIN 0x01
#define TCP_PSH 0x08
#define TCP_ACK 0x10
#define TCP_CWR 0x80
#define IP4_DF 0x40

static uint16_t rd16(const uint8_t *p)
{
	return (uint16_t)(p[0] << 8 | p[1]);
}

static void wr16(uint8_t *p, size_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}

static uint32_t rd32(const uint8_t *p)
{
	return (uint32_t)rd16(p) << 16 | rd16(p + 2);
}

static void wr32(uint8_t *p, uint32_t v)
{
	wr16(p, v >> 16);
	wr16(p + 2, v & 0xFFFF);
}

/* Add @len bytes to a ones-complement sum.  Words are added in host order,
 * so the folded sum is in memory order.  Only the last part may be odd.
 */
static uint64_t sum_add(uint64_t sum, const uint8_t *p, size_t len)
{
	uint32_t w;
	uint16_t h;

	for (; len >= sizeof(w); p += sizeof(w), len -= sizeof(w)) {
		memcpy(&w, p, sizeof(w));
		sum += w;
	}
	if (len >= sizeof(h)) {
		memcpy(&h, p, sizeof(h));
		sum += h;
		p += sizeof(h);
		len -= sizeof(h);
	}
	h = 0;
	memcpy(&h, p, len);
	return sum + h;
}

static uint16_t sum_fold(uint64_t sum)
{
	while (sum >> 16)
		sum = (sum & 0xFFFF) + (sum >> 16);
	return (uint16_t)sum;
}

/* The pseudo header for @ip's transport header and payload, @len bytes */
static uint64_t sum_pseudo(const uint8_t *ip, bool v6, bool udp, size_t len)
{
	uint8_t tail[4] = { 0, udp ? PROTO_UDP : PROTO_TCP };

	wr16(tail + 2, len);
	return v6 ? sum_add(sum_add(0, tail, 4), ip + 8, 32) :
		    sum_add(sum_add(0, tail, 4), ip + 12, 8);
}

static void put_csum(uint8_t *p, uint64_t sum, bool udp)
{
	uint16_t c = sum_fold(sum);

	/* 0 and 0xFFFF are the same value; in UDP 0 means none */
	if (!udp || c != 0xFFFF)
		c = (uint16_t)~c;
	memcpy(p, &c, sizeof(c));
}

/* Set the length in @ip's header, for a packet of @len bytes */
static void ip_set_len(uint8_t *ip, bool v6, size_t ihl, size_t len)
{
	if (v6) {
		wr16(ip + 4, len - IP6_LEN);
		return;
	}
	wr16(ip + 2, len);
	wr16(ip + 10, 0);
	put_csum(ip + 10, sum_add(0, ip, ihl), false);
}

/* ------------------------------------------------------------------ */
/* Reads                                                                */
/* ------------------------------------------------------------------ */

/* Take in the large packet of @len bytes in s->buf.  Dropped if it is
 * malformed, or cut into packets larger than @cap
 */
static void split_start(struct tun_split *s, const struct virtio_net_hdr *h,
			size_t len, size_t cap)
{
	const uint8_t *ip = s->buf;
	size_t l4min, pay;

	switch (h->gso_type & ~VIRTIO_NET_HDR_GSO_ECN) {
	case VIRTIO_NET_HDR_GSO_TCPV4:
	case VIRTIO_NET_HDR_GSO_TCPV6:
		s->udp = false;
		break;
	case VIRTIO_NET_HDR_GSO_UDP_L4:
		s->udp = true;
		break;
	default:
		return;
	}
	l4min = s->udp ? UDP_LEN : TCP_LEN;

	if (len < IP4_LEN)
		return;
	s->v6 = ip[0] >> 4 == 6;
	if (s->v6) {
		s->th = IP6_LEN;
		/* past extension headers; hdr_len is only a hint */
		if (h->flags & VIRTIO_NET_HDR_F_NEEDS_CSUM)
			s->th = h->csum_start;
	} else {
		s->th = (size_t)(ip[0] & 0x0F) * 4;
	}
	if ((!s->v6 && ip[0] >> 4 != 4) ||
	    s->th < (s->v6 ? IP6_LEN : IP4_LEN) || len < s->th + l4min)
		return;
	s->hlen =
		s->th + (s->udp ? UDP_LEN : (size_t)(ip[s->th + 12] >> 4) * 4);
	if (s->hlen < s->th + l4min || s->hlen >= len || !h->gso_size)
		return;
	pay = len - s->hlen;
	if (s->hlen + (h->gso_size < pay ? h->gso_size : pay) > cap)
		return;

	s->partial = h->flags & VIRTIO_NET_HDR_F_NEEDS_CSUM;
	s->seg = h->gso_size;
	s->len = len;
	s->off = s->hlen;
	s->n = 0;
	s->left = true;
}

static size_t split_next(struct tun_split *s, uint8_t *out)
{
	size_t pay = s->len - s->off < s->seg ? s->len - s->off : s->seg;
	size_t len = s->hlen + pay;
	uint8_t *th = out + s->th;
	uint8_t *csum = th + (s->udp ? UDP_CSUM : TCP_CSUM);
	bool last = s->off + pay == s->len;
	uint64_t sum;

	memcpy(out, s->buf, s->hlen);
	memcpy(out + s->hlen, s->buf + s->off, pay);

	if (!s->v6)
		wr16(out + 4, rd16(out + 4) + s->n);
	ip_set_len(out, s->v6, s->th, len);

	if (s->udp) {
		wr16(th + 4, len - s->th);
	} else {
		wr32(th + 4, rd32(th + 4) + (uint32_t)(s->off - s->hlen));
		if (!last)
			th[13] &= (uint8_t)~(TCP_FIN | TCP_PSH);
		if (s->n)
			th[13] &= (uint8_t)~TCP_CWR;
	}
	if (s->partial) {
		/* correct the length in it: the address it has is the final
		 * one, which a source route keeps out of the IP header
		 */
		uint8_t d[4];

		wr16(d, 0xFFFF - (s->len - s->th));
		wr16(d + 2, len - s->th);
		sum = sum_add(0, d, sizeof(d));
	} else {
		wr16(csum, 0);
		sum = sum_pseudo(out, s->v6, s->udp, len - s->th);
	}
	put_csum(csum, sum_add(sum, th, len - s->th), s->udp);

	s->off += pay;
	s->n++;
	s->left = !last;
	return len;
}

/* Finish the checksum the kernel left to the reader: its field holds the
 * pseudo header's sum
 */
static bool csum_finish(uint8_t *pkt, size_t len, size_t start, size_t off)
{
	if (start + off + 2 > len)
		return false;
	put_csum(pkt + start + off, sum_add(0, pkt + start, len - start),
		 off == UDP_CSUM);
	return true;
}

size_t tun_split_read(struct tun_split *s, int fd, uint8_t *buf, size_t cap)
{
	struct virtio_net_hdr h;
	/* a packet that needs no cutting goes straight to @buf */
	const struct iovec iov[3] = {
		{ .iov_base = &h, .iov_len = sizeof(h) },
		{ .iov_base = buf, .iov_len = cap },
		{ .iov_base = s->buf + cap, .iov_len = sizeof(s->buf) - cap },
	};
	ssize_t n;
	size_t len;

	if (s->left)
		return split_next(s, buf);

	n = readv(fd, iov, 3);
	if (n <= (ssize_t)sizeof(h))
		return 0;
	len = (size_t)n - sizeof(h);

	if (h.gso_type == VIRTIO_NET_HDR_GSO_NONE) {
		if (len > cap ||
		    (h.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM &&
		     !csum_finish(buf, len, h.csum_start, h.csum_offset)))
			return 0;
		return len;
	}
	/* a tun returns the packet's length, even if it cut it */
	if (len > sizeof(s->buf))
		return 0;
	memcpy(s->buf, buf, len < cap ? len : cap);
	split_start(s, &h, len, cap);
	return s->left ? split_next(s, buf) : 0;
}

/* ------------------------------------------------------------------ */
/* Writes                                                               */
/* ------------------------------------------------------------------ */

void tun_merge_init(struct tun_merge *m, int fd, bool udp)
{
	m->fd = fd;
	m->udp = udp;
	m->evict = 0;
	for (int i = 0; i < TUN_MERGE_FLOWS; i++)
		m->flows[i].n = 0;
}

static void write_one(const struct tun_merge *m, const uint8_t *pkt, size_t len,
		      struct ldco_peer_stats *stats)
{
	static const struct virtio_net_hdr none; /* nothing to offload */
	const struct iovec iov[2] = {
		{ .iov_base = (void *)&none, .iov_len = sizeof(none) },
		{ .iov_base = (void *)pkt, .iov_len = len },
	};

	if (writev(m->fd, iov, 2) < 0)
		return;
	stats->vpn_rx_packets++;
	stats->vpn_rx_bytes += len;
}

/* @f's packet @i: the payload follows its headers */
static const uint8_t *flow_pkt(const struct tun_flow *f, int i)
{
	return (const uint8_t *)f->iov[1 + i].iov_base - f->hlen;
}

static bool write_merged(const struct tun_merge *m, struct tun_flow *f, int n)
{
	struct virtio_net_hdr h = {
		.flags = VIRTIO_NET_HDR_F_NEEDS_CSUM,
		.gso_type = f->udp ? VIRTIO_NET_HDR_GSO_UDP_L4 :
			    f->v6  ? VIRTIO_NET_HDR_GSO_TCPV6 :
				     VIRTIO_NET_HDR_GSO_TCPV4,
		.hdr_len = (uint16_t)f->hlen,
		.gso_size = (uint16_t)f->seg,
		.csum_start = (uint16_t)f->th,
		.csum_offset = f->udp ? UDP_CSUM : TCP_CSUM,
	};
	/* the longest headers: IPv6, and TCP with all its options */
	uint8_t buf[TUN_VNET_LEN + IP6_LEN + 60];
	uint8_t *ip = buf + TUN_VNET_LEN, *th = ip + f->th;
	uint16_t sum = sum_fold(
		sum_pseudo(flow_pkt(f, 0), f->v6, f->udp, f->len - f->th));

	memcpy(buf, &h, sizeof(h));
	memcpy(ip, flow_pkt(f, 0), f->hlen);
	ip_set_len(ip, f->v6, f->th, f->len);
	if (f->udp)
		wr16(th + 4, f->len - f->th);
	else /* only the last may have PSH */
		th[13] |= flow_pkt(f, n - 1)[f->th + 13] & TCP_PSH;
	memcpy(th + h.csum_offset, &sum, sizeof(sum));

	f->iov[0].iov_base = buf;
	f->iov[0].iov_len = TUN_VNET_LEN + f->hlen;
	if (writev(m->fd, f->iov, 1 + n) < 0)
		return false;
	f->stats->vpn_rx_packets += (uint64_t)n;
	f->stats->vpn_rx_bytes += f->len + (size_t)(n - 1) * f->hlen;
	return true;
}

static void flow_write(const struct tun_merge *m, struct tun_flow *f)
{
	int n = f->n;

	f->n = 0;
	if (n > 1 && write_merged(m, f, n))
		return;
	/* alone, or the kernel refused the merged packet */
	for (int i = 0; i < n; i++)
		write_one(m, flow_pkt(f, i), f->hlen + f->iov[1 + i].iov_len,
			  f->stats);
}

void tun_merge_flush(struct tun_merge *m)
{
	for (int i = 0; i < TUN_MERGE_FLOWS; i++)
		flow_write(m, &m->flows[i]);
}

/* Whether @pkt's checksums, IPv4's and the transport's, are right */
static bool csums_ok(const struct tun_flow *f, const uint8_t *pkt, size_t len)
{
	if (!f->v6 && sum_fold(sum_add(0, pkt, f->th)) != 0xFFFF)
		return false;
	return sum_fold(sum_add(sum_pseudo(pkt, f->v6, f->udp, len - f->th),
				pkt + f->th, len - f->th)) == 0xFFFF;
}

/* Whether @b's headers are as long as those of @a, the first packet of @f,
 * and differ only in what cutting the merged packet restores, or in IPv4
 * ids that do not matter
 */
static bool hdrs_match(const struct tun_flow *f, const uint8_t *a,
		       const uint8_t *b)
{
	const uint8_t *ta = a + f->th, *tb = b + f->th;

	if (f->v6) {
		/* traffic class and flow label; next header, hop limit */
		if (memcmp(a, b, 4) != 0 || memcmp(a + 6, b + 6, 2) != 0)
			return false;
	} else {
		/* TOS; fragment bits, TTL, protocol */
		if (memcmp(a, b, 2) != 0 || memcmp(a + 6, b + 6, 4) != 0)
			return false;
		/* cut again, the ids count up from the first.  With DF they
		 * may be any, and are not kept
		 */
		if (!(a[6] & IP4_DF) &&
		    rd16(b + 4) != (uint16_t)(rd16(a + 4) + f->n))
			return false;
	}
	/* TCP: ack, data offset; window; urgent pointer and options.  The
	 * flags are ACK, with or without PSH, in both
	 */
	return f->udp || (memcmp(ta + 8, tb + 8, 5) == 0 &&
			  memcmp(ta + 14, tb + 14, 2) == 0 &&
			  memcmp(ta + 18, tb + 18, f->hlen - f->th - 18) == 0);
}

/* Add @pkt, which @k describes, to the packets of @f, its flow */
static bool flow_append(struct tun_flow *f, const struct tun_flow *k,
			const uint8_t *pkt)
{
	if (f->full || f->n == TUN_MERGE_SEGS || k->stats != f->stats ||
	    k->seg > f->seg || f->len + k->seg > 0xFFFF ||
	    (!f->udp && k->seq != f->seq) ||
	    !hdrs_match(f, flow_pkt(f, 0), pkt))
		return false;
	if (!f->checked && !csums_ok(f, flow_pkt(f, 0), f->len))
		return false;
	f->checked = true;
	if (!csums_ok(f, pkt, k->len))
		return false;

	f->iov[1 + f->n].iov_base = (void *)(pkt + f->hlen);
	f->iov[1 + f->n].iov_len = k->seg;
	f->n++;
	f->len += k->seg;
	f->seq += (uint32_t)k->seg;
	f->full = k->full || k->seg < f->seg;
	return true;
}

/*
 * Read @pkt's headers into @k, but for its iov[] and stats: k->n is 1 if it may be
 * merged, k->seq its own.  False if it shows no flow to keep in order with.
 */
static bool flow_parse(const struct tun_merge *m, struct tun_flow *k,
		       const uint8_t *pkt, size_t len)
{
	const uint8_t *th;
	uint8_t proto;

	if (len < IP4_LEN || len > 0xFFFF)
		return false;
	k->v6 = pkt[0] >> 4 == 6;
	if (k->v6) {
		if (len < IP6_LEN || (size_t)rd16(pkt + 4) + IP6_LEN != len)
			return false;
		k->th = IP6_LEN;
		proto = pkt[6];
	} else {
		/* no options, no fragments */
		if (pkt[0] != 0x45 || rd16(pkt + 2) != len ||
		    rd16(pkt + 6) & 0x3FFF)
			return false;
		k->th = IP4_LEN;
		proto = pkt[9];
	}
	th = pkt + k->th;

	k->udp = proto == PROTO_UDP;
	k->checked = k->full = false;
	k->seq = 0;
	if (proto == PROTO_TCP && len >= k->th + TCP_LEN) {
		k->hlen = k->th + (size_t)(th[12] >> 4) * 4;
		if (k->hlen < k->th + TCP_LEN || k->hlen > len)
			return false;
		k->seq = rd32(th + 4);
		k->full = th[13] & TCP_PSH;
		k->n = len > k->hlen && (th[13] & ~TCP_PSH) == TCP_ACK;
	} else if (k->udp && len >= k->th + UDP_LEN) {
		k->hlen = k->th + UDP_LEN;
		/* a checksum of 0 is none, and merging would add one */
		k->n = m->udp && len > k->hlen && rd16(th + UDP_CSUM) &&
		       rd16(th + 4) == len - k->th;
	} else {
		return false;
	}
	k->seg = len - k->hlen;
	k->len = len;
	return true;
}

/* Whether @f holds packets of the flow of @pkt, which @k describes */
static bool flow_is(const struct tun_flow *f, const struct tun_flow *k,
		    const uint8_t *pkt)
{
	const uint8_t *a;

	if (!f->n || f->v6 != k->v6 || f->udp != k->udp)
		return false;
	a = flow_pkt(f, 0);
	return memcmp(a + f->th, pkt + f->th, 4) == 0 &&
	       (f->v6 ? memcmp(a + 8, pkt + 8, 32) == 0 :
			memcmp(a + 12, pkt + 12, 8) == 0);
}

void tun_merge_add(struct tun_merge *m, const uint8_t *pkt, size_t len,
		   struct ldco_peer_stats *stats)
{
	struct tun_flow k, *f = NULL;

	k.stats = stats;
	if (!flow_parse(m, &k, pkt, len)) {
		tun_merge_flush(m);
		write_one(m, pkt, len, stats);
		return;
	}
	for (int i = 0; i < TUN_MERGE_FLOWS; i++) {
		if (flow_is(&m->flows[i], &k, pkt)) {
			f = &m->flows[i];
			break;
		}
		if (!m->flows[i].n && !f)
			f = &m->flows[i];
	}
	if (f && f->n) {
		if (k.n && flow_append(f, &k, pkt))
			return;
		flow_write(m, f);
	}
	if (!k.n) {
		write_one(m, pkt, len, stats);
		return;
	}
	if (!f) {
		f = &m->flows[m->evict++ % TUN_MERGE_FLOWS];
		flow_write(m, f);
	}
	memcpy(f, &k, offsetof(struct tun_flow, iov));
	f->seq += (uint32_t)k.seg; /* the next one's */
	f->iov[1].iov_base = (void *)(pkt + k.hlen);
	f->iov[1].iov_len = k.seg;
}
