// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — tests for udco's tun offload on Linux: large reads cut into
 * packets, and packets merged into large writes.  A socket pair that keeps
 * message boundaries stands in for the tun, so they need no privileges.
 * Checksums are verified by a sum of their own, a byte at a time.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Pablo Renero <pablo.renero@cipherscale.com>
 */

#define _GNU_SOURCE

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../src/udco_tun_linux.h"

#define CAP 4096
#define VN TUN_VNET_LEN
#define UDP_L4 5 /* VIRTIO_NET_HDR_GSO_UDP_L4 */

static int failures;
static const char *what = ""; /* the case running */

#define CHECK(cond)                                                          \
	do {                                                                 \
		if (!(cond)) {                                               \
			fprintf(stderr, "%s:%d: %s: %s: check failed: %s\n", \
				__FILE__, __LINE__, __func__, what, #cond);  \
			failures++;                                          \
		}                                                            \
	} while (0)

struct pkt {
	size_t len;
	uint8_t b[CAP];
};

struct spec {
	bool v6, udp;
	int opts; /* bytes of TCP options */
	size_t pay;
	uint32_t seq;
	uint8_t flags;
	uint16_t id, port;
};

static int tun, peer; /* ours, and the kernel's end */

static void put16(uint8_t *p, size_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}

static unsigned int get16(const uint8_t *p)
{
	return p[0] * 256u + p[1];
}

static uint32_t get32(const uint8_t *p)
{
	return (uint32_t)get16(p) << 16 | get16(p + 2);
}

static unsigned int slow_sum(unsigned int sum, const uint8_t *p, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		sum += i % 2 ? p[i] : p[i] * 256u;
		if (sum > 0xFFFF)
			sum -= 0xFFFF;
	}
	return sum;
}

static size_t l4_off(const uint8_t *ip)
{
	if (ip[0] >> 4 == 4)
		return (ip[0] & 15) * 4u;
	/* behind hop-by-hop options or a routing header, or not */
	return ip[6] == 0 || ip[6] == 43 ? 48 + ip[41] * 8u : 40;
}

static bool is_udp(const uint8_t *ip)
{
	return (ip[0] >> 4 == 4 ? ip[9] : l4_off(ip) > 40 ? ip[40] : ip[6]) == 17;
}

static unsigned int pseudo(const uint8_t *ip, size_t l4len)
{
	bool v4 = ip[0] >> 4 == 4;
	unsigned int sum = slow_sum(0, ip + (v4 ? 12 : 8), v4 ? 8 : 32);
	uint8_t t[4] = { 0, is_udp(ip) ? 17 : 6 };

	put16(t + 2, l4len);
	return slow_sum(sum, t, 4);
}

static uint8_t *csum_at(uint8_t *ip)
{
	return ip + l4_off(ip) + (is_udp(ip) ? 6 : 16);
}

static void set_ip_csum(uint8_t *ip)
{
	if (ip[0] >> 4 == 4) {
		put16(ip + 10, 0);
		put16(ip + 10, 0xFFFF - slow_sum(0, ip, l4_off(ip)));
	}
}

static void set_csums(uint8_t *ip, size_t len)
{
	size_t th = l4_off(ip);
	unsigned int c;

	set_ip_csum(ip);
	put16(csum_at(ip), 0);
	c = 0xFFFF - slow_sum(pseudo(ip, len - th), ip + th, len - th);
	put16(csum_at(ip), c ? c : 0xFFFF);
}

/* Lengths and checksums are right */
static bool valid(const uint8_t *ip, size_t len)
{
	size_t th = l4_off(ip);

	if (ip[0] >> 4 == 4) {
		if (get16(ip + 2) != len || slow_sum(0, ip, th) != 0xFFFF)
			return false;
	} else if (get16(ip + 4) + 40 != len) {
		return false;
	}
	if (is_udp(ip) && get16(ip + th + 4) != len - th)
		return false;
	return slow_sum(pseudo(ip, len - th), ip + th, len - th) == 0xFFFF;
}

static uint8_t pay_byte(size_t i)
{
	return (uint8_t)(i * 7 + (i >> 8));
}

/* @s as a packet in @b; its payload continues that of lower seqs */
static size_t build(uint8_t *b, const struct spec *s)
{
	size_t th = s->v6 ? 40 : 20;
	size_t hlen = th + (s->udp ? 8 : 20 + (size_t)s->opts);
	size_t len = hlen + s->pay;

	memset(b, 0, hlen);
	if (s->v6) {
		b[0] = 0x60;
		b[3] = 9; /* flow label */
		put16(b + 4, len - 40);
		b[6] = s->udp ? 17 : 6;
		b[7] = 64;
		b[8] = b[24] = 0xFD;
		b[23] = 1;
		b[39] = 2;
	} else {
		b[0] = 0x45;
		put16(b + 2, len);
		put16(b + 4, s->id);
		b[6] = 0x40;
		b[8] = 64;
		b[9] = s->udp ? 17 : 6;
		b[12] = b[16] = 10;
		b[15] = 1;
		b[19] = 2;
	}
	put16(b + th, 1000u + s->port);
	put16(b + th + 2, 5201);
	if (s->udp) {
		put16(b + th + 4, len - th);
	} else {
		put16(b + th + 4, s->seq >> 16);
		put16(b + th + 6, s->seq & 0xFFFF);
		b[th + 11] = 77;
		b[th + 12] = (uint8_t)((20 + s->opts) / 4 << 4);
		b[th + 13] = s->flags;
		put16(b + th + 14, 512);
		memset(b + th + 20, 1, (size_t)s->opts);
	}
	for (size_t i = 0; i < s->pay; i++)
		b[hlen + i] = pay_byte(s->seq + i);
	set_csums(b, len);
	return len;
}

static void tun_new(void)
{
	int fd[2], size = 1 << 20;

	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK, 0, fd) < 0) {
		perror("socketpair");
		exit(1);
	}
	tun = fd[0];
	peer = fd[1];
	setsockopt(tun, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
	setsockopt(peer, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
}

static void tun_del(void)
{
	close(tun);
	close(peer);
}

static uint8_t big[VN + TUN_READ_MAX + 64];
static struct tun_split split;

/* The kernel's side of a large read: @len bytes behind @h */
static void kernel_send(const struct virtio_net_hdr *h, const uint8_t *ip,
			size_t len)
{
	struct iovec iov[2] = {
		{ .iov_base = (void *)h, .iov_len = VN },
		{ .iov_base = (void *)ip, .iov_len = len },
	};

	CHECK(writev(peer, iov, 2) == (ssize_t)(VN + len));
}

static struct virtio_net_hdr gso_hdr(const uint8_t *ip, size_t seg)
{
	struct virtio_net_hdr h = {
		.flags = VIRTIO_NET_HDR_F_NEEDS_CSUM,
		.gso_type = is_udp(ip) ? UDP_L4 :
			    ip[0] >> 4 == 6 ? VIRTIO_NET_HDR_GSO_TCPV6 :
					      VIRTIO_NET_HDR_GSO_TCPV4,
		.hdr_len = 0xFFFF, /* no more than a hint */
		.gso_size = (uint16_t)seg,
		.csum_start = (uint16_t)l4_off(ip),
		.csum_offset = is_udp(ip) ? 6 : 16,
	};

	return h;
}

/* ------------------------------------------------------------------ */
/* Reads                                                                */
/* ------------------------------------------------------------------ */

/* A buffer of its exact size, for the address sanitizer */
static size_t read_pkt(struct pkt *p)
{
	uint8_t *b = malloc(CAP);

	if (!b)
		exit(1);
	p->len = tun_split_read(&split, tun, b, CAP);
	CHECK(p->len <= CAP);
	memcpy(p->b, b, p->len);
	free(b);
	return p->len;
}

static void split_case(const struct spec *s, size_t seg)
{
	static uint8_t ip[TUN_READ_MAX];
	size_t len = build(ip, s), hlen = len - s->pay, got = 0, th = l4_off(ip);
	unsigned int n = 0, cnt = (unsigned int)((s->pay + seg - 1) / seg);
	struct virtio_net_hdr h = gso_hdr(ip, seg);
	struct pkt p;

	put16(csum_at(ip), pseudo(ip, len - th)); /* as the kernel leaves it */
	kernel_send(&h, ip, len);
	while (read_pkt(&p)) {
		size_t pay = p.len - hlen;
		bool last = ++n == cnt;

		CHECK(p.len > hlen && valid(p.b, p.len));
		CHECK(last ? pay <= seg : pay == seg);
		CHECK(memcmp(p.b + hlen, ip + hlen + got, pay) == 0);
		if (!s->v6)
			CHECK(get16(p.b + 4) == ((s->id + n - 1) & 0xFFFF));
		if (!s->udp) {
			uint8_t want = s->flags;

			CHECK(get32(p.b + th + 4) == (uint32_t)(s->seq + got));
			if (!last)
				want &= (uint8_t)~0x09;
			if (n > 1)
				want &= 0x7F;
			CHECK(p.b[th + 13] == want);
			CHECK(memcmp(p.b + th + 14, ip + th + 14, 2) == 0 &&
			      memcmp(p.b + th + 20, ip + th + 20,
				     hlen - th - 20) == 0);
		}
		got += pay;
		if (failures)
			return;
	}
	CHECK(n == cnt && got == s->pay);
}

static void test_split(void)
{
	static const size_t segs[] = { 1, 7, 536, 1328, 1361 };
	static const size_t pays[] = { 1, 2, 1327, 1328, 1329, 3984, 3985,
				       50001, 65400 };

	for (int k = 0; k < 6; k++)
		for (size_t i = 0; i < sizeof(segs) / sizeof(segs[0]); i++)
			for (size_t j = 0; j < sizeof(pays) / sizeof(pays[0]); j++) {
				struct spec s = {
					.v6 = k & 1, .udp = k >= 4,
					.opts = k & 2 ? 12 : 0, .pay = pays[j],
					.seq = 0xFFFFF000, .id = 0xFFF0,
					.flags = 0x80 | 0x10 | 0x09,
				};

				split_case(&s, segs[i]);
			}
}

/* The kernel leaves the checksum of a packet that is not cut, too */
static void test_split_csum(void)
{
	struct virtio_net_hdr h, none = { 0 };
	struct pkt p, q;

	for (int k = 0; k < 4; k++) {
		for (size_t pay = 0; pay < 70; pay++) {
			struct spec s = { .v6 = k & 1, .udp = k & 2,
					  .pay = pay, .flags = 0x10 };

			p.len = build(p.b, &s);
			kernel_send(&none, p.b, p.len); /* one that is whole */
			CHECK(read_pkt(&q) == p.len && !memcmp(p.b, q.b, p.len));

			h = gso_hdr(p.b, 0);
			h.gso_type = VIRTIO_NET_HDR_GSO_NONE;
			put16(csum_at(p.b), pseudo(p.b, p.len - l4_off(p.b)));
			kernel_send(&h, p.b, p.len);
			CHECK(read_pkt(&p) == q.len && !memcmp(p.b, q.b, q.len));
		}
	}

	/* a checksum that comes out as 0 is sent as 0xFFFF in UDP only */
	for (int k = 0; k < 4; k++) {
		struct spec s = { .v6 = k & 1, .udp = k & 2, .pay = 2,
				  .flags = 0x10 };
		uint8_t *pay;
		unsigned int c;

		p.len = build(p.b, &s);
		pay = p.b + p.len - 2;
		c = get16(csum_at(p.b)) + get16(pay);
		put16(pay, c > 0xFFFF ? c - 0xFFFF : c);
		put16(csum_at(p.b), pseudo(p.b, p.len - l4_off(p.b)));
		for (int cut = 0; cut < 2; cut++) {
			h = gso_hdr(p.b, 1300);
			if (!cut)
				h.gso_type = VIRTIO_NET_HDR_GSO_NONE;
			kernel_send(&h, p.b, p.len);
			CHECK(read_pkt(&q) == p.len);
			CHECK(get16(csum_at(q.b)) == (s.udp ? 0xFFFF : 0));
		}
	}

	/* nor in the IPv4 header */
	struct spec s = { .pay = 2, .flags = 0x10 };

	p.len = build(p.b, &s);
	h = gso_hdr(p.b, 1300);
	unsigned int c = get16(p.b + 10) + s.id;

	put16(p.b + 4, c); /* the id takes the checksum's place */
	put16(csum_at(p.b), pseudo(p.b, p.len - 20));
	kernel_send(&h, p.b, p.len);
	CHECK(read_pkt(&q) == p.len && get16(q.b + 10) == 0);
}

static void test_split_ext(void)
{
	static uint8_t ip[TUN_READ_MAX];
	struct spec s = { .v6 = true, .pay = 3000, .flags = 0x10 };
	size_t len = build(ip, &s);
	struct pkt p;
	int n = 0;

	/* 8 bytes of hop-by-hop options */
	memmove(ip + 48, ip + 40, len - 40);
	memset(ip + 40, 0, 8);
	ip[40] = 6;
	ip[42] = 1;
	ip[43] = 4;
	ip[6] = 0;
	len += 8;
	put16(ip + 4, len - 40);
	put16(csum_at(ip), pseudo(ip, len - 48));

	struct virtio_net_hdr h = gso_hdr(ip, 1300);

	kernel_send(&h, ip, len);
	while (read_pkt(&p)) {
		n++;
		CHECK(valid(p.b, p.len) && memcmp(p.b + 40, ip + 40, 8) == 0);
	}
	CHECK(n == 3);
}

/* With a source route the checksum covers the last address, which the IP
 * header does not have yet
 */
static void test_split_route(void)
{
	static uint8_t ip[TUN_READ_MAX];

	for (int v6 = 0; v6 < 2; v6++) {
		struct spec s = { .v6 = v6, .pay = 3000, .flags = 0x10 };
		size_t len = build(ip, &s), l3 = v6 ? 40 : 20;
		size_t alen = v6 ? 16 : 4, optlen = v6 ? 24 : 8;
		uint8_t *dst = ip + l3 - alen, *last = ip + l3 + optlen - alen;
		struct virtio_net_hdr h;
		struct pkt p;
		int n = 0;

		memmove(ip + l3 + optlen, ip + l3, len - l3);
		memset(ip + l3, 0, optlen);
		len += optlen;
		if (v6) {
			ip[40] = ip[6];
			ip[41] = 2; /* length, and type 0 as deprecated */
			ip[43] = 1;
			ip[6] = 43;
			put16(ip + 4, len - 40);
		} else {
			ip[0] = 0x47;
			ip[20] = 131; /* loose source route */
			ip[21] = 7;
			ip[22] = 4;
			put16(ip + 2, len);
			last--; /* and the end of the options */
		}
		put16(csum_at(ip), pseudo(ip, len - l4_off(ip)));
		memcpy(last, dst, alen);
		dst[alen - 1] = 77; /* the first hop */

		h = gso_hdr(ip, 1300);
		kernel_send(&h, ip, len);
		while (read_pkt(&p)) {
			n++;
			CHECK(p.b[l3 - 1] == 77);
			/* as the last hop has it */
			memcpy(p.b + l3 - alen, last, alen);
			set_ip_csum(p.b);
			CHECK(valid(p.b, p.len));
		}
		CHECK(n == 3);
	}
}

/* A whole packet cut: its checksum is to be made from scratch */
static void test_split_whole(void)
{
	static uint8_t ip[TUN_READ_MAX];

	for (int k = 0; k < 4; k++) {
		struct spec s = { .v6 = k & 1, .udp = k & 2, .pay = 3000,
				  .flags = 0x10 };
		size_t len = build(ip, &s);
		struct virtio_net_hdr h = gso_hdr(ip, 1300);
		struct pkt p;
		int n = 0;

		h.flags = 0;
		kernel_send(&h, ip, len);
		while (read_pkt(&p)) {
			n++;
			CHECK(valid(p.b, p.len));
		}
		CHECK(n == 3);
	}
}

/* What is malformed is dropped, and the next packet is there to read */
static void test_split_bad(void)
{
	static uint8_t ip[TUN_READ_MAX];

	for (int v6 = 0; v6 < 2; v6++) {
		for (int bad = 0; bad < 18; bad++) {
			struct spec s = { .v6 = v6, .udp = bad == 13 || bad == 16,
					  .pay = 6000, .flags = 0x10 };
			size_t len = build(ip, &s), th = l4_off(ip);
			struct virtio_net_hdr h = gso_hdr(ip, 1300);
			struct virtio_net_hdr none = { 0 };
			char name[32];
			struct pkt p, q;

			snprintf(name, sizeof(name), "v%d, bad %d", v6 ? 6 : 4,
				 bad);
			what = name;
			switch (bad) {
			case 0: len = 0; break;
			case 1: len = 1; break;
			case 2: len = th; break;
			case 3: len = th + 19; break;
			case 4: len = th + 20; break; /* no payload */
			case 5: ip[th + 12] = 0x40; break;
			case 6: ip[th + 12] = 0xF0; len = th + 59; break;
			case 7: h.gso_size = 0; break;
			case 8: h.gso_size = 5000; break; /* over CAP */
			case 9: h.gso_type = 3; break; /* UFO */
			case 10: h.gso_type = 0x7F; break;
			case 11: ip[0] = 0x05; break;
			case 12: h.csum_start = 0xFFFF; h.csum_offset = 0xFFFF;
				 h.gso_type = 0; len = 100; break;
			case 13: len = th + 7; break;
			case 14: h.gso_type = 0; break; /* over CAP */
			case 15: h.gso_type = 0; h.csum_offset = 0;
				 h.csum_start = 99; len = 100; break;
			case 16:
				if (v6)
					h.csum_start = 39;
				else
					ip[0] = 0x44;
				break;
			case 17:
				if (v6)
					h.csum_start = 0xFFFF;
				else
					len = th + 13;
				break;
			}
			kernel_send(&h, ip, len);
			p.len = build(p.b, &(struct spec){ .pay = 10 });
			kernel_send(&none, p.b, p.len);
			CHECK(!read_pkt(&q));
			CHECK(read_pkt(&q) == p.len && !memcmp(p.b, q.b, p.len));
			CHECK(!read_pkt(&q));
		}
	}
	what = "";
}

/* Any header at all: no access out of bounds, and it ends */
static void test_split_fuzz(void)
{
	static uint8_t ip[TUN_READ_MAX];
	struct pkt p;

	for (int i = 0; i < 20000; i++) {
		struct spec s = { .v6 = rand() & 1, .udp = rand() & 1,
				  .pay = (size_t)rand() % 9000, .flags = 0x18 };
		size_t len = build(ip, &s);
		struct virtio_net_hdr h = gso_hdr(ip, (size_t)rand() % 1500);

		for (int j = rand() % 4; j > 0; j--)
			((uint8_t *)&h)[(size_t)rand() % VN] = (uint8_t)rand();
		for (int j = rand() % 4; j > 0; j--)
			ip[rand() % 60] = (uint8_t)rand();
		if (rand() % 4 == 0)
			len = (size_t)rand() % 100;
		kernel_send(&h, ip, len);
		while (read_pkt(&p))
			;
	}
}

/* ------------------------------------------------------------------ */
/* Writes                                                               */
/* ------------------------------------------------------------------ */

static struct tun_merge m;
static struct ldco_peer_stats st; /* what it counted */

static void merge(const struct pkt *p, int n)
{
	tun_merge_init(&m, tun, true);
	memset(&st, 0, sizeof(st));
	for (int i = 0; i < n; i++)
		tun_merge_add(&m, p[i].b, p[i].len, &st);
	tun_merge_flush(&m);
}

/* The next write, into big[]: the packet's length, 0 if there is none */
static size_t next_write(struct virtio_net_hdr *h)
{
	ssize_t n = read(peer, big, sizeof(big));

	if (n < (ssize_t)VN)
		return 0;
	memcpy(h, big, VN);
	return (size_t)n - VN;
}

static bool plain(const struct virtio_net_hdr *h)
{
	static const struct virtio_net_hdr none;

	return memcmp(h, &none, VN) == 0;
}

/* The next write is @p as it was */
static void expect_same(const struct pkt *p)
{
	struct virtio_net_hdr h;
	size_t len = next_write(&h);

	CHECK(len == p->len && plain(&h) && !memcmp(big + VN, p->b, len));
}

static void stream(struct pkt *p, int n, struct spec s)
{
	for (int i = 0; i < n; i++) {
		p[i].len = build(p[i].b, &s);
		s.seq += (uint32_t)s.pay;
		s.id++;
	}
}

static void test_merge(void)
{
	static struct pkt p[40], q;

	for (int k = 0; k < 6; k++) {
		for (size_t tail = 1; tail <= 1328; tail += 1327) {
			struct spec s = { .v6 = k & 1, .udp = k >= 4,
					  .opts = k & 2 ? 12 : 0, .pay = 1328,
					  .seq = 0xFFFFF000, .id = 0xFFF0,
					  .flags = 0x10 };
			struct virtio_net_hdr h, want;
			uint8_t *ip = big + VN;
			size_t len, sum = 0;

			stream(p, 40, s);
			s.pay = tail;
			s.seq += 39 * 1328;
			s.id = (uint16_t)(s.id + 39);
			s.flags = 0x18;
			p[39].len = build(p[39].b, &s);
			merge(p, 40);
			for (int i = 0; i < 40; i++)
				sum += p[i].len;
			CHECK(st.vpn_rx_packets == 40 && st.vpn_rx_bytes == sum);

			len = next_write(&h);
			want = gso_hdr(ip, 1328);
			want.hdr_len = (uint16_t)(p[0].len - 1328);
			CHECK(memcmp(&h, &want, VN) == 0);
			CHECK(len == p[0].len + 38 * 1328 + tail);
			/* the device finishes the checksum */
			size_t th = l4_off(ip);

			CHECK(get16(csum_at(ip)) == pseudo(ip, len - th));
			unsigned int c = 0xFFFF - slow_sum(0, ip + th, len - th);

			put16(csum_at(ip), c ? c : 0xFFFF);
			CHECK(valid(ip, len));

			/* cut again, it is what it was */
			put16(csum_at(ip), pseudo(ip, len - th));
			kernel_send(&h, ip, len);
			for (int i = 0; i < 40; i++) {
				CHECK(read_pkt(&q) == p[i].len);
				CHECK(!memcmp(q.b, p[i].b, q.len));
			}
			CHECK(!read_pkt(&q) && !next_write(&h));
		}
	}
}

static void test_merge_limits(void)
{
	static struct pkt p[100];
	struct virtio_net_hdr h;
	struct spec s = { .pay = 100, .flags = 0x10 };

	stream(p, 100, s);
	merge(p, 100);
	CHECK(next_write(&h) == 40 + 100 * TUN_MERGE_SEGS);
	CHECK(next_write(&h) == 40 + 100 * (100 - TUN_MERGE_SEGS));

	s.pay = 4000;
	stream(p, 20, s);
	merge(p, 20);
	CHECK(next_write(&h) == 40 + 4000 * 16);
	CHECK(next_write(&h) == 40 + 4000 * 4);
	CHECK(!next_write(&h));
}

enum bad {
	GAP, OVERLAP, ACK, WINDOW, URG_PTR, TCP_RES, OPTIONS, OPT_LEN, TTL, TOS,
	DF, IP_ID, FLOW_LABEL, FIN, SYN, RST, URG, ECE, CWR, NO_ACK, PSH_FIRST,
	LONGER, SHORT_FIRST, NO_PAYLOAD, BAD_CSUM, BAD_CSUM_FIRST, BAD_IP_CSUM,
	BAD_IP_CSUM_FIRST, FRAG_MF, FRAG_OFF, IP_OPTS, TRAILER, TRUNCATED,
	BAD_DOFF, LONG_DOFF, UDP_NO_CSUM, UDP_LENGTH, PORT, ADDRESS,
	/* both packets, so that they match */
	BOTH_FRAGS, BOTH_IP_OPTS, BOTH_DOFF, BOTH_IP_LEN, NBAD
};

static void ip_opts(struct pkt *p)
{
	memmove(p->b + 24, p->b + 20, p->len - 20);
	memset(p->b + 20, 1, 4);
	p->b[0]++;
	p->len += 4;
	put16(p->b + 2, p->len);
}

/* Change @a and @b, which could be merged, so that they must not be; @s made
 * @b.  False if @bad has no meaning for them
 */
static bool spoil(enum bad bad, struct pkt *a, struct pkt *b, struct spec s)
{
	uint8_t *ta = a->b + l4_off(a->b), *tb = b->b + l4_off(b->b);
	bool fix = true;

	if (s.udp && (bad < TTL || (bad >= FIN && bad <= PSH_FIRST) ||
		      bad == BAD_DOFF || bad == BOTH_DOFF || bad == LONG_DOFF))
		return false;
	if (!s.udp && (bad == UDP_NO_CSUM || bad == UDP_LENGTH))
		return false;
	if (s.v6 && (bad == DF || bad == IP_ID || bad == BAD_IP_CSUM ||
		     bad == BAD_IP_CSUM_FIRST || bad == FRAG_MF ||
		     bad == FRAG_OFF || bad == IP_OPTS || bad == BOTH_FRAGS ||
		     bad == BOTH_IP_OPTS))
		return false;
	if (!s.v6 && bad == FLOW_LABEL)
		return false;

	switch (bad) {
	case GAP: tb[7]++; break;
	case OVERLAP: tb[7]--; break;
	case ACK: tb[11]++; break;
	case WINDOW: tb[15]++; break;
	case URG_PTR: tb[19]++; break;
	case TCP_RES: tb[12] |= 1; break;
	case OPTIONS: tb[31] ^= 1; break;
	case OPT_LEN: tb[12] -= 0x10; break;
	case TTL: b->b[s.v6 ? 7 : 8]--; break;
	case TOS: b->b[1] ^= s.v6 ? 0x10 : 1; break;
	case DF: b->b[6] = 0; break;
	case IP_ID: a->b[6] = b->b[6] = 0; b->b[5] += 3; break;
	case FLOW_LABEL: b->b[3]++; break;
	case FIN: tb[13] |= 0x01; break;
	case SYN: tb[13] |= 0x02; break;
	case RST: tb[13] |= 0x04; break;
	case URG: tb[13] |= 0x20; break;
	case ECE: tb[13] |= 0x40; break;
	case CWR: tb[13] |= 0x80; break;
	case NO_ACK: tb[13] = 0; break;
	case PSH_FIRST: ta[13] |= 0x08; break;
	case LONGER: s.pay++; b->len = build(b->b, &s); break;
	case SHORT_FIRST: a->len--; put16(a->b + (s.v6 ? 4 : 2),
					  a->len - (s.v6 ? 40 : 0));
		if (s.udp)
			put16(ta + 4, get16(ta + 4) - 1);
		break;
	case NO_PAYLOAD: s.pay = 0; b->len = build(b->b, &s); break;
	case BAD_CSUM: b->b[b->len - 1] ^= 1; fix = false; break;
	case BAD_CSUM_FIRST: a->b[a->len - 1] ^= 1; fix = false; break;
	case BAD_IP_CSUM: b->b[10] ^= 1; fix = false; break;
	case BAD_IP_CSUM_FIRST: a->b[10] ^= 1; fix = false; break;
	case FRAG_MF: b->b[6] = 0x20; break;
	case FRAG_OFF: b->b[7] = 1; break;
	case IP_OPTS: ip_opts(b); break;
	case BOTH_IP_OPTS: ip_opts(a); ip_opts(b); break;
	case BOTH_FRAGS: a->b[6] = b->b[6] = 0x20; break;
	case BOTH_DOFF:
		ta[12] = tb[12] = 0x40; /* in sequence, were it right */
		put16(tb + 6, get16(ta + 6) + a->len - l4_off(a->b) - 16);
		break;
	case BOTH_IP_LEN: /* a byte behind the packet, which adds up */
		for (int i = 0; i < 2; i++) {
			uint8_t *ip = i ? b->b : a->b;

			put16(ip + (s.v6 ? 4 : 2),
			      get16(ip + (s.v6 ? 4 : 2)) - 1);
			set_ip_csum(ip);
		}
		fix = false;
		break;
	case TRAILER: b->len++; fix = false; break;
	case TRUNCATED: b->len--; fix = false; break;
	case BAD_DOFF: tb[12] = 0x40; break;
	case LONG_DOFF: s.pay = 1; b->len = build(b->b, &s); tb[12] = 0xF0; break;
	case UDP_NO_CSUM: put16(tb + 6, 0); fix = false; break;
	case UDP_LENGTH: put16(tb + 4, get16(tb + 4) - 1); break;
	case PORT: tb[0]++; break;
	case ADDRESS: b->b[s.v6 ? 9 : 13]++; break;
	default: break;
	}
	if (bad == SHORT_FIRST) { /* and no gap */
		s.seq--;
		b->len = build(b->b, &s);
	}
	if (fix) {
		set_csums(a->b, a->len);
		set_csums(b->b, b->len);
	}
	return true;
}

static void test_merge_guards(void)
{
	for (int k = 0; k < 4; k++) {
		for (int bad = 0; bad < NBAD; bad++) {
			struct spec s = { .v6 = k & 1, .udp = k & 2,
					  .opts = k & 2 ? 0 : 12, .pay = 200,
					  .seq = 5000, .id = 5, .flags = 0x10 };
			struct virtio_net_hdr h;
			struct pkt p[2];
			char name[48];

			snprintf(name, sizeof(name), "v%d %s, bad %d",
				 k & 1 ? 6 : 4, k & 2 ? "udp" : "tcp", bad);
			what = name;
			stream(p, 2, s);
			merge(p, 2);
			CHECK(next_write(&h) == p[0].len + 200);
			s.seq += 200;
			s.id++;
			if (!spoil(bad, &p[0], &p[1], s))
				continue;
			merge(p, 2);
			expect_same(&p[0]);
			expect_same(&p[1]);
			CHECK(!next_write(&h));
		}
	}
	what = "";
}

/* A tun that refuses UDP segments, and one that refuses the merged packet */
static void test_merge_fallback(void)
{
	static struct pkt p[20];
	struct spec s = { .udp = true, .pay = 1300, .flags = 0x10 };
	int size = 4096;
	struct virtio_net_hdr h;

	stream(p, 2, s);
	tun_merge_init(&m, tun, false);
	tun_merge_add(&m, p[0].b, p[0].len, &st);
	tun_merge_add(&m, p[1].b, p[1].len, &st);
	tun_merge_flush(&m);
	expect_same(&p[0]);
	expect_same(&p[1]);

	s.udp = false;
	stream(p, 20, s);
	setsockopt(tun, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
	merge(p, 20); /* more than the socket takes: EMSGSIZE */
	CHECK(st.vpn_rx_packets > 1 &&
	      st.vpn_rx_bytes == st.vpn_rx_packets * p[0].len);
	for (uint64_t i = 0; i < st.vpn_rx_packets; i++)
		expect_same(&p[i]);
	CHECK(!next_write(&h));
}

/* One flow from two peers: each has its own counted, and the order is kept */
static void test_merge_peers(void)
{
	static struct pkt p[6];
	struct spec s = { .pay = 1000, .flags = 0x10 };
	struct ldco_peer_stats a = { 0 }, b = { 0 };
	struct virtio_net_hdr h;

	stream(p, 6, s);
	tun_merge_init(&m, tun, true);
	for (int i = 0; i < 6; i++)
		tun_merge_add(&m, p[i].b, p[i].len, i < 2 ? &a : &b);
	tun_merge_flush(&m);
	CHECK(a.vpn_rx_packets == 2 && a.vpn_rx_bytes == 2 * p[0].len);
	CHECK(b.vpn_rx_packets == 4 && b.vpn_rx_bytes == 4 * p[0].len);
	CHECK(next_write(&h) == 2040 && get32(big + VN + 24) == 0);
	CHECK(next_write(&h) == 4040 && get32(big + VN + 24) == 2000);
}

/*
 * Any packets of more flows than are merged at a time, some spoilt: once cut
 * again, each flow has the packets it had, in order, byte for byte.
 */
static void test_merge_fuzz(void)
{
#define NP 60
#define NF 12
	static struct pkt p[NP], q;
	int merged = 0;

	for (int round = 0; round < 3000; round++) {
		struct spec f[NF];
		bool seen[NP] = { false };
		int n = 1 + rand() % NP, nf = 1 + rand() % NF, cur = 0;
		size_t len;
		struct virtio_net_hdr h;

		for (int i = 0; i < nf; i++)
			f[i] = (struct spec){
				.v6 = i & 1, .udp = i % 5 == 4,
				.opts = i & 2 ? 12 : 0, .port = (uint16_t)i,
				.seq = (uint32_t)rand(), .flags = 0x10,
				.pay = 1 + (size_t)rand() % 700,
			};
		for (int i = 0; i < n; i++) {
			if (rand() % 3 == 0)
				cur = rand() % nf;
			struct spec s = f[cur];

			if (rand() % 12 == 0)
				s.pay = 1 + (size_t)rand() % s.pay;
			if (rand() % 12 == 0)
				s.flags = 0x18;
			p[i].len = build(p[i].b, &s);
			f[cur].seq += (uint32_t)s.pay;
			f[cur].id++;
			/* not the ports and addresses: they tell the flow */
			if (rand() % 10 == 0)
				p[i].b[(s.v6 ? 44 : 24) +
				       rand() % (s.udp ? 4 : 16)] ^=
					(uint8_t)(1 << rand() % 8);
			if (rand() % 20 == 0 && p[i].len >= 64)
				p[i].len -= (size_t)rand() % 20;
		}

		merge(p, n);
		CHECK(st.vpn_rx_packets == (uint64_t)n);
		while ((len = next_write(&h))) {
			merged += !plain(&h);
			kernel_send(&h, big + VN, len);
		}
		/* each is the first of its flow not seen yet */
		while (read_pkt(&q)) {
			size_t th = l4_off(q.b);
			int i;

			for (i = 0; i < n; i++)
				if (!seen[i] && q.b[0] == p[i].b[0] &&
				    !memcmp(q.b + th, p[i].b + th, 4))
					break;
			CHECK(i < n && q.len == p[i].len &&
			      !memcmp(q.b, p[i].b, q.len));
			if (i < n)
				seen[i] = true;
		}
		for (int i = 0; i < n; i++)
			CHECK(seen[i]);
		if (failures)
			return;
	}
	CHECK(merged > 3000);
}

int main(void)
{
	static void (*const tests[])(void) = {
		test_split, test_split_csum, test_split_ext, test_split_route,
		test_split_whole, test_split_bad, test_split_fuzz, test_merge,
		test_merge_limits, test_merge_guards, test_merge_fallback,
		test_merge_peers, test_merge_fuzz,
	};

	srand(1);
	for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		tun_new();
		tests[i]();
		tun_del();
	}
	if (failures) {
		fprintf(stderr, "%d checks failed\n", failures);
		return 1;
	}
	printf("ok\n");
	return 0;
}
