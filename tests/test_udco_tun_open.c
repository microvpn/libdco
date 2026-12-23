// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — tests for udco's tun on Linux with a real one.  Opened and closed:
 * offload is on, a kernel that refuses it or a part of it gets a tun that
 * works, and a persistent device is left without it.  Used: TCP and UDP
 * cross a tunnel in large reads and writes, and arrive as they were sent.
 *
 * They run in network namespaces of their own.  Where those or /dev/net/tun
 * are not allowed they are skipped, or fail if LDCO_NEED_TUN is set.
 * Includes udco_linux.c to refuse its ioctls and udco_tun_linux.c to see its
 * reads and writes.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Pablo Renero <pablo.renero@cipherscale.com>
 */

#define _GNU_SOURCE

#include <errno.h>
#include <sched.h>
#include <stdint.h>
#include <sys/uio.h>
#include <sys/ioctl.h>
#include <linux/if_tun.h>
#include <linux/ipv6.h>
#include <linux/virtio_net.h>

/* The ioctl that fails, and the bits of its argument that make it */
static unsigned long refuse_req, refuse_bits;

static int test_ioctl(int fd, unsigned long req, unsigned long arg)
{
	if (refuse_req && req == refuse_req &&
	    (!refuse_bits || arg & refuse_bits)) {
		errno = EINVAL;
		return -1;
	}
	return ioctl(fd, req, arg);
}

#define ioctl(fd, req, arg) test_ioctl(fd, req, (unsigned long)(arg))
#include "../src/udco_linux.c"
#undef ioctl

static ssize_t test_readv(int fd, const struct iovec *iov, int n);
static ssize_t test_writev(int fd, const struct iovec *iov, int n);

#define readv test_readv
#define writev test_writev
#include "../src/udco_tun_linux.c"
#undef readv
#undef writev

#include <arpa/inet.h>
#include <netinet/udp.h>
#include <poll.h>

#include <linux/ethtool.h>
#include <linux/sockios.h>

#define SKIP 77 /* to meson */
#define DEV "ldcotest0"

static int failures;

#define CHECK(cond)                                                      \
	do {                                                             \
		if (!(cond)) {                                           \
			fprintf(stderr, "%s:%d: %s: check failed: %s\n", \
				__FILE__, __LINE__, __func__, #cond);    \
			failures++;                                      \
		}                                                        \
	} while (0)

/* Another program's fd for the device, or negative */
static int other_open(int flags)
{
	struct ifreq ifr = { .ifr_flags =
				     (short)(IFF_TUN | IFF_NO_PI | flags) };
	int fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);

	strcpy(ifr.ifr_name, DEV);
	if (fd >= 0 && ioctl(fd, TUNSETIFF, &ifr) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

/* Whether the device hands over large TCP packets */
static bool large(void)
{
	struct ethtool_value v = { .cmd = ETHTOOL_GTSO };
	struct ifreq ifr = { 0 };
	int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

	strcpy(ifr.ifr_name, DEV);
	ifr.ifr_data = (void *)&v;
	CHECK(ioctl(s, SIOCETHTOOL, &ifr) == 0);
	close(s);
	return v.data;
}

/* Leave the device as a program that was killed would */
static void leave_offload(void)
{
	int fd = other_open(IFF_VNET_HDR), hdr = 12;

	CHECK(ioctl(fd, TUNSETVNETHDRSZ, &hdr) == 0);
	CHECK(ioctl(fd, TUNSETOFFLOAD, TUN_F_CSUM | TUN_F_TSO4) == 0);
	close(fd);
	CHECK(large());
}

/* udco with ioctl @req refused, for @bits: whether offload is on, or -1 */
static int with_udco(unsigned long req, unsigned long bits, bool *udp)
{
	const struct ldco_callbacks cbs = { 0 };
	ldco_context_t *dco;
	struct udco_os *o;
	struct ifreq ifr = { 0 };
	int hdr = 0;
	bool on;

	leave_offload();
	refuse_req = req;
	refuse_bits = bits;
	dco = ldco_new_userspace(DEV, LDCO_MODE_P2P, &cbs, NULL);
	refuse_req = 0;
	CHECK(dco);
	if (!dco)
		return -1;
	o = udco_os_of(dco);
	on = o->offload;
	if (on) {
		*udp = o->offload->out.udp;
		CHECK(ioctl(o->tun_fd, TUNGETVNETHDRSZ, &hdr) == 0 &&
		      hdr == (int)TUN_VNET_LEN);
	}
	/* what the device does is what udco takes */
	CHECK(ioctl(o->tun_fd, TUNGETIFF, &ifr) == 0);
	CHECK(!(ifr.ifr_flags & IFF_VNET_HDR) == !on);
	CHECK(large() == on);
	ldco_free(dco);
	CHECK(!large());
	return on;
}

/* ------------------------------------------------------------------ */
/* Traffic                                                              */
/* ------------------------------------------------------------------ */

/* The two ends of a tunnel, each with its tun in a namespace of its own.
 * Their transport sockets are both in the first one, on its loopback
 */
static struct side {
	int ns;
	ldco_context_t *dco;
	ldco_socket_t *sock;
	struct in_addr ip4;
	struct in6_addr ip6;
	/* large packets, of TCP and of UDP, that the kernel gave and took */
	int reads[2], writes[2];
	int refused;
} sides[2];

/* The side whose tun is @fd, if it is a large packet that @iov starts */
static struct side *large_side(int fd, const struct iovec *iov, int *udp)
{
	const struct virtio_net_hdr *h = iov[0].iov_base;

	if (h->gso_type == VIRTIO_NET_HDR_GSO_NONE)
		return NULL;
	*udp = h->gso_type == VIRTIO_NET_HDR_GSO_UDP_L4;
	for (int i = 0; i < 2; i++)
		if (sides[i].dco && udco_os_of(sides[i].dco)->tun_fd == fd)
			return &sides[i];
	return NULL;
}

static ssize_t test_readv(int fd, const struct iovec *iov, int n)
{
	ssize_t ret = readv(fd, iov, n);
	struct side *s;
	int udp;

	s = ret > 0 ? large_side(fd, iov, &udp) : NULL;
	if (s)
		s->reads[udp]++;
	return ret;
}

static ssize_t test_writev(int fd, const struct iovec *iov, int n)
{
	ssize_t ret = writev(fd, iov, n);
	int udp;
	struct side *s = large_side(fd, iov, &udp);

	if (s && ret > 0)
		s->writes[udp]++;
	else if (s)
		s->refused++;
	return ret;
}

static void die(const char *what)
{
	perror(what);
	exit(1);
}

static void enter(int ns)
{
	if (setns(ns, CLONE_NEWNET) < 0)
		die("setns");
}

static void if_up(const char *name, const struct side *s)
{
	struct ifreq ifr = { 0 };
	struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_addr;
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

	strcpy(ifr.ifr_name, name);
	if (s) {
		sin->sin_family = AF_INET;
		sin->sin_addr = s->ip4;
		if (ioctl(fd, SIOCSIFADDR, &ifr) < 0)
			die("SIOCSIFADDR");
		sin->sin_addr.s_addr = htonl(0xFFFFFF00);
		if (ioctl(fd, SIOCSIFNETMASK, &ifr) < 0)
			die("SIOCSIFNETMASK");
	}
	if (ioctl(fd, SIOCGIFFLAGS, &ifr) < 0)
		die("SIOCGIFFLAGS");
	ifr.ifr_flags |= IFF_UP;
	if (ioctl(fd, SIOCSIFFLAGS, &ifr) < 0)
		die("SIOCSIFFLAGS");
	close(fd);
	if (s) {
		struct in6_ifreq ifr6 = {
			.ifr6_addr = s->ip6,
			.ifr6_prefixlen = 64,
			.ifr6_ifindex = (int)if_nametoindex(name),
		};

		fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (fd < 0 || ioctl(fd, SIOCSIFADDR, &ifr6) < 0)
			die("SIOCSIFADDR, IPv6");
		close(fd);
	}
}

static void tunnel_new(void)
{
	static const uint8_t key[32] = { 1, 2, 3 };
	static const uint8_t tail[LDCO_NONCE_TAIL_SIZE] = { 4 };
	const struct ldco_callbacks cbs = { 0 };

	for (int i = 0; i < 2; i++) {
		struct side *s = &sides[i];

		if (unshare(CLONE_NEWNET) < 0)
			die("unshare");
		s->ns = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
		if (s->ns < 0)
			die("/proc/self/ns/net");
		if (i == 0)
			if_up("lo", NULL);
		s->ip4.s_addr = htonl(0x0A090001 + (uint32_t)i);
		inet_pton(AF_INET6, i ? "fd09::2" : "fd09::1", &s->ip6);
		s->dco = ldco_new_userspace(DEV, LDCO_MODE_MP, &cbs, NULL);
		if (!s->dco)
			die("ldco_new_userspace");
		if_up(DEV, s);
	}
	enter(sides[0].ns);
	for (int i = 0; i < 2; i++) {
		sides[i].sock = ldco_udp_open(sides[i].dco, 0, 4 << 20);
		if (!sides[i].sock)
			die("ldco_udp_open");
	}
	for (int i = 0; i < 2; i++) {
		const struct side *far = &sides[!i];
		struct sockaddr_storage ss = { 0 };
		socklen_t len = sizeof(ss);

		if (ldco_socket_local(far->sock, (struct sockaddr *)&ss,
				      &len) < 0)
			die("ldco_socket_local");
		if (ss.ss_family == AF_INET6)
			((struct sockaddr_in6 *)&ss)->sin6_addr =
				in6addr_loopback;
		else
			((struct sockaddr_in *)&ss)->sin_addr.s_addr =
				htonl(INADDR_LOOPBACK);
		if (ldco_new_peer(sides[i].dco, 1, 1, 1, sides[i].sock, NULL,
				  (struct sockaddr *)&ss, &far->ip4,
				  &far->ip6) < 0 ||
		    ldco_new_key(sides[i].dco, 1, 0, LDCO_KEY_SLOT_PRIMARY,
				 LDCO_CIPHER_AES_GCM, key, sizeof(key), tail,
				 key, sizeof(key), tail) < 0)
			die("cannot set the tunnel up");
	}
}

/* Let both ends handle what there is, waiting a little if there is nothing */
static void pump(void)
{
	struct pollfd p[2];

	for (int i = 0; i < 2; i++)
		p[i] = (struct pollfd){ .fd = ldco_get_fd(sides[i].dco),
					.events = POLLIN };
	poll(p, 2, 1);
	for (int i = 0; i < 2; i++)
		if (p[i].revents)
			CHECK(ldco_process_events(sides[i].dco) == 0);
}

/* Side @i's address, port @port */
static socklen_t side_addr(struct sockaddr_storage *ss, int i, bool v6,
			   uint16_t port)
{
	struct sockaddr_in *sin = (struct sockaddr_in *)ss;
	struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ss;

	memset(ss, 0, sizeof(*ss));
	if (v6) {
		sin6->sin6_family = AF_INET6;
		sin6->sin6_port = htons(port);
		sin6->sin6_addr = sides[i].ip6;
		return sizeof(*sin6);
	}
	sin->sin_family = AF_INET;
	sin->sin_port = htons(port);
	sin->sin_addr = sides[i].ip4;
	return sizeof(*sin);
}

/* A program's socket at side @i, bound to its address */
static int side_socket(int i, bool v6, int type)
{
	struct sockaddr_storage ss;
	socklen_t len = side_addr(&ss, i, v6, 5000);
	const int size = 1 << 20;
	int fd;

	enter(sides[i].ns);
	fd = socket(ss.ss_family, type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		die("socket");
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &(int){ 1 }, sizeof(int));
	setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
	/* a new IPv6 address takes a moment */
	for (int n = 0; bind(fd, (struct sockaddr *)&ss, len) < 0; n++) {
		if (errno != EADDRNOTAVAIL || n == 2000)
			die("bind");
		usleep(1000);
	}
	enter(sides[0].ns);
	return fd;
}

/* Byte @i of what side @from sends */
static uint8_t byte_at(int from, size_t i)
{
	return (uint8_t)(i * 7 + (i >> 8) * 3 + (i >> 16) + (size_t)from * 101);
}

/* Both sides send at once on one connection */
static void test_tcp(bool v6)
{
	const size_t total = 4 << 20;
	static uint8_t b[1 << 16];
	struct sockaddr_storage ss;
	socklen_t len = side_addr(&ss, 1, v6, 5000);
	int l = side_socket(1, v6, SOCK_STREAM);
	int fd[2] = { side_socket(0, v6, SOCK_STREAM), -1 };
	size_t out[2] = { 0 }, in[2] = { 0 };
	bool same = true;

	if (listen(l, 1) < 0)
		die("listen");
	if (connect(fd[0], (struct sockaddr *)&ss, len) < 0 &&
	    errno != EINPROGRESS)
		die("connect");
	for (int64_t end = os_now_ms() + 20000;
	     (in[0] < total || in[1] < total) && os_now_ms() < end;) {
		pump();
		if (fd[1] < 0)
			fd[1] = accept4(l, NULL, NULL, SOCK_NONBLOCK);
		for (int i = 0; i < 2 && fd[1] >= 0; i++) {
			size_t n = total - out[i];
			ssize_t ret;

			if (n > sizeof(b))
				n = sizeof(b);
			for (size_t j = 0; j < n; j++)
				b[j] = byte_at(i, out[i] + j);
			ret = n ? send(fd[i], b, n, MSG_NOSIGNAL) : 0;
			if (ret > 0)
				out[i] += (size_t)ret;
			while ((ret = recv(fd[i], b, sizeof(b), 0)) > 0) {
				for (size_t j = 0; j < (size_t)ret; j++)
					same &= b[j] == byte_at(!i, in[i] + j);
				in[i] += (size_t)ret;
			}
		}
	}
	CHECK(in[0] == total && in[1] == total && same);
	close(l);
	close(fd[0]);
	close(fd[1]);
}

/* Datagrams sent in one go, the last one shorter, each way */
static void test_udp(bool v6)
{
	enum { SIZE = 1000, COUNT = 40, LAST = 300 };
	static uint8_t b[COUNT * SIZE];
	const size_t total = (COUNT - 1) * SIZE + LAST;
	int fd[2] = { side_socket(0, v6, SOCK_DGRAM),
		      side_socket(1, v6, SOCK_DGRAM) };

	for (int i = 0; i < 2; i++) {
		struct sockaddr_storage ss;
		socklen_t len = side_addr(&ss, !i, v6, 5000);
		bool same = true;
		int n = 0;

		setsockopt(fd[i], IPPROTO_UDP, UDP_SEGMENT, &(int){ SIZE },
			   sizeof(int));
		for (size_t j = 0; j < total; j++)
			b[j] = byte_at(i, j);
		CHECK(sendto(fd[i], b, total, 0, (struct sockaddr *)&ss, len) ==
		      (ssize_t)total);
		for (int64_t end = os_now_ms() + 5000;
		     n < COUNT && os_now_ms() < end;) {
			ssize_t ret;

			pump();
			while ((ret = recv(fd[!i], b, sizeof(b), 0)) >= 0) {
				same &= ret == (n == COUNT - 1 ? LAST : SIZE);
				for (size_t j = 0; j < (size_t)ret; j++)
					same &= b[j] ==
						byte_at(i, (size_t)n * SIZE + j);
				n++;
			}
		}
		CHECK(n == COUNT && same);
	}
	close(fd[0]);
	close(fd[1]);
}

static void test_traffic(void)
{
	tunnel_new();
	for (int v6 = 0; v6 < 2; v6++) {
		for (int udp = 0; udp < 2; udp++) {
			for (int i = 0; i < 2; i++) {
				memset(sides[i].reads, 0,
				       sizeof(sides[i].reads));
				memset(sides[i].writes, 0,
				       sizeof(sides[i].writes));
			}
			if (udp)
				test_udp(v6);
			else
				test_tcp(v6);
			/* and not a packet at a time */
			for (int i = 0; i < 2; i++) {
				const struct tun_offload *of =
					udco_os_of(sides[i].dco)->offload;

				CHECK(of);
				if (!of || (udp && !of->out.udp))
					continue; /* before Linux 6.2 */
				CHECK(sides[i].reads[udp] > 0);
				CHECK(sides[i].writes[udp] > 0);
			}
			printf("IPv%d %s: large reads %d %d, writes %d %d\n",
			       v6 ? 6 : 4, udp ? "UDP" : "TCP",
			       sides[0].reads[udp], sides[1].reads[udp],
			       sides[0].writes[udp], sides[1].writes[udp]);
		}
	}
	for (int i = 0; i < 2; i++) {
		CHECK(!sides[i].refused);
		ldco_free(sides[i].dco);
		close(sides[i].ns);
	}
}

static int skip(const char *what)
{
	printf("SKIP: %s: %s\n", what, strerror(errno));
	return getenv("LDCO_NEED_TUN") ? 1 : SKIP;
}

int main(void)
{
	bool udp = false;
	int fd;

	/* as root, or as the root of a user namespace */
	if (unshare(CLONE_NEWNET) < 0 &&
	    unshare(CLONE_NEWUSER | CLONE_NEWNET) < 0)
		return skip("no network namespace");
	fd = other_open(0);
	if (fd < 0 || ioctl(fd, TUNSETPERSIST, 1) < 0)
		return skip("no tun");
	close(fd);

	CHECK(with_udco(0, 0, &udp) == 1);
	CHECK(with_udco(TUNSETOFFLOAD, TUN_F_USO4 | TUN_F_USO6, &udp) == 1);
	CHECK(!udp);
	CHECK(with_udco(TUNSETOFFLOAD, TUN_F_CSUM, &udp) == 0);
	CHECK(with_udco(TUNSETVNETHDRSZ, 0, &udp) == 0);
	test_traffic();

	if (failures) {
		fprintf(stderr, "%d checks failed\n", failures);
		return 1;
	}
	printf("ok\n");
	return 0;
}
