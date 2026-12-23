// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — tests for how udco uses its tun offload on Linux: no part of a
 * large read is left behind, and what a peer is counted as having received
 * is what the tun took.
 *
 * One context holds both ends of a tunnel, as in test_snat.c: a packet for
 * peer 1's address crosses the loopback and comes back through peer 2.  A
 * socket pair that keeps message boundaries stands in for the tun, so they
 * need no privileges.  Includes udco_linux.c to put it there, and udco.c to
 * age a key.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Pablo Renero <pablo.renero@cipherscale.com>
 */

#define _GNU_SOURCE

#include "../src/udco.c"
#include "../src/udco_linux.c"

#include <arpa/inet.h>
#include <poll.h>
#include <signal.h>

static int failures;

#define CHECK(cond)                                                          \
	do {                                                                 \
		if (!(cond)) {                                               \
			fprintf(stderr, "%s:%d: %s: check failed: %s\n",     \
				__FILE__, __LINE__, __func__, #cond);        \
			failures++;                                          \
		}                                                            \
	} while (0)

#define HLEN 40 /* IPv4 and TCP */
#define SEG 1000

static ldco_context_t *dco;
static ldco_socket_t *sock_a, *sock_b;
static struct sockaddr_storage addr_b;
static int peer; /* the kernel's end of the tun */
static struct ldco_peer_stats stats; /* the last reported */
/* called for a control packet: by peer 2's wire filter, and once it is
 * delivered
 */
static void (*on_filter)(void);
static void (*on_control)(void);
static int controls;
static ldco_socket_t *conn;
static size_t delivered; /* what the tun had got when a callback ran */
static size_t created; /* the same, for socket_created, before tcp_accept */
static size_t seg = SEG; /* of what kernel_send() sends */
static bool roam; /* the filter gives data packets another source */

static void peer_stats(uint32_t peer_id, const struct ldco_peer_stats *st,
		       void *user_data)
{
	(void)peer_id;
	(void)user_data;
	stats = *st;
}

static void control_rx(ldco_socket_t *s, const uint8_t *pkt, size_t len,
		       const struct sockaddr *src, socklen_t srclen, void *user)
{
	(void)s;
	(void)pkt;
	(void)len;
	(void)src;
	(void)srclen;
	(void)user;
	controls++;
	if (on_control)
		on_control();
}

/* cppcheck-suppress constParameterCallback ; the callback type has no const */
static enum ldco_wire_verdict filter_rx(struct ldco_wire_pkt *p, void *user)
{
	(void)user;
	if (roam && p->data[0] >> 3 != 4)
		((struct sockaddr_in *)&p->addr)->sin_port ^= 1;
	if (on_filter && p->data[0] >> 3 == 4) {
		/* the callback finds the packets before it held */
		CHECK(udco_os_of(dco)->offload->held);
		on_filter();
	}
	return LDCO_WIRE_PASS;
}

/* What udco wrote to the kernel's end @fd: bytes of payload */
static size_t kernel_read(int fd, int *writes)
{
	static uint8_t b[TUN_VNET_LEN + TUN_READ_MAX];
	size_t sum = 0;
	ssize_t n;

	*writes = 0;
	while ((n = read(fd, b, sizeof(b))) > 0) {
		sum += (size_t)n - TUN_VNET_LEN - HLEN;
		(*writes)++;
	}
	return sum;
}

static void look(void)
{
	int writes;

	delivered = kernel_read(peer, &writes);
}

static void socket_created(int fd, void *user)
{
	(void)fd;
	(void)user;
	look();
	created = delivered;
}

static void peer_float(uint32_t peer_id, const struct sockaddr *addr,
		       socklen_t addrlen, void *user)
{
	(void)peer_id;
	(void)addr;
	(void)addrlen;
	(void)user;
	look();
}

static void key_swap_needed(uint32_t peer_id, int key_id, void *user)
{
	(void)peer_id;
	(void)key_id;
	(void)user;
	look();
}

static void tcp_accept(ldco_socket_t *listener, ldco_socket_t *s,
		       const struct sockaddr *src, socklen_t srclen, void *user)
{
	(void)listener;
	(void)src;
	(void)srclen;
	(void)user;
	conn = s;
}

static void socket_closed(ldco_socket_t *s, int err, void *user)
{
	(void)err;
	(void)user;
	look();
	ldco_socket_close(dco, s);
	conn = NULL;
}

static uint64_t rx_packets(uint32_t peer_id)
{
	memset(&stats, 0, sizeof(stats));
	CHECK(ldco_get_peer_stats(dco, peer_id) == 0);
	return stats.vpn_rx_packets;
}

static void die(const char *what)
{
	perror(what);
	exit(1);
}

/* Where @s receives, on the loopback */
static void local_addr(const ldco_socket_t *s, struct sockaddr_storage *ss)
{
	socklen_t len = sizeof(*ss);

	memset(ss, 0, sizeof(*ss));
	if (ldco_socket_local(s, (struct sockaddr *)ss, &len) < 0)
		die("ldco_socket_local");
	if (ss->ss_family == AF_INET6)
		((struct sockaddr_in6 *)ss)->sin6_addr = in6addr_loopback;
	else
		((struct sockaddr_in *)ss)->sin_addr.s_addr =
			htonl(INADDR_LOOPBACK);
}

static void tun_pair(int fd[2])
{
	int size = 1 << 20;

	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK, 0, fd) < 0)
		die("socketpair");
	setsockopt(fd[0], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
	setsockopt(fd[1], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
}

static void tunnel_new(void)
{
	static const uint8_t key[32] = { 1, 2, 3 };
	static const uint8_t tail[LDCO_NONCE_TAIL_SIZE] = { 4 };
	const struct ldco_callbacks cbs = { .peer_stats = peer_stats,
					    .control_rx = control_rx,
					    .peer_float = peer_float,
					    .key_swap_needed = key_swap_needed,
					    .socket_created = socket_created,
					    .tcp_accept = tcp_accept,
					    .socket_closed = socket_closed };
	static const struct ldco_wire_ops filter = { .size = sizeof(filter),
						     .rx = filter_rx };
	struct in_addr ip1 = { htonl(0x0A000001) }, ip2 = { htonl(0x0A000002) };
	struct sockaddr_storage addr_a;
	struct udco_os *o;
	int fd[2];

	ldco_userspace_defer_tun();
	dco = ldco_new_userspace("ldcotest0", LDCO_MODE_MP, &cbs, NULL);
	if (!dco)
		die("ldco_new_userspace");
	tun_pair(fd);
	peer = fd[1];
	if (ldco_userspace_attach_tun_fd(fd[0]) < 0)
		die("ldco_userspace_attach_tun_fd");
	o = udco_os_of(dco);
	o->offload = calloc(1, sizeof(*o->offload));
	if (!o->offload)
		die("calloc");
	tun_merge_init(&o->offload->out, fd[0], true);

	sock_a = ldco_udp_open(dco, 0, 1 << 20);
	sock_b = ldco_udp_open(dco, 0, 1 << 20);
	if (!sock_a || !sock_b)
		die("ldco_udp_open");
	if (ldco_socket_set_wire(dco, sock_b, &filter, NULL) < 0)
		die("ldco_socket_set_wire");
	local_addr(sock_a, &addr_a);
	local_addr(sock_b, &addr_b);
	if (ldco_new_peer(dco, 1, 5, 6, sock_a, NULL,
			  (struct sockaddr *)&addr_b, &ip1, NULL) < 0 ||
	    ldco_new_peer(dco, 2, 6, 5, sock_b, NULL,
			  (struct sockaddr *)&addr_a, &ip2, NULL) < 0 ||
	    ldco_new_key(dco, 1, 0, LDCO_KEY_SLOT_PRIMARY, LDCO_CIPHER_AES_GCM,
			 key, sizeof(key), tail, key, sizeof(key), tail) < 0 ||
	    ldco_new_key(dco, 2, 0, LDCO_KEY_SLOT_PRIMARY, LDCO_CIPHER_AES_GCM,
			 key, sizeof(key), tail, key, sizeof(key), tail) < 0)
		die("cannot set the tunnel up");
	controls = 0;
	on_filter = on_control = NULL;
	roam = false;
}

static void tunnel_del(void)
{
	ldco_free(dco);
	if (peer >= 0)
		close(peer);
}

/* The kernel sends a large packet of @n segments, from peer 2's address to
 * peer 1's.  Its checksum is left to udco: the field has the pseudo header's
 * sum
 */
static void kernel_send(uint32_t seq, int n)
{
	static uint8_t b[TUN_VNET_LEN + TUN_READ_MAX];
	const size_t len = HLEN + (size_t)n * seg;
	const struct virtio_net_hdr h = {
		.flags = VIRTIO_NET_HDR_F_NEEDS_CSUM,
		.gso_type = VIRTIO_NET_HDR_GSO_TCPV4,
		.gso_size = (uint16_t)seg,
		.csum_start = 20,
		.csum_offset = 16,
	};
	const uint32_t nseq = htonl(seq);
	/* 10.0.0.2, 10.0.0.1, TCP */
	const size_t sum = 0x0A00 + 2 + 0x0A00 + 1 + 6 + len - 20;
	uint8_t *ip = b + TUN_VNET_LEN;

	memset(b, 0, sizeof(b));
	memcpy(b, &h, sizeof(h));
	ip[0] = 0x45;
	ip[2] = (uint8_t)(len >> 8);
	ip[3] = (uint8_t)len;
	ip[6] = 0x40;
	ip[8] = 64;
	ip[9] = 6;
	ip[12] = ip[16] = 10;
	ip[15] = 2;
	ip[19] = 1;
	memcpy(ip + 24, &nseq, sizeof(nseq));
	ip[32] = 0x50;
	ip[33] = 0x10;
	ip[36] = (uint8_t)((sum % 0xFFFF) >> 8);
	ip[37] = (uint8_t)(sum % 0xFFFF);
	CHECK(write(peer, b, TUN_VNET_LEN + len) ==
	      (ssize_t)(TUN_VNET_LEN + len));
}

/* Wait for an event and handle it */
static void pass(void)
{
	struct pollfd pfd = { .fd = ldco_get_fd(dco), .events = POLLIN };

	CHECK(poll(&pfd, 1, 2000) == 1);
	CHECK(ldco_process_events(dco) == 0);
}

/* Put @n packets on their way to peer 2: the next pass receives them */
static void send_data(int n)
{
	kernel_send(0, n);
	pass();
}

#define BURST_READS (UDCO_TX_BURST / 60 + 1)

/* A burst that ends in the middle of the last large read */
static void burst(void)
{
	for (int i = 0; i < BURST_READS; i++)
		kernel_send((uint32_t)(i * 60 * SEG), 60);
	pass();
	rx_packets(1);
	CHECK(stats.vpn_tx_packets == UDCO_TX_BURST);
}

/* Handle what is to be handled, until nothing is */
static void settle(void)
{
	struct pollfd pfd = { .fd = ldco_get_fd(dco), .events = POLLIN };
	int n = 0;

	while (n++ < 100 && poll(&pfd, 1, 0) > 0)
		ldco_process_events(dco);
	CHECK(n < 100);
}

/* The rest is sent, though the tun has nothing more to read, and then the
 * context is not readable for ever
 */
static void test_burst(void)
{
	burst();
	pass();
	rx_packets(1);
	CHECK(stats.vpn_tx_packets == (uint64_t)BURST_READS * 60);
	settle();

	/* and again */
	kernel_send(0, 60);
	settle();
	rx_packets(1);
	CHECK(stats.vpn_tx_packets == (uint64_t)(BURST_READS + 1) * 60);

	/* one read that takes several passes */
	seg = 40;
	kernel_send(0, 1500);
	seg = SEG;
	for (int i = 1; i <= 6; i++) {
		pass();
		rx_packets(1);
		CHECK(stats.vpn_tx_packets ==
		      (uint64_t)(BURST_READS + 1) * 60 +
			      (i < 6 ? i * UDCO_TX_BURST : 1500));
	}
	settle();
}

/* The rest is dropped with its tun or its peer, or with everything */
static void test_burst_dropped(void)
{
	int fd[2];

	burst();
	CHECK(ldco_del_peer(dco, 1) == 0);
	CHECK(ldco_del_peer(dco, 2) == 0);
	settle();
	CHECK(!udco_os_of(dco)->offload->in.left);

	tunnel_del();
	tunnel_new();
	burst();
	tun_pair(fd);
	CHECK(ldco_userspace_attach_tun_fd(fd[0]) == 0);
	settle();
	rx_packets(1);
	CHECK(stats.vpn_tx_packets == UDCO_TX_BURST);
	close(fd[1]);

	tunnel_del();
	tunnel_new();
	burst();
}

static void test_counted(void)
{
	int writes;

	send_data(20);
	pass();
	CHECK(kernel_read(peer, &writes) == 20 * SEG);
	CHECK(writes < 20); /* merged */
	CHECK(rx_packets(2) == 20);
	CHECK(stats.vpn_rx_bytes == 20 * (HLEN + SEG));
}

/* What the tun refuses is not counted */
static void test_refused(void)
{
	send_data(20);
	close(peer);
	peer = -1;
	pass();
	CHECK(rx_packets(2) == 0);
	CHECK(stats.vpn_rx_bytes == 0);
	CHECK(stats.link_rx_packets == 20);
}

/* A packet held is written as it came, however many follow */
static void test_hold(void)
{
	static uint8_t b[TUN_VNET_LEN + TUN_READ_MAX];
	struct udco_os *o = udco_os_of(dco);
	struct ldco_peer_stats st = { 0 };
	uint8_t pkt[4000], first[4000];
	int found = 0;

	for (uint32_t i = 0; i < 200; i++) {
		const uint32_t seq = htonl(i * (sizeof(pkt) - HLEN));
		ssize_t n;

		memset(pkt, i ? 0 : 0xAA, sizeof(pkt));
		memset(pkt, 0, HLEN);
		pkt[0] = 0x45;
		pkt[2] = sizeof(pkt) >> 8;
		pkt[3] = sizeof(pkt) & 0xFF;
		pkt[6] = 0x40;
		pkt[9] = 6;
		pkt[21] = i ? 1 : 7; /* the first is a flow of its own */
		memcpy(pkt + 24, &seq, sizeof(seq));
		pkt[32] = 0x50;
		pkt[33] = 0x10;
		if (!i)
			memcpy(first, pkt, sizeof(pkt));
		CHECK(udco_os_tun_write(o, pkt, sizeof(pkt), &st) == 1);
		CHECK(o->offload->held <= sizeof(o->offload->buf));
		if (!i) /* not written yet */
			CHECK(st.vpn_rx_packets == 0);
		if (i == 199)
			udco_os_tun_sync(o);
		while ((n = read(peer, b, sizeof(b))) > 0)
			found += n == (ssize_t)(TUN_VNET_LEN + sizeof(pkt)) &&
				 !memcmp(b + TUN_VNET_LEN, first, sizeof(pkt));
	}
	CHECK(found == 1 && st.vpn_rx_packets == 200);
}

static uint64_t seen;

static void read_stats(void)
{
	seen = rx_packets(2);
}

static void read_all_stats(void)
{
	/* peer 2 is reported last */
	CHECK(ldco_get_all_peer_stats(dco) == 0);
	seen = stats.vpn_rx_packets;
}

static void delete_peer(void)
{
	struct in_addr ip = { htonl(0x0A000003) };

	CHECK(ldco_del_peer(dco, 2) == 0);
	/* it takes the slot */
	CHECK(ldco_new_peer(dco, 3, 6, 5, sock_b, NULL,
			    (struct sockaddr *)&addr_b, &ip, NULL) == 0);
}

static int tun2[2];

static void replace_tun(void)
{
	tun_pair(tun2);
	CHECK(ldco_userspace_attach_tun_fd(tun2[0]) == 0);
}

/* Packets for peer 2, then a control packet, and what runs on it */
static void send_control(void (*filter)(void), void (*control)(void))
{
	const socklen_t alen = addr_b.ss_family == AF_INET6 ?
				       sizeof(struct sockaddr_in6) :
				       sizeof(struct sockaddr_in);
	static const uint8_t pkt[14] = { 0x20 };
	const int before = controls;

	send_data(20);
	CHECK(ldco_socket_send(dco, sock_a, pkt, sizeof(pkt),
			       (struct sockaddr *)&addr_b, alen) >= 0);
	on_filter = filter;
	on_control = control;
	pass();
	CHECK(controls == before + 1);
}

/* A callback in the same pass finds the packets before it on the tun */
static void test_order(void)
{
	ldco_socket_t *listener = ldco_tcp_listen(dco, 0);
	struct sockaddr_storage ss;
	int fd;

	send_control(NULL, look);
	CHECK(delivered == 20 * SEG);

	if (!listener)
		die("ldco_tcp_listen");
	local_addr(listener, &ss);
	fd = socket(ss.ss_family, SOCK_STREAM, 0);
	delivered = 0;
	send_data(20);
	if (connect(fd, (struct sockaddr *)&ss,
		    ss.ss_family == AF_INET6 ? sizeof(struct sockaddr_in6) :
					       sizeof(struct sockaddr_in)) < 0)
		die("connect");
	while (!conn)
		pass();
	CHECK(created == 20 * SEG);

	delivered = 0;
	send_data(20);
	close(fd);
	while (conn)
		pass();
	CHECK(delivered == 20 * SEG);
}

static void tick(void)
{
	udco_timer_tick(dco);
}

/* The timer's callbacks, too.  It does not run with packets held as it is:
 * a filter runs it here
 */
static void test_order_timer(void)
{
	peer_by_id(dco->udco, 2)->keys[LDCO_KEY_SLOT_PRIMARY].tx_pktid =
		UDCO_PKTID_WARN;
	delivered = 0;
	send_control(tick, NULL);
	CHECK(delivered == 20 * SEG);

	roam = true;
	delivered = 0;
	send_control(tick, NULL);
	CHECK(delivered == 20 * SEG);
}

/* A wire filter runs with packets held: what it does writes them first */
static void test_filter(void)
{
	int writes;

	send_control(read_stats, NULL);
	CHECK(seen == 20);
	CHECK(kernel_read(peer, &writes) == 20 * SEG);

	send_control(read_all_stats, NULL);
	CHECK(seen == 40);
	CHECK(kernel_read(peer, &writes) == 20 * SEG);

	send_control(delete_peer, NULL);
	CHECK(kernel_read(peer, &writes) == 20 * SEG);
	CHECK(rx_packets(3) == 0);
}

static void test_replace_tun(void)
{
	int writes;

	send_control(replace_tun, NULL);
	CHECK(kernel_read(peer, &writes) == 20 * SEG);
	CHECK(kernel_read(tun2[1], &writes) == 0);
	CHECK(rx_packets(2) == 20);
	close(tun2[1]);
}

int main(void)
{
	static void (*const tests[])(void) = {
		test_burst,	  test_burst_dropped, test_counted,
		test_refused,	  test_hold,	      test_order,
		test_order_timer, test_filter,	      test_replace_tun,
	};

	signal(SIGPIPE, SIG_IGN);
	for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		tunnel_new();
		tests[i]();
		tunnel_del();
	}
	if (failures) {
		fprintf(stderr, "%d checks failed\n", failures);
		return 1;
	}
	printf("ok\n");
	return 0;
}
