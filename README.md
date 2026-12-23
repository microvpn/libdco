# libdco

> [!WARNING]
> libdco is under active development and **not yet ready for production use**.
> Its API and behaviour may change without notice.

libdco is a C library for OpenVPN-compatible data channel offload (DCO). One
API drives the data plane in the Linux `ovpn` kernel module, in the
[ovpn-dco-win](https://github.com/OpenVPN/ovpn-dco-win) driver on Windows, or,
where neither is available, in a portable userspace engine ("udco") that is
wire-compatible with them.

libdco handles the data channel only: interfaces, peers, keys and traffic. The
control channel (TLS handshake, key derivation, renegotiation) belongs to the
application. [uvpn](https://github.com/clavenza/uvpn) is the reference
consumer.

## Features

- **Kernel backend**: drives the `ovpn` module (in-tree since Linux 6.16)
  over generic netlink and creates the interface over rtnetlink. Kernel events
  (peer removed, peer floated, key rotation needed) are delivered as callbacks.
- **Userspace backend (udco)**: DATA_V2 AEAD framing, replay protection,
  keepalive and peer expiry, inner-IP routing and source checks, byte-for-byte
  compatible with the kernel module. Runs over a tun device it creates, over
  a tun fd supplied by the embedder (e.g. Android's `VpnService`), or over
  callbacks where the system gives the embedder packets and no fd (a
  NetworkExtension packet tunnel provider on Darwin).
- **Windows backend**: drives ovpn-dco-win in multi-peer mode, with several
  UDP sockets per adapter. It opens a free ovpn-dco adapter, or the one named
  by friendly name or GUID. udco runs on Windows too, over the driver's
  packet mode.
- **Darwin (macOS, iOS)**: udco alone, on a kqueue event loop, with the
  packet interface as its tunnel.
- Point-to-point and multi-peer modes, asymmetric peer-ids, UDP and TCP
  transports, IPv4 and IPv6.
- Event-driven API that plugs into any `poll`/`epoll`/`kqueue` loop, or a
  `WaitForMultipleObjects` loop on Windows.

## Building

Dependencies: meson, ninja, libnl-3.0, libnl-genl-3.0 and OpenSSL 3
(`libcrypto`) for udco.

```sh
meson setup build
ninja -C build
meson install -C build      # libdco.so, libdco.h, libdco.pc
```

`meson compile -C build cppcheck` runs cppcheck, if it is installed, over what
the build compiles. It needs cppcheck 2.19 or later; CI runs it with 2.19
(Ubuntu 26.04's), and another version may report something else.

Platforms without libnl or the kernel module can build udco alone:
`meson setup build -Duserspace_only=true`. Without meson (Android), compile
`src/udco.c`, `src/udco_pool.c`, `src/udco_udp.c`, `src/udco_pktio.c`,
`src/udco_udp_linux.c`, `src/udco_linux.c`, `src/socket.c`,
`src/socket_linux.c`, `src/wire.c` and `src/dco_userspace_only.c` with
`-DLIBDCO_USERSPACE_ONLY`, and link with threads.

On Darwin the meson build is always userspace-only, with the `_darwin.c`
halves of socket.c, udco.c and udco_udp.c in place of the `_linux.c` ones.
It needs only meson, ninja and OpenSSL 3.

On Windows the same meson build drives
[ovpn-dco-win](https://github.com/OpenVPN/ovpn-dco-win) instead, and builds
udco into the same DLL, which needs libcrypto (e.g. from vcpkg, found through
`PKG_CONFIG` and `PKG_CONFIG_PATH`). The ovpn-dco-win backend uses the driver's multisocket ioctls
(`OVPN_IOCTL_MP_START_VPN_V3`, `OVPN_IOCTL_MP_NEW_PEER_V3`), which are not in
a released driver yet: their ABI can still change. `ldco_new()` requires
driver 3.0 or later. `src/win/ovpn-dco.h` is a copy of the driver's uapi
header (MIT, see `src/win/COPYRIGHT.MIT`). Windows builds use MSVC only:
run meson from a Developer Command Prompt, or pass `--vsenv`.

## Choosing a backend

The kernel backend is the default. Setting `LIBDCO_BACKEND=userspace` in the
environment makes `ldco_new()` start udco instead, and
`ldco_new_userspace()` always does; `ldco_is_userspace()` reports which one
is active.

udco gets the tunnel's packets in one of three ways. On Linux it creates a
tun device named after the interface by default, and
`ldco_userspace_set_tun_fd()` and `ldco_userspace_attach_tun_fd()` give it
a tun fd the embedder opened instead. On Linux and Darwin,
`ldco_userspace_set_packet_io()` replaces the tun with callbacks: udco
hands over each decrypted packet, and the embedder passes the packets to
send to `ldco_userspace_tx()`, from any thread. Darwin has only the
callbacks: a NetworkExtension provider gets packets, not a descriptor.

On Windows the default is ovpn-dco-win, and `LIBDCO_BACKEND=userspace`
picks udco, once per process. udco runs over a device handle passed to
`ldco_new_handle()`, which it puts in the driver's packet mode: the adapter's packets come to libdco, which encrypts them and
sends them over its own UDP or TCP sockets. `ldco_new()` on udco gives a
context without an adapter.

The ovpn-dco-win backend runs the adapter in multi-peer mode, so a client is a multi-peer interface with one peer that
reaches its networks through `ldco_route_add()` (a driver iroute). Peers live
on owned UDP sockets only; TCP is not supported yet. A peer's rx peer-id and remote address belong to
its socket, so two servers that push the same peer-id can both be pulled,
each over a socket of its own. `include/libdco.h` lists what else differs.

`ldco_new()` does not create a Windows adapter: it opens an existing ovpn-dco
adapter, the one its `ifname` names (friendly name or GUID) or, given NULL,
the first one no other process holds. It fails with `EBUSY` when the adapters
are all in use and `ENODEV` when there are none. `ldco_get_ifname()` and
`ldco_get_ifindex()` report the adapter opened, on every backend.
`ldco_new_handle()` drives a device handle another process opened and passed
down, such as a privileged service; libdco cannot name that adapter.

## Event loop

`ldco_get_wait_handle()` returns what to wait on: the fd that `ldco_get_fd()`
returns on Linux, a manual-reset event HANDLE on Windows. Call
`ldco_process_events()` when it fires. With ovpn-dco-win only control packets
reach the application, so this path carries little traffic. udco on Windows
has a second handle, signalled by its reads from the adapter:
`ldco_get_wait_handles()` returns every handle to wait on.

## Transport sockets

libdco owns the application's transport sockets: `ldco_udp_open()` opens a
UDP socket, `ldco_tcp_listen()` a TCP listener, whose connections arrive
through the `tcp_accept` callback, and `ldco_tcp_connect()` a TCP connection.
`ldco_get_fd()` covers them all. `ldco_process_events()` drains every readable
socket, handles the data packets itself on either backend, and hands only
control packets to the `control_rx` callback. The application sends its
control packets with `ldco_socket_send()` and registers each peer on its
socket with `ldco_new_peer()`. This keeps the transport behind libdco's API,
so a backend whose data plane owns the sockets itself can be added without
changing the application.

Over TCP libdco adds and removes the 2-byte length prefix, and keeps one
ordered send queue per connection that control and data packets share. A
connection that fails or closes is reported once through the `socket_closed`
callback; the application then deletes its peer and closes the socket.

udco currently supports AES-GCM keys and up to 32 peers per interface.

### Crypto workers

By default udco starts no thread: the thread that calls
`ldco_process_events()` reads, encrypts, sends, decrypts and writes every
packet. `ldco_userspace_set_workers(n)`, called before `ldco_new()`, gives
the contexts created next `n` crypto workers (at most 64), plus a thread that
reads the tun and one that waits for sockets that are full.

They pay off where crypto on one CPU is the limit: with many busy peers, or on
a CPU without AES instructions. A single busy peer on a CPU that has them gains
less, and nothing past 2 workers. A packet costs more CPU time with workers
than without, and can wait longer under load, so measure first. A peer's
packets stay in order, and the API keeps its contract: calls from one thread,
and callbacks only from `ldco_process_events()`. A `fork()`ed child has no
workers and gets errors; `include/libdco.h` has the rule. Windows has no
workers.

## Wire filters

On udco, `ldco_socket_set_wire()` puts a filter on an owned socket: code
that sees every packet as it goes on the wire, after encryption, and as it
comes off it, before anything else. It may rewrite, grow, drop, redirect or
keep packets, and send or deliver packets of its own with `ldco_wire_send()`
and `ldco_wire_deliver()`; its `tick` runs when it asks. That covers
obfuscation, encapsulation, padding and relays. Over TCP it sees each packet
without the length prefix. Connections a listener accepts inherit its
filter. The calls also come as a table, `ldco_wire_host()`, so a filter
loaded as a plugin never links libdco.

A filter is trusted code, and its `rx` parses whatever anyone sends to the
port before any authentication. `include/libdco.h` has the rules;
`examples/` has three filters (XOR, padding, a relay) that
`tests/test_wire.c` runs.

## Usage

```c
#include <libdco.h>

static void on_peer_del(uint32_t peer_id, ldco_del_peer_reason_t reason,
			void *user_data)
{
	/* the peer timed out or its transport failed: tear the session down */
}

static void on_control_rx(ldco_socket_t *sock, const uint8_t *pkt, size_t len,
			  const struct sockaddr *src, socklen_t srclen,
			  void *user_data)
{
	/* a control-channel packet: feed it to the TLS state machine */
}

struct ldco_callbacks cbs = {
	.peer_del = on_peer_del,
	.control_rx = on_control_rx,
};
ldco_context_t *dco = ldco_new("tun0", LDCO_MODE_P2P, &cbs, NULL);
ldco_socket_t *sock = ldco_udp_open(dco, 1194, 0);

/* control packets out */
ldco_socket_send(dco, sock, pkt, len, (struct sockaddr *)&remote, remote_len);

/* once the control channel has authenticated the peer and derived keys */
ldco_new_peer(dco, peer_id, peer_id, peer_id, sock, NULL,
	      (struct sockaddr *)&remote, &peer_vpn_ip4, NULL);
ldco_new_key(dco, peer_id, key_id, LDCO_KEY_SLOT_PRIMARY,
	     LDCO_CIPHER_AES_GCM, enc_key, 32, enc_nonce_tail,
	     dec_key, 32, dec_nonce_tail);
ldco_set_peer(dco, peer_id, 10, 60, 0);   /* keepalive 10s, timeout 60s */

/* in the event loop: when ldco_get_wait_handle(dco) fires */
ldco_process_events(dco);

ldco_free(dco);
```

Rekeying installs the next key in the secondary slot and promotes it with
`ldco_swap_keys()`. The full API is documented in `include/libdco.h`.

The kernel backend needs `CAP_NET_ADMIN`.

## Testing

libdco is tested end to end through uvpn's integration suite, which runs every
test on both backends.

`meson test -C build` runs libdco's own unit tests. They cover the owned
transport sockets (`tests/test_sockets.c`), the packet interface
(`tests/test_packet_io.c`, which loops packets through a tunnel whose two
ends are in one process) and the static source NAT (`tests/test_snat.c`,
over the same loop) on the userspace backend without a tun device, so they
need no privileges. CI runs them on macOS too.

`tests/test_load.c` runs several tunnels at once in one process, with
rekeys, peers deleted and added, and the engine freed under load, and
`tests/test_workers.c` checks what the API promises then; both run with 0, 1
and 4 crypto workers. `tests/test_udco_pool.c` covers the workers' bounds and
full sockets. `LDCO_TEST_WORKERS=<n>` in the environment runs the other tests
with `n` crypto workers; CI does so under ThreadSanitizer.

On Windows, `tests/test_udco_tun.c` runs udco's packet-mode I/O against a
scripted device, and `tests/test_win.c` runs against the installed ovpn-dco-win
driver: it opens adapters by name, busy and missing, loops a control packet
between two owned sockets, adds and deletes peers, and checks the socket
limits. It is skipped without the driver, and stops after the device checks
on a driver without the multisocket ioctls.

## License

libdco is developed and owned by Clavenza Srl and licensed under the
[Mozilla Public License 2.0](COPYING) (see [LICENSING.md](LICENSING.md)).
Contributions are accepted under the [Contributor License Agreement](CLA.md).
