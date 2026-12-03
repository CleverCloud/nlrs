# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## 0.4.0 - 2026-12-03

### ✨ Added

- Link dumps and `GetLinkMsgBuilder` read the link type and flags of the `ifinfomsg` header: `LinkDetails` and `RawLinkDetails` gain `link_type` (`ifi_type`, see `link_types`) and `flags` (`ifi_flags`, see `devices_flags`). A caller can now keep the links that are administratively up (`IFF_UP`), or skip loopback (`IFF_LOOPBACK`, `ARPHRD_LOOPBACK`) and non-Ethernet links.
- `rtnetlink::link::link_types` holds the common `ARPHRD_*` link hardware types: `ARPHRD_ETHER`, `ARPHRD_LOOPBACK`, `ARPHRD_NONE` (tun, wireguard), the ip tunnel types, ...
- The fields of `IfInfoMsg` and `GeNlMsgHeader` are public, like those of `IfAddrMsg`, `RtMsg`, `NdMsg` and `NlMsgHeader`, so a header read with `IfInfoMsg::read` or `GeNlMsgHeader::read` can be inspected.
- `NlSocket` implements `AsFd`, `AsRawFd`, `IntoRawFd` and `From<NlSocket> for OwnedFd`, and `NetlinkSocket<_, _, NlSocket>` and `AsyncNetlinkSocket` implement `AsFd` (and `AsRawFd` for `AsyncNetlinkSocket`), so a socket is kept open across `execute_into_netns_closing_descriptors` with `&[socket.as_fd()]` instead of `unsafe { BorrowedFd::borrow_raw(socket.fd) }`.
- `TryFrom<OwnedFd> for NlSocket` wraps a netlink socket opened elsewhere (inherited, received over a unix socket, opened in another network namespace or with options `open_with_flags` does not cover). It checks with `getsockname` that the descriptor is an `AF_NETLINK` socket and fills `socket_address` with its address: the port id `getsockname` reports, the bound one, or 0 for a socket never bound (after a failed bind, the port id it tried); use `bind_autopid` to let the kernel pick one. Any other descriptor is refused with `NlSocketFromFdError`, which gives the still open descriptor back (`fd`) with the reason (`error`, an `NlSocketError::Getsockname`, `GetsocknameAddrFamily` or `GetsocknameAddrLen`). `NlSocketFromFdError` converts into `NlSocketError` (closing the descriptor), so `?` works in a function returning `NlSocketError`.
- `NlSocket::set_receive_timeout` sets a receive timeout (`SO_RCVTIMEO`) without `unsafe` code, following `UdpSocket::set_read_timeout`: `None` clears it and a zero `Duration` is refused with `InvalidInput`. `NlSocket::receive_timeout` reads it back. A blocking `NlSocket::recv`, `recv_from` or `NetlinkSocket::receive` then fails with `ErrorKind::WouldBlock` when no datagram comes in time; a reply arriving later is dropped by the sequence number check of the next request. The timeout does not apply to `AsyncNetlinkSocket`, whose socket is non-blocking: use `tokio::time::timeout` there.
- `netlink::socket::DatagramTooLarge` reports a datagram that does not fit in the receive buffer, with the length of both. It is the payload of the `std::io::ErrorKind::InvalidInput` error returned by `NlSocket::recv_from`, `NlSocket::recv` and `Read for NlSocket`, read with `error.get_ref()` and `downcast_ref::<DatagramTooLarge>()`.

### ✍️ Changed

- **Behaviour change:** a dump that fails is no longer returned as a successful, empty or truncated list. `NlMsgIter`, and so every dump parser and `call`, now reads the status the kernel puts in the `NLMSG_DONE` message ending a dump: a negative status, such as `-EINVAL` from a strict-checking validation or `-EMSGSIZE`, is returned as `NlMsgHeaderParseError::Netlink(errno, ext_ack)`, with the `NLMSGERR_ATTR_*` extended acknowledgement following the status when `NLM_F_ACK_TLVS` is set, and the iterator stops there. Callers must treat that error as a failed dump and discard the messages already returned. The error also comes back through `execute_into_netns` as `NetnsInnerExecutionError::ResponseErrorHeaderParseNetlink`.
- **Breaking:** the ipvs `ServiceAttribute::Netmask(u32)` becomes `ServiceAttribute::Netmask([u8; 4])`, the 4 bytes the kernel sends, which is also what `NewServiceMessageBuilder::set_netmask` takes. The kernel sends `IPVS_SVC_ATTR_NETMASK` as a `__be32` holding the mask octets for an ipv4 service and the prefix length, in host byte order, for an ipv6 service; the `u32` was decoded little-endian, so an ipv4 `255.255.255.0` came back as `0x00ffffff` on every host. Patterns on `Netmask(n)` get the bytes, and the old value is `u32::from_le_bytes(bytes)`: use `std::net::Ipv4Addr::from(bytes)` or `u32::from_be_bytes(bytes)` for an ipv4 mask, `u32::from_ne_bytes(bytes)` for an ipv6 prefix length.
- **Breaking:** `LinkDetails` and `RawLinkDetails` have new public fields (`link_type`, `flags`), so struct literals and exhaustive patterns must name them.
- **Behaviour change:** `NewDestinationMessageBuilder` and `SetDestinationMessageBuilder` now deliver `tun_type`, `tun_port` and `tun_flags` to the kernel, which used to ignore them (see below). Left at their default `0` they change nothing, since the kernel takes 0 for an absent attribute. Set, they are now applied, and a GUE tunnel (`tun_type = 1`) with `tun_port = 0` is refused with `EINVAL` instead of silently becoming an IPIP tunnel.
- **Behaviour change:** the ipvs tunnel port is a host-order value, like the destination port: `NewDestinationMessageBuilder::tun_port` and `SetDestinationMessageBuilder::tun_port` take the port as is (`6081`), and `DestinationAttribute::TunnelPort` returns it as is. A caller that byte-swapped `tun_port` before building, or `TunnelPort` after reading, to work around the bug below must stop doing so, or it gets the swapped port.
- **Behaviour change:** `NetlinkSocket::receive`, and so `RequestBuilder::call` and `GenericRequestBuilder::call`, retries a read interrupted by a signal (`EINTR`, for instance from a handler installed without `SA_RESTART`, or from any signal when `SO_RCVTIMEO` is set) instead of returning `std::io::ErrorKind::Interrupted`, as `Read::read_exact` does. Code retrying `receive` after that error can drop the retry. A signal therefore no longer makes a blocking `receive` or `call` return early: code that relied on a signal handler to break out of a blocked call must bound the wait with `NlSocket::set_receive_timeout` (`SO_RCVTIMEO`) instead, whose expiry still fails with `WouldBlock`. The timeout applies to each wait for a datagram and starts again after an interrupted one, so with frequent signals the whole call can take longer than it. `NlSocket::recv` and `NlSocket::recv_from` still return `Interrupted`, as `Read::read` does: no datagram is consumed, so calling them again is safe.
- **Breaking:** `NlSocket` holds its descriptor as a private `OwnedFd` instead of the public `fd: i32` field, so it can no longer be set to a descriptor the socket does not own, and its manual `Drop` and `-1` "closed" marker are gone. Read the descriptor with `socket.as_raw_fd()` (or borrow it with `socket.as_fd()`) instead of `socket.fd`, which needs `use std::os::fd::{AsFd, AsRawFd};`, and take it with `OwnedFd::from(socket)` or `socket.into_raw_fd()`. Replace a struct literal `NlSocket { fd, socket_address }` with `NlSocket::try_from(unsafe { OwnedFd::from_raw_fd(fd) })` (`use std::os::fd::{FromRawFd, OwnedFd};`, and `fd` must be an open descriptor nothing else closes). It can fail: a descriptor that is not a netlink socket is refused with `NlSocketFromFdError`, which gives it back in its `fd` field. It reads `socket_address` from the kernel instead of taking it from the caller, so code that set a `pid` or `groups` before calling `bind` must assign `socket.socket_address` after the conversion.
- **Breaking:** `NlSocket::close` now returns `Result<(), std::io::Error>` with the error of `close(2)`, which drop ignores, instead of `()`. The descriptor is released either way. Callers that ignore the result get an `unused_must_use` warning, and code passing `NlSocket::close` as a `fn(NlSocket)` must wrap it, for instance `|socket| { let _ = socket.close(); }`.
- **Behaviour change:** `NlSocket::recv_from` and `NlSocket::recv` receive with `MSG_TRUNC`, and a datagram larger than the buffer now fails with an `InvalidInput` error carrying a `DatagramTooLarge`, instead of returning the buffer length with the end of the datagram silently cut. The datagram is consumed either way, as the kernel discards what does not fit. Code that read datagrams through a buffer it knew to be too small must pass a larger one. A datagram from another port that `recv` drops is still dropped, whatever its size, without an error.
- **Behaviour change:** `Read for NlSocket` sizes each datagram with `MSG_PEEK | MSG_TRUNC` before receiving it, so a read makes one more system call. A datagram from the kernel larger than the buffer now stays queued and the read fails with an `InvalidInput` error carrying a `DatagramTooLarge`, as `Read::read` must not consume bytes when it fails: the next read with a buffer of at least `datagram_len` bytes receives it. A caller retrying with the same buffer after such an error reads the same error again. If another reader of the descriptor (a duplicate or a forked process) takes the sized datagram between the two calls, and a larger one is received instead or a datagram from the kernel is dropped in place of a peeked one from another port, that datagram is lost and reported with an `ErrorKind::Other` error, which does not ask for a larger buffer.

### ⛑️ Fixed

- `NlMsgIter`, and so `validate_ack` and every reply parser, no longer negates the `NLMSG_ERROR` error code unchecked: a code that is neither 0 nor a negative errno (`i32::MIN`, which panicked in debug builds and wrapped in release builds, or a positive value, which came back as a negative errno) is now `NlMsgHeaderParseError::Io` (`InvalidData`) and ends the iteration.
- `NLMSG_DONE` payloads are now consumed whole, so a message following one in the same reader is read from its header. The status is only read from an `NLMSG_DONE` with `NLM_F_MULTI`, which the netlink core always sets on the end of a dump: one without the flag, such as the batch end of nfnetlink_log carrying a `struct nfgenmsg`, still ends the iteration whatever its payload. An empty payload, as sent by the audit subsystem and genetlink families such as devlink, team and smc, still ends the dump successfully. Otherwise a payload of 1 to 3 bytes, or a status that is neither 0 nor a negative errno, is reported as `NlMsgHeaderParseError::Io` with `std::io::ErrorKind::InvalidData`.
- `NlMsgIter` now ends after any error it returns. A message header or `NLMSG_ERROR` payload cut short by the end of the reader, an `NLMSG_NOOP` shorter than its header or cut short, and `NlMsgHeaderParseError::DataLoss` (`NLMSG_OVERRUN`) used to leave it running: the next call read again from a reader left at an unknown position, and on a truncated stream returned `UnexpectedEof` forever, so `collect()` never returned. `NlMsgIter::has_parsed_error` is now set after every error.
- Integer attributes and the `NLMSG_ERROR` error code are read and written in host byte order, as netlink(7) defines them, instead of little-endian. The `write_u16_attr`, `write_u32_attr`, `write_u64_attr`, `write_u128_attr`, `write_i32_attr` writers and the matching `read_*_attr` readers byte-swapped every value on big-endian hosts (s390x, ppc64, mips): mtu, ifindex, vlan id, route table and priority, WireGuard listen port, fwmark and counters, IPVS weights and thresholds, the genetlink family id, and kernel errors decoded to a wrong errno. Little-endian hosts are not affected. `write_be_u16_attr` and `read_be_u16_attr` stay big-endian for ports.
- The ipvs `GetInfoAttribute::Version` and `IpvsInfos` version are decoded from `IP_VS_VERSION_CODE`, a host-order `u32` (`major << 16 | minor << 8 | patch`). The parser took the first three bytes of the attribute as major, minor and patch, which only worked for a palindromic version such as the kernel's 1.2.1 on a little-endian host: a 1.2.3 read as 3.2.1, and on a big-endian host 1.2.1 read as 0.1.2.
- `NewServiceMessageBuilder::new_with_default` defaults the netmask of an ipv6 service to a `/128` prefix (`128u32.to_ne_bytes()`), like ipvsadm. It used `255.255.255.255` for every family, which the kernel reads as prefix length `0xffffffff` for ipv6, so adding an ipv6 service without `set_netmask` failed with `EINVAL`. The ipv4 default is unchanged.
- An address dump no longer fails with `GetAddressParseError::NoAddress` on an address that has an `IFA_LOCAL` attribute but no `IFA_ADDRESS`, which the kernel sends for an ipv4 address with a `0.0.0.0` peer (`ip addr add 10.1.1.1 peer 0.0.0.0 dev <iface>`). One such address made the whole `GetAllAddressMsgBuilder` dump fail. `AddressDetails::ip_address` is still `IFA_LOCAL` when present, `IFA_ADDRESS` otherwise.
- `NewDestinationMessageBuilder` and `SetDestinationMessageBuilder` left `IPVS_DEST_ATTR_TUN_TYPE`, `IPVS_DEST_ATTR_TUN_PORT` and `IPVS_DEST_ATTR_TUN_FLAGS` out of the `IPVS_CMD_ATTR_DEST` nest length, and counted one attribute header too many in the message length. The tunnel attributes ended up outside the nest, mostly past the end of the message, and the kernel ignored them without an error. Both lengths now match what is written.
- `IPVS_DEST_ATTR_TUN_PORT` is written and read in network byte order, as the kernel does (`nla_put_be16` / `nla_get_be16`). It was written and read little-endian, so a tunnel port of 6081 was sent as 49431, and a destination dump returned `TunnelPort(49431)` for a tunnel port of 6081.
- A dump interrupted by a signal (`EINTR`) is no longer returned cut short. `NetlinkSocket::receive` failed with `Interrupted` in the middle of a multi-datagram reply, and calling it again, as that error kind suggests, read only the rest of the dump and returned it as complete.
- `NetlinkSocket::receive` and `AsyncNetlinkSocket::receive` read a datagram larger than 32 KiB (`NL_SOCKET_DUMP_SIZE`) whole, growing their datagram buffer to the length the socket reports, as iproute2 does, at the cost of one more system call per datagram, a single acknowledgement included (a zero-length `MSG_PEEK | MSG_TRUNC` receive); `NlSocket::recv` and `NlSocket::recv_from` stay at one call. Such a reply, for instance `RTM_GETLINK` with `RTEXT_FILTER_VF` on a device with many VFs, used to be cut: a message cut in the middle failed with `BrokenPipe`, a cut between messages dropped the rest silently, and a lost `NLMSG_DONE` made `receive` wait forever.
- `AsyncNetlinkSocket::receive` waits for error readiness as well as readability, so it returns a socket error such as the `ENOBUFS` the kernel sets when it cannot allocate a reply (`netlink_ack`, or a dump continued by a read). With nothing queued, epoll reports that error as `EPOLLERR` only, which tokio does not count as readable, so `receive` used to wait forever.

## 0.3.0 - 2026-11-30

### ✨ Added

- `netlink::utils::AnyBitPattern`, an unsafe marker trait for types for which every byte pattern of their size is a valid value. It is implemented for the integer types, arrays of them, and the crate's message headers and attribute structures.
- `NlSocket::recv_from` receives a datagram and returns the netlink address of its sender.
- Link dumps parse `IFLA_MASTER` into `LinkAttribute::Master`, the index of the bridge or bond a link is enslaved to.
- Link dumps parse `IFLA_LINKINFO` into `LinkAttribute::LinkInfo`, which carries the link kind (`IFLA_INFO_KIND`: `bridge`, `tun`, `veth`, ...) and the slave kind (`IFLA_INFO_SLAVE_KIND`). A nested attribute shorter than its header or longer than `IFLA_LINKINFO`, or an empty or non UTF-8 kind, is reported as `GetLinkParseError::UnparsableLinkInfo` instead of panicking.
- `GetLinkMsgBuilder` gets one link by index or by name (`GetLinkInput`) with a single `RTM_GETLINK` request instead of a full dump.
- `link::mtu::SetMtuMsgBuilder` sets the mtu of a link (`IFLA_MTU`), like `ip link set dev <iface> mtu <mtu>`.
- `link::name::SetNameMsgBuilder` renames a link (`IFLA_IFNAME`), like `ip link set dev <iface> name <name>`.
- `link::netns::SetNetnsMsgBuilder` moves an existing link to another network namespace (`IFLA_NET_NS_FD`), like `ip link set dev <iface> netns <name>`. `IFLA_NET_NS_FD` was only usable when creating a veth.
- `AddAddressMsgBuilder::set_mask` and `DelAddressMsgBuilder::set_mask` set the prefix length without `unsafe`: they return `InvalidPrefixLength` for a prefix above 32 (ipv4) or 128 (ipv6) and leave the mask unchanged.
- Address dumps parse the address flags and scope: `AddressDetails` gains `flags` (the `IFA_FLAGS` attribute when present, `ifa_flags` otherwise, see `address_flags`) and `scope`, `RawAddressDetails` gains the raw `flags` and `scope` of `ifaddrmsg`, and `IFA_FLAGS` is read into `AddressAttribute::Flags`.
- `netlink::socket::SOCK_CLOEXEC`, exported next to `SOCK_RAW`, to pass to `NlSocket::open_with_flags`.
- `netlink::socket::SOCK_NONBLOCK` opens a non-blocking netlink socket through `NlSocket::open_with_flags`.
- `NlSocket::bind_autopid` binds a netlink socket with a port id assigned by the kernel, so several sockets of the same protocol can be bound in one process. The default port id set by `NlSocket::open` is still the process id.
- `NlSocket::open` asks the kernel for extended acknowledgements (`NETLINK_EXT_ACK`), and `NlSocket::set_extended_ack` sets it on demand. A kernel refusing the option keeps working without it.
- Error replies are parsed for their `NLMSGERR_ATTR_MSG` and `NLMSGERR_ATTR_OFFS` attributes, honouring `NLM_F_ACK_TLVS` and `NLM_F_CAPPED`, and exposed as `NlExtAck`: a failed request now says, for instance, `Operation not supported (os error 95): Unknown device type`.
- `wireguard::read_get_device_dump` parses every message of a WireGuard get-device dump reply into one `WireguardDevice`.
- `NetnsInnerNetlinkError` transports a netlink error and its `NlExtAck` out of a network namespace helper. The message is cut to `NetnsInnerNetlinkError::MESSAGE_BUFFER_SIZE` (3072) bytes on a UTF-8 character boundary. It holds integers and a byte array only and implements `AnyBitPattern`.

### ✍️ Changed

- `LinkAttribute` (`Master`, `LinkInfo`), `GetLinkParseError` (`UnparsableMaster`, `UnparsableLinkInfo`, `NoLink`), `AddressAttribute` (`Flags`) and `GetAddressParseError` (`UnparsableFlags`) have new variants, so an exhaustive `match` on them needs a new arm. `IFLA_MASTER` and `IFLA_LINKINFO` used to be returned as `LinkAttribute::Other`, and `IFA_FLAGS` as `AddressAttribute::Other`.
- `AddressDetails` and `RawAddressDetails` have new public fields (`flags`, `scope`), so code building them with a struct literal must set them.
- `LinkAttribute::Other` and `AddressAttribute::Other` keep the payload of an attribute the crate does not model: they are now `Other(u16, Vec<u8>)` instead of `Other(u16)`, so a caller can read such an attribute itself. Patterns on `Other(t)` must become `Other(t, _)`. Reading that payload requires all of it: an unknown attribute cut short by the end of the stream is now reported where it is read, as `ResponseError::Io` (`UnexpectedEof`), where it used to be skipped and the dump failed on the next message header with `ResponseError::HeaderParse`.
- `netlink::utils::transpose_read` now requires `T: AnyBitPattern` instead of `T: Sized`, so it no longer builds a `bool`, an enum or any other type with invalid byte patterns from arbitrary bytes. A downstream type read through it needs an `unsafe impl AnyBitPattern`.
- `NetnsInnerExecutionError` is now `#[repr(C, u32)]` and its discriminants start at 1.
- **Behavior change:** `NlSocket::recv`, and so its `Read` implementation, only returns datagrams the kernel sent: a datagram from another netlink port is silently dropped and reading goes on.
Code that reads datagrams from non-kernel senders, such as `NETLINK_USERSOCK` peers or udev events on `NETLINK_KOBJECT_UEVENT` multicast group 2, no longer receives them through `recv` or `Read` and must use `NlSocket::recv_from`.
- **Behaviour change:** `NlSocket::open` now opens the socket with `SOCK_CLOEXEC`, so `NlSocket::new` and `NetlinkSocket::new_vectored` sockets are no longer inherited by programs started with `exec` (`Command::spawn`, ...). A forked child that does not `exec` still holds a copy. Call `NlSocket::open_with_flags(bus, 0)` to keep an inheritable descriptor; `open_with_flags` itself is unchanged.
- `NlMsgHeaderParseError` gains the `DumpInterrupted` variant, and `NetnsInnerExecutionError` gains `ResponseErrorHeaderParseDumpInterrupted` to carry it out of a network namespace. Code matching either enum exhaustively must handle the new variant.
- `NeighbourAttribute::Other`, `RouteAttribute::Other`, the ipvs `ServiceAttribute::Other`, `DestinationAttribute::Other` and `GetInfoAttribute::Other`, and `GeNetlinkAttribute::Other` keep the payload of an attribute the crate does not model in the same way: they are now `Other(u16, Vec<u8>)` instead of `Other(u16)`, so patterns on `Other(t)` must become `Other(t, _)`. `DestinationAttribute` is no longer `Copy`, since it may now own a payload; it stays `Clone`. As for links and addresses, the payload of such an attribute is read whole, so one cut short by the end of the input is now a `ResponseError::Io` instead of being skipped.
- `WireguardDeviceAttribute::Peers` now holds each peer as its `Vec<WireguardPeerAttribute>`, and `read_wg_peer` and `read_wg_peers` return those attributes instead of `WireguardPeer`: a peer split across dump messages is incomplete until merged. `WireguardDevice::try_from` merges the peers of every `Peers` attribute, and `WireguardPeer::try_from` appends every `AllowedIps` attribute instead of keeping the last one.
- **Breaking:** `NlMsgHeaderParseError::Netlink(i32)` becomes `NlMsgHeaderParseError::Netlink(i32, NlExtAck)`; the errno is unchanged. Errors coming back through `execute_into_netns`, `async_execute_into_netns` and their `_closing_descriptors` variants carry the extended acknowledgement too.
- **Breaking:** `NetnsInnerExecutionError::ResponseErrorHeaderParseNetlink(i32)` becomes `NetnsInnerExecutionError::ResponseErrorHeaderParseNetlink(NetnsInnerNetlinkError)`, which carries the errno, the offset and the message of the extended acknowledgement from the namespace helper to the caller.

### ⛑️ Fixed

- `transpose_read` no longer creates an uninitialised value nor hands uninitialised bytes to the reader, both undefined behaviour.
- `RtaCacheInfo` is now `#[repr(C)]`, so the kernel's `struct rta_cacheinfo` fields land in the matching Rust fields.
- A network namespace callback that exits with code 1 without reporting an error now fails with `NetnsEnterError::ReadingErrorFailed` (`InvalidData`) instead of a made-up socket error. The callback error is no longer rebuilt from unchecked bytes, and the helper no longer copies the error's padding bytes.
- `NetlinkSocket::receive` and `AsyncNetlinkSocket::receive` drop messages whose sequence number is not the one of the request in the sender buffer, so a stale reply, for instance to a request abandoned after a timeout, is no longer parsed as the answer to the current request.
- A message another process sends to a netlink socket is no longer parsed as a reply, since only datagrams from the kernel are received.
- Reply parsing no longer underflows on lengths read from the wire. A message, family header or attribute shorter than its fixed part used to panic in debug builds and wrap to a huge length in release builds; it is now rejected with an `std::io::ErrorKind::InvalidData` error (`NlMsgHeaderParseError::Io`, `ResponseError::Io`, or the `NlAttributeIter` item), and the message or attribute iterator stops there.
A string attribute with no payload is reported as unparsable, like any other attribute of the wrong size.
- The reply iterator `NlMsgIter` no longer panics on an `NLMSG_NOOP` message: it skips the message and continues with the next one. A `NLMSG_NOOP` whose length is shorter than the netlink header is reported as an `InvalidData` I/O error.
- `NlSocket` now closes descriptor 0 on `close()` and on drop. It used 0 as its "already closed" marker, so a socket opened in a process whose stdin was closed was never closed; the marker is now `-1`.
- `AsyncNetlinkSocket::new` sets `O_NONBLOCK` on the socket before registering it with tokio.
A socket opened with `NlSocket::open` or `NetlinkSocket::new_vectored` is blocking, and a `recv` on it blocked the runtime worker instead of returning `WouldBlock`.
- Parsing a reply that carries `NLM_F_DUMP_INTR` now returns `NlMsgHeaderParseError::DumpInterrupted` and stops, instead of returning an interrupted, inconsistent dump as complete. The error is retryable: discard what was read and send the dump request again.
- An `NLMSG_ERROR` message too short to hold its header or its error code is reported as an `Io` error instead of underflowing its length.
- The WireGuard getting-started example no longer imports the `base64` crate, which is not a dependency, so it compiles. It is now `no_run` because it needs root or CAP_NET_ADMIN, and the `NlMsgHeader` layout diagram is no longer compiled as Rust.
- `GetDeviceByIndexMessageBuilder` and `GetDeviceByNameMessageBuilder` now read the whole dump reply until `NLMSG_DONE`. They only read its first message, so a device whose peers the kernel split across several messages was returned without the remaining peers, and an `NLM_F_DUMP_INTR` set on a later message went unreported. Peers continued in the next message are merged back into one peer.

## 0.2.5 - 2026-11-25

### ✨ Added

- `execute_into_netns_closing_descriptors` and `async_execute_into_netns_closing_descriptors` close, in the forked child, every inherited descriptor except stdio and the ones the caller keeps.
Otherwise the child holds a copy of each descriptor of the process until it exits, which can keep a deleted network namespace alive, for instance through a socket the parent has already closed.
- Message to set a link a mac address 
- Message to add a neighbour in the neighbour arp table.

### ⛑️ Fixed

- Network namespace creation and execution now report signal termination of their helper children. Sync and async execution also report unexpected nonzero exit codes.
- Network namespace creation verifies existing paths, so leftover placeholders are reported as `AlreadyExists`.

## 0.2.4 - 2026-11-06

### ✍️ Changed

- We bumped tokio to `1.54.1`.

### ⛑️ Fixed

- We fixed socket reading phase to allow bigger messages to pass.

## 0.2.3 - 2026-08-20

- We bumped tokio to `1.53.1`.

## 0.2.2 - 2026-06-08

### 🌟 Features

- We implemented **vlan link** messages. This is useful to tag frames going outside of an interface.

### ✍️ Changed

- We renamed some internal functions doing attribute writting. 

### ⛑️ Fixed

- We fixed helpers some helpers writting attribrutes so they return the correct number of bytes writtens.

## 0.2.1 - 2026-03-26

### 🌟 Features

- We implemented **ipvlan child creation** in network namespaces. This is useful when upstream network equipment filters by MAC and a unique MAC per namespace is not feasible.
- We provided **interface enslaving message**, to set or unset the master device of a network interface. This is used to enslave an interface to a bridge, bond, or other master device.
- We added **u64 and u128 attributes** reading and writing helper functions.
- We added **ip v4/v6 attributes** reading and writing helper functions.

### ✍️ Changed

- We renamed some functions in the wireguard implementation to better match what they actualy do.

### ⛑️ Fixed

- We fixed, **variable length link address** reading, by using vectors instead of fixed length arrays.
- We corrected **sequence number start** in messages by starting the sequence at 0 and not 1. 

## 0.2.0 - 2025-11-13

Initial open-source release of **nlrs** - a minimal Rust crate for simple and efficient Netlink requests to communicate with the Linux kernel's networking API. This release consolidates all core functionality including Generic Netlink, IPVS, RTNetlink, WireGuard support, and network namespace utilities.

### 🌟 Features

- We implemented a complete **Generic Netlink** foundation with family resolution and socket abstractions. The implementation provides a transparent and flexible API for constructing and handling netlink requests, allowing developers to communicate efficiently with the Linux kernel's generic netlink interface.
- We added comprehensive **IPVS (IP Virtual Server)** protocol support for load balancing and service management. This includes service and destination control messages, flush commands, destination weight management, and better parsing of IPVS destinations. The IPVS structs are clonable and hashable for easier integration into applications.
- We built a **RTNetlink** implementation covering network interfaces (links), IP addresses, routes and gateways, neighbors, and VETH pair creation. This provides full control over Linux network stack configuration, including interface creation and deletion, address management, route control, and VETH peer setup in network namespaces.
- We integrated **WireGuard** protocol support via netlink, enabling WireGuard VPN configuration through kernel netlink interface. This includes proper handling of endpoint port endianess for correct network communication.
- We developed **network namespace** utilities with async execution helpers. This includes functions to test if a namespace exists, async fork execution helpers for running operations in different network namespaces, and proper cleanup and documentation.
- We provided **POSIX utilities** for interface management, including functions to map interface names to indices and list all network interfaces on the system. These utilities simplify working with network interfaces across the codebase.

### ⛑️ Fixed

- We corrected **WireGuard socket address port endianess** issues that could cause incorrect port handling in WireGuard configurations. This ensures proper network communication with WireGuard peers.

### 📚 Documentation

- We created comprehensive documentation including initial README with usage examples, Cargo.toml metadata, and MIT license. Module-level documentation was added for IPVS, Generic Netlink, and network namespaces.
