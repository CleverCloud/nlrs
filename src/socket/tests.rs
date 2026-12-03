// SPDX-License-Identifier: MIT
use super::*;
use crate::netlink::msg::{
    NlMsgHeader, NlMsgHeaderParseError,
    flags::{NLM_F_MULTI, NLM_F_REQUEST},
    types::{NLMSG_DONE, NLMSG_ERROR},
    validate_ack,
};
use crate::netlink::socket::{DatagramTooLarge, NL_SOCKET_DUMP_SIZE};
use std::collections::VecDeque;

const EPERM: i32 = 1;

/// a file descriptor handing out one crafted datagram, or error, per read
///
/// like `NlSocket`, it keeps a datagram larger than the buffer queued and reports its length
struct Datagrams(VecDeque<std::io::Result<Vec<u8>>>);

impl Read for Datagrams {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let datagram = self
            .0
            .front()
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::UnexpectedEof))?;
        if let Ok(datagram) = datagram
            && datagram.len() > buf.len()
        {
            return Err(DatagramTooLarge {
                datagram_len: datagram.len(),
                buffer_len: buf.len(),
            }
            .into());
        }
        let datagram = self.0.pop_front().expect("checked above")?;
        buf[..datagram.len()].copy_from_slice(&datagram);
        Ok(datagram.len())
    }
}

impl Write for Datagrams {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn message(r#type: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut header = NlMsgHeader::new_with_seq_and_pid(seq, 0);
    header.r#type = r#type;
    header.flags = flags;
    header.set_playload_length(payload.len());
    header.write(&mut bytes).unwrap();
    bytes.extend_from_slice(payload);
    bytes
}

/// an NLMSG_ERROR reply, an acknowledgement when `error` is 0
fn ack(seq: u32, error: i32) -> Vec<u8> {
    let mut payload = (-error).to_ne_bytes().to_vec();
    payload.extend_from_slice(&message(0x10, NLM_F_REQUEST, seq, &[]));
    message(NLMSG_ERROR, 0, seq, &payload)
}

/// a socket whose last request carries `request_seq` and whose descriptor yields `datagrams`
fn socket(
    sequence_number: u32,
    request_seq: u32,
    datagrams: Vec<Vec<u8>>,
) -> NetlinkSocket<Vec<u8>, Vec<u8>, Datagrams> {
    NetlinkSocket {
        snd_buffer: std::io::Cursor::new(message(0x10, NLM_F_REQUEST, request_seq, &[])),
        rcv_buffer: std::io::Cursor::new(Vec::new()),
        socket: Datagrams(datagrams.into_iter().map(Ok).collect()),
        sequence_number,
    }
}

fn first_seq(socket: &NetlinkSocket<Vec<u8>, Vec<u8>, Datagrams>) -> u32 {
    NlMsgHeader::read(&mut socket.rcv_buffer.get_ref().as_slice())
        .unwrap()
        .seq
}

#[test]
fn receive_drops_a_stale_acknowledgement() {
    let reply = ack(2, EPERM);
    let mut socket = socket(2, 2, vec![ack(1, 0), reply.clone()]);

    assert_eq!(socket.receive().unwrap(), reply.len());
    assert!(matches!(
        validate_ack(&mut socket),
        Err(NlMsgHeaderParseError::Netlink(EPERM, _))
    ));
}

#[test]
fn receive_drops_a_stale_dump() {
    let stale = [
        message(0x10, NLM_F_MULTI, 1, &[0; 4]),
        message(0x10, NLM_F_MULTI, 1, &[0; 4]),
    ]
    .concat();
    let reply = [
        message(0x10, NLM_F_MULTI, 2, &[0; 4]),
        message(NLMSG_DONE, NLM_F_MULTI, 2, &[0; 4]),
    ]
    .concat();
    let mut socket = socket(
        2,
        2,
        vec![
            stale,
            message(NLMSG_DONE, NLM_F_MULTI, 1, &[0; 4]),
            reply.clone(),
        ],
    );

    assert_eq!(socket.receive().unwrap(), reply.len());
    assert_eq!(first_seq(&socket), 2);
    assert_eq!(
        &socket.rcv_buffer.get_ref()[..reply.len()],
        reply.as_slice()
    );
}

#[test]
fn receive_drops_a_stale_message_sharing_a_datagram() {
    let reply = ack(2, EPERM);
    let mut socket = socket(2, 2, vec![[ack(1, 0), reply.clone()].concat()]);

    assert_eq!(socket.receive().unwrap(), reply.len());
    assert!(matches!(
        validate_ack(&mut socket),
        Err(NlMsgHeaderParseError::Netlink(EPERM, _))
    ));
}

/// a request built with a custom header does not use the socket's sequence counter
#[test]
fn receive_expects_the_sequence_number_of_the_sent_request() {
    let reply = ack(7, EPERM);
    let mut socket = socket(0, 7, vec![ack(0, 0), reply.clone()]);

    assert_eq!(socket.receive().unwrap(), reply.len());
    assert_eq!(first_seq(&socket), 7);
}

/// a signal interrupting the wait for the next datagram of a dump does not cut the dump short
#[test]
fn receive_retries_an_interrupted_read() {
    let first = [
        message(0x10, NLM_F_MULTI, 2, &[0; 4]),
        message(0x10, NLM_F_MULTI, 2, &[0; 4]),
    ]
    .concat();
    let second = message(0x10, NLM_F_MULTI, 2, &[0; 4]);
    let done = message(NLMSG_DONE, NLM_F_MULTI, 2, &[0; 4]);
    let interrupted = || Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
    let mut socket = socket(2, 2, vec![]);
    socket.socket = Datagrams(VecDeque::from([
        interrupted(),
        Ok(first.clone()),
        interrupted(),
        interrupted(),
        Ok(second.clone()),
        Ok(done.clone()),
    ]));

    let reply = [first, second, done].concat();
    assert_eq!(socket.receive().unwrap(), reply.len());
    assert_eq!(
        &socket.rcv_buffer.get_ref()[..reply.len()],
        reply.as_slice()
    );
    assert!(socket.socket.0.is_empty());
}

#[test]
fn receive_reads_a_datagram_larger_than_the_dump_size() {
    let large = message(0x10, NLM_F_MULTI, 2, &[0; NL_SOCKET_DUMP_SIZE + 4]);
    let done = message(NLMSG_DONE, NLM_F_MULTI, 2, &[0; 4]);
    let mut socket = socket(2, 2, vec![large.clone(), done.clone()]);

    assert_eq!(socket.receive().unwrap(), large.len() + done.len());
    assert_eq!(socket.rcv_buffer.get_ref(), &[large, done].concat());
}

#[cfg(target_os = "linux")]
mod kernel {
    use super::*;
    use crate::{
        MessageBuilder,
        netlink::socket::{NlSocket, NlSocketType, sockaddr_nl},
        rtnetlink::link::{GetAllLinkMsgBuilder, SetUpLinkMsgBuilder},
    };
    use std::os::fd::{AsFd, AsRawFd, BorrowedFd};

    const SOCK_NONBLOCK: i32 = 0o4000;

    unsafe extern "C" {
        fn sendto(
            fd: i32,
            buf: *const u8,
            len: usize,
            flags: i32,
            addr: *const sockaddr_nl,
            addr_len: u32,
        ) -> isize;
    }

    /// a socket bound to a port the kernel picks, so tests running in parallel do not collide
    fn autobound(bus: NlSocketType, flags: i32) -> NlSocket {
        let mut socket = NlSocket::open_with_flags(bus, flags).unwrap();
        socket.socket_address.pid = crate::netlink::socket::NL_SOCKET_AUTOPID;
        socket.bind().unwrap();
        socket
    }

    /// unicast `datagram` from `from` to the netlink port `to`
    fn send_to(from: &NlSocket, to: u32, datagram: &[u8]) {
        let address = sockaddr_nl {
            pid: to,
            ..from.socket_address
        };
        let sent = unsafe {
            sendto(
                from.as_raw_fd(),
                datagram.as_ptr(),
                datagram.len(),
                0,
                &address,
                std::mem::size_of::<sockaddr_nl>() as u32,
            )
        };
        assert_eq!(
            sent,
            datagram.len() as isize,
            "{}",
            std::io::Error::last_os_error()
        );
    }

    /// what `execute_into_netns_closing_descriptors` needs to keep a socket open, without `unsafe`
    #[test]
    fn netlink_socket_lends_its_descriptor() {
        let socket = NetlinkSocket::vectored_from_socket(
            NlSocket::open(NlSocketType::NETLINK_ROUTE).unwrap(),
        );
        let raw = socket.socket.as_raw_fd();
        let keep: [BorrowedFd<'_>; 2] = [socket.as_fd(), socket.socket.as_fd()];

        assert!(keep.iter().all(|fd| fd.as_raw_fd() == raw));
        assert_eq!(socket.as_raw_fd(), raw);
    }

    #[test]
    fn recv_drops_a_datagram_from_another_port() {
        let receiver = autobound(NlSocketType::NETLINK_USERSOCK, SOCK_NONBLOCK);
        let sender = NlSocket::open(NlSocketType::NETLINK_USERSOCK).unwrap();
        send_to(&sender, receiver.socket_address.pid, &ack(1, 0));

        let error = receiver.recv(&mut [0; 64]).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    }

    /// the kernel answers it with an `EOPNOTSUPP` error echoing the whole request, so a request
    /// longer than [`NL_SOCKET_DUMP_SIZE`] gets a longer reply, without any privilege
    fn oversized_request(seq: u32) -> Vec<u8> {
        message(0x7fff, NLM_F_REQUEST, seq, &[0; NL_SOCKET_DUMP_SIZE])
    }

    const EOPNOTSUPP: i32 = 95;

    /// bound on a wait for a reply the kernel queues before `send` returns
    const TEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

    #[cfg(feature = "tokio-socket")]
    fn timed_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap()
    }

    fn too_large(error: &std::io::Error) -> DatagramTooLarge {
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{error}");
        *error
            .get_ref()
            .and_then(|error| error.downcast_ref::<DatagramTooLarge>())
            .unwrap()
    }

    #[test]
    fn recv_from_reports_a_datagram_larger_than_the_buffer() {
        let receiver = autobound(NlSocketType::NETLINK_USERSOCK, SOCK_NONBLOCK);
        let sender = NlSocket::open(NlSocketType::NETLINK_USERSOCK).unwrap();
        send_to(&sender, receiver.socket_address.pid, &[0; 40000]);

        let error = receiver.recv_from(&mut [0; 32768]).unwrap_err();
        assert_eq!(
            too_large(&error),
            DatagramTooLarge {
                datagram_len: 40000,
                buffer_len: 32768
            }
        );
        // the kernel discarded the datagram
        let error = receiver.recv_from(&mut [0; 65536]).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    }

    #[test]
    fn read_leaves_a_datagram_larger_than_the_buffer_queued() {
        use crate::netlink::msg::{flags::NLM_F_ACK, types::NLMSG_NOOP};

        let mut socket = autobound(NlSocketType::NETLINK_ROUTE, SOCK_NONBLOCK);
        // acknowledged with an NLMSG_ERROR message longer than a header
        socket
            .send(&message(NLMSG_NOOP, NLM_F_REQUEST | NLM_F_ACK, 1, &[]))
            .unwrap();

        let error = socket.read(&mut [0; NlMsgHeader::SIZE]).unwrap_err();
        let too_large = too_large(&error);
        assert_eq!(too_large.buffer_len, NlMsgHeader::SIZE);

        let mut buffer = vec![0; too_large.datagram_len];
        assert_eq!(socket.read(&mut buffer).unwrap(), too_large.datagram_len);
        let header = NlMsgHeader::read(&mut buffer.as_slice()).unwrap();
        assert_eq!(({ header.r#type }, { header.seq }), (NLMSG_ERROR, 1));
    }

    #[test]
    fn receive_reads_a_reply_larger_than_the_dump_size() {
        let mut socket =
            NetlinkSocket::vectored_from_socket(autobound(NlSocketType::NETLINK_ROUTE, 0));
        // a lost reply fails the test instead of blocking it
        socket
            .socket
            .set_receive_timeout(Some(TEST_TIMEOUT))
            .unwrap();
        socket.write_all(&oversized_request(1)).unwrap();
        socket.send().unwrap();

        let len = socket.receive().unwrap();
        assert!(len > NL_SOCKET_DUMP_SIZE, "{len}");
        assert!(matches!(
            validate_ack(&mut socket),
            Err(NlMsgHeaderParseError::Netlink(EOPNOTSUPP, _))
        ));
    }

    #[cfg(feature = "tokio-socket")]
    #[test]
    fn async_receive_reads_a_reply_larger_than_the_dump_size() {
        timed_runtime().block_on(async {
            let mut socket = AsyncNetlinkSocket::new(NetlinkSocket::vectored_from_socket(
                autobound(NlSocketType::NETLINK_ROUTE, SOCK_NONBLOCK),
            ))
            .unwrap();
            socket.write_all(&oversized_request(1)).unwrap();
            socket.send().await.unwrap();

            let len = tokio::time::timeout(TEST_TIMEOUT, socket.receive())
                .await
                .expect("no reply in time")
                .unwrap();
            assert!(len > NL_SOCKET_DUMP_SIZE, "{len}");
            assert!(matches!(
                validate_ack(&mut socket),
                Err(NlMsgHeaderParseError::Netlink(EOPNOTSUPP, _))
            ));
        });
    }

    #[test]
    fn recv_and_read_drop_a_large_datagram_from_another_port() {
        let mut receiver = autobound(NlSocketType::NETLINK_USERSOCK, SOCK_NONBLOCK);
        let sender = NlSocket::open(NlSocketType::NETLINK_USERSOCK).unwrap();

        send_to(&sender, receiver.socket_address.pid, &[0; 128]);
        let error = receiver.recv(&mut [0; 64]).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);

        send_to(&sender, receiver.socket_address.pid, &[0; 128]);
        let error = receiver.read(&mut [0; 64]).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    }

    #[test]
    fn receive_skips_the_reply_to_an_earlier_request() {
        let mut socket =
            NetlinkSocket::vectored_from_socket(autobound(NlSocketType::NETLINK_ROUTE, 0));

        // answered by an error: EPERM unprivileged, ENODEV otherwise
        let (earlier, _): (SetUpLinkMsgBuilder<_>, _) =
            socket.message_builder_and_sequence_id(i32::MAX);
        RequestBuilder::send(earlier).unwrap();
        let (request, seq): (GetAllLinkMsgBuilder<_>, _) =
            socket.message_builder_and_sequence_id(());
        RequestBuilder::send(request).unwrap();

        socket.receive().unwrap();
        let header = NlMsgHeader::read(&mut socket.rcv_buffer.get_ref().as_slice()).unwrap();
        assert_eq!({ header.seq }, seq);
        let links = GetAllLinkMsgBuilder::<Vec<u8>>::parse_response(&mut socket).unwrap();
        assert!(!links.is_empty());
    }

    #[test]
    fn receive_times_out_then_answers_the_next_request() {
        let mut socket =
            NetlinkSocket::vectored_from_socket(autobound(NlSocketType::NETLINK_ROUTE, 0));
        let timeout = std::time::Duration::from_millis(50);
        socket.socket.set_receive_timeout(Some(timeout)).unwrap();

        // no request was sent, so no reply comes
        let start = std::time::Instant::now();
        let error = socket.receive().unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
        let elapsed = start.elapsed();
        assert!(elapsed >= timeout, "returned after {elapsed:?}");
        assert!(elapsed < 100 * timeout, "returned after {elapsed:?}");

        let request: GetAllLinkMsgBuilder<_> = socket.message_builder(());
        let links = RequestBuilder::call(request).unwrap();
        assert!(!links.is_empty());
    }

    /// a timeout too long for the `timeval` seconds is capped: wrapped to a negative value,
    /// the kernel would read it as no wait at all and the receive would fail at once
    #[test]
    fn longest_receive_timeout_waits_for_a_datagram() {
        let receiver = autobound(NlSocketType::NETLINK_USERSOCK, 0);
        receiver
            .set_receive_timeout(Some(std::time::Duration::MAX))
            .unwrap();
        let port = receiver.socket_address.pid;
        let datagram = ack(1, 0);

        // receive in a thread, so a failed send fails the test instead of blocking it
        let receiving = std::thread::spawn(move || receiver.recv_from(&mut [0; 64]));
        let sender = NlSocket::open(NlSocketType::NETLINK_USERSOCK).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        send_to(&sender, port, &datagram);

        let (len, _) = receiving.join().unwrap().unwrap();
        assert_eq!(len, datagram.len());
    }

    #[cfg(feature = "tokio-socket")]
    #[test]
    fn async_receive_skips_the_reply_to_an_earlier_request() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut socket = AsyncNetlinkSocket::new(NetlinkSocket::vectored_from_socket(
                autobound(NlSocketType::NETLINK_ROUTE, SOCK_NONBLOCK),
            ))
            .unwrap();

            let (earlier, _): (SetUpLinkMsgBuilder<_>, _) =
                socket.message_builder_and_sequence_id(i32::MAX);
            AsyncRequestBuilder::send(earlier).await.unwrap();
            let (request, seq): (GetAllLinkMsgBuilder<_>, _) =
                socket.message_builder_and_sequence_id(());
            AsyncRequestBuilder::send(request).await.unwrap();

            socket.receive().await.unwrap();
            let header =
                NlMsgHeader::read(&mut socket.socket.get_ref().rcv_buffer.get_ref().as_slice())
                    .unwrap();
            assert_eq!({ header.seq }, seq);
            let links = GetAllLinkMsgBuilder::<Vec<u8>>::parse_response(&mut socket).unwrap();
            assert!(!links.is_empty());
        });
    }

    /// With strict checking, the kernel rejects a link dump filtering on an index from
    /// the dump callback, so the error comes back as the status of `NLMSG_DONE`
    #[test]
    fn call_reports_a_dump_failing_in_nlmsg_done() {
        const EINVAL: i32 = 22;

        let mut socket =
            NetlinkSocket::vectored_from_socket(autobound(NlSocketType::NETLINK_ROUTE, 0));
        socket.socket.set_strict_checking().unwrap();
        let mut request: GetAllLinkMsgBuilder<_> = socket.message_builder(());
        request.if_info_msg = crate::rtnetlink::link::IfInfoMsg::new(1);

        match RequestBuilder::call(request) {
            Err(crate::ResponseError::HeaderParse(NlMsgHeaderParseError::Netlink(
                errno,
                ext_ack,
            ))) => {
                assert_eq!(errno, EINVAL);
                assert_eq!(
                    ext_ack.message.as_deref(),
                    Some("Filter by device index not supported for link dumps")
                );
            }
            other => panic!("expected a netlink error, got {other:?}"),
        }
    }

    /// Another process may only unicast to a `NETLINK_ROUTE` socket with
    /// `CAP_NET_ADMIN`, so this needs a disposable user and network namespace,
    /// for instance:
    ///
    /// ```sh
    /// unshare -rn cargo test --all-features receive_ignores_a_foreign_reply -- --ignored
    /// ```
    #[test]
    #[ignore = "needs CAP_NET_ADMIN to unicast between NETLINK_ROUTE sockets"]
    fn receive_ignores_a_foreign_reply() {
        let mut socket =
            NetlinkSocket::vectored_from_socket(autobound(NlSocketType::NETLINK_ROUTE, 0));
        let foreign = NlSocket::open(NlSocketType::NETLINK_ROUTE).unwrap();
        let port = socket.socket.socket_address.pid;

        let (request, seq): (GetAllLinkMsgBuilder<_>, _) =
            socket.message_builder_and_sequence_id(());
        // an empty answer carrying the right sequence number, sent before the kernel's one
        send_to(&foreign, port, &ack(seq, 0));
        let links = RequestBuilder::call(request).unwrap();
        assert!(!links.is_empty());
    }
}

/// `O_NONBLOCK` handling of sockets registered with tokio
#[cfg(target_os = "linux")]
mod nonblock {
    use super::super::*;
    use crate::netlink::socket::{NlSocketType, SOCK_NONBLOCK};
    use std::ffi::c_int;
    use std::os::fd::AsRawFd;

    unsafe extern "C" {
        fn fcntl(fd: c_int, command: c_int, ...) -> c_int;
    }

    const F_GETFL: c_int = 3;

    fn is_nonblocking(fd: c_int) -> bool {
        let flags = unsafe { fcntl(fd, F_GETFL) };
        assert_ne!(flags, -1, "fcntl: {}", std::io::Error::last_os_error());
        flags & SOCK_NONBLOCK != 0
    }

    #[test]
    fn sock_nonblock_opens_a_nonblocking_socket() {
        let blocking = NlSocket::open(NlSocketType::NETLINK_ROUTE).expect("open netlink socket");
        assert!(!is_nonblocking(blocking.as_raw_fd()));

        let socket = NlSocket::open_with_flags(NlSocketType::NETLINK_ROUTE, SOCK_NONBLOCK)
            .expect("open netlink socket");
        assert!(is_nonblocking(socket.as_raw_fd()));
    }

    #[cfg(feature = "tokio-socket")]
    #[test]
    fn async_socket_sets_nonblocking() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .expect("build tokio runtime");
        let _guard = runtime.enter();

        // an unbound socket is enough to check the descriptor flags; binding would
        // claim the process id as port id and collide with other tests binding it
        let socket = NetlinkSocket::vectored_from_socket(
            NlSocket::open_with_flags(NlSocketType::NETLINK_ROUTE, 0).expect("open netlink socket"),
        );
        assert!(!is_nonblocking(socket.as_raw_fd()));

        let raw = socket.as_raw_fd();
        let socket = AsyncNetlinkSocket::new(socket).expect("register netlink socket");
        assert!(is_nonblocking(socket.as_raw_fd()));
        assert_eq!(socket.as_raw_fd(), raw);
        assert_eq!(std::os::fd::AsFd::as_fd(&socket).as_raw_fd(), raw);
    }
}
