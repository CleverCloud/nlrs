// SPDX-License-Identifier: MIT
#[cfg(target_os = "linux")]
use crate::netlink::socket::NlSocket;

use std::io::{Read, Seek, SeekFrom, Write};

/// buffered synchronous netlink socket
#[derive(Debug)]
pub struct NetlinkSocket<
    Snd: Write + AsRef<[u8]>,
    Rcv: Write + AsRef<[u8]> + AsMut<[u8]>,
    Fd: Read + Write,
> {
    pub snd_buffer: ::std::io::Cursor<Snd>,
    pub rcv_buffer: ::std::io::Cursor<Rcv>,
    pub socket: Fd,
    pub sequence_number: u32,
}

#[cfg(target_os = "linux")]
impl NetlinkSocket<Vec<u8>, Vec<u8>, NlSocket> {
    /// vector buffered synchronous netlink socket
    #[inline]
    pub fn new_vectored(
        r#type: crate::netlink::socket::NlSocketType,
    ) -> Result<Self, crate::netlink::socket::NlSocketError> {
        Ok(Self::vectored_from_socket(NlSocket::new(r#type)?))
    }

    /// default sized read vector buffered synchronous netlink socket from raw ['NlSocket']
    pub fn vectored_from_socket(socket: NlSocket) -> Self {
        Self::vectored_from_socket_with_capacity(
            socket,
            crate::netlink::socket::NL_SOCKET_DUMP_SIZE,
        )
    }

    /// sized read vector buffered synchronous netlink socket from raw ['NlSocket']
    pub fn vectored_from_socket_with_capacity(socket: NlSocket, capacity: usize) -> Self {
        Self {
            snd_buffer: ::std::io::Cursor::new(Vec::new()),
            rcv_buffer: ::std::io::Cursor::new(Vec::with_capacity(capacity)),
            socket,
            sequence_number: 0,
        }
    }
}

impl<'a, Snd: Write + AsRef<[u8]>, Rcv: Write + AsRef<[u8]> + AsMut<[u8]>, Fd: Read + Write>
    NetlinkSocket<Snd, Rcv, Fd>
{
    /// get a message builder writing to the socket buffer
    pub fn message_builder<M: crate::MessageBuilder<'a, Buffer = Self>>(
        &'a mut self,
        input: M::Input,
    ) -> M {
        self.message_builder_and_sequence_id(input).0
    }

    /// get a message builder writing to the socket buffer, and the sequence id used with the messages
    pub fn message_builder_and_sequence_id<M: crate::MessageBuilder<'a, Buffer = Self>>(
        &'a mut self,
        input: M::Input,
    ) -> (M, u32) {
        self.sequence_number = self.sequence_number.wrapping_add(1);
        M::new(self, self.sequence_number, input)
    }

    /// get a message builder writing to the socket buffer, by providing a custom netlink message header
    pub fn message_builder_with_nelink_header<M: crate::MessageBuilder<'a, Buffer = Self>>(
        &'a mut self,
        nl_msg_header: crate::netlink::msg::NlMsgHeader,
        input: M::Input,
    ) -> M {
        M::new_with_header(self, nl_msg_header, input)
    }
}

impl<Snd: Write + AsRef<[u8]>, Rcv: Write + AsRef<[u8]> + AsMut<[u8]>, Fd: Read + Write> Read
    for NetlinkSocket<Snd, Rcv, Fd>
{
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.rcv_buffer.read(buf)
    }
}

impl<Snd: Write + AsRef<[u8]>, Rcv: Write + AsRef<[u8]> + AsMut<[u8]>, Fd: Read + Write> Write
    for NetlinkSocket<Snd, Rcv, Fd>
where
    std::io::Cursor<Snd>: Write,
{
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.snd_buffer.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.snd_buffer.flush()
    }
}

impl<Snd: Write + AsRef<[u8]>, Rcv: Write + AsRef<[u8]> + AsMut<[u8]>, Fd: Read + Write>
    NetlinkSocket<Snd, Rcv, Fd>
where
    std::io::Cursor<Rcv>: Read,
{
    /// send a request and return the number of written bytes
    ///
    /// the request must be already written into the socket
    pub fn send(&mut self) -> Result<usize, std::io::Error> {
        let request_len = self.snd_buffer.stream_position()? as usize;

        // resetting sender buffer position
        self.snd_buffer.seek(SeekFrom::Start(0))?;

        // sending request
        let written_bytes = self
            .socket
            .write(&self.snd_buffer.get_ref().as_ref()[0..request_len])?;
        //partial write?

        Ok(written_bytes)
    }

    /// get a response and return the number of read bytes
    ///
    /// the request must be already sent.
    /// messages whose sequence number is not the one of the request in the sender buffer,
    /// such as replies to an earlier request, are dropped and reading goes on.
    /// when the sender buffer holds no request header, no message is dropped.
    ///
    /// it only reads the replies to the request currently in the sender buffer:
    /// it is not meant for listening to multicast notifications
    ///
    /// a read failing with [`std::io::ErrorKind::Interrupted`], which a signal handler
    /// installed without `SA_RESTART`, or any signal when a receive timeout is set, can cause
    /// while it waits for a datagram, is retried, as [`Read::read_exact`] does: the error is
    /// never returned, since calling `receive` again would only read the rest of a dump.
    ///
    /// a signal therefore does not make it return early on a blocking socket. to bound the
    /// wait, set a receive timeout with [`NlSocket::set_receive_timeout`] through the
    /// `socket` field: when a datagram of the reply does not come in time, it fails with
    /// [`std::io::ErrorKind::WouldBlock`] (`EAGAIN`) and the request is abandoned: a reply
    /// arriving later is dropped by the sequence number check of the next request's
    /// `receive`. the timeout applies to each wait for a datagram, and starts again after an
    /// interrupted one.
    ///
    /// datagrams are read into a [`crate::netlink::socket::NL_SOCKET_DUMP_SIZE`] buffer, grown
    /// to the length of a larger datagram the socket reports with a
    /// [`crate::netlink::socket::DatagramTooLarge`] error, as the [`Read`] implementation of
    /// [`NlSocket`] does. that error must leave the datagram queued, as [`Read::read`] requires.
    pub fn receive(&mut self) -> Result<usize, std::io::Error> {
        // clearing receiving buffer
        self.rcv_buffer.seek(SeekFrom::Start(0))?;

        let sequence_number = request_sequence_number(self.snd_buffer.get_ref().as_ref());
        let mut parsed = 0;
        let mut total_read_bytes = 0;
        let mut datagram = vec![0; crate::netlink::socket::NL_SOCKET_DUMP_SIZE];
        loop {
            // receiving response
            let read_bytes = match self.socket.read(&mut datagram) {
                Ok(read_bytes) => read_bytes,
                // a signal interrupted the wait before any datagram was consumed: reading again
                // keeps the part of the reply already received
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    grow_datagram_buffer(&mut datagram, error)?;
                    continue;
                }
            };
            if read_bytes == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
            }

            let rcv_buffer = self.rcv_buffer.get_mut();
            if receive_step(
                &mut parsed,
                &mut total_read_bytes,
                &datagram[..read_bytes],
                rcv_buffer,
                sequence_number,
            )? {
                return Ok(parsed);
            }
        }
    }
}

/// grow `datagram` to the length of a datagram that did not fit in it, or return `error`
///
/// a failing read consumes nothing, so the next read gets the same datagram whole
fn grow_datagram_buffer(
    datagram: &mut Vec<u8>,
    error: std::io::Error,
) -> Result<(), std::io::Error> {
    let too_large = error
        .get_ref()
        .and_then(|error| error.downcast_ref::<crate::netlink::socket::DatagramTooLarge>());
    match too_large {
        // a length that would not grow the buffer would make the caller read again forever
        Some(too_large) if too_large.datagram_len > datagram.len() => {
            datagram.resize(too_large.datagram_len, 0);
            Ok(())
        }
        _ => Err(error),
    }
}

/// sequence number of the request in a sender buffer, the one its replies carry
fn request_sequence_number(snd_buffer: &[u8]) -> Option<u32> {
    crate::netlink::msg::NlMsgHeader::read(&mut &snd_buffer[..])
        .ok()
        .map(|header| header.seq)
}

fn receive_step<Rcv: Write + AsRef<[u8]> + AsMut<[u8]>>(
    parsed: &mut usize,
    total_read_bytes: &mut usize,
    datagram: &[u8],
    rcv_buffer: &mut Rcv,
    sequence_number: Option<u32>,
) -> Result<bool, std::io::Error> {
    let mut reader = datagram;
    while !reader.is_empty() {
        let message = reader;
        let header = crate::netlink::msg::NlMsgHeader::read(&mut reader)?;
        let message_len = header.len as usize;
        if message_len < crate::netlink::msg::NlMsgHeader::SIZE || !message_len.is_multiple_of(4) {
            return Err(std::io::Error::from(std::io::ErrorKind::InvalidData));
        };

        let message = if let Some((message, rest)) = message.split_at_checked(message_len) {
            reader = rest;
            message
        } else {
            // should not happen (netlink messages cannot span multiple datagram)
            return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
        };

        // the kernel answers with the sequence number of the request: another one is a stale
        // reply, for instance to a request abandoned after a timeout, and is dropped
        if sequence_number.is_some_and(|seq| seq != header.seq) {
            continue;
        }

        let buf = &mut rcv_buffer.as_mut()[*total_read_bytes..];
        *total_read_bytes += message_len;

        // if there is still leftover space in the rcv_buffer, we need to ovewrite it first
        // if it is smaller than the message, we split it and write the chunks separately
        if buf.is_empty() {
            rcv_buffer.write_all(message)?;
        } else if let Some((left, _)) = buf.split_at_mut_checked(message_len) {
            left.copy_from_slice(message);
        } else {
            let (left, right) = message.split_at(buf.len());
            buf.copy_from_slice(left);
            rcv_buffer.write_all(right)?;
        }

        *parsed += message_len;
        if !header.is_multi() || header.is_done() {
            return Ok(true);
        }
    }

    Ok(false)
}

/// helper trait to make request from a [`NetlinkSocket`]'s message builder
pub trait RequestBuilder<Buffer, Output, ParseError>: Sized {
    /// send request
    fn send(self) -> Result<usize, std::io::Error>;
    /// send request, receive response and parse it
    fn call(self) -> Result<Output, crate::ResponseError<ParseError>>;
}

impl<'a, T, Snd, Rcv, Fd> RequestBuilder<NetlinkSocket<Snd, Rcv, Fd>, T::Output, T::ParseError>
    for T
where
    Snd: Write + AsRef<[u8]> + 'a,
    Rcv: Write + AsRef<[u8]> + AsMut<[u8]> + 'a,
    Fd: Read + Write + 'a,
    T: crate::MessageBuilder<'a, Buffer = NetlinkSocket<Snd, Rcv, Fd>>,
{
    fn send(self) -> Result<usize, std::io::Error> {
        let (socket, _) = self.build()?;
        socket.send()
    }

    fn call(self) -> Result<T::Output, crate::ResponseError<T::ParseError>> {
        let (socket, _) = self.build()?;
        socket.send().map_err(crate::ResponseError::Io)?;
        socket.receive().map_err(crate::ResponseError::Io)?;
        T::parse_response(socket)
    }
}

#[cfg(target_os = "linux")]
impl<Snd: Write + AsRef<[u8]>, Rcv: Write + AsRef<[u8]> + AsMut<[u8]>> std::os::fd::AsRawFd
    for NetlinkSocket<Snd, Rcv, NlSocket>
{
    fn as_raw_fd(&self) -> std::os::unix::prelude::RawFd {
        self.socket.as_raw_fd()
    }
}

#[cfg(target_os = "linux")]
impl<Snd: Write + AsRef<[u8]>, Rcv: Write + AsRef<[u8]> + AsMut<[u8]>> std::os::fd::AsFd
    for NetlinkSocket<Snd, Rcv, NlSocket>
{
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

/// buffered asynchronous netlink socket
#[cfg(all(target_os = "linux", feature = "tokio-socket"))]
#[derive(Debug)]
#[repr(transparent)]
pub struct AsyncNetlinkSocket<Snd: Write + AsRef<[u8]>, Rcv: Write + AsRef<[u8]> + AsMut<[u8]>> {
    pub socket: tokio::io::unix::AsyncFd<NetlinkSocket<Snd, Rcv, NlSocket>>,
}

#[cfg(all(target_os = "linux", feature = "tokio-socket"))]
impl<Snd: Write + AsRef<[u8]>, Rcv: Write + AsRef<[u8]> + AsMut<[u8]>>
    AsyncNetlinkSocket<Snd, Rcv>
{
    /// register a netlink socket in the tokio reactor
    ///
    /// tokio needs a non-blocking file descriptor, so this sets `O_NONBLOCK` on the
    /// socket, whatever flags it was opened with: a blocking socket would block the
    /// runtime worker on `recv` instead of returning `WouldBlock`. The flag is a file
    /// status flag, shared with every duplicate of the descriptor. A socket opened
    /// with [`crate::netlink::socket::SOCK_NONBLOCK`] through
    /// [`NlSocket::open_with_flags`] is already non-blocking.
    pub fn new(socket: NetlinkSocket<Snd, Rcv, NlSocket>) -> Result<Self, std::io::Error> {
        use std::os::fd::AsRawFd;

        set_nonblocking(socket.as_raw_fd())?;
        // SAFETY: the NlSocket owns its descriptor, so it stays open while the NetlinkSocket
        // holds it. tokio also needs it for the whole life of the AsyncFd, which is only
        // assumed: `socket` is public and `AsyncFd::get_mut` is safe, so code swapping the
        // NlSocket out, which `get_mut` forbids, closes the registered descriptor
        let socket = unsafe { tokio::io::unix::AsyncFd::register(socket)? };
        Ok(Self { socket })
    }
}

#[cfg(all(target_os = "linux", feature = "tokio-socket"))]
impl<Snd: Write + AsRef<[u8]>, Rcv: Write + AsRef<[u8]> + AsMut<[u8]>> std::os::fd::AsRawFd
    for AsyncNetlinkSocket<Snd, Rcv>
{
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.socket.as_raw_fd()
    }
}

#[cfg(all(target_os = "linux", feature = "tokio-socket"))]
impl<Snd: Write + AsRef<[u8]>, Rcv: Write + AsRef<[u8]> + AsMut<[u8]>> std::os::fd::AsFd
    for AsyncNetlinkSocket<Snd, Rcv>
{
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

/// add `O_NONBLOCK` to the file status flags of `fd`
#[cfg(all(target_os = "linux", feature = "tokio-socket"))]
fn set_nonblocking(fd: std::ffi::c_int) -> Result<(), std::io::Error> {
    use std::ffi::c_int;

    unsafe extern "C" {
        fn fcntl(fd: c_int, command: c_int, ...) -> c_int;
    }

    const F_GETFL: c_int = 3;
    const F_SETFL: c_int = 4;
    // Linux defines SOCK_NONBLOCK as O_NONBLOCK on every architecture Rust targets.
    const O_NONBLOCK: c_int = crate::netlink::socket::SOCK_NONBLOCK;

    let flags = unsafe { fcntl(fd, F_GETFL) };
    if flags == -1 {
        return Err(std::io::Error::last_os_error());
    }
    if flags & O_NONBLOCK == 0 && unsafe { fcntl(fd, F_SETFL, flags | O_NONBLOCK) } == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "tokio-socket"))]
impl<'a, Snd: Write + AsRef<[u8]>, Rcv: Write + AsRef<[u8]> + AsMut<[u8]>>
    AsyncNetlinkSocket<Snd, Rcv>
{
    /// get a message builder writing to the socket buffer
    pub fn message_builder<M: crate::MessageBuilder<'a, Buffer = Self>>(
        &'a mut self,
        input: M::Input,
    ) -> M {
        self.message_builder_and_sequence_id(input).0
    }

    /// get a message builder writing to the socket buffer, and the sequence id used with the messages
    pub fn message_builder_and_sequence_id<M: crate::MessageBuilder<'a, Buffer = Self>>(
        &'a mut self,
        input: M::Input,
    ) -> (M, u32) {
        self.socket.get_mut().sequence_number =
            self.socket.get_ref().sequence_number.wrapping_add(1);
        M::new(self, self.socket.get_ref().sequence_number, input)
    }

    /// get a message builder writing to the socket buffer, by providing a custom netlink message header
    pub fn message_builder_with_nelink_header<M: crate::MessageBuilder<'a, Buffer = Self>>(
        &'a mut self,
        nl_msg_header: crate::netlink::msg::NlMsgHeader,
        input: M::Input,
    ) -> M {
        M::new_with_header(self, nl_msg_header, input)
    }
}

#[cfg(all(target_os = "linux", feature = "tokio-socket"))]
impl<Snd: Write + AsRef<[u8]>, Rcv: Write + AsRef<[u8]> + AsMut<[u8]>> Read
    for AsyncNetlinkSocket<Snd, Rcv>
{
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.socket.get_mut().rcv_buffer.read(buf)
    }
}

#[cfg(all(target_os = "linux", feature = "tokio-socket"))]
impl<Snd: Write + AsRef<[u8]>, Rcv: Write + AsRef<[u8]> + AsMut<[u8]>> Write
    for AsyncNetlinkSocket<Snd, Rcv>
where
    std::io::Cursor<Snd>: Write,
{
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.socket.get_mut().snd_buffer.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.socket.get_mut().snd_buffer.flush()
    }
}

#[cfg(all(target_os = "linux", feature = "tokio-socket"))]
impl<Snd: Write + AsRef<[u8]>, Rcv: Write + AsRef<[u8]> + AsMut<[u8]>> AsyncNetlinkSocket<Snd, Rcv>
where
    std::io::Cursor<Rcv>: Read,
{
    /// send a request and return the number of written bytes
    ///
    /// the request must be already written into the socket
    pub async fn send(&mut self) -> Result<usize, std::io::Error> {
        let request_len = self.socket.get_mut().snd_buffer.stream_position()? as usize;

        // resetting sender buffer position
        self.socket.get_mut().snd_buffer.seek(SeekFrom::Start(0))?;

        loop {
            let mut guard = self.socket.writable_mut().await?;

            // sending request
            match guard.try_io(|socket| {
                let inner_socket = socket.get_mut();
                inner_socket
                    .socket
                    .write(&inner_socket.snd_buffer.get_ref().as_ref()[0..request_len])
            }) {
                Ok(result) => return result,
                Err(_would_block) => {}
            }
        }
    }

    /// get a response and return the number of read bytes
    ///
    /// the request must be already sent.
    /// messages whose sequence number is not the one of the request in the sender buffer,
    /// such as replies to an earlier request, are dropped and reading goes on.
    /// when the sender buffer holds no request header, no message is dropped.
    ///
    /// it only reads the replies to the request currently in the sender buffer:
    /// it is not meant for listening to multicast notifications
    ///
    /// the socket is non-blocking, so a receive timeout set with
    /// [`NlSocket::set_receive_timeout`] does not apply: wrap this call in
    /// `tokio::time::timeout` instead. A reply arriving after the timeout is dropped by
    /// the sequence number check of the next request's `receive`.
    ///
    /// a datagram larger than [`crate::netlink::socket::NL_SOCKET_DUMP_SIZE`] is read whole,
    /// see [`NetlinkSocket::receive`]
    ///
    /// a socket error, such as the `ENOBUFS` the kernel sets when it cannot allocate a reply,
    /// is returned, even with nothing queued
    pub async fn receive(&mut self) -> Result<usize, std::io::Error> {
        use std::io::{Seek, SeekFrom};

        // Clear receiving buffer
        self.socket.get_mut().rcv_buffer.seek(SeekFrom::Start(0))?;

        let sequence_number =
            request_sequence_number(self.socket.get_ref().snd_buffer.get_ref().as_ref());
        let mut parsed = 0;
        let mut total_read_bytes = 0;
        let mut datagram = vec![0; crate::netlink::socket::NL_SOCKET_DUMP_SIZE];
        loop {
            // epoll reports a socket error with nothing queued, such as the ENOBUFS the kernel
            // sets when it cannot allocate a reply, as EPOLLERR only, which tokio does not count
            // as readable: without the error interest, receive would wait for it forever
            let mut guard = self
                .socket
                .ready_mut(tokio::io::Interest::READABLE | tokio::io::Interest::ERROR)
                .await?;

            // read response into buffer at the correct offset
            let read_bytes = match guard.try_io(|socket| {
                let inner_socket = socket.get_mut();
                inner_socket.socket.read(&mut datagram)
            }) {
                Ok(Ok(read_bytes)) => read_bytes,
                // a datagram too large for the buffer is still queued and the readiness kept:
                // the next read gets it. any other error, a socket error included, is returned
                Ok(Err(error)) => {
                    grow_datagram_buffer(&mut datagram, error)?;
                    continue;
                }
                Err(_would_block) => continue,
            };

            if read_bytes == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
            }

            let rcv_buffer = self.socket.get_mut().rcv_buffer.get_mut();
            if receive_step(
                &mut parsed,
                &mut total_read_bytes,
                &datagram[..read_bytes],
                rcv_buffer,
                sequence_number,
            )? {
                return Ok(parsed);
            }
        }
    }
}

#[cfg(all(target_os = "linux", feature = "tokio-socket"))]
/// helper trait to make async request from a [`AsyncNetlinkSocket`]'s message builder
pub trait AsyncRequestBuilder<'a, Buffer, Output, ParseError>: Sized {
    /// send request
    #[allow(async_fn_in_trait)]
    async fn send(self) -> Result<usize, std::io::Error>;
    /// send request, receive response and parse it
    #[allow(async_fn_in_trait)]
    async fn call(self) -> Result<Output, crate::ResponseError<ParseError>>;
}

#[cfg(all(target_os = "linux", feature = "tokio-socket"))]
impl<'a, T, Snd, Rcv>
    AsyncRequestBuilder<'a, AsyncNetlinkSocket<Snd, Rcv>, T::Output, T::ParseError> for T
where
    Snd: Write + AsRef<[u8]> + 'a,
    Rcv: Write + AsRef<[u8]> + AsMut<[u8]> + 'a,
    T: crate::MessageBuilder<'a, Buffer = AsyncNetlinkSocket<Snd, Rcv>>,
{
    async fn send(self) -> Result<usize, std::io::Error> {
        let (socket, _) = self.build()?;
        socket.send().await
    }

    async fn call(self) -> Result<T::Output, crate::ResponseError<T::ParseError>> {
        let (socket, _) = self.build()?;
        socket.send().await.map_err(crate::ResponseError::Io)?;
        socket.receive().await.map_err(crate::ResponseError::Io)?;
        T::parse_response(socket)
    }
}

#[cfg(test)]
mod tests;
