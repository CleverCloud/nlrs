// SPDX-License-Identifier: MIT
use std::ffi::c_int;
use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::time::Duration;

unsafe extern "C" {
    /* sys/socket.h */
    #[doc(hidden)]
    fn socket(__domain: c_int, __type: c_int, __protocol: c_int) -> c_int;
    #[doc(hidden)]
    fn bind(__fd: c_int, __addr: *mut sockaddr_nl, __len: u32) -> c_int;
    #[doc(hidden)]
    fn getsockname(__fd: c_int, __addr: *mut sockaddr_nl, __len: *mut u32) -> c_int;
    #[doc(hidden)]
    fn send(__fd: c_int, __buf: *const u8, __n: usize, __flags: c_int) -> usize;
    #[doc(hidden)]
    fn recvfrom(
        __fd: c_int,
        __buf: *mut u8,
        __n: usize,
        __flags: c_int,
        __addr: *mut sockaddr_nl,
        __addr_len: *mut u32,
    ) -> usize;
    #[doc(hidden)]
    fn setsockopt(
        sockfd: i32,
        level: i32,
        optname: i32,
        optval: *const core::ffi::c_void,
        optlen: usize,
    ) -> i32;
    #[doc(hidden)]
    fn getsockopt(
        sockfd: i32,
        level: i32,
        optname: i32,
        optval: *mut core::ffi::c_void,
        optlen: *mut u32,
    ) -> i32;

    /* unistd.h */
    #[doc(hidden)]
    fn getpid() -> i32;
    #[doc(hidden)]
    fn close(__fd: i32) -> i32;
}

// `SOL_SOCKET` and `SO_RCVTIMEO_OLD` from `<asm/socket.h>`. Every kernel supports the old
// option, with a `struct __KernelOldTimeval`; `SO_RCVTIMEO_NEW` (Linux 5.1), which 32-bit
// C libraries with a 64-bit `time_t` use, only differs by its 64-bit fields.
const MIPS: bool = cfg!(any(
    target_arch = "mips",
    target_arch = "mips32r6",
    target_arch = "mips64",
    target_arch = "mips64r6",
));
const SPARC: bool = cfg!(any(target_arch = "sparc", target_arch = "sparc64"));
const POWERPC: bool = cfg!(any(target_arch = "powerpc", target_arch = "powerpc64"));
const SOL_SOCKET: i32 = if MIPS || SPARC { 0xffff } else { 1 };
const SO_RCVTIMEO_OLD: i32 = if MIPS {
    0x1006
} else if SPARC {
    0x2000
} else if POWERPC {
    18
} else {
    20
};

/// `__kernel_long_t`: `long`, except on x32 where it is 64 bits wide
#[cfg(all(target_arch = "x86_64", target_pointer_width = "32"))]
type KernelLong = i64;
#[cfg(not(all(target_arch = "x86_64", target_pointer_width = "32")))]
type KernelLong = core::ffi::c_long;

/// `__kernel_suseconds_t`: an `int` on sparc64, `__kernel_long_t` elsewhere
#[cfg(target_arch = "sparc64")]
type KernelSuseconds = i32;
#[cfg(not(target_arch = "sparc64"))]
type KernelSuseconds = KernelLong;

/// `struct __KernelOldTimeval`, the value of `SO_RCVTIMEO_OLD`
#[repr(C)]
struct KernelOldTimeval {
    tv_sec: KernelLong,
    tv_usec: KernelSuseconds,
}

/// netlink socket address
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct sockaddr_nl {
    pub family: u16, /* AF_NETLINK	*/
    pub pad: u16,    /* zero		*/
    pub pid: u32,    /* port ID	*/
    pub groups: u32, /* multicast groups mask */
}

const SOCKADDR_NL_LEN: u32 = std::mem::size_of::<sockaddr_nl>() as u32;

pub const AF_NETLINK: i32 = 16;
pub const SOL_NETLINK: i32 = 270;
pub const NL_SOCKET_AUTOPID: u32 = 0;
pub const SOCK_RAW: i32 = 3;
/// Socket type flag that atomically sets close-on-exec on the new descriptor
/// (`SOCK_CLOEXEC` from `<sys/socket.h>`), for use with [`NlSocket::open_with_flags`].
#[cfg(not(any(target_arch = "sparc", target_arch = "sparc64")))]
pub const SOCK_CLOEXEC: i32 = 0o2_000_000;
/// Socket type flag that atomically sets close-on-exec on the new descriptor
/// (`SOCK_CLOEXEC` from `<sys/socket.h>`), for use with [`NlSocket::open_with_flags`].
#[cfg(any(target_arch = "sparc", target_arch = "sparc64"))]
pub const SOCK_CLOEXEC: i32 = 0x40_0000;
/// socket type flag opening the socket non-blocking, to combine with
/// [`NlSocket::open_with_flags`] (the kernel defines it as `O_NONBLOCK`)
#[cfg(any(
    target_arch = "mips",
    target_arch = "mips32r6",
    target_arch = "mips64",
    target_arch = "mips64r6",
))]
pub const SOCK_NONBLOCK: i32 = 0x0080;
/// socket type flag opening the socket non-blocking, to combine with
/// [`NlSocket::open_with_flags`] (the kernel defines it as `O_NONBLOCK`)
#[cfg(any(target_arch = "sparc", target_arch = "sparc64"))]
pub const SOCK_NONBLOCK: i32 = 0x4000;
/// socket type flag opening the socket non-blocking, to combine with
/// [`NlSocket::open_with_flags`] (the kernel defines it as `O_NONBLOCK`)
#[cfg(not(any(
    target_arch = "mips",
    target_arch = "mips32r6",
    target_arch = "mips64",
    target_arch = "mips64r6",
    target_arch = "sparc",
    target_arch = "sparc64",
)))]
pub const SOCK_NONBLOCK: i32 = 0x0800;

pub const NL_SOCKET_DUMP_SIZE: usize = i16::MAX as usize + 1;
/// leave the datagram queued (`MSG_PEEK` from `<sys/socket.h>`)
const MSG_PEEK: c_int = 0x2;
/// return the real length of the datagram, even past the buffer (`MSG_TRUNC` from `<sys/socket.h>`)
const MSG_TRUNC: c_int = 0x20;
// TODO NL_SOCKET_BUFFER_SIZE (sysconf(_SC_PAGESIZE) < 8192L ? sysconf(_SC_PAGESIZE) : 8192L)

#[allow(non_camel_case_types)]
#[repr(i32)]
#[derive(Debug)]
pub enum NlSocketType {
    /// Routing/device hook (for rtnetlink)
    NETLINK_ROUTE = 0,
    /// Unused number
    NETLINK_UNUSED = 1,
    /// Reserved for user mode socket protocols
    NETLINK_USERSOCK = 2,
    /// Unused number, formerly ip_queue
    NETLINK_FIREWALL = 3,
    /// Unused number, formerly ip_queue
    NETLINK_SOCK_DIAG = 4,
    /// netfilter/iptables ULOG
    NETLINK_NFLOG = 5,
    /// ipsec
    NETLINK_XFRM = 6,
    /// SELinux event notifications
    NETLINK_SELINUX = 7,
    /// Open-iSCSI
    NETLINK_ISCSI = 8,
    /// auditing
    NETLINK_AUDIT = 9,
    NETLINK_FIB_LOOKUP = 10,
    NETLINK_CONNECTOR = 11,
    ///netfilter subsystem
    NETLINK_NETFILTER = 12,
    NETLINK_IP6_FW = 13,
    /// DECnet routing messages (obsolete)
    NETLINK_DNRTMSG = 14,
    /// Kernel messages to userspace
    NETLINK_KOBJECT_UEVENT = 15,
    NETLINK_GENERIC = 16,
    /// SCSI Transports
    NETLINK_SCSITRANSPORT = 18,
    NETLINK_ECRYPTFS = 19,
    NETLINK_RDMA = 20,
    /// Crypto layer
    NETLINK_CRYPTO = 21,
    /// SMC monitoring
    NETLINK_SMC = 22,
}

/// raw netlink socket
///
/// It owns its descriptor and closes it on drop. [`AsFd`], [`AsRawFd`],
/// [`IntoRawFd`] and `From<NlSocket> for OwnedFd` give access to it, and
/// [`NlSocket::try_from`] wraps a netlink socket opened elsewhere.
#[derive(Debug)]
pub struct NlSocket {
    fd: OwnedFd,
    pub socket_address: sockaddr_nl,
}

#[derive(Debug)]
pub enum NlSocketError {
    /// errno code of libc socket function
    Socket(std::io::Error),
    /// errno code of libc bind function
    Bind(std::io::Error),
    /// errno code of libc getsockname function
    Getsockname(std::io::Error),
    /// libc getsockname function finished with a wrong socket address length
    GetsocknameAddrLen(usize),
    /// libc getsockname function finished with a wrong socket address family
    GetsocknameAddrFamily(u16),
}

impl core::fmt::Display for NlSocketError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NlSocketError::Socket(error) => write!(f, "unable to open netlink socket: {error}"),
            NlSocketError::Bind(error) => write!(f, "unable to bind netlink socket: {error}"),
            NlSocketError::Getsockname(error) => {
                write!(f, "unable to get netlink socket name: {error}")
            }
            NlSocketError::GetsocknameAddrLen(_) => write!(f, "unexpected socket address length"),
            NlSocketError::GetsocknameAddrFamily(_) => {
                write!(f, "unexpected socket address family")
            }
        }
    }
}

impl core::error::Error for NlSocketError {}

/// a descriptor [`NlSocket::try_from`] refused, given back with the reason
#[derive(Debug)]
pub struct NlSocketFromFdError {
    /// the descriptor, still open
    pub fd: OwnedFd,
    /// why it is not a netlink socket: [`NlSocketError::Getsockname`] (`ENOTSOCK` for a
    /// file or a pipe), [`NlSocketError::GetsocknameAddrFamily`] or
    /// [`NlSocketError::GetsocknameAddrLen`]
    pub error: NlSocketError,
}

impl core::fmt::Display for NlSocketFromFdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "descriptor refused as a netlink socket: {}", self.error)
    }
}

impl core::error::Error for NlSocketFromFdError {}

impl From<NlSocketFromFdError> for NlSocketError {
    /// keep the reason only, closing the refused descriptor
    fn from(error: NlSocketFromFdError) -> Self {
        error.error
    }
}

/// a datagram did not fit in the buffer given to receive it
///
/// it is the payload of the [`std::io::ErrorKind::InvalidInput`] error returned by
/// [`NlSocket::recv_from`], [`NlSocket::recv`] and the [`Read`] implementation of [`NlSocket`].
/// whether the datagram is lost depends on the call: see their documentation.
///
/// ```
/// use nlrs::netlink::socket::DatagramTooLarge;
///
/// fn needed_buffer_len(error: &std::io::Error) -> Option<usize> {
///     let too_large = error.get_ref()?.downcast_ref::<DatagramTooLarge>()?;
///     Some(too_large.datagram_len)
/// }
///
/// let error = std::io::Error::from(DatagramTooLarge {
///     datagram_len: 40000,
///     buffer_len: 32768,
/// });
/// assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
/// assert_eq!(needed_buffer_len(&error), Some(40000));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatagramTooLarge {
    /// length of the datagram
    pub datagram_len: usize,
    /// length of the buffer it did not fit in
    pub buffer_len: usize,
}

impl DatagramTooLarge {
    /// `datagram_len`, or an error if it does not fit in `buffer_len`
    fn check(datagram_len: usize, buffer_len: usize) -> Result<usize, std::io::Error> {
        if datagram_len > buffer_len {
            Err(Self {
                datagram_len,
                buffer_len,
            }
            .into())
        } else {
            Ok(datagram_len)
        }
    }
}

impl core::fmt::Display for DatagramTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "netlink datagram of {} bytes does not fit in a buffer of {} bytes",
            self.datagram_len, self.buffer_len
        )
    }
}

impl core::error::Error for DatagramTooLarge {}

impl From<DatagramTooLarge> for std::io::Error {
    fn from(error: DatagramTooLarge) -> Self {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, error)
    }
}

impl NlSocket {
    /// open a netlink socket with [`SOCK_CLOEXEC`] set
    ///
    /// the descriptor is closed on `exec`, so spawned programs do not inherit it.
    /// use [`NlSocket::open_with_flags`] with `0` to get an inheritable descriptor.
    ///
    /// The port id defaults to the process id, so a second socket of the same protocol
    /// in this process fails to bind: use [`NlSocket::bind_autopid`] to let the kernel assign one.
    pub fn open(bus: NlSocketType) -> Result<NlSocket, NlSocketError> {
        Self::open_with_flags(bus, SOCK_CLOEXEC)
    }

    pub fn open_with_flags(bus: NlSocketType, flags: i32) -> Result<Self, NlSocketError> {
        let fd = match unsafe { socket(AF_NETLINK, SOCK_RAW | flags, bus as i32) } {
            -1 => return Err(NlSocketError::Socket(std::io::Error::last_os_error())),
            // SAFETY: socket(2) succeeded, so fd is an open descriptor nothing else owns;
            // owning it at once closes it on every later error path
            fd => unsafe { OwnedFd::from_raw_fd(fd) },
        };

        let mut socket = NlSocket {
            fd,
            socket_address: sockaddr_nl {
                family: AF_NETLINK as u16,
                pad: 0,
                pid: unsafe { getpid() } as u32,
                groups: 0,
            },
        };
        // optional: a kernel refusing it still reports errors, without the extended acknowledgement
        let _ = socket.set_extended_ack();

        Ok(socket)
    }

    pub fn bind(&mut self) -> Result<(), NlSocketError> {
        let socket_address_ptr = std::ptr::from_mut(&mut self.socket_address);
        let mut socket_address_len = SOCKADDR_NL_LEN;
        unsafe {
            match bind(self.fd.as_raw_fd(), socket_address_ptr, SOCKADDR_NL_LEN) {
                0 => Ok(()),
                _ => Err(NlSocketError::Bind(std::io::Error::last_os_error())),
            }?;
            match getsockname(
                self.fd.as_raw_fd(),
                socket_address_ptr,
                std::ptr::from_mut(&mut socket_address_len),
            ) {
                0 => Ok(()),
                _ => Err(NlSocketError::Getsockname(std::io::Error::last_os_error())),
            }?;
        };

        if socket_address_len != SOCKADDR_NL_LEN {
            Err(NlSocketError::GetsocknameAddrLen(
                socket_address_len as usize,
            ))
        } else if self.socket_address.family != AF_NETLINK as u16 {
            Err(NlSocketError::GetsocknameAddrFamily(
                self.socket_address.family,
            ))
        } else {
            Ok(())
        }
    }

    /// bind the socket with a port id assigned by the kernel
    ///
    /// The port id is set to [`NL_SOCKET_AUTOPID`] before binding, and the id the kernel
    /// assigned is read back into `socket_address`. Unlike the process id [`NlSocket::open`]
    /// sets, it is unique among the bound sockets of the protocol, so several sockets of the
    /// same protocol can be bound in one process.
    ///
    /// The kernel tries the process id first, so a socket bound later with the default
    /// port id of [`NlSocket::open`] fails if this one received it.
    pub fn bind_autopid(&mut self) -> Result<(), NlSocketError> {
        self.socket_address.pid = NL_SOCKET_AUTOPID;
        self.bind()
    }

    /// open and bind a netlink socket
    pub fn new(bus: NlSocketType) -> Result<Self, NlSocketError> {
        let mut res = Self::open(bus)?;
        res.bind()?;
        Ok(res)
    }

    /// set strict input checking on the socket (NETLINK_GET_STRICT_CHK)
    pub fn set_strict_checking(&mut self) -> Result<(), std::io::Error> {
        const NETLINK_GET_STRICT_CHK: i32 = 12;
        let value: i32 = 1;

        unsafe {
            if setsockopt(
                self.fd.as_raw_fd(),
                SOL_NETLINK,
                NETLINK_GET_STRICT_CHK,
                core::ptr::from_ref(&value).cast(),
                core::mem::size_of::<i32>(),
            ) == -1
            {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        }
    }

    /// ask the kernel for extended acknowledgements (NETLINK_EXT_ACK)
    ///
    /// error replies then carry a message and the offset of the invalid attribute,
    /// see [`crate::netlink::msg::NlExtAck`]. [`NlSocket::open`] already tries to set it.
    pub fn set_extended_ack(&mut self) -> Result<(), std::io::Error> {
        const NETLINK_EXT_ACK: i32 = 11;
        let value: i32 = 1;

        unsafe {
            if setsockopt(
                self.fd.as_raw_fd(),
                SOL_NETLINK,
                NETLINK_EXT_ACK,
                core::ptr::from_ref(&value).cast(),
                core::mem::size_of::<i32>(),
            ) == -1
            {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        }
    }

    /// set the receive timeout of the socket (`SO_RCVTIMEO`), like
    /// [`std::net::UdpSocket::set_read_timeout`]
    ///
    /// A blocking [`NlSocket::recv`] or [`NlSocket::recv_from`] that waits longer than the
    /// timeout for a datagram then fails with [`std::io::ErrorKind::WouldBlock`] (`EAGAIN`).
    /// `None` clears the timeout, so receiving waits until a datagram arrives. A zero
    /// [`Duration`] is refused with [`std::io::ErrorKind::InvalidInput`], since the kernel
    /// reads a zero timeout as no timeout.
    ///
    /// The timeout is passed in microseconds, a non-zero duration shorter than one microsecond
    /// becoming one microsecond, and the kernel rounds it up to a whole clock tick. A timeout
    /// longer than the kernel counts in clock ticks, about 24.8 days on a 32-bit kernel with
    /// `HZ=1000`, becomes no timeout, and seconds are capped to `i32::MAX` on 32-bit targets
    /// other than x32.
    ///
    /// The timeout bounds each wait for a datagram, not a whole call: [`NlSocket::recv`] waits
    /// again after dropping a datagram from another port, and
    /// [`crate::socket::NetlinkSocket::receive`] after each datagram of a dump.
    ///
    /// With a timeout set, a signal interrupts a blocking [`NlSocket::recv`] or
    /// [`NlSocket::recv_from`] with [`std::io::ErrorKind::Interrupted`] even when its handler
    /// was installed with `SA_RESTART`, see signal(7).
    /// [`crate::socket::NetlinkSocket::receive`] retries it, starting the timeout again.
    ///
    /// It does not apply to the non-blocking socket of `AsyncNetlinkSocket`, see its `receive`.
    ///
    /// ```rust
    /// use nlrs::netlink::socket::{NlSocket, NlSocketType};
    /// use std::time::Duration;
    ///
    /// let socket = NlSocket::new(NlSocketType::NETLINK_ROUTE)?;
    /// socket.set_receive_timeout(Some(Duration::from_millis(100)))?;
    ///
    /// // no request was sent, so no reply comes
    /// let error = socket.recv(&mut [0; 64]).unwrap_err();
    /// assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn set_receive_timeout(&self, timeout: Option<Duration>) -> Result<(), std::io::Error> {
        let value = match timeout {
            Some(timeout) if timeout.is_zero() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "cannot set a 0 duration timeout",
                ));
            }
            Some(timeout) => {
                let mut value = KernelOldTimeval {
                    tv_sec: KernelLong::try_from(timeout.as_secs()).unwrap_or(KernelLong::MAX),
                    // below 1_000_000, so it fits in every suseconds type
                    tv_usec: timeout.subsec_micros() as KernelSuseconds,
                };
                // a zero timeval would clear the timeout
                if value.tv_sec == 0 && value.tv_usec == 0 {
                    value.tv_usec = 1;
                }
                value
            }
            None => KernelOldTimeval {
                tv_sec: 0,
                tv_usec: 0,
            },
        };

        unsafe {
            if setsockopt(
                self.fd.as_raw_fd(),
                SOL_SOCKET,
                SO_RCVTIMEO_OLD,
                core::ptr::from_ref(&value).cast(),
                core::mem::size_of::<KernelOldTimeval>(),
            ) == -1
            {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        }
    }

    /// get the receive timeout of the socket (`SO_RCVTIMEO`), like
    /// [`std::net::UdpSocket::read_timeout`]
    ///
    /// `None` means receiving waits until a datagram arrives. The kernel keeps the timeout in
    /// clock ticks, so the value read back is the one set with
    /// [`NlSocket::set_receive_timeout`] rounded up to a whole tick, and a timeout too long
    /// for the kernel, which it keeps as no timeout, reads back as `None`.
    pub fn receive_timeout(&self) -> Result<Option<Duration>, std::io::Error> {
        let mut value = KernelOldTimeval {
            tv_sec: 0,
            tv_usec: 0,
        };
        let mut value_len = core::mem::size_of::<KernelOldTimeval>() as u32;

        if unsafe {
            getsockopt(
                self.fd.as_raw_fd(),
                SOL_SOCKET,
                SO_RCVTIMEO_OLD,
                core::ptr::from_mut(&mut value).cast(),
                core::ptr::from_mut(&mut value_len),
            )
        } == -1
        {
            return Err(std::io::Error::last_os_error());
        }

        if value.tv_sec == 0 && value.tv_usec == 0 {
            return Ok(None);
        }
        // the kernel never returns a negative timeout nor a microsecond count above a second
        let seconds = u64::try_from(value.tv_sec)
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
        let micros = u32::try_from(value.tv_usec)
            .ok()
            .filter(|micros| *micros < 1_000_000)
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
        Ok(Some(Duration::new(seconds, micros * 1000)))
    }

    /// send bytes from a netlink socket
    ///
    /// be carefull, you must provide the entire message here
    pub fn send(&mut self, buffer: &[u8]) -> Result<usize, std::io::Error> {
        const SEND_ERR: usize = -1isize as usize;
        unsafe {
            match send(
                self.fd.as_raw_fd(),
                std::ptr::from_ref(buffer).cast(),
                buffer.len(),
                0,
            ) {
                SEND_ERR => Err(std::io::Error::last_os_error()),
                len => Ok(len),
            }
        }
    }

    /// recieve bytes the kernel sent to a netlink socket
    ///
    /// datagrams from any other netlink port, such as another process, are dropped
    /// and reading goes on: use [`NlSocket::recv_from`] to receive them.
    ///
    /// a signal handler installed without `SA_RESTART`, or any signal when `SO_RCVTIMEO` is
    /// set, can make it fail with [`std::io::ErrorKind::Interrupted`] while it waits, as
    /// [`Read::read`] may: no datagram was consumed, so it can be called again.
    ///
    /// with a receive timeout set by [`NlSocket::set_receive_timeout`], it fails with
    /// [`std::io::ErrorKind::WouldBlock`] (`EAGAIN`) when no datagram comes in time.
    ///
    /// a datagram from the kernel larger than `buffer` is lost and reported with a
    /// [`DatagramTooLarge`] error, see [`NlSocket::recv_from`]. a datagram from another port
    /// is dropped whatever its size, without an error.
    pub fn recv(&self, buffer: &mut [u8]) -> Result<usize, std::io::Error> {
        loop {
            let (len, sender) = self.recv_datagram(buffer, 0)?;
            // the kernel sends from port 0
            if sender.pid == 0 {
                return DatagramTooLarge::check(len, buffer.len());
            }
        }
    }

    /// recieve bytes from a netlink socket, and the address of their sender
    ///
    /// like [`NlSocket::recv`], a signal can make it fail with
    /// [`std::io::ErrorKind::Interrupted`] while it waits, without consuming a datagram.
    ///
    /// with a receive timeout set by [`NlSocket::set_receive_timeout`], it fails with
    /// [`std::io::ErrorKind::WouldBlock`] (`EAGAIN`) when no datagram comes in time.
    ///
    /// a datagram larger than `buffer` makes it fail with an [`std::io::ErrorKind::InvalidInput`]
    /// error whose payload is a [`DatagramTooLarge`], giving both lengths. the datagram is
    /// consumed anyway: the kernel copies what fits and discards the rest, so it cannot be read
    /// again. the [`Read`] implementation of [`NlSocket`] leaves such a datagram queued instead.
    pub fn recv_from(&self, buffer: &mut [u8]) -> Result<(usize, sockaddr_nl), std::io::Error> {
        let (len, sender) = self.recv_datagram(buffer, 0)?;
        Ok((DatagramTooLarge::check(len, buffer.len())?, sender))
    }

    /// receive a datagram with `flags`, returning its full length and its sender
    ///
    /// with `MSG_TRUNC`, netlink returns the length of the datagram even when it is longer
    /// than `buffer`: only `buffer.len()` bytes are copied, and the rest is lost unless
    /// `MSG_PEEK` left the datagram queued.
    fn recv_datagram(
        &self,
        buffer: &mut [u8],
        flags: c_int,
    ) -> Result<(usize, sockaddr_nl), std::io::Error> {
        const RECV_ERR: usize = -1isize as usize;
        let mut sender = sockaddr_nl {
            family: 0,
            pad: 0,
            pid: 0,
            groups: 0,
        };
        let mut sender_len = SOCKADDR_NL_LEN;

        unsafe {
            match recvfrom(
                self.fd.as_raw_fd(),
                std::ptr::from_mut(buffer).cast(),
                buffer.len(),
                flags | MSG_TRUNC,
                std::ptr::from_mut(&mut sender),
                std::ptr::from_mut(&mut sender_len),
            ) {
                RECV_ERR => Err(std::io::Error::last_os_error()),
                len => Ok((len, sender)),
            }
        }
    }

    /// close the socket and report the error of `close(2)`, which drop ignores
    ///
    /// the descriptor is released whatever the result: Linux frees it even when
    /// `close` fails, so it is not retried.
    pub fn close(self) -> Result<(), std::io::Error> {
        match unsafe { close(self.fd.into_raw_fd()) } {
            -1 => Err(std::io::Error::last_os_error()),
            _ => Ok(()),
        }
    }
}

impl TryFrom<OwnedFd> for NlSocket {
    type Error = NlSocketFromFdError;

    /// wrap a netlink socket opened elsewhere, for instance inherited, received over a
    /// unix socket or opened in another network namespace
    ///
    /// `getsockname` checks that `fd` is an `AF_NETLINK` socket and gives its address:
    /// `socket_address` holds the port id it reports, the bound one, or 0 for a socket
    /// never bound (after a failed bind, the port id it tried). Use
    /// [`NlSocket::bind_autopid`] to let the kernel pick one. Any other descriptor is
    /// given back in the error.
    ///
    /// ```
    /// use nlrs::netlink::socket::{NlSocket, NlSocketType};
    /// use std::os::fd::OwnedFd;
    ///
    /// let mut socket = NlSocket::open(NlSocketType::NETLINK_ROUTE)?;
    /// socket.bind_autopid()?;
    /// let port_id = socket.socket_address.pid;
    ///
    /// let fd = OwnedFd::from(socket);
    /// let socket = NlSocket::try_from(fd)?;
    /// assert_eq!(socket.socket_address.pid, port_id);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    fn try_from(fd: OwnedFd) -> Result<Self, Self::Error> {
        let mut socket_address = sockaddr_nl {
            family: 0,
            pad: 0,
            pid: 0,
            groups: 0,
        };
        let mut socket_address_len = SOCKADDR_NL_LEN;
        let name = unsafe {
            getsockname(
                fd.as_raw_fd(),
                std::ptr::from_mut(&mut socket_address),
                std::ptr::from_mut(&mut socket_address_len),
            )
        };

        // the family comes first in every socket address, so it is checked before the
        // length: a longer address, such as an inet one, is cut to sockaddr_nl
        let error = if name != 0 {
            NlSocketError::Getsockname(std::io::Error::last_os_error())
        } else if socket_address.family != AF_NETLINK as u16 {
            NlSocketError::GetsocknameAddrFamily(socket_address.family)
        } else if socket_address_len != SOCKADDR_NL_LEN {
            NlSocketError::GetsocknameAddrLen(socket_address_len as usize)
        } else {
            return Ok(NlSocket { fd, socket_address });
        };
        Err(NlSocketFromFdError { fd, error })
    }
}

impl From<NlSocket> for OwnedFd {
    #[inline]
    fn from(socket: NlSocket) -> Self {
        socket.fd
    }
}

impl AsFd for NlSocket {
    #[inline]
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl AsRawFd for NlSocket {
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl IntoRawFd for NlSocket {
    #[inline]
    fn into_raw_fd(self) -> RawFd {
        self.fd.into_raw_fd()
    }
}

impl Write for NlSocket {
    /// send bytes from a netlink socket
    ///
    /// be carefull, you must provide the entire message here
    #[inline]
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.send(buf)
    }

    // there is no such thing as flush here, when you write, your message is send
    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Read for NlSocket {
    /// recieve bytes the kernel sent to a netlink socket, see [`NlSocket::recv`]
    ///
    /// unlike [`NlSocket::recv`], a datagram from the kernel larger than `buf` stays queued:
    /// the error is a [`DatagramTooLarge`] giving its length, and the next read with a buffer
    /// at least that large receives it. the datagram is sized first (`MSG_PEEK | MSG_TRUNC`),
    /// so each read makes one more system call than [`NlSocket::recv`].
    ///
    /// sizing and receiving are two calls: another reader of the descriptor, such as a
    /// duplicate or a forked process, can take the datagram in between. a larger datagram
    /// received instead, or a datagram from the kernel dropped in place of one from another
    /// port, is lost, and reported with an [`std::io::ErrorKind::Other`] error.
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        // a failing read must not consume bytes (see Read::read), and recv would lose the datagram
        loop {
            let (len, sender) = self.recv_datagram(&mut [], MSG_PEEK)?;
            if sender.pid != 0 {
                // dropped as recv does, whatever its size. the receive queue is first in, first
                // out, so this is the datagram just peeked, unless another reader of the
                // descriptor (a duplicate, or a forked process) took it meanwhile: the next one
                // is then dropped instead, and a kernel datagram must not vanish silently
                let (len, sender) = self.recv_datagram(&mut [], 0)?;
                if sender.pid == 0 {
                    return Err(std::io::Error::other(format!(
                        "netlink datagram of {len} bytes from the kernel was lost: another \
                         reader of the descriptor took the datagram from another port before it"
                    )));
                }
                continue;
            }
            DatagramTooLarge::check(len, buf.len())?;
            // as above, recv gets the datagram just sized unless another reader took it. a
            // larger one received instead is lost: report it with an error that does not ask
            // for a larger buffer, since the next read would not get that datagram
            return self.recv(buf).map_err(|error| {
                match error
                    .get_ref()
                    .and_then(|error| error.downcast_ref::<DatagramTooLarge>())
                {
                    Some(too_large) => std::io::Error::other(format!(
                        "{too_large}, and was lost: another reader of the descriptor took \
                         the datagram sized before it"
                    )),
                    None => error,
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::msg::NlMsgHeaderParseError;
    use crate::socket::{NetlinkSocket, RequestBuilder};

    unsafe extern "C" {
        fn fork() -> c_int;
        fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
        fn fcntl(fd: c_int, command: c_int, ...) -> c_int;
        fn _exit(status: c_int) -> !;
    }

    const F_GETFD: c_int = 1;

    /// Forks, closes stdin in the child so that the next socket gets
    /// descriptor 0, opens a netlink socket there, releases it with `release`
    /// and returns the child's exit code: 0 when `release` succeeded and
    /// descriptor 0 was closed.
    ///
    /// The child only makes system calls, and closing its stdin leaves the
    /// test harness and the other test threads untouched.
    fn release_descriptor_zero_in_child(release: fn(NlSocket) -> bool) -> c_int {
        match unsafe { fork() } {
            -1 => panic!("fork: {}", std::io::Error::last_os_error()),
            0 => unsafe {
                close(0);
                let code = match NlSocket::open(NlSocketType::NETLINK_ROUTE) {
                    Err(_) => 10,
                    Ok(socket) if socket.as_raw_fd() != 0 => 11,
                    Ok(socket) => {
                        if !release(socket) {
                            13
                        } else if fcntl(0, F_GETFD) >= 0 {
                            12
                        } else {
                            0
                        }
                    }
                };
                _exit(code)
            },
            pid => {
                let mut status = 0;
                assert_eq!(unsafe { waitpid(pid, &mut status, 0) }, pid);
                assert_eq!(status & 0x7f, 0, "child terminated by a signal");
                (status >> 8) & 0xff
            }
        }
    }

    #[test]
    fn drop_closes_descriptor_zero() {
        assert_eq!(
            release_descriptor_zero_in_child(|socket| {
                drop(socket);
                true
            }),
            0
        );
    }

    #[test]
    fn close_closes_descriptor_zero() {
        assert_eq!(
            release_descriptor_zero_in_child(|socket| socket.close().is_ok()),
            0
        );
    }

    #[test]
    fn drop_closes_a_socket_taken_from_an_owned_fd() {
        // the temporary result, holding the socket, is dropped at the end of the statement
        assert_eq!(
            release_descriptor_zero_in_child(
                |socket| NlSocket::try_from(OwnedFd::from(socket)).is_ok()
            ),
            0
        );
    }

    #[test]
    fn try_from_reads_the_bound_port_id() {
        let mut socket = NlSocket::open(NlSocketType::NETLINK_ROUTE).expect("open netlink socket");
        socket.bind_autopid().expect("bind netlink socket");
        let (raw, port_id) = (socket.as_raw_fd(), socket.socket_address.pid);

        let socket = NlSocket::try_from(OwnedFd::from(socket)).expect("take a netlink socket");
        assert_eq!(socket.as_raw_fd(), raw);
        assert_eq!(socket.socket_address.family, AF_NETLINK as u16);
        assert_eq!(socket.socket_address.pid, port_id);
    }

    #[test]
    fn try_from_an_unbound_socket_lets_bind_pick_the_port_id() {
        let socket = NlSocket::open(NlSocketType::NETLINK_ROUTE).expect("open netlink socket");
        let mut socket = NlSocket::try_from(OwnedFd::from(socket)).expect("take a netlink socket");
        assert_eq!(socket.socket_address.pid, 0);

        socket.bind().expect("bind netlink socket");
        assert_ne!(socket.socket_address.pid, 0);
    }

    #[test]
    fn into_raw_fd_keeps_the_descriptor_open() {
        let mut socket = NlSocket::open(NlSocketType::NETLINK_ROUTE).expect("open netlink socket");
        socket.bind_autopid().expect("bind netlink socket");
        let (raw, port_id) = (socket.as_raw_fd(), socket.socket_address.pid);

        let fd = socket.into_raw_fd();
        assert_eq!(fd, raw);
        // SAFETY: into_raw_fd released the open descriptor to us
        let socket =
            NlSocket::try_from(unsafe { OwnedFd::from_raw_fd(fd) }).expect("take a netlink socket");
        assert_eq!(socket.as_raw_fd(), raw);
        assert_eq!(socket.socket_address.pid, port_id);
    }

    /// ENOTSOCK on x86 and arm
    const ENOTSOCK: i32 = 88;

    /// `fd` refused by `try_from`, which must give it back
    fn refused(fd: OwnedFd) -> NlSocketFromFdError {
        let raw = fd.as_raw_fd();
        let error = NlSocket::try_from(fd).expect_err("not a netlink socket");
        assert_eq!(error.fd.as_raw_fd(), raw, "the descriptor is given back");
        error
    }

    #[test]
    fn try_from_refuses_an_udp_socket() {
        const AF_INET: u16 = 2;
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind udp socket");
        let address = udp.local_addr().expect("udp socket address");

        let error = refused(udp.into());
        assert!(
            matches!(error.error, NlSocketError::GetsocknameAddrFamily(AF_INET)),
            "{error:?}"
        );
        let udp = std::net::UdpSocket::from(error.fd);
        assert_eq!(udp.local_addr().expect("udp socket address"), address);
    }

    #[test]
    fn try_from_refuses_a_pipe() {
        let (reader, mut writer) = std::io::pipe().expect("open pipe");

        let error = refused(reader.into());
        assert!(
            matches!(&error.error, NlSocketError::Getsockname(error)
                if error.raw_os_error() == Some(ENOTSOCK)),
            "{error:?}"
        );
        writer.write_all(b"x").expect("write to pipe");
        let mut byte = [0];
        std::io::PipeReader::from(error.fd)
            .read_exact(&mut byte)
            .expect("read from pipe");
        assert_eq!(&byte, b"x");
    }

    #[test]
    fn refusal_converts_to_the_socket_error() {
        fn take(fd: OwnedFd) -> Result<NlSocket, NlSocketError> {
            Ok(NlSocket::try_from(fd)?)
        }

        let (reader, _writer) = std::io::pipe().expect("open pipe");
        let error = take(reader.into()).expect_err("not a netlink socket");
        assert!(
            matches!(&error, NlSocketError::Getsockname(error)
                if error.raw_os_error() == Some(ENOTSOCK)),
            "{error:?}"
        );
    }

    #[test]
    fn try_from_refuses_a_file() {
        let path = std::env::current_exe().expect("test executable path");
        let file = std::fs::File::open(path).expect("open test executable");

        let error = refused(file.into());
        assert!(
            matches!(&error.error, NlSocketError::Getsockname(error)
                if error.raw_os_error() == Some(ENOTSOCK)),
            "{error:?}"
        );
        let metadata = std::fs::File::from(error.fd).metadata();
        assert!(metadata.expect("file metadata").is_file());
    }

    const FD_CLOEXEC: c_int = 1;

    fn has_cloexec(socket: &NlSocket) -> bool {
        let flags = unsafe { fcntl(socket.as_raw_fd(), F_GETFD) };
        assert!(
            flags >= 0,
            "fcntl(F_GETFD): {}",
            std::io::Error::last_os_error()
        );
        flags & FD_CLOEXEC != 0
    }

    #[test]
    fn open_sets_close_on_exec() {
        let socket = NlSocket::open(NlSocketType::NETLINK_ROUTE).expect("open netlink socket");
        assert!(has_cloexec(&socket), "NlSocket::open must set FD_CLOEXEC");
    }

    #[test]
    fn open_with_flags_keeps_caller_flags() {
        let socket =
            NlSocket::open_with_flags(NlSocketType::NETLINK_ROUTE, 0).expect("open netlink socket");
        assert!(
            !has_cloexec(&socket),
            "open_with_flags(bus, 0) must leave FD_CLOEXEC clear"
        );
    }

    #[test]
    fn bind_autopid_binds_two_sockets_of_one_protocol() {
        let mut first = NlSocket::open(NlSocketType::NETLINK_ROUTE).expect("open first socket");
        let mut second = NlSocket::open(NlSocketType::NETLINK_ROUTE).expect("open second socket");

        first.bind_autopid().expect("bind first socket");
        second.bind_autopid().expect("bind second socket");

        assert_ne!(first.socket_address.pid, 0);
        assert_ne!(second.socket_address.pid, 0);
        assert_ne!(first.socket_address.pid, second.socket_address.pid);
    }

    #[test]
    fn receive_timeout_round_trips() {
        let socket = NlSocket::open(NlSocketType::NETLINK_ROUTE).expect("open netlink socket");
        assert_eq!(socket.receive_timeout().expect("get timeout"), None);

        // whole seconds, so the kernel's rounding to clock ticks keeps them exact
        let timeout = Duration::from_secs(15410);
        socket
            .set_receive_timeout(Some(timeout))
            .expect("set timeout");
        assert_eq!(
            socket.receive_timeout().expect("get timeout"),
            Some(timeout)
        );

        socket.set_receive_timeout(None).expect("clear timeout");
        assert_eq!(socket.receive_timeout().expect("get timeout"), None);
    }

    #[test]
    fn receive_timeout_refuses_zero() {
        let socket = NlSocket::open(NlSocketType::NETLINK_ROUTE).expect("open netlink socket");
        socket
            .set_receive_timeout(Some(Duration::from_secs(1)))
            .expect("set timeout");

        let error = socket
            .set_receive_timeout(Some(Duration::ZERO))
            .expect_err("a zero timeout must be refused");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        // the timeout in place is kept
        assert_eq!(
            socket.receive_timeout().expect("get timeout"),
            Some(Duration::from_secs(1))
        );
    }

    #[test]
    fn receive_timeout_rounds_a_nanosecond_up() {
        let socket = NlSocket::open(NlSocketType::NETLINK_ROUTE).expect("open netlink socket");
        socket
            .set_receive_timeout(Some(Duration::from_nanos(1)))
            .expect("set timeout");

        // truncated to zero microseconds, it would have cleared the timeout
        let timeout = socket.receive_timeout().expect("get timeout");
        assert!(
            timeout.is_some_and(|timeout| timeout >= Duration::from_micros(1)),
            "got {timeout:?}"
        );
    }

    /// Needs `CAP_NET_ADMIN` over a network namespace, for instance a disposable one:
    ///
    /// ```sh
    /// unshare -rn cargo test extended_ack_reports_the_kernel_message -- --ignored
    /// ```
    #[test]
    #[ignore = "needs CAP_NET_ADMIN in a network namespace"]
    fn extended_ack_reports_the_kernel_message() {
        const EOPNOTSUPP: i32 = 95;

        let mut socket =
            NetlinkSocket::new_vectored(NlSocketType::NETLINK_ROUTE).expect("open netlink socket");
        let builder: crate::rtnetlink::link::AddLinkMsgBuilder<_> =
            socket.message_builder(("nlrs-extack0".to_string(), "nlrs-no-such-kind".to_string()));

        match builder.call() {
            Err(crate::ResponseError::HeaderParse(NlMsgHeaderParseError::Netlink(
                errno,
                ext_ack,
            ))) => {
                assert_eq!(errno, EOPNOTSUPP);
                assert_eq!(ext_ack.message.as_deref(), Some("Unknown device type"));
            }
            other => panic!("expected a netlink error, got {other:?}"),
        }
    }
}
