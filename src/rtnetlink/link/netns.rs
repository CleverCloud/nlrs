// SPDX-License-Identifier: MIT
//! move an existing link to another network namespace
//!
//! ## Move an interface to a network namespace
//!
//! require to be root or [CAP_NET_ADMIN](https://www.man7.org/linux/man-pages/man7/capabilities.7.html)
//! in both network namespaces.
//!
//! ```rust
//! use nlrs::{
//!     netlink::socket::NlSocketType,
//!     netns,
//!     posix::interface_name_to_index,
//!     rtnetlink::link::netns::{SetNetnsInput, SetNetnsMsgBuilder},
//!     socket::{NetlinkSocket, RequestBuilder},
//! };
//!
//! if let Ok(mut socket) = NetlinkSocket::new_vectored(NlSocketType::NETLINK_ROUTE) {
//!     if let (Some(index), Ok(fd)) = (
//!         interface_name_to_index("tap0"),
//!         netns::open_netns_file("my_netns"),
//!     ) {
//!         let input = SetNetnsInput {
//!             interface_index: index as i32,
//!             netns_fd: &fd,
//!         };
//!         let mb: SetNetnsMsgBuilder<_> = socket.message_builder(input);
//!         _ = mb.call();
//!     }
//! }
//! ```
use std::os::fd::AsRawFd;

use crate::{
    MessageBuilder,
    netlink::msg::{
        NlMsgHeader,
        flags::{NLM_F_ACK, NLM_F_REQUEST},
    },
};

/// Input for [`SetNetnsMsgBuilder`]
pub struct SetNetnsInput<'a> {
    /// index of the interface to move, in the network namespace of the netlink socket
    pub interface_index: i32,
    /// open descriptor of the target network namespace, e.g. from [`crate::netns::open_netns_file`]
    pub netns_fd: &'a dyn AsRawFd,
}

/// Moves an existing network interface to another network namespace via `RTM_NEWLINK` with
/// `IFLA_NET_NS_FD`.
///
/// This is the netlink equivalent of `ip link set dev <iface> netns <name>`.
/// The kernel resolves the descriptor when it processes the request, so it must stay open until
/// the request has been sent, that is until `call()` returns.
pub struct SetNetnsMsgBuilder<'a, Buffer: std::io::Write> {
    pub buffer: &'a mut Buffer,
    pub nl_msg_header: NlMsgHeader,
    pub if_info_msg: super::IfInfoMsg,
    pub netns_fd: &'a dyn AsRawFd,
}

/// set message type and flags for a RTM_NEWLINK network namespace change request
pub fn set_netns_nl_header(header: &mut NlMsgHeader) {
    const FLAGS: u16 = NLM_F_REQUEST | NLM_F_ACK;
    header.r#type = super::RTM_NEWLINK;
    header.flags = FLAGS;
}

impl<'a, Buffer: std::io::Write> MessageBuilder<'a> for SetNetnsMsgBuilder<'a, Buffer> {
    type Buffer = Buffer;
    type Input = SetNetnsInput<'a>;
    type Output = ();
    type ParseError = ();

    fn new_with_header(
        buffer: &'a mut Self::Buffer,
        mut nl_msg_header: NlMsgHeader,
        input: Self::Input,
    ) -> Self {
        set_netns_nl_header(&mut nl_msg_header);

        Self {
            buffer,
            nl_msg_header,
            if_info_msg: super::IfInfoMsg::new(input.interface_index),
            netns_fd: input.netns_fd,
        }
    }

    fn build(mut self) -> Result<(&'a mut Self::Buffer, usize), std::io::Error> {
        let mut written_bytes: usize = 0;

        self.nl_msg_header.set_playload_length(
            super::IfInfoMsg::SIZE + crate::netlink::attr::set_attr_length_aligned(4),
        );

        written_bytes += self.nl_msg_header.write(self.buffer)?;
        written_bytes += self.if_info_msg.write(self.buffer)?;

        written_bytes += crate::netlink::attr::write_i32_attr(
            self.buffer,
            super::link_attributes::IFLA_NET_NS_FD,
            self.netns_fd.as_raw_fd(),
        )?;

        Ok((self.buffer, written_bytes))
    }

    fn parse_response(
        reader: &mut impl std::io::Read,
    ) -> Result<Self::Output, crate::ResponseError<Self::ParseError>> {
        crate::netlink::msg::validate_ack(reader)
            .map_err(crate::ResponseError::<Self::ParseError>::HeaderParse)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fd(std::os::fd::RawFd);

    impl AsRawFd for Fd {
        fn as_raw_fd(&self) -> std::os::fd::RawFd {
            self.0
        }
    }

    #[test]
    fn build_writes_ifla_net_ns_fd() {
        let fd = Fd(9);
        let mut buffer: Vec<u8> = Vec::new();
        let (_, written) = SetNetnsMsgBuilder::new_with_header(
            &mut buffer,
            NlMsgHeader::new_with_seq_and_pid(7, 0),
            SetNetnsInput {
                interface_index: 5,
                netns_fd: &fd,
            },
        )
        .build()
        .expect("build should succeed");

        let mut expected = Vec::new();
        expected.extend_from_slice(&40u32.to_ne_bytes()); // nlmsg_len
        expected.extend_from_slice(&super::super::RTM_NEWLINK.to_ne_bytes());
        expected.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
        expected.extend_from_slice(&7u32.to_ne_bytes()); // nlmsg_seq
        expected.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid
        expected.extend_from_slice(&[super::super::AF_PACKET, 0, 0, 0]); // family, pad, type
        expected.extend_from_slice(&5i32.to_ne_bytes()); // ifi_index
        expected.extend_from_slice(&[0; 8]); // ifi_flags, ifi_change
        expected.extend_from_slice(&8u16.to_ne_bytes()); // nla_len
        expected.extend_from_slice(&super::super::link_attributes::IFLA_NET_NS_FD.to_ne_bytes());
        expected.extend_from_slice(&9i32.to_ne_bytes());

        assert_eq!(buffer, expected);
        assert_eq!(written, expected.len());
    }
}
