// SPDX-License-Identifier: MIT
//! link mtu management
//!
//! ## Set the mtu of an interface
//!
//! require to be root or [CAP_NET_ADMIN](https://www.man7.org/linux/man-pages/man7/capabilities.7.html).
//!
//! ```rust
//! use nlrs::{
//!     netlink::socket::NlSocketType,
//!     posix::interface_name_to_index,
//!     rtnetlink::link::mtu::{SetMtuInput, SetMtuMsgBuilder},
//!     socket::{NetlinkSocket, RequestBuilder},
//! };
//!
//! if let Ok(mut socket) = NetlinkSocket::new_vectored(NlSocketType::NETLINK_ROUTE) {
//!     if let Some(index) = interface_name_to_index("tap0") {
//!         let input = SetMtuInput {
//!             interface_index: index as i32,
//!             mtu: 9000,
//!         };
//!         let mb: SetMtuMsgBuilder<_> = socket.message_builder(input);
//!         _ = mb.call();
//!     }
//! }
//! ```

use crate::{
    MessageBuilder,
    netlink::msg::{
        NlMsgHeader,
        flags::{NLM_F_ACK, NLM_F_REQUEST},
    },
};

/// Input for [`SetMtuMsgBuilder`]
#[derive(Debug, Clone, Copy)]
pub struct SetMtuInput {
    /// index of the interface to configure
    pub interface_index: i32,
    /// new mtu, in bytes
    pub mtu: u32,
}

/// Sets the mtu of a network interface via `RTM_NEWLINK` with `IFLA_MTU`.
///
/// This is the netlink equivalent of `ip link set dev <iface> mtu <mtu>`.
/// The kernel refuses a value outside the device's minimum and maximum mtu with `EINVAL`.
#[derive(Debug)]
pub struct SetMtuMsgBuilder<'a, Buffer: std::io::Write> {
    pub buffer: &'a mut Buffer,
    pub nl_msg_header: NlMsgHeader,
    pub if_info_msg: super::IfInfoMsg,
    pub mtu: u32,
}

/// set message type and flags for a RTM_NEWLINK mtu request
pub fn set_mtu_nl_header(header: &mut NlMsgHeader) {
    const FLAGS: u16 = NLM_F_REQUEST | NLM_F_ACK;
    header.r#type = super::RTM_NEWLINK;
    header.flags = FLAGS;
}

impl<'a, Buffer: std::io::Write> MessageBuilder<'a> for SetMtuMsgBuilder<'a, Buffer> {
    type Buffer = Buffer;
    type Input = SetMtuInput;
    type Output = ();
    type ParseError = ();

    fn new_with_header(
        buffer: &'a mut Self::Buffer,
        mut nl_msg_header: NlMsgHeader,
        input: Self::Input,
    ) -> Self {
        set_mtu_nl_header(&mut nl_msg_header);

        Self {
            buffer,
            nl_msg_header,
            if_info_msg: super::IfInfoMsg::new(input.interface_index),
            mtu: input.mtu,
        }
    }

    fn build(mut self) -> Result<(&'a mut Self::Buffer, usize), std::io::Error> {
        let mut written_bytes: usize = 0;

        self.nl_msg_header.set_playload_length(
            super::IfInfoMsg::SIZE + crate::netlink::attr::set_attr_length_aligned(4),
        );

        written_bytes += self.nl_msg_header.write(self.buffer)?;
        written_bytes += self.if_info_msg.write(self.buffer)?;

        written_bytes += crate::netlink::attr::write_u32_attr(
            self.buffer,
            super::link_attributes::IFLA_MTU,
            self.mtu,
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

    #[test]
    fn build_writes_ifla_mtu() {
        let mut buffer: Vec<u8> = Vec::new();
        let (_, written) = SetMtuMsgBuilder::new_with_header(
            &mut buffer,
            NlMsgHeader::new_with_seq_and_pid(7, 0),
            SetMtuInput {
                interface_index: 5,
                mtu: 9000,
            },
        )
        .build()
        .expect("build should succeed");

        let mut expected = Vec::new();
        expected.extend_from_slice(&40u32.to_le_bytes()); // nlmsg_len
        expected.extend_from_slice(&super::super::RTM_NEWLINK.to_le_bytes());
        expected.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_le_bytes());
        expected.extend_from_slice(&7u32.to_le_bytes()); // nlmsg_seq
        expected.extend_from_slice(&0u32.to_le_bytes()); // nlmsg_pid
        expected.extend_from_slice(&[super::super::AF_PACKET, 0, 0, 0]); // family, pad, type
        expected.extend_from_slice(&5i32.to_le_bytes()); // ifi_index
        expected.extend_from_slice(&[0; 8]); // ifi_flags, ifi_change
        expected.extend_from_slice(&8u16.to_le_bytes()); // nla_len
        expected.extend_from_slice(&super::super::link_attributes::IFLA_MTU.to_le_bytes());
        expected.extend_from_slice(&9000u32.to_le_bytes());

        assert_eq!(buffer, expected);
        assert_eq!(written, expected.len());
    }
}
