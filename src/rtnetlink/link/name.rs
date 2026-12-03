// SPDX-License-Identifier: MIT
//! link renaming
//!
//! ## Rename an interface
//!
//! require to be root or [CAP_NET_ADMIN](https://www.man7.org/linux/man-pages/man7/capabilities.7.html).
//! The kernel refuses to rename a link that is up with `EBUSY`, except the few devices that allow a
//! live rename.
//!
//! ```rust
//! use nlrs::{
//!     netlink::socket::NlSocketType,
//!     posix::interface_name_to_index,
//!     rtnetlink::link::name::{SetNameInput, SetNameMsgBuilder},
//!     socket::{NetlinkSocket, RequestBuilder},
//! };
//!
//! if let Ok(mut socket) = NetlinkSocket::new_vectored(NlSocketType::NETLINK_ROUTE) {
//!     if let Some(index) = interface_name_to_index("tap0") {
//!         let input = SetNameInput {
//!             interface_index: index as i32,
//!             if_name: "uplink0".to_string(),
//!         };
//!         let mb: SetNameMsgBuilder<_> = socket.message_builder(input);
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

/// Input for [`SetNameMsgBuilder`]
#[derive(Debug, Clone)]
pub struct SetNameInput {
    /// index of the interface to rename
    pub interface_index: i32,
    /// new interface name, at most 15 bytes (`IFNAMSIZ` - 1), the kernel answers `EINVAL` otherwise
    pub if_name: String,
}

/// Renames a network interface via `RTM_NEWLINK` with `IFLA_IFNAME`.
///
/// This is the netlink equivalent of `ip link set dev <iface> name <new name>`.
#[derive(Debug)]
pub struct SetNameMsgBuilder<'a, Buffer: std::io::Write> {
    pub buffer: &'a mut Buffer,
    pub nl_msg_header: NlMsgHeader,
    pub if_info_msg: super::IfInfoMsg,
    pub if_name: String,
}

/// set message type and flags for a RTM_NEWLINK rename request
pub fn set_name_nl_header(header: &mut NlMsgHeader) {
    const FLAGS: u16 = NLM_F_REQUEST | NLM_F_ACK;
    header.r#type = super::RTM_NEWLINK;
    header.flags = FLAGS;
}

impl<'a, Buffer: std::io::Write> MessageBuilder<'a> for SetNameMsgBuilder<'a, Buffer> {
    type Buffer = Buffer;
    type Input = SetNameInput;
    type Output = ();
    type ParseError = ();

    fn new_with_header(
        buffer: &'a mut Self::Buffer,
        mut nl_msg_header: NlMsgHeader,
        input: Self::Input,
    ) -> Self {
        set_name_nl_header(&mut nl_msg_header);

        Self {
            buffer,
            nl_msg_header,
            if_info_msg: super::IfInfoMsg::new(input.interface_index),
            if_name: input.if_name,
        }
    }

    fn build(mut self) -> Result<(&'a mut Self::Buffer, usize), std::io::Error> {
        let mut written_bytes: usize = 0;

        self.nl_msg_header.set_playload_length(
            super::IfInfoMsg::SIZE
                + crate::netlink::attr::set_string_length_aligned(self.if_name.len()),
        );

        written_bytes += self.nl_msg_header.write(self.buffer)?;
        written_bytes += self.if_info_msg.write(self.buffer)?;

        written_bytes += crate::netlink::attr::write_string_attr(
            self.buffer,
            super::link_attributes::IFLA_IFNAME,
            &self.if_name,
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
    fn build_writes_ifla_ifname() {
        let mut buffer: Vec<u8> = Vec::new();
        let (_, written) = SetNameMsgBuilder::new_with_header(
            &mut buffer,
            NlMsgHeader::new_with_seq_and_pid(7, 0),
            SetNameInput {
                interface_index: 5,
                if_name: "uplink0".to_string(),
            },
        )
        .build()
        .expect("build should succeed");

        let mut expected = Vec::new();
        expected.extend_from_slice(&44u32.to_ne_bytes()); // nlmsg_len
        expected.extend_from_slice(&super::super::RTM_NEWLINK.to_ne_bytes());
        expected.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
        expected.extend_from_slice(&7u32.to_ne_bytes()); // nlmsg_seq
        expected.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid
        expected.extend_from_slice(&[super::super::AF_PACKET, 0, 0, 0]); // family, pad, type
        expected.extend_from_slice(&5i32.to_ne_bytes()); // ifi_index
        expected.extend_from_slice(&[0; 8]); // ifi_flags, ifi_change
        expected.extend_from_slice(&12u16.to_ne_bytes()); // nla_len: 4 + "uplink0\0"
        expected.extend_from_slice(&super::super::link_attributes::IFLA_IFNAME.to_ne_bytes());
        expected.extend_from_slice(b"uplink0\0");

        assert_eq!(buffer, expected);
        assert_eq!(written, expected.len());
    }
}
