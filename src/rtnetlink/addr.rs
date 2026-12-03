// SPDX-License-Identifier: MIT
//! ip address management
//!
//! ## Getting addresses
//!
//! ```rust
//! use nlrs::netlink::socket::NlSocketType;
//! use nlrs::rtnetlink::addr::GetAllAddressMsgBuilder;
//! use nlrs::socket::{NetlinkSocket, RequestBuilder};
//!
//! if let Ok(mut socket) = NetlinkSocket::new_vectored(NlSocketType::NETLINK_ROUTE) {
//!     let req: GetAllAddressMsgBuilder<_> = socket.message_builder(());
//!     let res = req.call();
//!
//!     println!("{res:#?}");
//! };
//! ```
//!
//! ## Adding an address
//!
//! require to be root or [CAP_NET_ADMIN](https://www.man7.org/linux/man-pages/man7/capabilities.7.html).
//!
//! ```rust
//! use nlrs::netlink::socket::NlSocketType;
//! use nlrs::rtnetlink::addr::{AddAddressMsgBuilder, AddressInput};
//! use nlrs::socket::{NetlinkSocket, RequestBuilder};
//!
//! if let Ok(mut socket) = NetlinkSocket::new_vectored(NlSocketType::NETLINK_ROUTE) {
//!     let mut req: AddAddressMsgBuilder<_> = socket.message_builder(AddressInput {
//!         ip_address: core::net::IpAddr::from([127, 0, 0, 2]),
//!         interface_index: 1,
//!     });
//!     // 127.0.0.2/8, the mask defaults to the full address length (/32 or /128)
//!     req.set_mask(8).expect("8 is a valid ipv4 prefix length");
//!     _ = req.call();
//! };
//! ```
//!
//! ## Deleting an address
//!
//! require to be root or [CAP_NET_ADMIN](https://www.man7.org/linux/man-pages/man7/capabilities.7.html).
//!
//! ```rust
//! use nlrs::netlink::socket::NlSocketType;
//! use nlrs::rtnetlink::addr::{DelAddressMsgBuilder, AddressInput};
//! use nlrs::socket::{NetlinkSocket, RequestBuilder};
//!
//! if let Ok(mut socket) = NetlinkSocket::new_vectored(NlSocketType::NETLINK_ROUTE) {
//!     let req: DelAddressMsgBuilder<_> = socket.message_builder(AddressInput {
//!         ip_address: core::net::IpAddr::from([127, 0, 0, 2]),
//!         interface_index: 1,
//!     });
//!     _ = req.call();
//! };
//! ```

use crate::{
    MessageBuilder,
    netlink::msg::{
        NlMsgHeader,
        flags::{NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL, NLM_F_REQUEST},
    },
};

pub const RTM_NEWADDR: u16 = 20;
pub const RTM_DELADDR: u16 = 21;
pub const RTM_GETADDR: u16 = 22;

#[derive(Debug, Default)]
#[repr(C, packed)]
pub struct IfAddrMsg {
    pub ifa_family: u8,
    pub ifa_prefixlen: u8,
    pub ifa_flags: u8,
    pub ifa_scope: u8,
    pub ifa_index: u32,
}

// SAFETY: #[repr(C, packed)] with integer fields only, so every byte pattern is valid.
unsafe impl crate::netlink::utils::AnyBitPattern for IfAddrMsg {}

impl IfAddrMsg {
    /// size of a [`IfAddrMsg`] in bytes
    pub const SIZE: usize = std::mem::size_of::<IfAddrMsg>();

    pub fn new_with_interface_and_family(interface_index: u32, family: super::IpFamily) -> Self {
        IfAddrMsg {
            ifa_index: interface_index,
            ifa_family: family as u8,
            ifa_prefixlen: match family {
                super::IpFamily::AF_INET => 32,
                super::IpFamily::AF_INET6 => 128,
            },
            ..Default::default()
        }
    }

    #[inline]
    pub fn write(&self, writer: &mut impl std::io::Write) -> Result<usize, std::io::Error> {
        crate::netlink::utils::transpose_write(self, writer)
    }

    #[inline]
    pub fn read(reader: &mut impl std::io::Read) -> Result<IfAddrMsg, std::io::Error> {
        crate::netlink::utils::transpose_read(reader)
    }
}

pub mod address_attributes {
    pub const IFA_ADDRESS: u16 = 1;
    pub const IFA_LOCAL: u16 = 2;
    pub const IFA_LABEL: u16 = 3;
    pub const IFA_BROADCAST: u16 = 4;
    pub const IFA_ANYCAST: u16 = 5;
    pub const IFA_CACHEINFO: u16 = 6;
    pub const IFA_MULTICAST: u16 = 7;
    pub const IFA_FLAGS: u16 = 8;
    pub const IFA_RT_PRIORITY: u16 = 9;
    pub const IFA_TARGET_NETNSID: u16 = 10;
    pub const IFA_PROTO: u16 = 11;
}

/// address flags, in `ifa_flags` (low 8 bits) and in the `IFA_FLAGS` attribute
pub mod address_flags {
    /// ipv4: secondary address of a subnet that already has a primary one
    pub const IFA_F_SECONDARY: u32 = 0x01;
    /// ipv6: temporary address from privacy extensions, same bit as [`IFA_F_SECONDARY`]
    pub const IFA_F_TEMPORARY: u32 = IFA_F_SECONDARY;
    /// no duplicate address detection
    pub const IFA_F_NODAD: u32 = 0x02;
    /// ipv6 optimistic duplicate address detection (RFC 4429)
    pub const IFA_F_OPTIMISTIC: u32 = 0x04;
    /// duplicate address detection failed
    pub const IFA_F_DADFAILED: u32 = 0x08;
    /// mobile ipv6 home address
    pub const IFA_F_HOMEADDRESS: u32 = 0x10;
    /// the preferred lifetime has expired
    pub const IFA_F_DEPRECATED: u32 = 0x20;
    /// duplicate address detection has not completed yet
    pub const IFA_F_TENTATIVE: u32 = 0x40;
    /// static address, without lifetime
    pub const IFA_F_PERMANENT: u32 = 0x80;
    /// the kernel manages temporary addresses derived from this one
    pub const IFA_F_MANAGETEMPADDR: u32 = 0x100;
    /// no prefix route is added for this address
    pub const IFA_F_NOPREFIXROUTE: u32 = 0x200;
    /// join the multicast group of this multicast address
    pub const IFA_F_MCAUTOJOIN: u32 = 0x400;
    /// ipv6 address with a stable privacy interface identifier (RFC 7217)
    pub const IFA_F_STABLE_PRIVACY: u32 = 0x800;
}

#[derive(Debug)]
pub enum AddressAttribute {
    Address(std::net::IpAddr),
    Local(std::net::IpAddr),
    Label(String),
    Broadcast(std::net::IpAddr),
    /// `IFA_FLAGS`: every address flag, see [`address_flags`]
    Flags(u32),
    /// an attribute this crate does not model: its type and its payload, without padding
    Other(u16, Vec<u8>),
}

#[derive(Debug)]
pub enum GetAddressParseError {
    UnparsableAddress,
    UnparsableLocal,
    UnparsableLabel,
    UnparsableBroadcast,
    UnparsableFlags,
    NoAddress,
}

#[derive(Debug)]
pub struct RawAddressDetails {
    pub interface_index: u32,
    pub mask: u8,
    /// `ifa_flags`, only the low 8 bits of the flags, see [`AddressAttribute::Flags`]
    pub flags: u8,
    /// `ifa_scope`, see [`super::route::route_scopes`]
    pub scope: u8,
    pub attributes: Vec<AddressAttribute>,
}

#[derive(Debug)]
pub struct AddressDetails {
    pub interface_index: u32,
    pub ip_address: std::net::IpAddr,
    /// address flags, see [`address_flags`]: the `IFA_FLAGS` attribute when present, `ifa_flags`
    /// otherwise
    pub flags: u32,
    /// address scope, see [`super::route::route_scopes`]
    pub scope: u8,
    pub attributes: Vec<AddressAttribute>,
}

impl TryFrom<RawAddressDetails> for AddressDetails {
    type Error = GetAddressParseError;

    fn try_from(value: RawAddressDetails) -> Result<Self, Self::Error> {
        let mut local_ip_address: Option<std::net::IpAddr> = None;
        let mut ip_address: Option<std::net::IpAddr> = None;
        let mut flags = u32::from(value.flags);

        for attribute in value.attributes.iter() {
            match attribute {
                AddressAttribute::Address(ip_addr) => ip_address = Some(*ip_addr),
                AddressAttribute::Local(ip_addr) => local_ip_address = Some(*ip_addr),
                AddressAttribute::Flags(all_flags) => flags = *all_flags,
                _ => {}
            }
        }

        // IFA_LOCAL is the local address, IFA_ADDRESS the peer of a point-to-point address. Either
        // may be missing: ipv6 sends only IFA_ADDRESS when there is no peer, ipv4 sends no
        // IFA_ADDRESS for a 0.0.0.0 peer
        let ip_address = local_ip_address
            .or(ip_address)
            .ok_or(GetAddressParseError::NoAddress)?;

        Ok(AddressDetails {
            interface_index: value.interface_index,
            ip_address,
            flags,
            scope: value.scope,
            attributes: value.attributes,
        })
    }
}

pub fn read_addr_attr(
    reader: &mut impl std::io::Read,
    attribute: crate::netlink::attr::NlAttribute,
) -> Result<AddressAttribute, crate::ResponseError<GetAddressParseError>> {
    match attribute.r#type {
        address_attributes::IFA_ADDRESS => crate::netlink::attr::recover_read(
            reader,
            attribute.len as usize,
            crate::netlink::attr::read_ip_address_attr,
            crate::ResponseError::ProtocolParse(GetAddressParseError::UnparsableAddress),
        )
        .map(AddressAttribute::Address),

        address_attributes::IFA_LOCAL => crate::netlink::attr::recover_read(
            reader,
            attribute.len as usize,
            crate::netlink::attr::read_ip_address_attr,
            crate::ResponseError::ProtocolParse(GetAddressParseError::UnparsableLocal),
        )
        .map(AddressAttribute::Local),

        address_attributes::IFA_LABEL => crate::netlink::attr::recover_read(
            reader,
            attribute.len as usize,
            crate::netlink::attr::read_string_attr,
            crate::ResponseError::ProtocolParse(GetAddressParseError::UnparsableLabel),
        )
        .map(AddressAttribute::Label),

        address_attributes::IFA_BROADCAST => crate::netlink::attr::recover_read(
            reader,
            attribute.len as usize,
            crate::netlink::attr::read_ip_address_attr,
            crate::ResponseError::ProtocolParse(GetAddressParseError::UnparsableBroadcast),
        )
        .map(AddressAttribute::Broadcast),

        address_attributes::IFA_FLAGS => crate::netlink::attr::recover_read(
            reader,
            attribute.len as usize,
            crate::netlink::attr::read_u32_attr,
            crate::ResponseError::ProtocolParse(GetAddressParseError::UnparsableFlags),
        )
        .map(AddressAttribute::Flags),

        other => crate::netlink::attr::read_vec_attr(reader, attribute.len as usize)
            .map_err(crate::ResponseError::from)
            .map(|payload| AddressAttribute::Other(other, payload)),
    }
}

pub fn read_addr_msg(
    reader: &mut impl std::io::Read,
    len: usize,
) -> Result<RawAddressDetails, crate::ResponseError<GetAddressParseError>> {
    let infos = IfAddrMsg::read(reader)?;
    let remaining_bytes = len
        .checked_sub(IfAddrMsg::SIZE)
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidData))?;

    let attributes: Result<Vec<AddressAttribute>, crate::ResponseError<GetAddressParseError>> =
        crate::netlink::attr::NlAttributeIter::new(reader, read_addr_attr, remaining_bytes)
            .map(|result| result.map_err(Into::into).and_then(core::convert::identity))
            .collect();

    Ok(RawAddressDetails {
        interface_index: infos.ifa_index,
        mask: infos.ifa_prefixlen,
        flags: infos.ifa_flags,
        scope: infos.ifa_scope,
        attributes: attributes?,
    })
}

fn read_get_addr_response<R: std::io::Read>(
    reader: &mut R,
) -> crate::netlink::msg::NlMsgIter<
    '_,
    R,
    Result<RawAddressDetails, crate::ResponseError<GetAddressParseError>>,
> {
    crate::netlink::msg::NlMsgIter::new(reader, read_addr_msg)
}

/// set message type and flags for a RTM_GETADDR dump request
pub fn get_all_addr_nl_header(header: &mut NlMsgHeader) {
    const FLAGS: u16 = NLM_F_REQUEST | NLM_F_DUMP;
    header.r#type = RTM_GETADDR;
    header.flags = FLAGS;
}

#[derive(Debug)]
pub struct GetAllAddressMsgBuilder<'a, Buffer: std::io::Write> {
    pub buffer: &'a mut Buffer,
    pub nl_msg_header: NlMsgHeader,
    pub if_addr_msg: IfAddrMsg,
}

impl<'a, Buffer: std::io::Write> GetAllAddressMsgBuilder<'a, Buffer> {
    /// filter by interface index
    /// only work if strict input check has been activated
    /// see [`crate::netlink::socket::NlSocket::set_strict_checking`]
    #[inline]
    pub fn filter_by_interface(&mut self, ifa_index: u32) {
        self.if_addr_msg.ifa_index = ifa_index;
    }
}

impl<'a, Buffer: std::io::Write> MessageBuilder<'a> for GetAllAddressMsgBuilder<'a, Buffer> {
    type Buffer = Buffer;
    type Input = ();
    type Output = Vec<AddressDetails>;
    type ParseError = GetAddressParseError;

    fn new_with_header(
        buffer: &'a mut Self::Buffer,
        mut nl_msg_header: NlMsgHeader,
        _input: Self::Input,
    ) -> Self {
        get_all_addr_nl_header(&mut nl_msg_header);

        Self {
            buffer,
            nl_msg_header,
            if_addr_msg: IfAddrMsg::default(),
        }
    }

    fn build(mut self) -> Result<(&'a mut Self::Buffer, usize), std::io::Error> {
        let mut written_bytes: usize = 0;
        self.nl_msg_header.set_playload_length(IfAddrMsg::SIZE);

        written_bytes += self.nl_msg_header.write(self.buffer)?;
        written_bytes += self.if_addr_msg.write(self.buffer)?;

        Ok((self.buffer, written_bytes))
    }

    fn parse_response(
        reader: &mut impl std::io::Read,
    ) -> Result<Self::Output, crate::ResponseError<Self::ParseError>> {
        read_get_addr_response(reader)
            .map(|e| {
                e.map_err(crate::ResponseError::<Self::ParseError>::HeaderParse)
                    .and_then(core::convert::identity)
                    .and_then(|raw_address_details| {
                        AddressDetails::try_from(raw_address_details)
                            .map_err(crate::ResponseError::ProtocolParse)
                    })
            })
            .collect()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct AddressInput {
    pub ip_address: std::net::IpAddr,
    pub interface_index: u32,
}

impl AddressInput {
    pub fn new(ip_address: std::net::IpAddr, interface_index: u32) -> Self {
        AddressInput {
            ip_address,
            interface_index,
        }
    }
}

/// a cidr network mask longer than the address it applies to
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidPrefixLength {
    /// the refused prefix length
    pub prefix_length: u8,
    /// the longest prefix length of the address family: 32 for ipv4, 128 for ipv6
    pub max: u8,
}

impl core::fmt::Display for InvalidPrefixLength {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "prefix length {} is longer than {}",
            self.prefix_length, self.max
        )
    }
}

impl core::error::Error for InvalidPrefixLength {}

/// return `prefix_length` if it fits `ip_address`
fn check_prefix_length(
    ip_address: &std::net::IpAddr,
    prefix_length: u8,
) -> Result<u8, InvalidPrefixLength> {
    let max = if ip_address.is_ipv4() { 32 } else { 128 };
    if prefix_length > max {
        return Err(InvalidPrefixLength { prefix_length, max });
    }
    Ok(prefix_length)
}

/// set message type and flags for a RTM_NEWADDR request
pub fn add_addr_nl_header(header: &mut NlMsgHeader) {
    const FLAGS: u16 = NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE;
    header.r#type = RTM_NEWADDR;
    header.flags = FLAGS;
}

#[derive(Debug)]
pub struct AddAddressMsgBuilder<'a, Buffer: std::io::Write> {
    pub buffer: &'a mut Buffer,
    pub nl_msg_header: NlMsgHeader,
    pub if_addr_msg: IfAddrMsg,
    pub ip_address: std::net::IpAddr,
    pub is_local_address: bool,
}

impl<'a, Buffer: std::io::Write> AddAddressMsgBuilder<'a, Buffer> {
    /// set cidr network mask without bound check
    ///
    /// # Safety
    ///
    /// use only if network mask is a valid cidr mask, see [`Self::set_mask`] for the checked variant
    #[inline]
    pub unsafe fn set_mask_unchecked(&mut self, cidr_mask: u8) {
        self.if_addr_msg.ifa_prefixlen = cidr_mask;
    }

    /// set cidr network mask, checked against the address family
    ///
    /// # Errors
    ///
    /// [`InvalidPrefixLength`] when `cidr_mask` is above 32 for an ipv4 address or above 128 for
    /// an ipv6 address, the mask is then left unchanged
    #[inline]
    pub fn set_mask(&mut self, cidr_mask: u8) -> Result<(), InvalidPrefixLength> {
        self.if_addr_msg.ifa_prefixlen = check_prefix_length(&self.ip_address, cidr_mask)?;
        Ok(())
    }
}

impl<'a, Buffer: std::io::Write> MessageBuilder<'a> for AddAddressMsgBuilder<'a, Buffer> {
    type Buffer = Buffer;
    type Input = AddressInput;
    type Output = ();
    type ParseError = ();

    fn new_with_header(
        buffer: &'a mut Self::Buffer,
        mut nl_msg_header: NlMsgHeader,
        input: Self::Input,
    ) -> Self {
        add_addr_nl_header(&mut nl_msg_header);

        let AddressInput {
            ip_address,
            interface_index,
        } = input;

        Self {
            buffer,
            nl_msg_header,
            if_addr_msg: IfAddrMsg::new_with_interface_and_family(
                interface_index,
                super::IpFamily::from(&ip_address),
            ),
            ip_address,
            is_local_address: ip_address.is_ipv4(),
        }
    }

    fn build(mut self) -> Result<(&'a mut Self::Buffer, usize), std::io::Error> {
        let mut written_bytes: usize = 0;
        self.nl_msg_header.set_playload_length(
            IfAddrMsg::SIZE
                + crate::netlink::attr::set_ip_address_attr_length_aligned(&self.ip_address),
        );

        written_bytes += self.nl_msg_header.write(self.buffer)?;
        written_bytes += self.if_addr_msg.write(self.buffer)?;

        written_bytes += crate::netlink::attr::write_ip_address_attr(
            self.buffer,
            if self.is_local_address {
                address_attributes::IFA_LOCAL
            } else {
                address_attributes::IFA_ADDRESS
            },
            &self.ip_address,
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

/// set message type and flags for a RTM_DELADDR request
pub fn del_addr_nl_header(header: &mut NlMsgHeader) {
    const FLAGS: u16 = NLM_F_REQUEST | NLM_F_ACK;
    header.r#type = RTM_DELADDR;
    header.flags = FLAGS;
}

#[derive(Debug)]
pub struct DelAddressMsgBuilder<'a, Buffer: std::io::Write> {
    pub buffer: &'a mut Buffer,
    pub nl_msg_header: NlMsgHeader,
    pub if_addr_msg: IfAddrMsg,
    pub ip_address: std::net::IpAddr,
    pub is_local_address: bool,
}

impl<'a, Buffer: std::io::Write> DelAddressMsgBuilder<'a, Buffer> {
    /// set cidr network mask without bound check
    ///
    /// # Safety
    ///
    /// use only if network mask is a valid cidr mask, see [`Self::set_mask`] for the checked variant
    #[inline]
    pub unsafe fn set_mask_unchecked(&mut self, cidr_mask: u8) {
        self.if_addr_msg.ifa_prefixlen = cidr_mask;
    }

    /// set cidr network mask, checked against the address family
    ///
    /// # Errors
    ///
    /// [`InvalidPrefixLength`] when `cidr_mask` is above 32 for an ipv4 address or above 128 for
    /// an ipv6 address, the mask is then left unchanged
    #[inline]
    pub fn set_mask(&mut self, cidr_mask: u8) -> Result<(), InvalidPrefixLength> {
        self.if_addr_msg.ifa_prefixlen = check_prefix_length(&self.ip_address, cidr_mask)?;
        Ok(())
    }
}

impl<'a, Buffer: std::io::Write> MessageBuilder<'a> for DelAddressMsgBuilder<'a, Buffer> {
    type Buffer = Buffer;
    type Input = AddressInput;
    type Output = ();
    type ParseError = ();

    fn new_with_header(
        buffer: &'a mut Self::Buffer,
        mut nl_msg_header: NlMsgHeader,
        input: Self::Input,
    ) -> Self {
        del_addr_nl_header(&mut nl_msg_header);

        let AddressInput {
            ip_address,
            interface_index,
        } = input;

        Self {
            buffer,
            nl_msg_header,
            if_addr_msg: IfAddrMsg::new_with_interface_and_family(
                interface_index,
                super::IpFamily::from(&ip_address),
            ),
            ip_address,
            is_local_address: ip_address.is_ipv4(),
        }
    }

    fn build(mut self) -> Result<(&'a mut Self::Buffer, usize), std::io::Error> {
        let mut written_bytes: usize = 0;
        self.nl_msg_header.set_playload_length(
            IfAddrMsg::SIZE
                + crate::netlink::attr::set_ip_address_attr_length_aligned(&self.ip_address),
        );

        written_bytes += self.nl_msg_header.write(self.buffer)?;
        written_bytes += self.if_addr_msg.write(self.buffer)?;

        written_bytes += crate::netlink::attr::write_ip_address_attr(
            self.buffer,
            if self.is_local_address {
                address_attributes::IFA_LOCAL
            } else {
                address_attributes::IFA_ADDRESS
            },
            &self.ip_address,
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

    /// offset of `ifa_prefixlen` in a built request
    const PREFIX_LENGTH_OFFSET: usize = NlMsgHeader::SIZE + 1;

    fn add_builder(
        buffer: &mut Vec<u8>,
        ip_address: std::net::IpAddr,
    ) -> AddAddressMsgBuilder<'_, Vec<u8>> {
        AddAddressMsgBuilder::new_with_header(
            buffer,
            NlMsgHeader::new_with_seq_and_pid(1, 0),
            AddressInput::new(ip_address, 2),
        )
    }

    fn del_builder(
        buffer: &mut Vec<u8>,
        ip_address: std::net::IpAddr,
    ) -> DelAddressMsgBuilder<'_, Vec<u8>> {
        DelAddressMsgBuilder::new_with_header(
            buffer,
            NlMsgHeader::new_with_seq_and_pid(1, 0),
            AddressInput::new(ip_address, 2),
        )
    }

    /// one `RTM_NEWADDR` message of a dump, carrying the given attribute bytes
    fn address_message(if_addr_msg: IfAddrMsg, attributes: &[u8]) -> Vec<u8> {
        let mut header = NlMsgHeader::new_with_seq_and_pid(1, 0);
        header.r#type = RTM_NEWADDR;
        header.flags = crate::netlink::msg::flags::NLM_F_MULTI;
        header.set_playload_length(IfAddrMsg::SIZE + attributes.len());

        let mut bytes = Vec::new();
        header.write(&mut bytes).unwrap();
        if_addr_msg.write(&mut bytes).unwrap();
        bytes.extend_from_slice(attributes);
        bytes
    }

    /// parse `messages` then `NLMSG_DONE` as the reply to a [`GetAllAddressMsgBuilder`] dump
    fn parse_dump(
        mut messages: Vec<u8>,
    ) -> Result<Vec<AddressDetails>, crate::ResponseError<GetAddressParseError>> {
        let mut header = NlMsgHeader::new_with_seq_and_pid(1, 0);
        header.r#type = crate::netlink::msg::types::NLMSG_DONE;
        header.flags = crate::netlink::msg::flags::NLM_F_MULTI;
        header.set_playload_length(4);
        header.write(&mut messages).unwrap();
        messages.extend_from_slice(&0i32.to_ne_bytes());

        <GetAllAddressMsgBuilder<'_, Vec<u8>> as MessageBuilder>::parse_response(&mut &messages[..])
    }

    /// an ipv4 /32 `RTM_NEWADDR` message carrying the given address attributes, in order
    fn ipv4_address_message(attributes: &[(u16, std::net::IpAddr)]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (r#type, ip_address) in attributes {
            crate::netlink::attr::write_ip_address_attr(&mut bytes, *r#type, ip_address).unwrap();
        }
        address_message(
            IfAddrMsg::new_with_interface_and_family(2, super::super::IpFamily::AF_INET),
            &bytes,
        )
    }

    #[test]
    fn dump_reads_an_address_with_local_but_no_peer() {
        use address_attributes::{IFA_ADDRESS, IFA_LOCAL};

        let loopback = std::net::IpAddr::from([127, 0, 0, 1]);
        let local = std::net::IpAddr::from([10, 1, 1, 1]);

        // `ip addr add 10.1.1.1 peer 0.0.0.0`: inet_fill_ifaddr sends no IFA_ADDRESS for a zero
        // peer, so only IFA_LOCAL is left
        let mut bytes = ipv4_address_message(&[(IFA_ADDRESS, loopback), (IFA_LOCAL, loopback)]);
        bytes.extend(ipv4_address_message(&[(IFA_LOCAL, local)]));

        let addresses = parse_dump(bytes).expect("dump should parse");

        let ip_addresses: Vec<_> = addresses.iter().map(|a| a.ip_address).collect();
        assert_eq!(ip_addresses, [loopback, local]);
    }

    #[test]
    fn dump_prefers_local_over_peer() {
        use address_attributes::{IFA_ADDRESS, IFA_LOCAL};

        let local = std::net::IpAddr::from([10, 1, 1, 1]);
        let peer = std::net::IpAddr::from([10, 1, 1, 2]);

        // the attribute order differs between families (ipv4 sends IFA_ADDRESS first, ipv6
        // IFA_LOCAL first), so the preference must not depend on it
        let mut bytes = ipv4_address_message(&[(IFA_ADDRESS, peer), (IFA_LOCAL, local)]);
        bytes.extend(ipv4_address_message(&[
            (IFA_LOCAL, local),
            (IFA_ADDRESS, peer),
        ]));

        let addresses = parse_dump(bytes).expect("dump should parse");

        let ip_addresses: Vec<_> = addresses.iter().map(|a| a.ip_address).collect();
        assert_eq!(ip_addresses, [local, local]);
    }

    #[test]
    fn dump_refuses_an_address_without_local_nor_peer() {
        let result = parse_dump(ipv4_address_message(&[]));

        assert!(
            matches!(
                result,
                Err(crate::ResponseError::ProtocolParse(
                    GetAddressParseError::NoAddress
                ))
            ),
            "{result:?}"
        );
    }

    #[test]
    fn dump_reads_flags_and_scope() {
        use crate::netlink::attr::{write_ip_address_attr, write_u32_attr};
        use crate::rtnetlink::route::route_scopes::{RT_SCOPE_HOST, RT_SCOPE_LINK};

        let v6 = std::net::IpAddr::from([0xfe80, 0, 0, 0, 0, 0, 0, 1]);
        let v4 = std::net::IpAddr::from([127, 0, 0, 1]);

        // ipv6 link-local address: IFA_FLAGS carries flags above the 8 bits of ifa_flags
        let mut attributes = Vec::new();
        write_ip_address_attr(&mut attributes, address_attributes::IFA_ADDRESS, &v6).unwrap();
        write_u32_attr(
            &mut attributes,
            address_attributes::IFA_FLAGS,
            address_flags::IFA_F_PERMANENT | address_flags::IFA_F_NOPREFIXROUTE,
        )
        .unwrap();
        let mut bytes = address_message(
            IfAddrMsg {
                ifa_family: super::super::IpFamily::AF_INET6 as u8,
                ifa_prefixlen: 64,
                ifa_flags: address_flags::IFA_F_PERMANENT as u8,
                ifa_scope: RT_SCOPE_LINK,
                ifa_index: 2,
            },
            &attributes,
        );

        // ipv4 loopback address without IFA_FLAGS: ifa_flags is used
        let mut attributes = Vec::new();
        let cache_info: Vec<u8> = (0u8..16).collect();
        crate::netlink::attr::write_slice_attr(
            &mut attributes,
            address_attributes::IFA_CACHEINFO,
            &cache_info,
        )
        .unwrap();
        write_ip_address_attr(&mut attributes, address_attributes::IFA_ADDRESS, &v4).unwrap();
        write_ip_address_attr(&mut attributes, address_attributes::IFA_LOCAL, &v4).unwrap();
        bytes.extend(address_message(
            IfAddrMsg {
                ifa_family: super::super::IpFamily::AF_INET as u8,
                ifa_prefixlen: 8,
                ifa_flags: address_flags::IFA_F_PERMANENT as u8,
                ifa_scope: RT_SCOPE_HOST,
                ifa_index: 1,
            },
            &attributes,
        ));

        let addresses = parse_dump(bytes).expect("dump should parse");

        assert_eq!(addresses.len(), 2);
        assert_eq!(addresses[0].ip_address, v6);
        assert_eq!(
            (addresses[0].flags, addresses[0].scope),
            (
                address_flags::IFA_F_PERMANENT | address_flags::IFA_F_NOPREFIXROUTE,
                RT_SCOPE_LINK
            ),
            "attributes: {:?}",
            addresses[0].attributes
        );
        assert_eq!(addresses[1].ip_address, v4);
        assert_eq!(
            (addresses[1].flags, addresses[1].scope),
            (address_flags::IFA_F_PERMANENT, RT_SCOPE_HOST)
        );
        // an attribute this crate does not model keeps its payload
        assert!(
            addresses[1].attributes.iter().any(|a| matches!(
                a,
                AddressAttribute::Other(address_attributes::IFA_CACHEINFO, payload)
                    if *payload == cache_info
            )),
            "attributes: {:?}",
            addresses[1].attributes
        );
    }

    #[test]
    fn set_mask_writes_a_valid_prefix_length() {
        let v4 = std::net::IpAddr::from([10, 0, 0, 1]);
        let v6 = std::net::IpAddr::from([0xfd00, 0, 0, 0, 0, 0, 0, 1]);

        for (ip_address, cidr_mask) in [(v4, 0), (v4, 24), (v4, 32), (v6, 64), (v6, 128)] {
            let mut buffer = Vec::new();
            let mut builder = add_builder(&mut buffer, ip_address);
            assert_eq!(builder.set_mask(cidr_mask), Ok(()));
            builder.build().unwrap();
            assert_eq!(
                buffer[PREFIX_LENGTH_OFFSET], cidr_mask,
                "add {ip_address}/{cidr_mask}"
            );

            let mut buffer = Vec::new();
            let mut builder = del_builder(&mut buffer, ip_address);
            assert_eq!(builder.set_mask(cidr_mask), Ok(()));
            builder.build().unwrap();
            assert_eq!(
                buffer[PREFIX_LENGTH_OFFSET], cidr_mask,
                "del {ip_address}/{cidr_mask}"
            );
        }
    }

    #[test]
    fn set_mask_refuses_a_prefix_longer_than_the_address() {
        let v4 = std::net::IpAddr::from([10, 0, 0, 1]);
        let v6 = std::net::IpAddr::from([0xfd00, 0, 0, 0, 0, 0, 0, 1]);

        for (ip_address, cidr_mask, max) in [(v4, 33, 32), (v4, 255, 32), (v6, 129, 128)] {
            let expected = Err(InvalidPrefixLength {
                prefix_length: cidr_mask,
                max,
            });

            let mut buffer = Vec::new();
            let mut builder = add_builder(&mut buffer, ip_address);
            assert_eq!(
                builder.set_mask(cidr_mask),
                expected,
                "add {ip_address}/{cidr_mask}"
            );
            builder.build().unwrap();
            // the default full-length mask is kept
            assert_eq!(buffer[PREFIX_LENGTH_OFFSET], max);

            let mut buffer = Vec::new();
            let mut builder = del_builder(&mut buffer, ip_address);
            assert_eq!(
                builder.set_mask(cidr_mask),
                expected,
                "del {ip_address}/{cidr_mask}"
            );
            builder.build().unwrap();
            assert_eq!(buffer[PREFIX_LENGTH_OFFSET], max);
        }
    }
}
