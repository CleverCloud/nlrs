// SPDX-License-Identifier: MIT
use crate::{
    MessageBuilder,
    netlink::msg::{
        NlMsgHeader,
        flags::{NLM_F_DUMP, NLM_F_REQUEST},
    },
};

#[derive(Debug)]
pub enum GetLinkParseError {
    UnknowIpFamily,
    UnparsableAddress,
    UnparsableBroadcastAddress,
    UnparsableInterfaceName,
    UnparsableMtu,
    UnparsableLink,
    UnparsableMaster,
    UnparsableLinkInfo,
    UnparsableWeight,
    UnparsableOperState,
    UnparsableGroup,
    NoInterfaceName,
    /// the kernel answered a single link request without any link message
    NoLink,
}

#[derive(Debug)]
pub struct RawLinkDetails {
    pub index: i32,
    /// `ifi_type`, the link hardware type, see [`super::link_types`]
    pub link_type: u16,
    /// `ifi_flags`, see [`super::devices_flags`]
    pub flags: u32,
    pub attributes: Vec<super::LinkAttribute>,
}

/// a link, as listed by `ip link show`
///
/// ```rust
/// use nlrs::{
///     netlink::socket::NlSocketType,
///     rtnetlink::link::{GetAllLinkMsgBuilder, devices_flags::IFF_UP, link_types::ARPHRD_ETHER},
///     socket::{NetlinkSocket, RequestBuilder},
/// };
///
/// if let Ok(mut socket) = NetlinkSocket::new_vectored(NlSocketType::NETLINK_ROUTE) {
///     let req: GetAllLinkMsgBuilder<_> = socket.message_builder(());
///     // the Ethernet links that are administratively up
///     for link in req.call().into_iter().flatten() {
///         if link.link_type == ARPHRD_ETHER && link.flags & IFF_UP != 0 {
///             println!("{}", link.name);
///         }
///     }
/// }
/// ```
#[derive(Debug)]
pub struct LinkDetails {
    pub index: i32,
    pub name: String,
    /// `ifi_type`, the link hardware type, see [`super::link_types`]
    ///
    /// not to be confused with the link kind (`bridge`, `veth`, ...), see [`super::LinkInfo`]
    pub link_type: u16,
    /// `ifi_flags`, see [`super::devices_flags`]: [`super::devices_flags::IFF_UP`] is the
    /// administrative state, `IFLA_OPERSTATE` the operational one
    pub flags: u32,
    pub attributes: Vec<super::LinkAttribute>,
}

impl TryFrom<RawLinkDetails> for LinkDetails {
    type Error = GetLinkParseError;

    fn try_from(value: RawLinkDetails) -> Result<Self, Self::Error> {
        let mut interface_name = None;

        for attribute in &value.attributes {
            #[allow(clippy::single_match)]
            match attribute {
                super::LinkAttribute::InterfaceName(name) => interface_name = Some(name.clone()),
                _ => {}
            }
        }

        Ok(Self {
            index: value.index,
            name: interface_name.ok_or(GetLinkParseError::NoInterfaceName)?,
            link_type: value.link_type,
            flags: value.flags,
            attributes: value.attributes,
        })
    }
}

pub fn read_link_attr(
    reader: &mut impl std::io::Read,
    attribute: crate::netlink::attr::NlAttribute,
) -> Result<super::LinkAttribute, crate::ResponseError<GetLinkParseError>> {
    match attribute.r#type {
        super::link_attributes::IFLA_ADDRESS => {
            crate::netlink::attr::read_vec_attr(reader, attribute.len as usize)
                .map_err(crate::ResponseError::from)
                .map(super::LinkAttribute::Address)
        }

        super::link_attributes::IFLA_BROADCAST => {
            crate::netlink::attr::read_vec_attr(reader, attribute.len as usize)
                .map_err(crate::ResponseError::from)
                .map(super::LinkAttribute::BroadcastAddress)
        }

        super::link_attributes::IFLA_IFNAME => crate::netlink::attr::recover_read(
            reader,
            attribute.len as usize,
            crate::netlink::attr::read_string_attr,
            crate::ResponseError::ProtocolParse(GetLinkParseError::UnparsableInterfaceName),
        )
        .map(super::LinkAttribute::InterfaceName),

        super::link_attributes::IFLA_MTU => crate::netlink::attr::recover_read(
            reader,
            attribute.len as usize,
            crate::netlink::attr::read_u32_attr,
            crate::ResponseError::ProtocolParse(GetLinkParseError::UnparsableMtu),
        )
        .map(super::LinkAttribute::Mtu),

        super::link_attributes::IFLA_LINK => crate::netlink::attr::recover_read(
            reader,
            attribute.len as usize,
            crate::netlink::attr::read_u32_attr,
            crate::ResponseError::ProtocolParse(GetLinkParseError::UnparsableLink),
        )
        .map(super::LinkAttribute::Link),

        super::link_attributes::IFLA_MASTER => crate::netlink::attr::recover_read(
            reader,
            attribute.len as usize,
            crate::netlink::attr::read_u32_attr,
            crate::ResponseError::ProtocolParse(GetLinkParseError::UnparsableMaster),
        )
        .map(super::LinkAttribute::Master),

        // the kernel sends IFLA_LINKINFO without NLA_F_NESTED, accept it with the flag too
        _ if attribute.r#type & !crate::netlink::attr::NLA_F_NESTED
            == super::link_attributes::IFLA_LINKINFO =>
        {
            read_link_info(reader, attribute.len as usize).map(super::LinkAttribute::LinkInfo)
        }

        super::link_attributes::IFLA_WEIGHT => crate::netlink::attr::recover_read(
            reader,
            attribute.len as usize,
            crate::netlink::attr::read_u32_attr,
            crate::ResponseError::ProtocolParse(GetLinkParseError::UnparsableWeight),
        )
        .map(super::LinkAttribute::Weight),

        super::link_attributes::IFLA_OPERSTATE => crate::netlink::attr::recover_read(
            reader,
            attribute.len as usize,
            crate::netlink::attr::read_u8_attr,
            crate::ResponseError::ProtocolParse(GetLinkParseError::UnparsableOperState),
        )
        .map(super::LinkAttribute::OperationalState),

        super::link_attributes::IFLA_GROUP => crate::netlink::attr::recover_read(
            reader,
            attribute.len as usize,
            crate::netlink::attr::read_u32_attr,
            crate::ResponseError::ProtocolParse(GetLinkParseError::UnparsableGroup),
        )
        .map(super::LinkAttribute::Group),

        other => crate::netlink::attr::read_vec_attr(reader, attribute.len as usize)
            .map_err(crate::ResponseError::from)
            .map(|payload| super::LinkAttribute::Other(other, payload)),
    }
}

/// a C string attribute payload without its trailing NUL, `None` if empty or not UTF-8
fn link_info_kind(payload: &[u8]) -> Option<String> {
    let (_nul, text) = payload.split_last()?;
    std::str::from_utf8(text).ok().map(str::to_owned)
}

/// walk the attributes nested in an `IFLA_LINKINFO` payload, `None` on any inconsistency
fn parse_link_info(mut payload: &[u8]) -> Option<super::LinkInfo> {
    use crate::netlink::attr::{NlAttribute, nl_attr_align};

    let mut link_info = super::LinkInfo::default();

    while !payload.is_empty() {
        let header = payload.get(..NlAttribute::SIZE)?;
        let len = usize::from(u16::from_ne_bytes([header[0], header[1]]));
        let r#type = u16::from_ne_bytes([header[2], header[3]]);
        // `len` counts the header: shorter than it, or past the parent, is malformed
        let value = payload.get(NlAttribute::SIZE..len)?;

        match r#type {
            super::link_info_attributes::IFLA_INFO_KIND => {
                link_info.kind = Some(link_info_kind(value)?)
            }
            super::link_info_attributes::IFLA_INFO_SLAVE_KIND => {
                link_info.slave_kind = Some(link_info_kind(value)?)
            }
            _ => {}
        }

        // like the kernel's nla_next, the last attribute may end without its padding
        payload = &payload[nl_attr_align(len).min(payload.len())..];
    }

    Some(link_info)
}

/// read the payload of a nested `IFLA_LINKINFO` attribute
///
/// exactly `len` bytes are read whatever they hold, so the attributes that follow stay aligned.
///
/// # Errors
///
/// [`GetLinkParseError::UnparsableLinkInfo`] when a nested attribute is shorter than its header,
/// overruns `len`, or carries an empty or non UTF-8 kind
pub fn read_link_info<R: std::io::Read>(
    reader: &mut R,
    len: usize,
) -> Result<super::LinkInfo, crate::ResponseError<GetLinkParseError>> {
    let payload = crate::netlink::attr::read_vec_attr(reader, len)?;

    parse_link_info(&payload).ok_or(crate::ResponseError::ProtocolParse(
        GetLinkParseError::UnparsableLinkInfo,
    ))
}

pub fn read_link_msg(
    reader: &mut impl std::io::Read,
    len: usize,
) -> Result<RawLinkDetails, crate::ResponseError<GetLinkParseError>> {
    let infos = super::IfInfoMsg::read(reader)?;
    let remaining_bytes = len
        .checked_sub(super::IfInfoMsg::SIZE)
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidData))?;

    let attributes: Result<Vec<super::LinkAttribute>, crate::ResponseError<GetLinkParseError>> =
        crate::netlink::attr::NlAttributeIter::new(reader, read_link_attr, remaining_bytes)
            .map(|e| e.map_err(Into::into).and_then(core::convert::identity))
            .collect();

    Ok(RawLinkDetails {
        index: infos.ifi_index,
        link_type: infos.ifi_type,
        flags: infos.ifi_flags,
        attributes: attributes?,
    })
}

fn read_get_link_response<R: std::io::Read>(
    reader: &mut R,
) -> crate::netlink::msg::NlMsgIter<
    '_,
    R,
    Result<RawLinkDetails, crate::ResponseError<GetLinkParseError>>,
> {
    crate::netlink::msg::NlMsgIter::new(reader, read_link_msg)
}

/// set message type and flags for a RTM_GETLINK dump request
pub fn get_all_link_nl_header(header: &mut NlMsgHeader) {
    const FLAGS: u16 = NLM_F_REQUEST | NLM_F_DUMP;
    header.r#type = super::RTM_GETLINK;
    header.flags = FLAGS;
}

#[derive(Debug)]
pub struct GetAllLinkMsgBuilder<'a, Buffer: std::io::Write> {
    pub buffer: &'a mut Buffer,
    pub nl_msg_header: NlMsgHeader,
    pub if_info_msg: super::IfInfoMsg,
}

impl<'a, Buffer: std::io::Write> MessageBuilder<'a> for GetAllLinkMsgBuilder<'a, Buffer> {
    type Buffer = Buffer;
    type Input = ();
    type Output = Vec<LinkDetails>;
    type ParseError = GetLinkParseError;

    fn new_with_header(
        buffer: &'a mut Self::Buffer,
        mut nl_msg_header: NlMsgHeader,
        _input: Self::Input,
    ) -> Self {
        get_all_link_nl_header(&mut nl_msg_header);

        Self {
            buffer,
            nl_msg_header,
            if_info_msg: super::IfInfoMsg::default(),
        }
    }

    fn build(mut self) -> Result<(&'a mut Self::Buffer, usize), std::io::Error> {
        let mut written_bytes: usize = 0;
        self.nl_msg_header
            .set_playload_length(super::IfInfoMsg::SIZE);

        written_bytes += self.nl_msg_header.write(self.buffer)?;
        written_bytes += self.if_info_msg.write(self.buffer)?;

        Ok((self.buffer, written_bytes))
    }

    fn parse_response(
        reader: &mut impl std::io::Read,
    ) -> Result<Self::Output, crate::ResponseError<Self::ParseError>> {
        read_get_link_response(reader)
            .map(|e| {
                e.map_err(crate::ResponseError::<Self::ParseError>::HeaderParse)
                    .and_then(core::convert::identity)
                    .and_then(|raw_link_details| {
                        LinkDetails::try_from(raw_link_details)
                            .map_err(crate::ResponseError::ProtocolParse)
                    })
            })
            .collect()
    }
}

/// which link a [`GetLinkMsgBuilder`] asks for
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GetLinkInput {
    /// the link with this interface index
    Index(i32),
    /// the link with this interface name (`IFLA_IFNAME`)
    Name(String),
}

/// set message type and flags for a single link RTM_GETLINK request
pub fn get_link_nl_header(header: &mut NlMsgHeader) {
    header.r#type = super::RTM_GETLINK;
    header.flags = NLM_F_REQUEST;
}

/// Gets one link by index or by name via `RTM_GETLINK`, without dumping every link.
///
/// This is the netlink equivalent of `ip link show dev <iface>`.
/// An unknown link is answered by the kernel with `ENODEV`, returned as
/// [`crate::ResponseError::HeaderParse`] holding
/// [`crate::netlink::msg::NlMsgHeaderParseError::Netlink`]`(19)`.
///
/// ```rust
/// use nlrs::{
///     netlink::socket::NlSocketType,
///     rtnetlink::link::{GetLinkInput, GetLinkMsgBuilder},
///     socket::{NetlinkSocket, RequestBuilder},
/// };
///
/// if let Ok(mut socket) = NetlinkSocket::new_vectored(NlSocketType::NETLINK_ROUTE) {
///     let req: GetLinkMsgBuilder<_> = socket.message_builder(GetLinkInput::Name("lo".to_string()));
///     println!("{:#?}", req.call());
/// }
/// ```
#[derive(Debug)]
pub struct GetLinkMsgBuilder<'a, Buffer: std::io::Write> {
    pub buffer: &'a mut Buffer,
    pub nl_msg_header: NlMsgHeader,
    pub if_info_msg: super::IfInfoMsg,
    /// written as `IFLA_IFNAME` when set, the interface index is then 0
    pub if_name: Option<String>,
}

impl<'a, Buffer: std::io::Write> MessageBuilder<'a> for GetLinkMsgBuilder<'a, Buffer> {
    type Buffer = Buffer;
    type Input = GetLinkInput;
    type Output = LinkDetails;
    type ParseError = GetLinkParseError;

    fn new_with_header(
        buffer: &'a mut Self::Buffer,
        mut nl_msg_header: NlMsgHeader,
        input: Self::Input,
    ) -> Self {
        get_link_nl_header(&mut nl_msg_header);

        let (interface_index, if_name) = match input {
            GetLinkInput::Index(interface_index) => (interface_index, None),
            GetLinkInput::Name(if_name) => (0, Some(if_name)),
        };

        Self {
            buffer,
            nl_msg_header,
            if_info_msg: super::IfInfoMsg::new(interface_index),
            if_name,
        }
    }

    fn build(mut self) -> Result<(&'a mut Self::Buffer, usize), std::io::Error> {
        let mut written_bytes: usize = 0;
        self.nl_msg_header.set_playload_length(
            super::IfInfoMsg::SIZE
                + self.if_name.as_ref().map_or(0, |if_name| {
                    crate::netlink::attr::set_string_length_aligned(if_name.len())
                }),
        );

        written_bytes += self.nl_msg_header.write(self.buffer)?;
        written_bytes += self.if_info_msg.write(self.buffer)?;

        if let Some(if_name) = &self.if_name {
            written_bytes += crate::netlink::attr::write_string_attr(
                self.buffer,
                super::link_attributes::IFLA_IFNAME,
                if_name,
            )?;
        }

        Ok((self.buffer, written_bytes))
    }

    fn parse_response(
        reader: &mut impl std::io::Read,
    ) -> Result<Self::Output, crate::ResponseError<Self::ParseError>> {
        read_get_link_response(reader)
            .next()
            .ok_or(crate::ResponseError::ProtocolParse(
                GetLinkParseError::NoLink,
            ))?
            .map_err(crate::ResponseError::<Self::ParseError>::HeaderParse)
            .and_then(core::convert::identity)
            .and_then(|raw_link_details| {
                LinkDetails::try_from(raw_link_details).map_err(crate::ResponseError::ProtocolParse)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::attr::{write_string_attr, write_u32_attr};

    /// one `RTM_NEWLINK` message of a dump, carrying the given attribute bytes
    fn link_message(index: i32, attributes: &[u8]) -> Vec<u8> {
        link_message_with_type_and_flags(index, 0, 0, 0, attributes)
    }

    /// one `RTM_NEWLINK` message of a dump, its `ifinfomsg` written field by field
    fn link_message_with_type_and_flags(
        index: i32,
        link_type: u16,
        flags: u32,
        change: u32,
        attributes: &[u8],
    ) -> Vec<u8> {
        let mut header = NlMsgHeader::new_with_seq_and_pid(1, 0);
        header.r#type = super::super::RTM_NEWLINK;
        header.flags = crate::netlink::msg::flags::NLM_F_MULTI;
        header.set_playload_length(super::super::IfInfoMsg::SIZE + attributes.len());

        let mut bytes = Vec::new();
        header.write(&mut bytes).unwrap();
        bytes.extend_from_slice(&[0, 0]); // ifi_family AF_UNSPEC, __ifi_pad
        bytes.extend_from_slice(&link_type.to_ne_bytes());
        bytes.extend_from_slice(&index.to_ne_bytes());
        bytes.extend_from_slice(&flags.to_ne_bytes());
        bytes.extend_from_slice(&change.to_ne_bytes());
        bytes.extend_from_slice(attributes);
        bytes
    }

    fn name_attribute(name: &str) -> Vec<u8> {
        let mut attributes = Vec::new();
        write_string_attr(
            &mut attributes,
            super::super::link_attributes::IFLA_IFNAME,
            name,
        )
        .unwrap();
        attributes
    }

    const LO_FLAGS: u32 = super::super::devices_flags::IFF_UP
        | super::super::devices_flags::IFF_LOOPBACK
        | super::super::devices_flags::IFF_RUNNING
        | super::super::devices_flags::IFF_LOWER_UP;

    #[test]
    fn read_link_msg_keeps_type_and_flags() {
        let bytes = link_message_with_type_and_flags(
            1,
            super::super::link_types::ARPHRD_LOOPBACK,
            LO_FLAGS,
            0,
            &name_attribute("lo"),
        );

        let mut reader = &bytes[NlMsgHeader::SIZE..];
        let raw = read_link_msg(&mut reader, bytes.len() - NlMsgHeader::SIZE)
            .expect("link message should parse");
        assert!(reader.is_empty());
        assert_eq!(raw.index, 1);
        assert_eq!(raw.link_type, 772);
        assert_eq!(raw.flags, 0x1_0049);
    }

    #[test]
    fn dump_reads_type_and_flags() {
        use super::super::devices_flags::{
            IFF_BROADCAST, IFF_LOWER_UP, IFF_MULTICAST, IFF_RUNNING, IFF_UP,
        };
        use super::super::link_types::{ARPHRD_ETHER, ARPHRD_LOOPBACK};

        let eth0_flags = IFF_UP | IFF_BROADCAST | IFF_RUNNING | IFF_MULTICAST | IFF_LOWER_UP;
        let mut bytes = link_message_with_type_and_flags(
            1,
            ARPHRD_LOOPBACK,
            LO_FLAGS,
            0,
            &name_attribute("lo"),
        );
        // `ifi_change` (set in notifications) must not be read as flags
        bytes.extend(link_message_with_type_and_flags(
            2,
            ARPHRD_ETHER,
            eth0_flags,
            u32::MAX,
            &name_attribute("eth0"),
        ));
        bytes.extend(done_message());

        let links = parse_dump(&bytes);
        let summary: Vec<(i32, &str, u16, u32)> = links
            .iter()
            .map(|link| (link.index, link.name.as_str(), link.link_type, link.flags))
            .collect();
        assert_eq!(
            summary,
            [
                (1, "lo", ARPHRD_LOOPBACK, LO_FLAGS),
                (2, "eth0", ARPHRD_ETHER, eth0_flags),
            ]
        );
    }

    /// the `NLMSG_DONE` message ending a dump
    fn done_message() -> Vec<u8> {
        let mut header = NlMsgHeader::new_with_seq_and_pid(1, 0);
        header.r#type = crate::netlink::msg::types::NLMSG_DONE;
        header.flags = crate::netlink::msg::flags::NLM_F_MULTI;
        header.set_playload_length(4);

        let mut bytes = Vec::new();
        header.write(&mut bytes).unwrap();
        bytes.extend_from_slice(&0i32.to_ne_bytes());
        bytes
    }

    fn try_parse_dump(
        bytes: &[u8],
    ) -> Result<Vec<LinkDetails>, crate::ResponseError<GetLinkParseError>> {
        let mut reader = bytes;
        <GetAllLinkMsgBuilder<'_, Vec<u8>> as MessageBuilder>::parse_response(&mut reader)
    }

    fn parse_dump(bytes: &[u8]) -> Vec<LinkDetails> {
        try_parse_dump(bytes).expect("dump should parse")
    }

    /// a dump of one link whose `IFLA_LINKINFO` carries `nested` as is, followed by `IFLA_MTU`
    ///
    /// the netlink message and `IFLA_LINKINFO` lengths are consistent, only `nested` may not be
    fn dump_with_link_info(nested: &[u8]) -> Vec<u8> {
        use crate::netlink::attr::NlAttribute;

        let mut attributes = Vec::new();
        write_string_attr(
            &mut attributes,
            super::super::link_attributes::IFLA_IFNAME,
            "lo",
        )
        .unwrap();
        NlAttribute {
            len: (NlAttribute::SIZE + nested.len()) as u16,
            r#type: super::super::link_attributes::IFLA_LINKINFO,
        }
        .write(&mut attributes)
        .unwrap();
        attributes.extend_from_slice(nested);
        write_u32_attr(
            &mut attributes,
            super::super::link_attributes::IFLA_MTU,
            1500,
        )
        .unwrap();

        let mut bytes = link_message(1, &attributes);
        bytes.extend(done_message());
        bytes
    }

    fn assert_unparsable_link_info(nested: &[u8]) {
        let result = try_parse_dump(&dump_with_link_info(nested));
        assert!(
            matches!(
                result,
                Err(crate::ResponseError::ProtocolParse(
                    GetLinkParseError::UnparsableLinkInfo
                ))
            ),
            "got {result:?}"
        );
    }

    #[test]
    fn link_info_rejects_nested_attribute_shorter_than_its_header() {
        // len 2 < NlAttribute::SIZE
        let mut nested = Vec::new();
        nested.extend_from_slice(&2u16.to_ne_bytes());
        nested.extend_from_slice(&super::super::link_info_attributes::IFLA_INFO_KIND.to_ne_bytes());
        assert_unparsable_link_info(&nested);
    }

    #[test]
    fn link_info_rejects_nested_attribute_longer_than_its_parent() {
        // claims 16 bytes, IFLA_LINKINFO only carries 8
        let mut nested = Vec::new();
        nested.extend_from_slice(&16u16.to_ne_bytes());
        nested.extend_from_slice(&super::super::link_info_attributes::IFLA_INFO_DATA.to_ne_bytes());
        nested.extend_from_slice(&[0u8; 4]);
        assert_unparsable_link_info(&nested);
    }

    #[test]
    fn link_info_rejects_empty_kind() {
        // IFLA_INFO_KIND without even the trailing NUL
        let mut nested = Vec::new();
        nested.extend_from_slice(&4u16.to_ne_bytes());
        nested.extend_from_slice(&super::super::link_info_attributes::IFLA_INFO_KIND.to_ne_bytes());
        assert_unparsable_link_info(&nested);
    }

    #[test]
    fn link_info_rejects_non_utf8_kind() {
        let mut nested = Vec::new();
        nested.extend_from_slice(&8u16.to_ne_bytes());
        nested.extend_from_slice(&super::super::link_info_attributes::IFLA_INFO_KIND.to_ne_bytes());
        nested.extend_from_slice(&[0xff, 0xfe, 0xfd, 0]);
        assert_unparsable_link_info(&nested);
    }

    #[test]
    fn link_info_accepts_last_attribute_without_padding() {
        // IFLA_INFO_KIND "a\0": 6 bytes, the 2 bytes of padding are left out
        let mut payload = Vec::new();
        payload.extend_from_slice(&6u16.to_ne_bytes());
        payload
            .extend_from_slice(&super::super::link_info_attributes::IFLA_INFO_KIND.to_ne_bytes());
        payload.extend_from_slice(b"a\0");

        let mut reader = payload.as_slice();
        let link_info = read_link_info(&mut reader, payload.len()).expect("link info");
        assert_eq!(link_info.kind.as_deref(), Some("a"));
        assert!(reader.is_empty());
    }

    #[test]
    fn dump_reads_link_kind() {
        assert_dump_reads_link_kind(super::super::link_attributes::IFLA_LINKINFO);
    }

    #[test]
    fn dump_reads_link_kind_flagged_nested() {
        assert_dump_reads_link_kind(crate::netlink::attr::nl_nest(
            super::super::link_attributes::IFLA_LINKINFO,
        ));
    }

    /// `link_info_type` is `IFLA_LINKINFO`, with or without `NLA_F_NESTED`
    fn assert_dump_reads_link_kind(link_info_type: u16) {
        use super::super::link_info_attributes::{
            IFLA_INFO_DATA, IFLA_INFO_KIND, IFLA_INFO_SLAVE_KIND,
        };
        use crate::netlink::attr::NlAttribute;

        // IFLA_LINKINFO { IFLA_INFO_KIND "bridge", IFLA_INFO_DATA { u32 }, IFLA_INFO_SLAVE_KIND "bond" }
        let mut nested = Vec::new();
        write_string_attr(&mut nested, IFLA_INFO_KIND, "bridge").unwrap();
        let mut data = Vec::new();
        write_u32_attr(&mut data, 1, 300).unwrap();
        NlAttribute {
            len: (NlAttribute::SIZE + data.len()) as u16,
            r#type: crate::netlink::attr::nl_nest(IFLA_INFO_DATA),
        }
        .write(&mut nested)
        .unwrap();
        nested.extend(data);
        write_string_attr(&mut nested, IFLA_INFO_SLAVE_KIND, "bond").unwrap();

        let mut attributes = Vec::new();
        write_string_attr(
            &mut attributes,
            super::super::link_attributes::IFLA_IFNAME,
            "br0",
        )
        .unwrap();
        NlAttribute {
            len: (NlAttribute::SIZE + nested.len()) as u16,
            r#type: link_info_type,
        }
        .write(&mut attributes)
        .unwrap();
        attributes.extend(nested);
        write_u32_attr(
            &mut attributes,
            super::super::link_attributes::IFLA_MTU,
            1500,
        )
        .unwrap();

        let mut bytes = link_message(3, &attributes);
        bytes.extend(done_message());

        let links = parse_dump(&bytes);
        assert_eq!(links.len(), 1);
        let link_info = links[0].attributes.iter().find_map(|a| match a {
            super::super::LinkAttribute::LinkInfo(link_info) => Some(link_info),
            _ => None,
        });
        assert_eq!(
            link_info,
            Some(&super::super::LinkInfo {
                kind: Some("bridge".to_string()),
                slave_kind: Some("bond".to_string()),
            }),
            "IFLA_LINKINFO not parsed: {:?}",
            links[0].attributes
        );
        // the attribute after IFLA_LINKINFO is still read at the right offset
        assert!(
            links[0]
                .attributes
                .iter()
                .any(|a| matches!(a, super::super::LinkAttribute::Mtu(1500)))
        );
    }

    /// a single link request, built into a plain vector
    fn build_get_link(input: GetLinkInput) -> Vec<u8> {
        let mut buffer = Vec::new();
        let (_, written) = GetLinkMsgBuilder::new_with_header(
            &mut buffer,
            NlMsgHeader::new_with_seq_and_pid(1, 0),
            input,
        )
        .build()
        .expect("build should succeed");
        assert_eq!(written, buffer.len());
        buffer
    }

    #[test]
    fn get_link_by_index_is_a_single_request() {
        let bytes = build_get_link(GetLinkInput::Index(42));
        let header = NlMsgHeader::read(&mut &bytes[..]).unwrap();
        let (len, r#type, flags) = (header.len, header.r#type, header.flags);
        assert_eq!(
            len as usize,
            NlMsgHeader::SIZE + super::super::IfInfoMsg::SIZE
        );
        assert_eq!(len as usize, bytes.len());
        assert_eq!(r#type, super::super::RTM_GETLINK);
        // no NLM_F_DUMP: the kernel answers with this link only
        assert_eq!(flags, NLM_F_REQUEST);
        let if_info_msg = super::super::IfInfoMsg::read(&mut &bytes[NlMsgHeader::SIZE..]).unwrap();
        let index = if_info_msg.ifi_index;
        assert_eq!(index, 42);
    }

    #[test]
    fn get_link_by_name_sends_ifla_ifname() {
        let bytes = build_get_link(GetLinkInput::Name("eth0".to_string()));
        let header = NlMsgHeader::read(&mut &bytes[..]).unwrap();
        let (len, flags) = (header.len, header.flags);
        assert_eq!(len as usize, bytes.len());
        assert_eq!(flags, NLM_F_REQUEST);
        let if_info_msg = super::super::IfInfoMsg::read(&mut &bytes[NlMsgHeader::SIZE..]).unwrap();
        let index = if_info_msg.ifi_index;
        assert_eq!(index, 0);

        let mut expected = Vec::new();
        write_string_attr(
            &mut expected,
            super::super::link_attributes::IFLA_IFNAME,
            "eth0",
        )
        .unwrap();
        assert_eq!(
            &bytes[NlMsgHeader::SIZE + super::super::IfInfoMsg::SIZE..],
            expected
        );
    }

    #[test]
    fn get_link_parses_the_single_answer() {
        let mut attributes = Vec::new();
        write_string_attr(
            &mut attributes,
            super::super::link_attributes::IFLA_IFNAME,
            "lo",
        )
        .unwrap();
        let mut bytes = link_message(1, &attributes);
        // a single link answer is not a multipart message and has no NLMSG_DONE
        bytes[6..8].copy_from_slice(&0u16.to_ne_bytes());

        let mut reader = &bytes[..];
        let link = <GetLinkMsgBuilder<'_, Vec<u8>> as MessageBuilder>::parse_response(&mut reader)
            .expect("answer should parse");
        assert_eq!(link.index, 1);
        assert_eq!(link.name, "lo");
        assert!(reader.is_empty());
    }

    #[test]
    fn get_link_reports_kernel_error() {
        // NLMSG_ERROR carrying -ENODEV and the echoed request header
        let mut header = NlMsgHeader::new_with_seq_and_pid(1, 0);
        header.r#type = crate::netlink::msg::types::NLMSG_ERROR;
        header.set_playload_length(4 + NlMsgHeader::SIZE);
        let mut bytes = Vec::new();
        header.write(&mut bytes).unwrap();
        bytes.extend_from_slice(&(-19i32).to_ne_bytes());
        NlMsgHeader::new_with_seq_and_pid(1, 0)
            .write(&mut bytes)
            .unwrap();

        let result =
            <GetLinkMsgBuilder<'_, Vec<u8>> as MessageBuilder>::parse_response(&mut &bytes[..]);
        assert!(
            matches!(
                result,
                Err(crate::ResponseError::HeaderParse(
                    crate::netlink::msg::NlMsgHeaderParseError::Netlink(19, _)
                ))
            ),
            "got {result:?}"
        );
    }

    #[test]
    fn dump_keeps_unknown_attribute_payload() {
        let mut attributes = Vec::new();
        write_string_attr(
            &mut attributes,
            super::super::link_attributes::IFLA_IFNAME,
            "tap0",
        )
        .unwrap();
        write_u32_attr(
            &mut attributes,
            super::super::link_attributes::IFLA_TXQLEN,
            1000,
        )
        .unwrap();
        // 5 bytes payload, padded to 8 on the wire
        crate::netlink::attr::write_slice_attr(&mut attributes, 0x7ff0, &[1, 2, 3, 4, 5]).unwrap();
        write_u32_attr(
            &mut attributes,
            super::super::link_attributes::IFLA_MTU,
            1400,
        )
        .unwrap();

        let mut bytes = link_message(9, &attributes);
        bytes.extend(done_message());

        let links = parse_dump(&bytes);
        assert_eq!(links.len(), 1);
        let others: Vec<(u16, &[u8])> = links[0]
            .attributes
            .iter()
            .filter_map(|a| match a {
                super::super::LinkAttribute::Other(r#type, payload) => {
                    Some((*r#type, payload.as_slice()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            others,
            [
                (
                    super::super::link_attributes::IFLA_TXQLEN,
                    &1000u32.to_ne_bytes()[..]
                ),
                (0x7ff0, &[1, 2, 3, 4, 5][..]),
            ]
        );
        assert!(
            links[0]
                .attributes
                .iter()
                .any(|a| matches!(a, super::super::LinkAttribute::Mtu(1400)))
        );
    }

    #[test]
    fn dump_reports_truncated_unknown_attribute() {
        let mut attributes = Vec::new();
        write_string_attr(
            &mut attributes,
            super::super::link_attributes::IFLA_IFNAME,
            "tap0",
        )
        .unwrap();
        crate::netlink::attr::write_slice_attr(&mut attributes, 0x7ff0, &[0u8; 8]).unwrap();

        // the stream ends 4 bytes into the 8 bytes payload the headers announce
        let mut bytes = link_message(9, &attributes);
        bytes.truncate(bytes.len() - 4);

        let result = try_parse_dump(&bytes);
        assert!(
            matches!(
                &result,
                Err(crate::ResponseError::Io(error))
                    if error.kind() == std::io::ErrorKind::UnexpectedEof
            ),
            "got {result:?}"
        );
    }

    #[test]
    fn dump_reads_master_index() {
        let mut attributes = Vec::new();
        write_string_attr(
            &mut attributes,
            super::super::link_attributes::IFLA_IFNAME,
            "veth0",
        )
        .unwrap();
        write_u32_attr(
            &mut attributes,
            super::super::link_attributes::IFLA_MASTER,
            7,
        )
        .unwrap();

        let mut bytes = link_message(4, &attributes);
        bytes.extend(done_message());

        let links = parse_dump(&bytes);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].name, "veth0");
        assert!(
            links[0]
                .attributes
                .iter()
                .any(|a| matches!(a, super::super::LinkAttribute::Master(7))),
            "IFLA_MASTER not parsed: {:?}",
            links[0].attributes
        );
    }
}
