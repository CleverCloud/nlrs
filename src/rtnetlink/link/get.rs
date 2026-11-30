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
}

#[derive(Debug)]
pub struct RawLinkDetails {
    pub index: i32,
    pub attributes: Vec<super::LinkAttribute>,
}

#[derive(Debug)]
pub struct LinkDetails {
    pub index: i32,
    pub name: String,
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

        other => {
            crate::netlink::utils::skip_n_bytes(reader, attribute.len as usize)?;
            Ok(super::LinkAttribute::Other(other))
        }
    }
}

/// one attribute nested in `IFLA_LINKINFO`, `None` for those [`super::LinkInfo`] does not keep
fn read_link_info_attr<R: std::io::Read>(
    reader: &mut R,
    attribute: crate::netlink::attr::NlAttribute,
) -> Result<Option<(u16, String)>, crate::ResponseError<GetLinkParseError>> {
    let r#type = attribute.r#type;
    match r#type {
        super::link_info_attributes::IFLA_INFO_KIND
        | super::link_info_attributes::IFLA_INFO_SLAVE_KIND => crate::netlink::attr::recover_read(
            reader,
            attribute.len as usize,
            crate::netlink::attr::read_string_attr,
            crate::ResponseError::ProtocolParse(GetLinkParseError::UnparsableLinkInfo),
        )
        .map(|kind| Some((r#type, kind))),
        _ => {
            crate::netlink::utils::skip_n_bytes(reader, attribute.len as usize)?;
            Ok(None)
        }
    }
}

/// read the payload of a nested `IFLA_LINKINFO` attribute
pub fn read_link_info<R: std::io::Read>(
    reader: &mut R,
    len: usize,
) -> Result<super::LinkInfo, crate::ResponseError<GetLinkParseError>> {
    let mut link_info = super::LinkInfo::default();

    for nested in crate::netlink::attr::NlAttributeIter::new(reader, read_link_info_attr, len) {
        match nested?? {
            Some((super::link_info_attributes::IFLA_INFO_KIND, kind)) => {
                link_info.kind = Some(kind)
            }
            Some((_, slave_kind)) => link_info.slave_kind = Some(slave_kind),
            None => {}
        }
    }

    Ok(link_info)
}

pub fn read_link_msg(
    reader: &mut impl std::io::Read,
    len: usize,
) -> Result<RawLinkDetails, crate::ResponseError<GetLinkParseError>> {
    let infos = super::IfInfoMsg::read(reader)?;
    let remaining_bytes = len - super::IfInfoMsg::SIZE;

    let attributes: Result<Vec<super::LinkAttribute>, crate::ResponseError<GetLinkParseError>> =
        crate::netlink::attr::NlAttributeIter::new(reader, read_link_attr, remaining_bytes)
            .map(|e| e.map_err(Into::into).and_then(core::convert::identity))
            .collect();

    Ok(RawLinkDetails {
        index: infos.ifi_index,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::attr::{write_string_attr, write_u32_attr};

    /// one `RTM_NEWLINK` message of a dump, carrying the given attribute bytes
    fn link_message(index: i32, attributes: &[u8]) -> Vec<u8> {
        let mut header = NlMsgHeader::new_with_seq_and_pid(1, 0);
        header.r#type = super::super::RTM_NEWLINK;
        header.flags = crate::netlink::msg::flags::NLM_F_MULTI;
        header.set_playload_length(super::super::IfInfoMsg::SIZE + attributes.len());

        let mut bytes = Vec::new();
        header.write(&mut bytes).unwrap();
        super::super::IfInfoMsg::new(index)
            .write(&mut bytes)
            .unwrap();
        bytes.extend_from_slice(attributes);
        bytes
    }

    /// the `NLMSG_DONE` message ending a dump
    fn done_message() -> Vec<u8> {
        let mut header = NlMsgHeader::new_with_seq_and_pid(1, 0);
        header.r#type = crate::netlink::msg::types::NLMSG_DONE;
        header.flags = crate::netlink::msg::flags::NLM_F_MULTI;
        header.set_playload_length(4);

        let mut bytes = Vec::new();
        header.write(&mut bytes).unwrap();
        bytes.extend_from_slice(&0i32.to_le_bytes());
        bytes
    }

    fn parse_dump(bytes: &[u8]) -> Vec<LinkDetails> {
        let mut reader = bytes;
        <GetAllLinkMsgBuilder<'_, Vec<u8>> as MessageBuilder>::parse_response(&mut reader)
            .expect("dump should parse")
    }

    #[test]
    fn dump_reads_link_kind() {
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
            r#type: super::super::link_attributes::IFLA_LINKINFO,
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
