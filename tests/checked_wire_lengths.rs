// SPDX-License-Identifier: MIT
//! Lengths read from the wire that are shorter than the fixed part they must
//! contain are rejected with `std::io::ErrorKind::InvalidData` instead of
//! underflowing (a panic in debug, a huge `usize` in release).

use std::io::ErrorKind;

use nlrs::{
    ResponseError,
    netlink::{
        attr::{NlAttribute, NlAttributeIter, read_string_attr},
        msg::{NlMsgHeader, NlMsgHeaderParseError, NlMsgIter},
    },
};

/// netlink message header bytes, in native endianness like the kernel sends them
fn header(len: u32, r#type: u16) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(NlMsgHeader::SIZE);
    bytes.extend(len.to_ne_bytes());
    bytes.extend(r#type.to_ne_bytes());
    bytes.extend(0u16.to_ne_bytes()); // flags
    bytes.extend(1u32.to_ne_bytes()); // seq
    bytes.extend(0u32.to_ne_bytes()); // pid
    bytes
}

fn payload_len(_reader: &mut &[u8], len: usize) -> usize {
    len
}

fn assert_invalid_data_header(item: Option<Result<usize, NlMsgHeaderParseError>>) {
    match item {
        Some(Err(NlMsgHeaderParseError::Io(error))) => {
            assert_eq!(error.kind(), ErrorKind::InvalidData)
        }
        other => panic!("expected an InvalidData error, got {other:?}"),
    }
}

fn assert_invalid_data<T: core::fmt::Debug, P: core::fmt::Debug>(
    result: Result<T, ResponseError<P>>,
) {
    match result {
        Err(ResponseError::Io(error)) => assert_eq!(error.kind(), ErrorKind::InvalidData),
        other => panic!("expected an InvalidData error, got {other:?}"),
    }
}

#[test]
fn message_shorter_than_its_header_is_rejected() {
    let bytes = header(8, 0x10);
    let mut reader = bytes.as_slice();
    let mut iter = NlMsgIter::new(&mut reader, payload_len);

    assert_invalid_data_header(iter.next());
    assert!(iter.next().is_none(), "iteration stops after a bad length");
}

#[test]
fn error_message_shorter_than_its_header_is_rejected() {
    let bytes = header(8, 2);
    let mut reader = bytes.as_slice();
    let mut iter = NlMsgIter::new(&mut reader, payload_len);

    assert_invalid_data_header(iter.next());
    assert!(iter.next().is_none(), "iteration stops after a bad length");
}

#[test]
fn error_message_without_room_for_its_error_code_is_rejected() {
    let mut bytes = header(NlMsgHeader::SIZE as u32, 2);
    bytes.extend((-22i32).to_ne_bytes());
    let mut reader = bytes.as_slice();
    let mut iter = NlMsgIter::new(&mut reader, payload_len);

    assert_invalid_data_header(iter.next());
    assert!(iter.next().is_none(), "iteration stops after a bad length");
}

#[test]
fn well_formed_error_message_still_reports_the_errno() {
    // nlmsgerr: error code followed by the header of the request
    let mut bytes = header((NlMsgHeader::SIZE * 2 + 4) as u32, 2);
    bytes.extend((-22i32).to_ne_bytes());
    bytes.extend(header(NlMsgHeader::SIZE as u32, 0x10));
    let mut reader = bytes.as_slice();
    let mut iter = NlMsgIter::new(&mut reader, payload_len);

    match iter.next() {
        Some(Err(NlMsgHeaderParseError::Netlink(22, _))) => {}
        other => panic!("expected Netlink(22), got {other:?}"),
    }
    assert!(reader.is_empty());
}

#[test]
fn link_message_shorter_than_ifinfomsg_is_rejected() {
    let size = nlrs::rtnetlink::link::IfInfoMsg::SIZE;
    let bytes = vec![0u8; size];
    assert_invalid_data(nlrs::rtnetlink::link::read_link_msg(
        &mut bytes.as_slice(),
        size - 1,
    ));
}

#[test]
fn address_message_shorter_than_ifaddrmsg_is_rejected() {
    let size = nlrs::rtnetlink::addr::IfAddrMsg::SIZE;
    let bytes = vec![0u8; size];
    assert_invalid_data(nlrs::rtnetlink::addr::read_addr_msg(
        &mut bytes.as_slice(),
        size - 1,
    ));
}

#[test]
fn neighbour_message_shorter_than_ndmsg_is_rejected() {
    let size = nlrs::rtnetlink::neigh::NdMsg::SIZE;
    let bytes = vec![0u8; size];
    assert_invalid_data(nlrs::rtnetlink::neigh::read_neighbour_msg(
        &mut bytes.as_slice(),
        size - 1,
    ));
}

#[test]
fn route_message_shorter_than_rtmsg_is_rejected() {
    let size = nlrs::rtnetlink::route::RtMsg::SIZE;
    let bytes = vec![0u8; size];
    assert_invalid_data(nlrs::rtnetlink::route::read_route_msg(
        &mut bytes.as_slice(),
        size - 1,
    ));
}

const GENL_SIZE: usize = nlrs::genetlink::msg::GeNlMsgHeader::SIZE;

#[test]
fn family_resolution_shorter_than_genlmsghdr_is_rejected() {
    let bytes = vec![0u8; GENL_SIZE];
    assert_invalid_data(nlrs::genetlink::msg::read_family_resolution(
        &mut bytes.as_slice(),
        GENL_SIZE - 1,
    ));
}

#[test]
fn ipvs_service_shorter_than_genlmsghdr_is_rejected() {
    let bytes = vec![0u8; GENL_SIZE];
    assert_invalid_data(nlrs::ipvs::service::read_get_service_msg(
        &mut bytes.as_slice(),
        GENL_SIZE - 1,
    ));
}

#[test]
fn ipvs_destination_shorter_than_genlmsghdr_is_rejected() {
    let bytes = vec![0u8; GENL_SIZE];
    assert_invalid_data(nlrs::ipvs::destination::read_get_destination_msg(
        &mut bytes.as_slice(),
        GENL_SIZE - 1,
    ));
}

#[test]
fn ipvs_info_shorter_than_genlmsghdr_is_rejected() {
    let bytes = vec![0u8; GENL_SIZE];
    assert_invalid_data(nlrs::ipvs::info::read_get_info_response(
        &mut bytes.as_slice(),
        GENL_SIZE - 1,
    ));
}

#[test]
fn wireguard_device_shorter_than_genlmsghdr_is_rejected() {
    let bytes = vec![0u8; GENL_SIZE];
    assert_invalid_data(nlrs::wireguard::read_get_device_response(
        &mut bytes.as_slice(),
        GENL_SIZE - 1,
    ));
}

/// attribute parser that consumes the payload and returns its length
fn attribute_payload(reader: &mut &[u8], attribute: NlAttribute) -> u16 {
    let len = attribute.len;
    *reader = &reader[len as usize..];
    len
}

fn attribute(len: u16, r#type: u16) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend(len.to_ne_bytes());
    bytes.extend(r#type.to_ne_bytes());
    bytes
}

#[test]
fn attribute_longer_than_its_container_is_rejected() {
    let mut bytes = attribute(8, 1);
    bytes.extend([0u8; 4]);
    let mut reader = bytes.as_slice();
    let mut iter = NlAttributeIter::new(&mut reader, attribute_payload, NlAttribute::SIZE);

    match iter.next() {
        Some(Err(error)) => assert_eq!(error.kind(), ErrorKind::InvalidData),
        other => panic!("expected an InvalidData error, got {other:?}"),
    }
    assert!(iter.next().is_none(), "iteration stops after a bad length");
}

fn assert_attribute_shorter_than_its_header_is_rejected(len: u16) {
    let bytes = attribute(len, 1);
    let mut reader = bytes.as_slice();
    let mut iter = NlAttributeIter::new(&mut reader, attribute_payload, NlAttribute::SIZE);

    match iter.next() {
        Some(Err(error)) => assert_eq!(error.kind(), ErrorKind::InvalidData),
        other => panic!("expected an InvalidData error, got {other:?}"),
    }
    assert!(iter.next().is_none(), "iteration stops after a bad length");
}

#[test]
fn empty_attribute_length_is_rejected() {
    assert_attribute_shorter_than_its_header_is_rejected(0);
}

#[test]
fn attribute_shorter_than_its_header_is_rejected() {
    assert_attribute_shorter_than_its_header_is_rejected(2);
}

#[test]
fn attribute_one_byte_short_of_its_header_is_rejected() {
    assert_attribute_shorter_than_its_header_is_rejected(3);
}

#[test]
fn padded_last_attribute_still_parses() {
    // 1 byte payload, padded to 8 bytes, followed by a 4 bytes empty attribute
    let mut bytes = attribute(5, 1);
    bytes.extend([7, 0, 0, 0]);
    bytes.extend(attribute(4, 2));
    let mut reader = bytes.as_slice();
    let lengths: Vec<u16> = NlAttributeIter::new(&mut reader, attribute_payload, bytes.len())
        .collect::<Result<_, _>>()
        .expect("well-formed attributes");

    assert_eq!(lengths, [1, 0]);
    assert!(reader.is_empty());
}

#[test]
fn string_attribute_without_payload_is_unparsable() {
    let mut reader: &[u8] = &[];
    assert!(matches!(read_string_attr(&mut reader, 0), Ok(None)));
}
