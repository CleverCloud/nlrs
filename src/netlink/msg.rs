// SPDX-License-Identifier: MIT
/// header of a netlink message
/// ```text
/// <------------------ 4 bytes -------------------->
/// |-----------------------------------------------|
/// |      Message length (including header)        |
/// |-----------------------------------------------|
/// |     Message type     |     Message flags      |
/// |-----------------------------------------------|
/// |           Message sequence number             |
/// |-----------------------------------------------|
/// |                 Netlink PortID                |
/// |-----------------------------------------------|
/// |                                               |
/// |                  Payload                      |
/// |_______________________________________________|
///
/// ```
#[derive(Debug, Clone, Copy)]
#[repr(C, packed)]
pub struct NlMsgHeader {
    /// length of message including header
    pub len: u32,
    /// message content type
    pub r#type: u16,
    /// additional flags
    pub flags: u16,
    /// sequence number
    pub seq: u32,
    /// sending process port id
    pub pid: u32,
}

// SAFETY: #[repr(C, packed)] with integer fields only, so every byte pattern is valid.
unsafe impl super::utils::AnyBitPattern for NlMsgHeader {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum NlMsgHeaderType {
    /// nothing
    NlmsgNoop = 1,
    /// error
    NlmsgError = 2,
    /// end of a dump
    NlmsgDone = 3,
    /// data lost
    NlmsgOverrun = 4,
}

impl NlMsgHeader {
    /// size of a [`NlMsgHeader`] in bytes
    pub const SIZE: usize = std::mem::size_of::<NlMsgHeader>();

    /// create a netlink message header with seq and pid field set
    ///
    /// len is set at [`NlMsgHeader::SIZE`]
    /// others are set to 0
    #[inline]
    pub fn new_with_seq_and_pid(seq: u32, pid: u32) -> Self {
        NlMsgHeader {
            len: Self::SIZE as u32,
            r#type: 0,
            flags: 0,
            seq,
            pid,
        }
    }

    /// set the message total length from the playload length
    ///
    /// provided length must only be the playload length
    /// as the header length is added here
    #[inline]
    pub fn set_playload_length(&mut self, mut len: usize) -> usize {
        len += Self::SIZE;

        self.len = len as u32;
        len
    }

    #[inline]
    pub fn write(&self, writer: &mut impl std::io::Write) -> Result<usize, std::io::Error> {
        super::utils::transpose_write(self, writer)
    }

    #[inline]
    pub fn read(reader: &mut impl std::io::Read) -> Result<NlMsgHeader, std::io::Error> {
        super::utils::transpose_read(reader)
    }

    /// try to parse a knowned message type, otherwise return the message type
    pub fn parse_type(&self) -> Result<NlMsgHeaderType, u16> {
        match self.r#type {
            1 => Ok(NlMsgHeaderType::NlmsgNoop),
            2 => Ok(NlMsgHeaderType::NlmsgError),
            3 => Ok(NlMsgHeaderType::NlmsgDone),
            4 => Ok(NlMsgHeaderType::NlmsgOverrun),
            _ => Err(self.r#type),
        }
    }

    /// check if the NLM_F_MULTI flag is set
    pub const fn is_multi(&self) -> bool {
        (self.flags & flags::NLM_F_MULTI) != 0
    }

    /// check if the NLM_F_MULTI flag is set
    pub const fn is_done(&self) -> bool {
        self.r#type == 3
    }
}

pub const NLMSG_MIN_TYPE: u16 = 0x10;

/// extended acknowledgement sent by the kernel with an error (`NETLINK_EXT_ACK`)
///
/// every field is `None` when the kernel did not send it, for instance when the
/// socket option is not supported or the subsystem did not describe the error
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NlExtAck {
    /// human readable error message (`NLMSGERR_ATTR_MSG`), e.g. "Unknown device type"
    pub message: Option<String>,
    /// offset in bytes of the invalid attribute in the request, header included (`NLMSGERR_ATTR_OFFS`)
    pub offset: Option<u32>,
}

#[derive(Debug)]
pub enum NlMsgHeaderParseError {
    Io(std::io::Error),
    /// error returned by the kernel: positive errno and extended acknowledgement
    ///
    /// it comes from an `NLMSG_ERROR` message, or from the status of the `NLMSG_DONE`
    /// message ending a dump that failed: the messages already returned by that dump
    /// are then incomplete.
    Netlink(i32, NlExtAck),
    DataLoss,
    /// the kernel set `NLM_F_DUMP_INTR` on a dump reply: the dumped objects
    /// changed while the dump was running, so the result is inconsistent.
    ///
    /// The messages already returned must be discarded. This error is
    /// retryable: send the same dump request again.
    DumpInterrupted,
}

impl core::fmt::Display for NlMsgHeaderParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NlMsgHeaderParseError::Io(error) => {
                write!(
                    f,
                    "io error occured while parsing netlink message header: {error}"
                )
            }
            #[cfg(target_os = "linux")]
            NlMsgHeaderParseError::Netlink(error, ext_ack) => {
                write!(
                    f,
                    "netlink socket returned an error: {}",
                    std::io::Error::from_raw_os_error(*error)
                )?;
                if let Some(message) = &ext_ack.message {
                    write!(f, ": {message}")?;
                }
                Ok(())
            }
            #[cfg(not(target_os = "linux"))]
            NlMsgHeaderParseError::Netlink(error, ext_ack) => {
                write!(f, "netlink returned an error: {error}")?;
                if let Some(message) = &ext_ack.message {
                    write!(f, ": {message}")?;
                }
                Ok(())
            }
            NlMsgHeaderParseError::DataLoss => {
                write!(f, "netlink socket returned a data loss error")
            }
            NlMsgHeaderParseError::DumpInterrupted => {
                write!(
                    f,
                    "netlink dump was interrupted and is inconsistent, retry it"
                )
            }
        }
    }
}

impl core::error::Error for NlMsgHeaderParseError {}

/// iterator over the messages of a netlink reply, each payload read by `payload_parser`
///
/// the iteration ends at `NLMSG_DONE`, at an acknowledgement, or after the first error.
/// A warning the kernel sends with a successful end of dump (`NLMSGERR_ATTR_MSG`) is
/// not reported.
pub struct NlMsgIter<'a, R: std::io::Read, O> {
    pub reader: &'a mut R,
    pub payload_parser: fn(&mut R, usize) -> O,
    /// set once an error has been returned: the iteration ends there
    pub has_parsed_error: bool,
}

impl<'a, R: std::io::Read, O> Iterator for NlMsgIter<'a, R, O> {
    type Item = Result<O, NlMsgHeaderParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.has_parsed_error {
            return None;
        }

        let item = self.next_message();
        // after an error the reader may be anywhere in a message, or at the end of a
        // truncated stream: nothing after it can be parsed, so the iteration ends
        if matches!(item, Some(Err(_))) {
            self.has_parsed_error = true;
        }
        item
    }
}

impl<'a, R: std::io::Read, O> NlMsgIter<'a, R, O> {
    pub fn new(reader: &'a mut R, payload_parser: fn(&mut R, usize) -> O) -> Self {
        Self {
            reader,
            payload_parser,
            has_parsed_error: false,
        }
    }

    /// read the next message, skipping `NLMSG_NOOP` ones
    fn next_message(&mut self) -> Option<Result<O, NlMsgHeaderParseError>> {
        loop {
            let header =
                match NlMsgHeader::read(&mut self.reader).map_err(NlMsgHeaderParseError::Io) {
                    Ok(h) => h,
                    Err(err) => return Some(Err(err)),
                };
            // checked on every message, NLMSG_NOOP included: the flag states
            // that the whole dump is inconsistent, whatever message carries it
            if header.flags & flags::NLM_F_DUMP_INTR != 0 {
                return Some(Err(NlMsgHeaderParseError::DumpInterrupted));
            }
            return match header.parse_type() {
                Err(_) => {
                    let Some(payload_len) = (header.len as usize).checked_sub(NlMsgHeader::SIZE)
                    else {
                        return Some(Err(NlMsgHeaderParseError::Io(std::io::Error::from(
                            std::io::ErrorKind::InvalidData,
                        ))));
                    };
                    Some(Ok((self.payload_parser)(self.reader, payload_len)))
                }
                Ok(NlMsgHeaderType::NlmsgDone) => {
                    // the payload is consumed whole before looking at the status, so
                    // the reader is at the next message whatever the outcome. On a
                    // complete dump, a warning sent with it (NLMSGERR_ATTR_MSG on
                    // success) has nowhere to go and is dropped
                    match read_done_payload(self.reader, &header) {
                        Ok((status, ext_ack)) => status_item(status, ext_ack),
                        Err(err) => Some(Err(NlMsgHeaderParseError::Io(err))),
                    }
                }
                Ok(NlMsgHeaderType::NlmsgOverrun) => Some(Err(NlMsgHeaderParseError::DataLoss)),
                Ok(NlMsgHeaderType::NlmsgError) => {
                    // payload is a 4 bytes error code followed by the echoed request
                    // and the extended acknowledgement, read by read_error_payload
                    if (header.len as usize)
                        .checked_sub(NlMsgHeader::SIZE + 4)
                        .is_none()
                    {
                        return Some(Err(NlMsgHeaderParseError::Io(std::io::Error::from(
                            std::io::ErrorKind::InvalidData,
                        ))));
                    }

                    // a code of 0 is an ACK message
                    match read_error_payload(self.reader, &header) {
                        Ok((code, ext_ack)) => status_item(code, ext_ack),
                        Err(err) => Some(Err(NlMsgHeaderParseError::Io(err))),
                    }
                }
                Ok(NlMsgHeaderType::NlmsgNoop) => {
                    let Some(remaining_bytes) =
                        (header.len as usize).checked_sub(NlMsgHeader::SIZE)
                    else {
                        return Some(Err(NlMsgHeaderParseError::Io(
                            std::io::ErrorKind::InvalidData.into(),
                        )));
                    };

                    if let Err(err) = super::utils::skip_n_bytes(self.reader, remaining_bytes)
                        .map_err(NlMsgHeaderParseError::Io)
                    {
                        return Some(Err(err));
                    }

                    // nothing to report, continue with the next message
                    continue;
                }
            };
        }
    }
}

/// split a status sent by the kernel into success (`None`), a positive errno, or `InvalidData`
///
/// this is the error code of an `NLMSG_ERROR` message and the status of an
/// `NLMSG_DONE` message, which the kernel sets to `0` or a negative errno.
/// `0` is a success (an acknowledgement, a complete dump) and gives `Ok(None)`,
/// so the caller decides what success means for its message. A negative errno
/// gives `Ok(Some(errno))` with `errno > 0`. The kernel never sends a positive
/// status, nor `i32::MIN` whose negation overflows: both are `InvalidData`.
fn errno_from_status(status: i32) -> Result<Option<i32>, std::io::Error> {
    if status == 0 {
        return Ok(None);
    }
    status
        .checked_neg()
        .filter(|errno| *errno > 0)
        .map(Some)
        .ok_or_else(|| std::io::ErrorKind::InvalidData.into())
}

/// the iterator item for the status of an `NLMSG_ERROR` or `NLMSG_DONE` message
///
/// `None` on success, which ends the iteration, otherwise the error the status stands for
fn status_item<O>(status: i32, ext_ack: NlExtAck) -> Option<Result<O, NlMsgHeaderParseError>> {
    let error = match errno_from_status(status) {
        Ok(None) => return None,
        Ok(Some(errno)) => NlMsgHeaderParseError::Netlink(errno, ext_ack),
        Err(err) => NlMsgHeaderParseError::Io(err),
    };
    Some(Err(error))
}

/// read the payload of an `NLMSG_ERROR` message: the error code and the extended acknowledgement
fn read_error_payload(
    reader: &mut impl std::io::Read,
    header: &NlMsgHeader,
) -> Result<(i32, NlExtAck), std::io::Error> {
    let payload_len = (header.len as usize)
        .checked_sub(NlMsgHeader::SIZE)
        .ok_or(std::io::ErrorKind::InvalidData)?;
    let mut payload = Vec::new();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(reader, payload_len as u64),
        &mut payload,
    )?;

    let err: [u8; 4] = payload
        .get(..4)
        .and_then(|err| err.try_into().ok())
        .ok_or(std::io::ErrorKind::UnexpectedEof)?;

    Ok((
        i32::from_ne_bytes(err),
        parse_ext_ack(header.flags, &payload),
    ))
}

/// read the payload of an `NLMSG_DONE` message: the dump status and the extended acknowledgement
///
/// the kernel (`netlink_dump_done()`) sends the return value of the dump callback as an
/// `int`, `0` or a negative errno, followed by the attributes if `NLM_F_ACK_TLVS` is set.
/// Unlike `NLMSG_ERROR`, there is no echoed request before them.
///
/// a message without a status reads as a status of `0`, so it ends the iteration:
/// - one without `NLM_F_MULTI`, which the netlink core always sets on the end of a dump.
///   Other senders put their own payload in such a message: nfnetlink_log ends its
///   batches with a `struct nfgenmsg`, the connector sends a `struct cn_msg`.
/// - an empty one: the audit subsystem and genetlink families (devlink, team, smc)
///   end their dumps with an empty `NLMSG_DONE`.
///
/// otherwise a payload of 1 to 3 bytes cannot hold the status and is `InvalidData`.
fn read_done_payload(
    reader: &mut impl std::io::Read,
    header: &NlMsgHeader,
) -> Result<(i32, NlExtAck), std::io::Error> {
    let payload_len = (header.len as usize)
        .checked_sub(NlMsgHeader::SIZE)
        .ok_or(std::io::ErrorKind::InvalidData)?;
    let mut payload = Vec::new();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(reader, payload_len as u64),
        &mut payload,
    )?;
    if payload.len() < payload_len {
        return Err(std::io::ErrorKind::UnexpectedEof.into());
    }
    if header.flags & flags::NLM_F_MULTI == 0 || payload.is_empty() {
        return Ok((0, NlExtAck::default()));
    }

    let (status, attrs) = payload
        .split_first_chunk()
        .ok_or(std::io::ErrorKind::InvalidData)?;
    let ext_ack = if header.flags & flags::NLM_F_ACK_TLVS != 0 {
        parse_ext_ack_attrs(attrs)
    } else {
        NlExtAck::default()
    };

    Ok((i32::from_ne_bytes(*status), ext_ack))
}

/// parse the extended acknowledgement attributes following `struct nlmsgerr`
///
/// `payload` is the whole `NLMSG_ERROR` payload: the error code, the request header,
/// the request payload unless `NLM_F_CAPPED` is set, then the attributes if `NLM_F_ACK_TLVS` is set
fn parse_ext_ack(msg_flags: u16, payload: &[u8]) -> NlExtAck {
    if msg_flags & flags::NLM_F_ACK_TLVS == 0 {
        return NlExtAck::default();
    }

    let request_len = if msg_flags & flags::NLM_F_CAPPED != 0 {
        Some(NlMsgHeader::SIZE)
    } else {
        // length of the request as echoed in the request header
        payload
            .get(4..8)
            .and_then(|len| len.try_into().ok())
            .map(|len| u32::from_ne_bytes(len) as usize)
    };
    request_len
        .and_then(|len| len.checked_add(4 + super::attr::NL_ATTR_ALIGN_TO - 1))
        .map(|end| end & !(super::attr::NL_ATTR_ALIGN_TO - 1))
        .and_then(|start| payload.get(start..))
        .map(parse_ext_ack_attrs)
        .unwrap_or_default()
}

/// parse the `NLMSGERR_ATTR_*` attributes of an extended acknowledgement
///
/// parsing stops at the first malformed attribute and keeps what came before. `attrs`
/// may be empty: the kernel sets `NLM_F_ACK_TLVS` without the attributes when they do
/// not fit in the message.
fn parse_ext_ack_attrs(mut attrs: &[u8]) -> NlExtAck {
    const NLMSGERR_ATTR_MSG: u16 = 1;
    const NLMSGERR_ATTR_OFFS: u16 = 2;

    let mut ext_ack = NlExtAck::default();
    while let Some(attr) = attrs.get(..super::attr::NlAttribute::SIZE) {
        let len = u16::from_ne_bytes([attr[0], attr[1]]) as usize;
        let r#type = u16::from_ne_bytes([attr[2], attr[3]]);
        let value = match len
            .checked_sub(super::attr::NlAttribute::SIZE)
            .and_then(|value_len| {
                attrs
                    .get(super::attr::NlAttribute::SIZE..)?
                    .get(..value_len)
            }) {
            Some(value) => value,
            None => break,
        };

        match r#type {
            NLMSGERR_ATTR_MSG => {
                let end = value.iter().position(|&b| b == 0).unwrap_or(value.len());
                ext_ack.message = Some(String::from_utf8_lossy(&value[..end]).into_owned());
            }
            NLMSGERR_ATTR_OFFS => {
                if let Ok(offset) = value.try_into() {
                    ext_ack.offset = Some(u32::from_ne_bytes(offset));
                }
            }
            _ => {}
        }

        attrs = attrs
            .get(super::attr::nl_attr_align(len)..)
            .unwrap_or_default();
    }

    ext_ack
}

pub fn validate_ack(reader: &mut impl std::io::Read) -> Result<(), NlMsgHeaderParseError> {
    fn unsued_parser(_reader: &mut impl std::io::Read, _len: usize) {}
    NlMsgIter::new(reader, unsued_parser)
        .next()
        .unwrap_or(Ok(()))
}

#[cfg(target_os = "linux")]
unsafe extern "C" {
    /* time.h */
    #[doc(hidden)]
    fn time(__timer: *const u64) -> u64;
}

/// sequence number generated with libc time function
#[inline]
#[cfg(target_os = "linux")]
pub fn generate_sequence_number() -> u32 {
    unsafe { self::time(std::ptr::null()) as u32 }
}

/// netlink message header type
pub mod types {
    /// nothing.
    pub const NLMSG_NOOP: u16 = 1;
    /// error
    pub const NLMSG_ERROR: u16 = 2;
    /// end of a dump
    pub const NLMSG_DONE: u16 = 3;
    /// data lost
    pub const NLMSG_OVERRUN: u16 = 4;
}

/// netlink message header flags
pub mod flags {
    /// request message.
    pub const NLM_F_REQUEST: u16 = 0x01;
    /// multipart message, terminated by NLMSG_DONE
    pub const NLM_F_MULTI: u16 = 0x02;
    /// reply with ack, with zero or error code
    pub const NLM_F_ACK: u16 = 0x04;
    /// receive resulting notifications
    pub const NLM_F_ECHO: u16 = 0x08;
    /// dump was inconsistent due to sequence change
    pub const NLM_F_DUMP_INTR: u16 = 0x10;
    /// dump was filtered as requested
    pub const NLM_F_DUMP_FILTERED: u16 = 0x20;

    /* modifiers to GET request */
    /// specify tree root
    pub const NLM_F_ROOT: u16 = 0x100;
    /// return all matching
    pub const NLM_F_MATCH: u16 = 0x200;
    /// atomic GET
    pub const NLM_F_ATOMIC: u16 = 0x400;
    /// dump requests
    pub const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;

    /* Modifiers to NEW request */
    /// Override existing
    pub const NLM_F_REPLACE: u16 = 0x100;
    /// Do not touch, if it exists
    pub const NLM_F_EXCL: u16 = 0x200;
    /// Create, if it does not exist
    pub const NLM_F_CREATE: u16 = 0x400;
    /// Add to end of list
    pub const NLM_F_APPEND: u16 = 0x800;

    /* Modifiers to DELETE request */
    /// do not delete recursively
    pub const NLM_F_NONREC: u16 = 0x100;
    /// Delete multiple objects
    pub const NLM_F_BULK: u16 = 0x200;

    /*Flags for ACK message */
    /// request was capped
    pub const NLM_F_CAPPED: u16 = 0x100;
    /// extended ACK TVLs were included
    pub const NLM_F_ACK_TLVS: u16 = 0x200;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    const RTM_NEWLINK: u16 = 16;

    /// a netlink message whose header declares `len` and `flags`, followed by `payload`
    fn message_with_len(r#type: u16, flags: u16, len: u32, payload: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&len.to_ne_bytes());
        bytes.extend_from_slice(&r#type.to_ne_bytes());
        bytes.extend_from_slice(&flags.to_ne_bytes());
        bytes.extend_from_slice(&0u32.to_ne_bytes()); // seq
        bytes.extend_from_slice(&0u32.to_ne_bytes()); // pid
        bytes.extend_from_slice(payload);
        bytes
    }

    /// a well-formed netlink message carrying `flags` and `payload`
    fn flagged_message(r#type: u16, flags: u16, payload: &[u8]) -> Vec<u8> {
        let len = (NlMsgHeader::SIZE + payload.len()) as u32;
        message_with_len(r#type, flags, len, payload)
    }

    /// a well-formed netlink message carrying `payload`, without flags
    fn message(r#type: u16, payload: &[u8]) -> Vec<u8> {
        flagged_message(r#type, 0, payload)
    }

    /// an NLMSG_ERROR message carrying `error` and a zeroed copy of the request header
    fn error_message(error: i32) -> Vec<u8> {
        let mut payload = error.to_ne_bytes().to_vec();
        payload.extend_from_slice(&[0u8; NlMsgHeader::SIZE]);
        message(types::NLMSG_ERROR, &payload)
    }

    fn read_payload(reader: &mut &[u8], len: usize) -> Vec<u8> {
        let mut payload = vec![0u8; len];
        reader.read_exact(&mut payload).unwrap();
        payload
    }

    fn parse(bytes: &[u8]) -> Vec<Result<Vec<u8>, NlMsgHeaderParseError>> {
        parse_with_rest(bytes).0
    }

    #[test]
    fn noop_is_skipped_before_data() {
        let mut bytes = message(types::NLMSG_NOOP, &[]);
        bytes.extend(message(NLMSG_MIN_TYPE, &[1, 2, 3, 4]));
        bytes.extend(message(types::NLMSG_DONE, &[0; 4]));

        let replies = parse(&bytes);
        assert_eq!(replies.len(), 1);
        assert!(matches!(&replies[0], Ok(payload) if payload == &[1, 2, 3, 4]));
    }

    #[test]
    fn noop_payload_is_skipped() {
        let mut bytes = message(types::NLMSG_NOOP, &[0xff; 4]);
        bytes.extend(message(NLMSG_MIN_TYPE, &[1, 2, 3, 4]));
        bytes.extend(message(types::NLMSG_DONE, &[0; 4]));

        let replies = parse(&bytes);
        assert_eq!(replies.len(), 1);
        assert!(matches!(&replies[0], Ok(payload) if payload == &[1, 2, 3, 4]));
    }

    #[test]
    fn noop_consecutive_are_skipped() {
        let mut bytes = message(types::NLMSG_NOOP, &[]);
        bytes.extend(message(types::NLMSG_NOOP, &[0xff; 8]));
        bytes.extend(message(NLMSG_MIN_TYPE, &[1, 2, 3, 4]));
        bytes.extend(message(types::NLMSG_DONE, &[0; 4]));

        let replies = parse(&bytes);
        assert_eq!(replies.len(), 1);
        assert!(matches!(&replies[0], Ok(payload) if payload == &[1, 2, 3, 4]));
    }

    #[test]
    fn noop_long_run_does_not_grow_the_stack() {
        let noop = message(types::NLMSG_NOOP, &[]);
        let mut bytes = noop.repeat(50_000);
        bytes.extend(message(NLMSG_MIN_TYPE, &[1, 2, 3, 4]));
        bytes.extend(message(types::NLMSG_DONE, &[0; 4]));

        let replies = parse(&bytes);
        assert_eq!(replies.len(), 1);
        assert!(matches!(&replies[0], Ok(payload) if payload == &[1, 2, 3, 4]));
    }

    #[test]
    fn noop_before_done_ends_iteration() {
        let mut bytes = message(types::NLMSG_NOOP, &[]);
        bytes.extend(message(types::NLMSG_DONE, &[0; 4]));

        assert!(parse(&bytes).is_empty());
    }

    #[test]
    fn noop_before_ack_validates() {
        let mut bytes = message(types::NLMSG_NOOP, &[]);
        bytes.extend(error_message(0));

        assert!(validate_ack(&mut bytes.as_slice()).is_ok());
    }

    #[test]
    fn noop_before_error_reports_error() {
        let mut bytes = message(types::NLMSG_NOOP, &[]);
        bytes.extend(error_message(-1));

        let replies = parse(&bytes);
        assert_eq!(replies.len(), 1);
        assert!(matches!(
            replies[0],
            Err(NlMsgHeaderParseError::Netlink(1, _))
        ));
    }

    #[test]
    fn noop_shorter_than_header_is_invalid_data() {
        let bytes = message_with_len(types::NLMSG_NOOP, 0, NlMsgHeader::SIZE as u32 - 1, &[]);

        let mut reader = bytes.as_slice();
        let reply = NlMsgIter::new(&mut reader, read_payload).next();
        assert!(matches!(
            reply,
            Some(Err(NlMsgHeaderParseError::Io(ref error)))
                if error.kind() == std::io::ErrorKind::InvalidData
        ));
    }

    #[test]
    fn noop_at_end_of_reader_reports_eof() {
        let bytes = message(types::NLMSG_NOOP, &[]);

        let mut reader = bytes.as_slice();
        let reply = NlMsgIter::new(&mut reader, read_payload).next();
        assert!(matches!(
            reply,
            Some(Err(NlMsgHeaderParseError::Io(ref error)))
                if error.kind() == std::io::ErrorKind::UnexpectedEof
        ));
    }

    /// the replies to an `NLMSG_ERROR` carrying `error`, followed by a data message
    fn parse_error_then_data(error: i32) -> Vec<Result<Vec<u8>, NlMsgHeaderParseError>> {
        let mut bytes = error_message(error);
        bytes.extend(message(NLMSG_MIN_TYPE, &[1, 2, 3, 4]));
        parse(&bytes)
    }

    fn assert_invalid_data(replies: &[Result<Vec<u8>, NlMsgHeaderParseError>]) {
        assert_eq!(replies.len(), 1, "iteration must stop after the error");
        assert!(
            matches!(
                &replies[0],
                Err(NlMsgHeaderParseError::Io(error))
                    if error.kind() == std::io::ErrorKind::InvalidData
            ),
            "expected an InvalidData I/O error, got {:?}",
            replies[0]
        );
    }

    #[test]
    fn error_code_whose_negation_overflows_is_invalid_data() {
        assert_invalid_data(&parse_error_then_data(i32::MIN));

        // the most negative code that can be negated is still an errno
        let replies = parse_error_then_data(i32::MIN + 1);
        assert_eq!(replies.len(), 1);
        assert!(matches!(
            replies[0],
            Err(NlMsgHeaderParseError::Netlink(i32::MAX, _))
        ));
    }

    #[test]
    fn positive_error_code_is_invalid_data() {
        for code in [1, EINVAL, i32::MAX] {
            assert_invalid_data(&parse_error_then_data(code));
            assert!(matches!(
                validate_ack(&mut error_message(code).as_slice()),
                Err(NlMsgHeaderParseError::Io(ref error))
                    if error.kind() == std::io::ErrorKind::InvalidData
            ));
        }
    }

    #[test]
    fn consistent_dump_is_complete() {
        let bytes = [
            flagged_message(RTM_NEWLINK, flags::NLM_F_MULTI, &[1; 4]),
            flagged_message(RTM_NEWLINK, flags::NLM_F_MULTI, &[2; 4]),
            flagged_message(types::NLMSG_DONE, flags::NLM_F_MULTI, &[0; 4]),
        ]
        .concat();

        let items = parse(&bytes);
        assert_eq!(items.len(), 2);
        assert!(matches!(&items[0], Ok(payload) if payload == &[1; 4]));
        assert!(matches!(&items[1], Ok(payload) if payload == &[2; 4]));
    }

    #[test]
    fn dump_intr_on_a_data_message_is_reported() {
        let bytes = [
            flagged_message(RTM_NEWLINK, flags::NLM_F_MULTI, &[1; 4]),
            flagged_message(
                RTM_NEWLINK,
                flags::NLM_F_MULTI | flags::NLM_F_DUMP_INTR,
                &[2; 4],
            ),
            flagged_message(RTM_NEWLINK, flags::NLM_F_MULTI, &[3; 4]),
            flagged_message(types::NLMSG_DONE, flags::NLM_F_MULTI, &[0; 4]),
        ]
        .concat();

        let items = parse(&bytes);
        assert_eq!(items.len(), 2, "iteration must stop after the error");
        assert!(matches!(&items[0], Ok(payload) if payload == &[1; 4]));
        assert!(matches!(
            items[1],
            Err(NlMsgHeaderParseError::DumpInterrupted)
        ));
    }

    #[test]
    fn dump_intr_on_done_is_reported() {
        let bytes = [
            flagged_message(RTM_NEWLINK, flags::NLM_F_MULTI, &[1; 4]),
            flagged_message(RTM_NEWLINK, flags::NLM_F_MULTI, &[2; 4]),
            flagged_message(
                types::NLMSG_DONE,
                flags::NLM_F_MULTI | flags::NLM_F_DUMP_INTR,
                &[0; 4],
            ),
        ]
        .concat();

        let items = parse(&bytes);
        assert_eq!(items.len(), 3);
        assert!(matches!(&items[0], Ok(payload) if payload == &[1; 4]));
        assert!(matches!(&items[1], Ok(payload) if payload == &[2; 4]));
        assert!(matches!(
            items[2],
            Err(NlMsgHeaderParseError::DumpInterrupted)
        ));
    }

    #[test]
    fn dump_intr_on_a_noop_is_reported() {
        let bytes = [
            flagged_message(RTM_NEWLINK, flags::NLM_F_MULTI, &[1; 4]),
            flagged_message(
                types::NLMSG_NOOP,
                flags::NLM_F_MULTI | flags::NLM_F_DUMP_INTR,
                &[],
            ),
            flagged_message(RTM_NEWLINK, flags::NLM_F_MULTI, &[2; 4]),
            flagged_message(types::NLMSG_DONE, flags::NLM_F_MULTI, &[0; 4]),
        ]
        .concat();

        let items = parse(&bytes);
        assert_eq!(items.len(), 2, "iteration must stop after the error");
        assert!(matches!(&items[0], Ok(payload) if payload == &[1; 4]));
        assert!(matches!(
            items[1],
            Err(NlMsgHeaderParseError::DumpInterrupted)
        ));
    }

    const NLMSGERR_ATTR_MSG: u16 = 1;
    const NLMSGERR_ATTR_OFFS: u16 = 2;
    const EINVAL: i32 = 22;

    /// a request as the kernel echoes it: a header claiming `len` bytes, then `payload`
    fn request(len: u32, payload: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&len.to_ne_bytes());
        bytes.extend_from_slice(&RTM_NEWLINK.to_ne_bytes());
        let flags =
            flags::NLM_F_REQUEST | flags::NLM_F_ACK | flags::NLM_F_EXCL | flags::NLM_F_CREATE;
        bytes.extend_from_slice(&flags.to_ne_bytes());
        bytes.extend_from_slice(&1u32.to_ne_bytes()); // seq
        bytes.extend_from_slice(&0u32.to_ne_bytes()); // pid
        bytes.extend_from_slice(payload);
        bytes
    }

    /// an `NLMSG_ERROR` message: `-errno`, the echoed request, then the raw attribute bytes
    fn ext_ack_error_message(flags: u16, errno: i32, request: &[u8], attrs: &[u8]) -> Vec<u8> {
        let mut payload = (-errno).to_ne_bytes().to_vec();
        payload.extend_from_slice(request);
        payload.resize(super::super::attr::nl_attr_align(payload.len()), 0);
        payload.extend_from_slice(attrs);

        let mut bytes = Vec::new();
        bytes.extend_from_slice(&((NlMsgHeader::SIZE + payload.len()) as u32).to_ne_bytes());
        bytes.extend_from_slice(&types::NLMSG_ERROR.to_ne_bytes());
        bytes.extend_from_slice(&flags.to_ne_bytes());
        bytes.extend_from_slice(&1u32.to_ne_bytes());
        bytes.extend_from_slice(&0u32.to_ne_bytes());
        bytes.extend_from_slice(&payload);
        bytes
    }

    /// one attribute, padded to 4 bytes
    fn attr(r#type: u16, value: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&((4 + value.len()) as u16).to_ne_bytes());
        bytes.extend_from_slice(&r#type.to_ne_bytes());
        bytes.extend_from_slice(value);
        bytes.resize(super::super::attr::nl_attr_align(bytes.len()), 0);
        bytes
    }

    fn ext_ack_of(bytes: &[u8]) -> (i32, NlExtAck) {
        let mut reader = bytes;
        match validate_ack(&mut reader) {
            Err(NlMsgHeaderParseError::Netlink(errno, ext_ack)) => {
                assert!(reader.is_empty(), "{} bytes left unread", reader.len());
                (errno, ext_ack)
            }
            other => panic!("expected a netlink error, got {other:?}"),
        }
    }

    #[test]
    fn capped_error_carries_extended_ack_message_and_offset() {
        let mut attrs = attr(NLMSGERR_ATTR_MSG, b"Invalid MTU\0");
        attrs.extend(attr(NLMSGERR_ATTR_OFFS, &36u32.to_ne_bytes()));
        let bytes = ext_ack_error_message(
            flags::NLM_F_CAPPED | flags::NLM_F_ACK_TLVS,
            EINVAL,
            &request(40, &[]),
            &attrs,
        );

        let (errno, ext_ack) = ext_ack_of(&bytes);
        assert_eq!(errno, EINVAL);
        assert_eq!(
            ext_ack,
            NlExtAck {
                message: Some("Invalid MTU".to_string()),
                offset: Some(36),
            }
        );
        #[cfg(target_os = "linux")]
        assert!(
            NlMsgHeaderParseError::Netlink(errno, ext_ack)
                .to_string()
                .ends_with("(os error 22): Invalid MTU")
        );
    }

    #[test]
    fn uncapped_error_skips_the_echoed_request_before_extended_ack() {
        // 22 bytes of request: the attributes start at the next 4-byte boundary
        let bytes = ext_ack_error_message(
            flags::NLM_F_ACK_TLVS,
            EINVAL,
            &request(22, &[0xaa; 6]),
            &attr(NLMSGERR_ATTR_MSG, b"Unknown device type\0"),
        );

        let (errno, ext_ack) = ext_ack_of(&bytes);
        assert_eq!(errno, EINVAL);
        assert_eq!(ext_ack.message.as_deref(), Some("Unknown device type"));
        assert_eq!(ext_ack.offset, None);
    }

    #[test]
    fn error_without_ack_tlvs_has_no_extended_ack() {
        let mut bytes = ext_ack_error_message(
            0,
            EINVAL,
            &request(16, &[]),
            &attr(NLMSGERR_ATTR_MSG, b"ignored\0"),
        );
        let message_len = bytes.len();
        bytes.extend_from_slice(b"next");

        let mut reader = &bytes[..];
        match validate_ack(&mut reader) {
            Err(NlMsgHeaderParseError::Netlink(EINVAL, ext_ack)) => {
                assert_eq!(ext_ack, NlExtAck::default())
            }
            other => panic!("expected a netlink error, got {other:?}"),
        }
        assert_eq!(
            reader, b"next",
            "the {message_len} bytes message is consumed"
        );
    }

    #[test]
    fn malformed_extended_ack_keeps_what_was_parsed() {
        // an attribute shorter than its own header, then one longer than the message
        for len in [2u16, 0xff] {
            let mut attrs = attr(NLMSGERR_ATTR_MSG, b"first\0");
            attrs.extend_from_slice(&len.to_ne_bytes());
            attrs.extend_from_slice(&9u16.to_ne_bytes());
            let bytes = ext_ack_error_message(
                flags::NLM_F_CAPPED | flags::NLM_F_ACK_TLVS,
                EINVAL,
                &request(16, &[]),
                &attrs,
            );

            let (errno, ext_ack) = ext_ack_of(&bytes);
            assert_eq!(errno, EINVAL);
            assert_eq!(ext_ack.message.as_deref(), Some("first"));
        }

        // an echoed request length past the end of the message
        let bytes = ext_ack_error_message(
            flags::NLM_F_ACK_TLVS,
            EINVAL,
            &request(u32::MAX, &[]),
            &attr(NLMSGERR_ATTR_MSG, b"unreachable\0"),
        );
        assert_eq!(ext_ack_of(&bytes), (EINVAL, NlExtAck::default()));
    }

    /// an `NLMSG_DONE` message ending a dump: `status`, then the raw attribute bytes
    fn done_message(flags: u16, status: i32, attrs: &[u8]) -> Vec<u8> {
        let mut payload = status.to_ne_bytes().to_vec();
        payload.extend_from_slice(attrs);
        flagged_message(types::NLMSG_DONE, flags::NLM_F_MULTI | flags, &payload)
    }

    /// a dump message, then `done`, then a message that must stay unread
    fn dump_ending_with(done: &[u8]) -> Vec<u8> {
        [
            flagged_message(RTM_NEWLINK, flags::NLM_F_MULTI, &[1; 4]),
            done.to_vec(),
            NEXT_MESSAGE.to_vec(),
        ]
        .concat()
    }

    const NEXT_MESSAGE: &[u8] = b"next";

    /// the replies to `bytes` and what is left in the reader after the iteration
    fn parse_with_rest(bytes: &[u8]) -> (Vec<Result<Vec<u8>, NlMsgHeaderParseError>>, Vec<u8>) {
        let mut reader = bytes;
        let replies = NlMsgIter::new(&mut reader, read_payload).collect();
        (replies, reader.to_vec())
    }

    #[test]
    fn done_with_status_zero_ends_the_dump() {
        let (replies, rest) = parse_with_rest(&dump_ending_with(&done_message(0, 0, &[])));

        assert_eq!(replies.len(), 1);
        assert!(matches!(&replies[0], Ok(payload) if payload == &[1; 4]));
        assert_eq!(rest, NEXT_MESSAGE, "the NLMSG_DONE payload is consumed");
    }

    #[test]
    fn done_with_an_error_status_reports_it_with_the_extended_ack() {
        let mut attrs = attr(NLMSGERR_ATTR_MSG, b"Invalid header for link dump\0");
        attrs.extend(attr(NLMSGERR_ATTR_OFFS, &16u32.to_ne_bytes()));
        let done = done_message(flags::NLM_F_ACK_TLVS, -EINVAL, &attrs);

        let (replies, rest) = parse_with_rest(&dump_ending_with(&done));
        assert_eq!(replies.len(), 2, "iteration must stop after the error");
        assert!(matches!(&replies[0], Ok(payload) if payload == &[1; 4]));
        match &replies[1] {
            Err(NlMsgHeaderParseError::Netlink(errno, ext_ack)) => {
                assert_eq!(*errno, EINVAL);
                assert_eq!(
                    ext_ack,
                    &NlExtAck {
                        message: Some("Invalid header for link dump".to_string()),
                        offset: Some(16),
                    }
                );
            }
            other => panic!("expected a netlink error, got {other:?}"),
        }
        assert_eq!(rest, NEXT_MESSAGE, "the NLMSG_DONE payload is consumed");
    }

    #[test]
    fn done_with_ack_tlvs_but_no_attribute_has_an_empty_extended_ack() {
        // the kernel sets the flag without the attributes when they do not fit
        let done = done_message(flags::NLM_F_ACK_TLVS, -EINVAL, &[]);

        let (replies, rest) = parse_with_rest(&done);
        assert_eq!(replies.len(), 1);
        assert!(matches!(
            &replies[0],
            Err(NlMsgHeaderParseError::Netlink(EINVAL, ext_ack)) if ext_ack == &NlExtAck::default()
        ));
        assert!(rest.is_empty());
    }

    #[test]
    fn done_without_ack_tlvs_ignores_the_attributes() {
        let done = done_message(0, -EINVAL, &attr(NLMSGERR_ATTR_MSG, b"ignored\0"));

        let (replies, rest) = parse_with_rest(&dump_ending_with(&done));
        assert_eq!(replies.len(), 2);
        assert!(matches!(
            &replies[1],
            Err(NlMsgHeaderParseError::Netlink(EINVAL, ext_ack)) if ext_ack == &NlExtAck::default()
        ));
        assert_eq!(rest, NEXT_MESSAGE, "the NLMSG_DONE payload is consumed");
    }

    #[test]
    fn done_with_a_warning_on_success_ends_the_dump() {
        let done = done_message(
            flags::NLM_F_ACK_TLVS,
            0,
            &attr(NLMSGERR_ATTR_MSG, b"a warning\0"),
        );

        let (replies, rest) = parse_with_rest(&dump_ending_with(&done));
        assert_eq!(replies.len(), 1);
        assert!(matches!(&replies[0], Ok(payload) if payload == &[1; 4]));
        assert_eq!(rest, NEXT_MESSAGE, "the NLMSG_DONE payload is consumed");
    }

    #[test]
    fn done_without_nlm_f_multi_ends_the_iteration_whatever_its_payload() {
        // nfnetlink_log ends its batches with a struct nfgenmsg holding the group,
        // which would read as a positive or a negative status
        for payload in [[0, 0, 0, 5], [0, 0, 0x81, 0x81]] {
            let done = flagged_message(types::NLMSG_DONE, 0, &payload);

            let (replies, rest) = parse_with_rest(&dump_ending_with(&done));
            assert_eq!(replies.len(), 1, "{payload:?}");
            assert!(matches!(&replies[0], Ok(payload) if payload == &[1; 4]));
            assert_eq!(rest, NEXT_MESSAGE, "the NLMSG_DONE payload is consumed");
        }
    }

    #[test]
    fn done_with_an_empty_payload_ends_the_dump() {
        // the audit subsystem and genetlink families (devlink, team, smc) end their dumps
        // this way
        let done = flagged_message(types::NLMSG_DONE, flags::NLM_F_MULTI, &[]);

        let (replies, rest) = parse_with_rest(&dump_ending_with(&done));
        assert_eq!(replies.len(), 1);
        assert!(matches!(&replies[0], Ok(payload) if payload == &[1; 4]));
        assert_eq!(rest, NEXT_MESSAGE);
    }

    #[test]
    fn done_shorter_than_its_status_is_invalid_data() {
        for len in 1..4 {
            let done = flagged_message(types::NLMSG_DONE, flags::NLM_F_MULTI, &[0xff; 3][..len]);

            let (replies, rest) = parse_with_rest(&[done, NEXT_MESSAGE.to_vec()].concat());
            assert_invalid_data(&replies);
            assert_eq!(rest, NEXT_MESSAGE, "the NLMSG_DONE payload is consumed");
        }
    }

    #[test]
    fn done_status_that_is_not_an_errno_is_invalid_data() {
        let (replies, rest) = parse_with_rest(&done_message(0, i32::MIN, &[]));
        assert_invalid_data(&replies);
        assert!(rest.is_empty());
    }

    #[test]
    fn done_cut_short_by_the_end_of_the_reader_is_eof() {
        let done = message_with_len(
            types::NLMSG_DONE,
            flags::NLM_F_MULTI,
            NlMsgHeader::SIZE as u32 + 8,
            &0i32.to_ne_bytes(),
        );

        let replies = parse(&done);
        assert_eq!(replies.len(), 1);
        assert!(matches!(
            &replies[0],
            Err(NlMsgHeaderParseError::Io(error))
                if error.kind() == std::io::ErrorKind::UnexpectedEof
        ));
    }

    #[test]
    fn done_shorter_than_header_is_invalid_data() {
        let done = message_with_len(
            types::NLMSG_DONE,
            flags::NLM_F_MULTI,
            NlMsgHeader::SIZE as u32 - 1,
            &[],
        );

        assert_invalid_data(&parse(&[done, NEXT_MESSAGE.to_vec()].concat()));
    }

    #[test]
    fn iteration_ends_after_any_error() {
        let data = message(NLMSG_MIN_TYPE, &[1, 2, 3, 4]);
        let cases = [
            ("header cut short", data[..8].to_vec()),
            ("error payload cut short", error_message(-1)[..18].to_vec()),
            (
                "noop payload cut short",
                message(types::NLMSG_NOOP, &[0; 8])[..20].to_vec(),
            ),
            (
                "noop shorter than header",
                message_with_len(types::NLMSG_NOOP, 0, NlMsgHeader::SIZE as u32 - 1, &[]),
            ),
            ("overrun", message(types::NLMSG_OVERRUN, &[])),
        ];

        for (case, bytes) in cases {
            let bytes = [data.clone(), bytes].concat();
            let mut reader = bytes.as_slice();
            // bounded, so a regression fails instead of looping forever
            let replies: Vec<_> = NlMsgIter::new(&mut reader, read_payload).take(5).collect();
            assert_eq!(
                replies.len(),
                2,
                "{case}: iteration must stop after the error"
            );
            assert!(matches!(&replies[0], Ok(payload) if payload == &[1, 2, 3, 4]));
            assert!(replies[1].is_err(), "{case}: got {:?}", replies[1]);
        }
    }
}
