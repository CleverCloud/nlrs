// SPDX-License-Identifier: MIT
/// header of a netlink message
/// ```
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

#[derive(Debug)]
pub enum NlMsgHeaderParseError {
    Io(std::io::Error),
    Netlink(i32),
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
            NlMsgHeaderParseError::Netlink(error) => write!(
                f,
                "netlink socket returned an error: {}",
                std::io::Error::from_raw_os_error(*error)
            ),
            #[cfg(not(target_os = "linux"))]
            NlMsgHeaderParseError::Netlink(error) => {
                write!(f, "netlink returned an error: {error}")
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

pub struct NlMsgIter<'a, R: std::io::Read, O> {
    pub reader: &'a mut R,
    pub payload_parser: fn(&mut R, usize) -> O,
    pub has_parsed_error: bool,
}

impl<'a, R: std::io::Read, O> NlMsgIter<'a, R, O> {
    pub fn new(reader: &'a mut R, payload_parser: fn(&mut R, usize) -> O) -> Self {
        Self {
            reader,
            payload_parser,
            has_parsed_error: false,
        }
    }
}

impl<'a, R: std::io::Read, O> Iterator for NlMsgIter<'a, R, O> {
    type Item = Result<O, NlMsgHeaderParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.has_parsed_error {
            return None;
        }

        loop {
            let header =
                match NlMsgHeader::read(&mut self.reader).map_err(NlMsgHeaderParseError::Io) {
                    Ok(h) => h,
                    Err(err) => return Some(Err(err)),
                };
            // checked on every message, NLMSG_NOOP included: the flag states
            // that the whole dump is inconsistent, whatever message carries it
            if header.flags & flags::NLM_F_DUMP_INTR != 0 {
                self.has_parsed_error = true;
                return Some(Err(NlMsgHeaderParseError::DumpInterrupted));
            }
            return match header.parse_type() {
                Err(_) => {
                    let Some(payload_len) = (header.len as usize).checked_sub(NlMsgHeader::SIZE)
                    else {
                        self.has_parsed_error = true;
                        return Some(Err(NlMsgHeaderParseError::Io(std::io::Error::from(
                            std::io::ErrorKind::InvalidData,
                        ))));
                    };
                    Some(Ok((self.payload_parser)(self.reader, payload_len)))
                }
                Ok(NlMsgHeaderType::NlmsgDone) => None,
                Ok(NlMsgHeaderType::NlmsgOverrun) => Some(Err(NlMsgHeaderParseError::DataLoss)),
                Ok(NlMsgHeaderType::NlmsgError) => {
                    // payload is a 4 bytes error code followed by the bytes skipped below
                    let Some(remaining_bytes) =
                        (header.len as usize).checked_sub(NlMsgHeader::SIZE + 4)
                    else {
                        self.has_parsed_error = true;
                        return Some(Err(NlMsgHeaderParseError::Io(std::io::Error::from(
                            std::io::ErrorKind::InvalidData,
                        ))));
                    };

                    let mut err = [0u8; 4];
                    if let Err(err) = self
                        .reader
                        .read(&mut err)
                        .map_err(NlMsgHeaderParseError::Io)
                    {
                        return Some(Err(err));
                    }
                    let err = i32::from_le_bytes(err);

                    if let Err(err) = super::utils::skip_n_bytes(self.reader, remaining_bytes)
                        .map_err(NlMsgHeaderParseError::Io)
                    {
                        return Some(Err(err));
                    }

                    if err != 0 {
                        self.has_parsed_error = true;
                        Some(Err(NlMsgHeaderParseError::Netlink(-err)))
                    } else {
                        // ACK message
                        None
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
        let mut payload = error.to_le_bytes().to_vec();
        payload.extend_from_slice(&[0u8; NlMsgHeader::SIZE]);
        message(types::NLMSG_ERROR, &payload)
    }

    fn read_payload(reader: &mut &[u8], len: usize) -> Vec<u8> {
        let mut payload = vec![0u8; len];
        reader.read_exact(&mut payload).unwrap();
        payload
    }

    fn parse(bytes: &[u8]) -> Vec<Result<Vec<u8>, NlMsgHeaderParseError>> {
        let mut reader = bytes;
        NlMsgIter::new(&mut reader, read_payload).collect()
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
        assert!(matches!(replies[0], Err(NlMsgHeaderParseError::Netlink(1))));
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
}
