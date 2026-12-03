// SPDX-License-Identifier: MIT
/// basic element of a netlink message playload
#[derive(Debug)]
#[repr(C, packed)]
pub struct NlAttribute {
    pub len: u16,
    pub r#type: u16,
}

// SAFETY: #[repr(C, packed)] with integer fields only, so every byte pattern is valid.
unsafe impl super::utils::AnyBitPattern for NlAttribute {}

impl NlAttribute {
    /// size of a [`NlAttribute`] in bytes
    pub const SIZE: usize = std::mem::size_of::<NlAttribute>();

    #[inline]
    pub fn write(&self, writer: &mut impl std::io::Write) -> Result<usize, std::io::Error> {
        super::utils::transpose_write(self, writer)
    }

    #[inline]
    pub fn read(reader: &mut impl std::io::Read) -> Result<NlAttribute, std::io::Error> {
        super::utils::transpose_read(reader)
    }
}

/// netlink attibutes are aligned with 4 bytes
pub const NL_ATTR_ALIGN_TO: usize = 4;

/// nested flag on an attribute type
pub const NLA_F_NESTED: u16 = 1 << 15;

/// apply [`NLA_F_NESTED`] to a netlink attribute type
#[inline]
pub const fn nl_nest(r#type: u16) -> u16 {
    r#type | NLA_F_NESTED
}

/// compute the 'real' len of an attribute by adding the right padding to the len
#[inline]
pub const fn nl_attr_align(len: usize) -> usize {
    (len + NL_ATTR_ALIGN_TO - 1) & !(NL_ATTR_ALIGN_TO - 1)
}

/// helper that correctly align after an attribute was written
#[inline]
pub fn nl_attr_align_writer(
    writer: &mut impl std::io::Write,
    written_bytes: usize,
) -> Result<usize, std::io::Error> {
    let zeroed = [0u8; NL_ATTR_ALIGN_TO];
    let alignement = nl_attr_align(written_bytes);
    let padding = alignement - written_bytes;

    _ = writer.write(&zeroed[0..padding])?;

    Ok(padding)
}

/// helper to set the length of an attribute with alignement
#[inline]
pub const fn set_attr_length_aligned(len: usize) -> usize {
    nl_attr_align(NlAttribute::SIZE + len)
}

/// helper to set the length of a string attribute with alignement
#[inline]
pub const fn set_string_length_aligned(len: usize) -> usize {
    // c string end with '\0'
    set_attr_length_aligned(len + 1)
}

/// helper to set the length of an ip address attribute with alignement
#[inline]
pub const fn set_ip_address_attr_length_aligned(ip_address: &std::net::IpAddr) -> usize {
    if ip_address.is_ipv4() {
        set_attr_length_aligned(4)
    } else {
        set_attr_length_aligned(16)
    }
}

#[inline]
/// helper to set the length of an attribute
pub const fn set_attr_length(len: usize) -> usize {
    NlAttribute::SIZE + len
}

#[inline]
/// helper to set the length of a string attribute
pub const fn set_string_attr_length(len: usize) -> usize {
    // c string end with '\0'
    set_attr_length(len + 1)
}

/// helper to set the length of an ip address attribute
#[inline]
pub const fn set_ip_address_attr_length(ip_address: &std::net::IpAddr) -> usize {
    if ip_address.is_ipv4() {
        set_attr_length(4)
    } else {
        set_attr_length(16)
    }
}

/// try to write an u8
pub fn write_u8_attr(
    writer: &mut impl std::io::Write,
    r#type: u16,
    value: u8,
) -> Result<usize, std::io::Error> {
    let mut written_bytes = 0;
    let attr = NlAttribute {
        len: set_attr_length(1) as u16,
        r#type,
    };

    written_bytes += attr.write(writer)?;
    written_bytes += writer.write(&u8::to_ne_bytes(value))?;

    written_bytes += nl_attr_align_writer(writer, written_bytes)?;

    Ok(written_bytes)
}

/// try to write an u16 in host byte order
pub fn write_u16_attr(
    writer: &mut impl std::io::Write,
    r#type: u16,
    value: u16,
) -> Result<usize, std::io::Error> {
    let mut written_bytes = 0;
    let attr = NlAttribute {
        len: set_attr_length(2) as u16,
        r#type,
    };

    written_bytes += attr.write(writer)?;
    written_bytes += writer.write(&u16::to_ne_bytes(value))?;

    written_bytes += nl_attr_align_writer(writer, written_bytes)?;

    Ok(written_bytes)
}

/// try to write an u16 (big-endian)
pub fn write_be_u16_attr(
    writer: &mut impl std::io::Write,
    r#type: u16,
    value: u16,
) -> Result<usize, std::io::Error> {
    let mut written_bytes = 0;
    let attr = NlAttribute {
        len: set_attr_length(2) as u16,
        r#type,
    };

    written_bytes += attr.write(writer)?;
    written_bytes += writer.write(&value.to_be_bytes())?;

    written_bytes += nl_attr_align_writer(writer, written_bytes)?;

    Ok(written_bytes)
}

/// try to write an u32 in host byte order
pub fn write_u32_attr(
    writer: &mut impl std::io::Write,
    r#type: u16,
    value: u32,
) -> Result<usize, std::io::Error> {
    let mut written_bytes = 0;
    let attr = NlAttribute {
        len: set_attr_length(4) as u16,
        r#type,
    };

    written_bytes += attr.write(writer)?;
    written_bytes += writer.write(&u32::to_ne_bytes(value))?;

    written_bytes += nl_attr_align_writer(writer, written_bytes)?;

    Ok(written_bytes)
}

/// try to write an u64 in host byte order
pub fn write_u64_attr(
    writer: &mut impl std::io::Write,
    r#type: u16,
    value: u64,
) -> Result<usize, std::io::Error> {
    let mut written_bytes = 0;
    let attr = NlAttribute {
        len: set_attr_length(8) as u16,
        r#type,
    };

    written_bytes += attr.write(writer)?;
    written_bytes += writer.write(&u64::to_ne_bytes(value))?;

    written_bytes += nl_attr_align_writer(writer, written_bytes)?;

    Ok(written_bytes)
}

/// try to write an u128 in host byte order
pub fn write_u128_attr(
    writer: &mut impl std::io::Write,
    r#type: u16,
    value: u128,
) -> Result<usize, std::io::Error> {
    let mut written_bytes = 0;
    let attr = NlAttribute {
        len: set_attr_length(16) as u16,
        r#type,
    };

    written_bytes += attr.write(writer)?;
    written_bytes += writer.write(&u128::to_ne_bytes(value))?;

    written_bytes += nl_attr_align_writer(writer, written_bytes)?;

    Ok(written_bytes)
}

/// try to write an i32 in host byte order
pub fn write_i32_attr(
    writer: &mut impl std::io::Write,
    r#type: u16,
    value: i32,
) -> Result<usize, std::io::Error> {
    let mut written_bytes = 0;
    let attr = NlAttribute {
        len: set_attr_length(4) as u16,
        r#type,
    };

    written_bytes += attr.write(writer)?;
    written_bytes += writer.write(&i32::to_ne_bytes(value))?;

    written_bytes += nl_attr_align_writer(writer, written_bytes)?;

    Ok(written_bytes)
}

/// try to write a sized array
pub fn write_array_attr<const N: usize>(
    writer: &mut impl std::io::Write,
    r#type: u16,
    value: [u8; N],
) -> Result<usize, std::io::Error> {
    let mut written_bytes = 0;
    let attr = NlAttribute {
        len: set_attr_length(N) as u16,
        r#type,
    };

    written_bytes += attr.write(writer)?;
    written_bytes += writer.write(&value)?;

    written_bytes += nl_attr_align_writer(writer, written_bytes)?;

    Ok(written_bytes)
}

/// try to write a byte slice
pub fn write_slice_attr(
    writer: &mut impl std::io::Write,
    r#type: u16,
    value: &[u8],
) -> Result<usize, std::io::Error> {
    let mut written_bytes = 0;
    let attr = NlAttribute {
        len: set_attr_length(value.len()) as u16,
        r#type,
    };

    written_bytes += attr.write(writer)?;
    written_bytes += writer.write(value)?;

    written_bytes += nl_attr_align_writer(writer, written_bytes)?;

    Ok(written_bytes)
}

/// try to write a string
pub fn write_string_attr(
    writer: &mut impl std::io::Write,
    r#type: u16,
    str: &str,
) -> Result<usize, std::io::Error> {
    let mut written_bytes = 0;
    let attr = NlAttribute {
        len: set_string_attr_length(str.len()) as u16,
        r#type,
    };

    written_bytes += attr.write(writer)?;
    written_bytes += writer.write(str.as_bytes())?;
    written_bytes += writer.write(b"\0")?;

    written_bytes += nl_attr_align_writer(writer, written_bytes)?;

    Ok(written_bytes)
}

/// try to write an ip v4 address
pub fn write_ip4_address_attr(
    writer: &mut impl std::io::Write,
    r#type: u16,
    ip_address: &std::net::Ipv4Addr,
) -> Result<usize, std::io::Error> {
    let mut written_bytes = 0;

    let attr = NlAttribute {
        len: set_attr_length(4) as u16,
        r#type,
    };

    written_bytes += attr.write(writer)?;
    written_bytes += writer.write(&ip_address.octets())?;

    written_bytes += nl_attr_align_writer(writer, written_bytes)?;

    Ok(written_bytes)
}

/// try to write an ip v6 address
pub fn write_ip6_address_attr(
    writer: &mut impl std::io::Write,
    r#type: u16,
    ip_address: &std::net::Ipv6Addr,
) -> Result<usize, std::io::Error> {
    let mut written_bytes = 0;

    let attr = NlAttribute {
        len: set_attr_length(16) as u16,
        r#type,
    };

    written_bytes += attr.write(writer)?;
    written_bytes += writer.write(&ip_address.octets())?;

    written_bytes += nl_attr_align_writer(writer, written_bytes)?;

    Ok(written_bytes)
}

/// try to write an ip address
#[inline]
pub fn write_ip_address_attr(
    writer: &mut impl std::io::Write,
    r#type: u16,
    ip_address: &std::net::IpAddr,
) -> Result<usize, std::io::Error> {
    match ip_address {
        std::net::IpAddr::V4(ipv4_addr) => write_ip4_address_attr(writer, r#type, ipv4_addr),
        std::net::IpAddr::V6(ipv6_addr) => write_ip6_address_attr(writer, r#type, ipv6_addr),
    }
}

/// util to skip the correct amount of bytes when a parser failed
pub fn recover_read<R: std::io::Read, O, E: From<std::io::Error>>(
    reader: &mut R,
    len: usize,
    parser: fn(&mut R, usize) -> Result<Option<O>, std::io::Error>,
    parse_error: E,
) -> Result<O, E> {
    match (parser)(reader, len)? {
        Some(result) => Ok(result),
        None => {
            super::utils::skip_n_bytes(reader, len)?;
            Err(parse_error)
        }
    }
}

/// try to read an u8, does not read bytes otherwise
pub fn read_u8_attr(
    reader: &mut impl std::io::Read,
    len: usize,
) -> Result<Option<u8>, std::io::Error> {
    if len == 1 {
        let mut buff = [0u8; 1];
        reader.read_exact(&mut buff)?;
        Ok(Some(buff[0]))
    } else {
        Ok(None)
    }
}

/// try to read an u16 in host byte order, does not read bytes otherwise
pub fn read_u16_attr(
    reader: &mut impl std::io::Read,
    len: usize,
) -> Result<Option<u16>, std::io::Error> {
    if len == 2 {
        let mut buff = [0u8; 2];
        reader.read_exact(&mut buff)?;
        Ok(Some(u16::from_ne_bytes(buff)))
    } else {
        Ok(None)
    }
}

/// try to read a u16 (big-endian), does not read bytes otherwise
pub fn read_be_u16_attr(
    reader: &mut impl std::io::Read,
    len: usize,
) -> Result<Option<u16>, std::io::Error> {
    if len == 2 {
        let mut buff = [0u8; 2];
        reader.read_exact(&mut buff)?;
        Ok(Some(u16::from_be_bytes(buff)))
    } else {
        Ok(None)
    }
}

/// try to read an u32 in host byte order, does not read bytes otherwise
pub fn read_u32_attr(
    reader: &mut impl std::io::Read,
    len: usize,
) -> Result<Option<u32>, std::io::Error> {
    if len == 4 {
        let mut buff = [0u8; 4];
        reader.read_exact(&mut buff)?;
        Ok(Some(u32::from_ne_bytes(buff)))
    } else {
        Ok(None)
    }
}

/// try to read an i32 in host byte order, does not read bytes otherwise
pub fn read_i32_attr(
    reader: &mut impl std::io::Read,
    len: usize,
) -> Result<Option<i32>, std::io::Error> {
    if len == 4 {
        let mut buff = [0u8; 4];
        reader.read_exact(&mut buff)?;
        Ok(Some(i32::from_ne_bytes(buff)))
    } else {
        Ok(None)
    }
}

/// try to read a u64 in host byte order, does not read bytes otherwise
pub fn read_u64_attr(
    reader: &mut impl std::io::Read,
    len: usize,
) -> Result<Option<u64>, std::io::Error> {
    if len == 8 {
        let mut buff = [0u8; 8];
        reader.read_exact(&mut buff)?;
        Ok(Some(u64::from_ne_bytes(buff)))
    } else {
        Ok(None)
    }
}

/// try to read a u128 in host byte order, does not read bytes otherwise
pub fn read_u128_attr(
    reader: &mut impl std::io::Read,
    len: usize,
) -> Result<Option<u128>, std::io::Error> {
    if len == 16 {
        let mut buff = [0u8; 16];
        reader.read_exact(&mut buff)?;
        Ok(Some(u128::from_ne_bytes(buff)))
    } else {
        Ok(None)
    }
}

/// try to read a fixed sized array, does not read bytes otherwise
pub fn read_array_attr<const N: usize>(
    reader: &mut impl std::io::Read,
    len: usize,
) -> Result<Option<[u8; N]>, std::io::Error> {
    if len == N {
        let mut array = [0u8; N];
        reader.read_exact(&mut array)?;
        Ok(Some(array))
    } else {
        Ok(None)
    }
}

/// try to read an dynamic array, does not read bytes otherwise
pub fn read_vec_attr(
    reader: &mut impl std::io::Read,
    len: usize,
) -> Result<Vec<u8>, std::io::Error> {
    let mut res = vec![0; len];
    reader.read_exact(&mut res)?;
    Ok(res)
}

/// try to read an ip v4 address, does not read bytes otherwise
pub fn read_ip4_address_attr(
    reader: &mut impl std::io::Read,
    len: usize,
) -> Result<Option<std::net::Ipv4Addr>, std::io::Error> {
    if len == 4 {
        let mut buff = [0u8; 4];
        reader.read_exact(&mut buff)?;
        Ok(Some(std::net::Ipv4Addr::from(buff)))
    } else {
        Ok(None)
    }
}

/// try to read an ip v6 address, does not read bytes otherwise
pub fn read_ip6_address_attr(
    reader: &mut impl std::io::Read,
    len: usize,
) -> Result<Option<std::net::Ipv6Addr>, std::io::Error> {
    if len == 16 {
        let mut buff = [0u8; 16];
        reader.read_exact(&mut buff)?;
        Ok(Some(std::net::Ipv6Addr::from(buff)))
    } else {
        Ok(None)
    }
}

/// try to read an ip address, does not read bytes otherwise
pub fn read_ip_address_attr(
    reader: &mut impl std::io::Read,
    len: usize,
) -> Result<Option<std::net::IpAddr>, std::io::Error> {
    if len == 4 {
        let mut buff = [0u8; 4];
        reader.read_exact(&mut buff)?;
        Ok(Some(std::net::IpAddr::from(buff)))
    } else if len == 16 {
        let mut buff = [0u8; 16];
        reader.read_exact(&mut buff)?;
        Ok(Some(std::net::IpAddr::from(buff)))
    } else {
        Ok(None)
    }
}

/// try to read a string
pub fn read_string_attr(
    reader: &mut impl std::io::Read,
    mut len: usize,
) -> Result<Option<String>, std::io::Error> {
    // c string end with '\0'
    len = match len.checked_sub(1) {
        Some(len) => len,
        None => return Ok(None),
    };
    let mut res = Vec::with_capacity(len);
    let mut buf = [0u8; 1024];

    while len > 0 {
        let to_read = std::cmp::min(len, buf.len());
        let read = reader.read(&mut buf[..to_read])?;
        if read == 0 {
            // EOF
            return Ok(None);
        }
        res.extend(&buf[..read]);
        len -= read;
    }
    // c string end with '\0'
    reader.read_exact(&mut buf[..1])?;

    let valid_str = String::from_utf8(res).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("Invalid UTF-8: {e}"),
        )
    })?;
    Ok(Some(valid_str))
}

/// iterator that parse multiple netlink attributes
pub struct NlAttributeIter<'a, R: std::io::Read, O> {
    pub reader: &'a mut R,
    pub attributes_parser: fn(&mut R, NlAttribute) -> O,
    pub remaining_bytes: usize,
}

impl<'a, R: std::io::Read, O> NlAttributeIter<'a, R, O> {
    pub fn new(
        reader: &'a mut R,
        attributes_parser: fn(&mut R, NlAttribute) -> O,
        remaining_bytes: usize,
    ) -> Self {
        Self {
            reader,
            attributes_parser,
            remaining_bytes,
        }
    }
}

impl<'a, R: std::io::Read, O> Iterator for NlAttributeIter<'a, R, O> {
    type Item = Result<O, std::io::Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining_bytes == 0 {
            return None;
        }

        let mut attribute = match NlAttribute::read(&mut self.reader) {
            Ok(h) => h,
            Err(err) => return Some(Err(err)),
        };

        let alignement = nl_attr_align(attribute.len as usize);
        let (Some(remaining_bytes), Some(payload_len)) = (
            self.remaining_bytes.checked_sub(alignement),
            attribute.len.checked_sub(NlAttribute::SIZE as u16),
        ) else {
            // the attribute overflows its container or is shorter than its own header
            self.remaining_bytes = 0;
            return Some(Err(std::io::Error::from(std::io::ErrorKind::InvalidData)));
        };
        self.remaining_bytes = remaining_bytes;

        let padding = alignement - attribute.len as usize;
        attribute.len = payload_len;

        let result = (self.attributes_parser)(self.reader, attribute);

        if padding != 0 {
            let mut sink = [0u8; NL_ATTR_ALIGN_TO];
            if let Err(error) = self.reader.read_exact(&mut sink[0..padding]) {
                return Some(Err(error));
            }
        }

        Some(Ok(result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// the bytes of an attribute of `r#type` carrying `payload`, padded to 4 bytes,
    /// with its header in host byte order like the kernel writes it
    fn attribute(r#type: u16, payload: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&((NlAttribute::SIZE + payload.len()) as u16).to_ne_bytes());
        bytes.extend_from_slice(&r#type.to_ne_bytes());
        bytes.extend_from_slice(payload);
        bytes.resize(nl_attr_align(bytes.len()), 0);
        bytes
    }

    // values whose bytes all differ, so a byte swap cannot go unnoticed on either endianness
    const U16: u16 = 0x0102;
    const U32: u32 = 0x0102_0304;
    const U64: u64 = 0x0102_0304_0506_0708;
    const U128: u128 = 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10;
    const I32: i32 = -0x0102_0304;

    #[test]
    fn integer_attributes_are_written_in_host_byte_order() {
        let mut bytes = Vec::new();
        write_u16_attr(&mut bytes, 1, U16).unwrap();
        assert_eq!(bytes, attribute(1, &U16.to_ne_bytes()));

        let mut bytes = Vec::new();
        write_u32_attr(&mut bytes, 2, U32).unwrap();
        assert_eq!(bytes, attribute(2, &U32.to_ne_bytes()));

        let mut bytes = Vec::new();
        write_u64_attr(&mut bytes, 3, U64).unwrap();
        assert_eq!(bytes, attribute(3, &U64.to_ne_bytes()));

        let mut bytes = Vec::new();
        write_u128_attr(&mut bytes, 4, U128).unwrap();
        assert_eq!(bytes, attribute(4, &U128.to_ne_bytes()));

        let mut bytes = Vec::new();
        write_i32_attr(&mut bytes, 5, I32).unwrap();
        assert_eq!(bytes, attribute(5, &I32.to_ne_bytes()));
    }

    #[test]
    fn integer_attributes_are_read_in_host_byte_order() {
        assert_eq!(
            read_u16_attr(&mut &U16.to_ne_bytes()[..], 2).unwrap(),
            Some(U16)
        );
        assert_eq!(
            read_u32_attr(&mut &U32.to_ne_bytes()[..], 4).unwrap(),
            Some(U32)
        );
        assert_eq!(
            read_u64_attr(&mut &U64.to_ne_bytes()[..], 8).unwrap(),
            Some(U64)
        );
        assert_eq!(
            read_u128_attr(&mut &U128.to_ne_bytes()[..], 16).unwrap(),
            Some(U128)
        );
        assert_eq!(
            read_i32_attr(&mut &I32.to_ne_bytes()[..], 4).unwrap(),
            Some(I32)
        );
    }

    #[test]
    fn be_u16_attributes_stay_big_endian() {
        // ports are __be16 on the wire whatever the host
        let mut bytes = Vec::new();
        write_be_u16_attr(&mut bytes, 1, U16).unwrap();
        assert_eq!(bytes, attribute(1, &[0x01, 0x02]));
        assert_eq!(
            read_be_u16_attr(&mut &[0x01, 0x02][..], 2).unwrap(),
            Some(U16)
        );
    }
}
