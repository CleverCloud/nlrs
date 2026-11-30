// SPDX-License-Identifier: MIT
/// write a structure to a bytes writter
#[inline]
pub fn transpose_write<T: Sized>(
    value: &T,
    writer: &mut impl std::io::Write,
) -> Result<usize, std::io::Error> {
    // SAFETY: this works because of #[repr(C, packed)], padding would break this
    writer.write(unsafe {
        let slice: &[u8] = ::core::slice::from_raw_parts(
            ::core::ptr::from_ref(value).cast(),
            ::core::mem::size_of::<T>(),
        );
        slice
    })
}

/// Types that [`transpose_read`] may build from raw bytes.
///
/// # Safety
///
/// Every initialised byte sequence of length `size_of::<Self>()` must be a
/// valid value of `Self`. A type holding only integers and arrays of integers
/// qualifies. A type holding a `bool`, a `char`, an enum, a reference or a
/// `NonZero` integer does not, because some byte patterns are invalid for it.
///
/// The layout must also be fixed, with `#[repr(C)]` or `#[repr(C, packed)]`,
/// so that each byte lands in the field it belongs to.
pub unsafe trait AnyBitPattern: Sized {}

macro_rules! any_bit_pattern_integers {
    ($($ty:ty),*) => {
        // SAFETY: every bit pattern is a valid integer.
        $(unsafe impl AnyBitPattern for $ty {})*
    };
}

any_bit_pattern_integers!(
    u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize
);

// SAFETY: an array has no padding and is valid when each element is.
unsafe impl<T: AnyBitPattern, const N: usize> AnyBitPattern for [T; N] {}

/// read / map a structure from a bytes reader
///
/// `T` must implement [`AnyBitPattern`], so a type with invalid byte patterns
/// is refused at compile time:
///
/// ```compile_fail,E0277
/// let _ = nlrs::netlink::utils::transpose_read::<bool>(&mut &[2u8][..]);
/// ```
#[inline]
pub fn transpose_read<T: AnyBitPattern>(
    reader: &mut impl std::io::Read,
) -> Result<T, std::io::Error> {
    let mut data = core::mem::MaybeUninit::<T>::uninit();
    // SAFETY: the bytes are zeroed in place, padding included (zeroed() does
    // not keep padding bytes once it returns), so the reader only ever sees
    // initialised bytes.
    let slice: &mut [u8] = unsafe {
        data.as_mut_ptr().write_bytes(0, 1);
        ::core::slice::from_raw_parts_mut(data.as_mut_ptr().cast(), ::core::mem::size_of::<T>())
    };
    reader.read_exact(slice)?;
    // SAFETY: every byte is initialised and T: AnyBitPattern accepts any of them.
    Ok(unsafe { data.assume_init() })
}

/// util to skip n bytes when parsing has failed
pub fn skip_n_bytes(reader: &mut impl std::io::Read, n: usize) -> Result<usize, std::io::Error> {
    let mut buf = [0u8; 1024];
    let mut total_read = 0;
    while total_read < n {
        let to_read = std::cmp::min(n - total_read, buf.len());
        let read = reader.read(&mut buf[..to_read])?;
        if read == 0 {
            break;
        } // EOF
        total_read += read;
    }
    Ok(total_read)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transpose_read_maps_bytes_to_fields() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&36u32.to_ne_bytes());
        bytes.extend_from_slice(&2u16.to_ne_bytes());
        bytes.extend_from_slice(&0x0100u16.to_ne_bytes());
        bytes.extend_from_slice(&7u32.to_ne_bytes());
        bytes.extend_from_slice(&42u32.to_ne_bytes());
        let header: crate::netlink::msg::NlMsgHeader =
            transpose_read(&mut bytes.as_slice()).unwrap();
        let (len, r#type, flags, seq, pid) = (
            header.len,
            header.r#type,
            header.flags,
            header.seq,
            header.pid,
        );
        assert_eq!((len, r#type, flags, seq, pid), (36, 2, 0x0100, 7, 42));
    }

    #[test]
    fn transpose_read_rejects_short_input() {
        let error = transpose_read::<u32>(&mut &[1u8, 2, 3][..]).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    // struct rta_cacheinfo from linux/rtnetlink.h, in declaration order.
    #[test]
    fn rta_cache_info_follows_kernel_field_order() {
        let values: [u32; 8] = [1, 2, (-3i32) as u32, 4, 5, 6, 7, 8];
        let bytes: Vec<u8> = values.iter().flat_map(|v| v.to_ne_bytes()).collect();
        let info = crate::rtnetlink::route::read_rta_cache_info(&mut bytes.as_slice(), bytes.len())
            .unwrap()
            .expect("32 bytes is the size of struct rta_cacheinfo");
        assert_eq!(
            (
                info.rta_clntref,
                info.rta_lastuse,
                info.rta_expires,
                info.rta_error,
                info.rta_used,
                info.rta_id,
                info.rta_ts,
                info.rta_tsage,
            ),
            (1, 2, -3, 4, 5, 6, 7, 8)
        );
    }
}
