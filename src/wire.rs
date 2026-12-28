// SPDX-License-Identifier: MPL-2.0

//! Bit fields are packed least-significant bit first. A 256-coefficient
//! polynomial always occupies a whole number of bytes.
use crate::ring::{Batch, Poly, batch};
pub(crate) fn pack(out: &mut Vec<u8>, p: &Poly, bits: usize, encode: impl Fn(i32) -> i32) {
    let mut pool = 0u32;
    let mut available = 0;
    for &x in p {
        let value = encode(x) as u32;
        debug_assert!(value < 1u32 << bits);
        pool |= value << available;
        available += bits;
        while available >= 8 {
            out.push(pool as u8);
            pool >>= 8;
            available -= 8;
        }
    }
}
pub(crate) fn unpack(p: &mut Poly, bytes: &[u8], bits: usize, decode: impl Fn(i32) -> i32) {
    debug_assert_eq!(bytes.len(), 32 * bits);
    let mut pool = 0u32;
    let mut available = 0;
    let mut next = 0;
    for x in p {
        while available < bits {
            pool |= (bytes[next] as u32) << available;
            available += 8;
            next += 1;
        }
        *x = decode((pool & ((1 << bits) - 1)) as i32);
        available -= bits;
        pool >>= bits;
    }
}
// Return None for duplicate, out-of-order, non-monotone or padded hints.
pub(crate) fn hints(bytes: &[u8], rows: usize, omega: usize) -> Option<Batch> {
    if bytes.len() != rows + omega {
        return None;
    }
    let (indices, ends) = bytes.split_at(omega);
    let mut flags = batch(rows);
    let mut start = 0;
    for (row, &end) in flags.iter_mut().zip(ends) {
        let list = indices.get(start..end as usize)?;
        if list.windows(2).any(|w| w[0] >= w[1]) {
            return None;
        }
        for &j in list {
            row[j as usize] = 1;
        }
        start = end as usize;
    }
    if indices[start..].iter().any(|&x| x != 0) {
        return None;
    }
    Some(flags)
}
pub(crate) fn put_hints(out: &mut Vec<u8>, flags: &[Poly], omega: usize) {
    let offset = out.len();
    out.resize(offset + omega + flags.len(), 0);
    let mut filled = 0;
    for (i, row) in flags.iter().enumerate() {
        for (j, &bit) in row.iter().enumerate() {
            if bit != 0 {
                out[offset + filled] = j as u8;
                filled += 1;
            }
        }
        out[offset + omega + i] = filled as u8;
    }
}

// RFC 9881 SubjectPublicKeyInfo. The three public keys all require
// exactly two DER length octets. Algorithm parameters must be absent.
pub(crate) fn header(oid: u8, n: usize) -> [u8; 22] {
    let [a, b] = ((n + 18) as u16).to_be_bytes();
    let [c, d] = ((n + 1) as u16).to_be_bytes();
    [
        0x30, 0x82, a, b, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
        oid, 0x03, 0x82, c, d, 0,
    ]
}
