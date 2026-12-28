// SPDX-License-Identifier: MPL-2.0

//! FIPS 204 algorithms 29–34. The matrix is row-major in NTT space.
use crate::{
    ring::{self, Batch, Poly, Q},
    sponge::Stream,
    wire,
};
use zeroize::Zeroizing;

pub(crate) fn matrix(seed: &[u8], k: usize, l: usize) -> Vec<Poly> {
    let mut out = vec![[0; 256]; k * l];
    for (i, cell) in out.iter_mut().enumerate() {
        let mut stream = Stream::shake128(&[seed, &[(i % l) as u8, (i / l) as u8]]);
        for coeff in cell {
            loop {
                let n = i32::from_le_bytes([stream.byte(), stream.byte(), stream.byte() & 127, 0]);
                if n < Q {
                    *coeff = n;
                    break;
                }
            }
        }
    }
    out
}
pub(crate) fn noise(seed: &[u8], count: usize, eta: i32) -> Batch {
    let mut v = ring::batch(count);
    for (i, poly) in v.iter_mut().enumerate() {
        let mut s = Stream::shake256(&[seed, &(i as u16).to_le_bytes()]);
        let mut pos = 0;
        while pos < 256 {
            let byte = s.byte();
            for nibble in [byte & 15, byte >> 4] {
                let accept = if eta == 2 { nibble < 15 } else { nibble < 9 };
                if accept {
                    poly[pos] = eta - i32::from(if eta == 2 { nibble % 5 } else { nibble });
                    pos += 1;
                    if pos == 256 {
                        break;
                    }
                }
            }
        }
    }
    v
}
pub(crate) fn masks(seed: &[u8], start: usize, count: usize, bits: usize) -> Batch {
    let mut rows = ring::batch(count);
    let mut bytes = Zeroizing::new(vec![0; bits * 32]);
    for (i, row) in rows.iter_mut().enumerate() {
        let suffix = ((start + i) as u16).to_le_bytes();
        Stream::shake256(&[seed, &suffix]).fill(&mut bytes);
        wire::unpack(row, &bytes, bits, |n| (1 << (bits - 1)) - n);
    }
    rows
}
pub(crate) fn challenge(hash: &[u8], weight: usize) -> Zeroizing<Poly> {
    let mut stream = Stream::shake256(&[hash]);
    let mut bits = [0; 8];
    stream.fill(&mut bits);
    let mut signs = u64::from_le_bytes(bits);
    let mut c = Zeroizing::new([0; 256]);
    for tail in 256 - weight..256 {
        let index = loop {
            let j = stream.byte() as usize;
            if j <= tail {
                break j;
            }
        };
        c[tail] = c[index];
        c[index] = 1 - 2 * (signs as i32 & 1);
        signs >>= 1;
    }
    ring::forward(&mut c);
    c
}
