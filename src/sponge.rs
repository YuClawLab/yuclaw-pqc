// SPDX-License-Identifier: MPL-2.0

//! FIPS 202. Lanes use x + 5*y and little-endian byte order.
use zeroize::Zeroize;
const ROT: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];
const fn iota() -> [u64; 24] {
    let mut out = [0; 24];
    let mut shift = 1u8;
    let mut i = 0;
    while i < 168 {
        out[i / 7] |= ((shift & 1) as u64) << ((1 << (i % 7)) - 1);
        shift = (shift << 1) ^ if shift & 128 == 0 { 0 } else { 0x71 };
        i += 1;
    }
    out
}
fn permute(state: &mut [u64; 25]) {
    let mut lanes = [0u64; 25];
    let mut sums = [0u64; 5];
    for constant in iota() {
        for (x, sum) in sums.iter_mut().enumerate() {
            *sum = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let mix = sums[(x + 4) % 5] ^ sums[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                let old = x + 5 * y;
                lanes[y + 5 * ((2 * x + 3 * y) % 5)] = (state[old] ^ mix).rotate_left(ROT[old]);
            }
        }
        for (dest, row) in state.chunks_exact_mut(5).zip(lanes.chunks_exact(5)) {
            for x in 0..5 {
                dest[x] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
            }
        }
        state[0] ^= constant;
    }
    sums.zeroize();
    lanes.zeroize();
}

pub(crate) struct Stream {
    lanes: [u64; 25],
    rate: usize,
    pos: usize,
}
impl Drop for Stream {
    fn drop(&mut self) {
        self.lanes.zeroize()
    }
}
impl Stream {
    fn xor(&mut self, index: usize, b: u8) {
        self.lanes[index / 8] ^= (b as u64) << (8 * (index % 8));
    }
    fn absorb(rate: usize, parts: &[&[u8]]) -> Self {
        let mut input = Absorber::new(rate);
        for part in parts {
            input.update(part);
        }
        input.finish()
    }
    pub fn shake128(parts: &[&[u8]]) -> Self {
        Self::absorb(168, parts)
    }
    pub fn shake256(parts: &[&[u8]]) -> Self {
        Self::absorb(136, parts)
    }
    pub fn byte(&mut self) -> u8 {
        if self.pos == self.rate {
            permute(&mut self.lanes);
            self.pos = 0;
        }
        let index = self.pos;
        self.pos += 1;
        (self.lanes[index / 8] >> (8 * (index % 8))) as u8
    }
    pub fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            *b = self.byte();
        }
    }
}
pub(crate) fn digest<const N: usize>(parts: &[&[u8]]) -> [u8; N] {
    let mut buf = [0; N];
    Stream::shake256(parts).fill(&mut buf);
    buf
}

// Consuming finish prevents absorbing bytes after squeezing begins.
struct Absorber(Stream);
impl Absorber {
    fn new(rate: usize) -> Self {
        Self(Stream {
            lanes: [0; 25],
            rate,
            pos: 0,
        })
    }
    fn update(&mut self, mut input: &[u8]) {
        let s = &mut self.0;
        while !input.is_empty() {
            if s.pos.is_multiple_of(8) && input.len() >= 8 {
                let mut word = [0; 8];
                word.copy_from_slice(&input[..8]);
                s.lanes[s.pos / 8] ^= u64::from_le_bytes(word);
                word.zeroize();
                s.pos += 8;
                input = &input[8..];
            } else {
                s.xor(s.pos, input[0]);
                s.pos += 1;
                input = &input[1..];
            }
            if s.pos == s.rate {
                permute(&mut s.lanes);
                s.pos = 0;
            }
        }
    }
    fn finish(self) -> Stream {
        let mut s = self.0;
        s.xor(s.pos, 0x1f);
        s.xor(s.rate - 1, 0x80);
        s.pos = s.rate;
        s
    }
}

pub(crate) fn digest_reader(
    prefix: &[&[u8]],
    mut reader: impl std::io::Read,
    mut left: u64,
) -> crate::Result<[u8; 64]> {
    let mut state = Absorber::new(136);
    for part in prefix {
        state.update(part);
    }
    let mut buf = zeroize::Zeroizing::new([0u8; 16384]);
    loop {
        // One additional byte distinguishes exact EOF from a truncated prefix.
        let cap = left.saturating_add(1).min(buf.len() as u64) as usize;
        match reader.read(&mut buf[..cap]) {
            Ok(0) => break,
            Ok(n) if n > cap || n as u64 > left => return Err(crate::Error::Data),
            Ok(n) => {
                state.update(&buf[..n]);
                left -= n as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(crate::Error::Io),
        }
    }
    let mut out = [0; 64];
    state.finish().fill(&mut out);
    Ok(out)
}
