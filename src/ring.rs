// SPDX-License-Identifier: MPL-2.0

//! Scalar arithmetic for FIPS 204, sections 7.4 and 7.5.
//! Transform-domain coefficients are canonical. Inverse output is centred.
use zeroize::Zeroizing;
pub(crate) const Q: i32 = 8_380_417;
pub(crate) type Poly = [i32; 256];
pub(crate) type Batch = Zeroizing<Vec<Poly>>;

pub(crate) fn batch(n: usize) -> Batch {
    Zeroizing::new(vec![[0; 256]; n])
}

// The ranges used below fit signed 32 bits before normalisation.
// Both butterfly operands are canonical. Products use 64 bits.
fn minus_q(x: i32) -> i32 {
    let d = x - Q;
    d + ((d >> 31) & Q)
}
pub(crate) fn canonical(x: i32) -> i32 {
    // Precondition -q <= x < 2q.
    minus_q(x + ((x >> 31) & Q))
}
pub(crate) fn centered(x: i32) -> i32 {
    minus_q(canonical(x) + Q / 2) - Q / 2
}
fn product(x: i32, y: i32) -> i32 {
    ((x as u64 * y as u64) % Q as u64) as i32
}

// Generate powers at compile time. At depth d the nodes are indexed
// [2^d, 2^(d+1)). Each node uses the root indexed by its reversed label.
const fn roots() -> [i32; 256] {
    let mut powers = [0; 256];
    let mut v = 1i64;
    let mut exponent = 0usize;
    while exponent < 256 {
        powers[(exponent as u8).reverse_bits() as usize] = v as i32;
        v = (v * 1753) % (Q as i64);
        exponent += 1;
    }
    powers
}
const TWIDDLE: [i32; 256] = roots();

pub(crate) fn forward(p: &mut Poly) {
    for x in p.iter_mut() {
        *x = canonical(*x);
    }
    for depth in 0..8 {
        let count = 1usize << depth;
        let width = 256 / count;
        for (block, &root) in p.chunks_exact_mut(width).zip(&TWIDDLE[count..]) {
            let (left, right) = block.split_at_mut(width / 2);
            for (a, b) in left.iter_mut().zip(right) {
                let t = product(*b, root);
                *b = minus_q(*a + Q - t);
                *a = minus_q(*a + t);
            }
        }
    }
}
pub(crate) fn inverse(p: &mut Poly) {
    for depth in (0..8).rev() {
        let count = 1usize << depth;
        let width = 256 / count;
        for (block, &root) in p
            .chunks_exact_mut(width)
            .zip(TWIDDLE[count..2 * count].iter().rev())
        {
            let (left, right) = block.split_at_mut(width / 2);
            for (a, b) in left.iter_mut().zip(right) {
                let sum = minus_q(*a + *b);
                *b = product(minus_q(*b + Q - *a), root);
                *a = sum;
            }
        }
    }
    for x in p {
        *x = centered(product(*x, 8_347_681));
    }
}
pub(crate) fn transformed(v: &[Poly]) -> Batch {
    let mut out = Zeroizing::new(v.to_vec());
    for poly in out.iter_mut() {
        forward(poly);
    }
    out
}
pub(crate) fn scale(freq: &[Poly], factor: &Poly) -> Batch {
    let mut out = batch(freq.len());
    for (row, f) in out.iter_mut().zip(freq) {
        for i in 0..256 {
            row[i] = product(f[i], factor[i]);
        }
        inverse(row);
    }
    out
}
pub(crate) fn apply(matrix: &[Poly], v: &[Poly]) -> Batch {
    residual(matrix, v, None)
}
// Fuse public verification terms before inversion. Each modular product and
// partial sum is canonical, so the subtraction is strictly between -q and q.
pub(crate) fn residual(matrix: &[Poly], v: &[Poly], subtract: Option<(&[Poly], &Poly)>) -> Batch {
    let encoded = transformed(v);
    let mut out = batch(matrix.len() / v.len());
    for (index, (result, row)) in out.iter_mut().zip(matrix.chunks_exact(v.len())).enumerate() {
        for (a, b) in row.iter().zip(encoded.iter()) {
            for i in 0..256 {
                result[i] = minus_q(result[i] + product(a[i], b[i]));
            }
        }
        if let Some((basis, factor)) = subtract {
            for i in 0..256 {
                result[i] = canonical(result[i] - product(basis[index][i], factor[i]));
            }
        }
        inverse(result);
    }
    out
}
pub(crate) fn split13(x: i32) -> (i32, i32) {
    let value = canonical(x);
    let high = (value + 4095) >> 13;
    (high, value - (high << 13))
}
fn split<const UNIT: i32>(x: i32) -> (i32, i32) {
    let value = canonical(x);
    let high = (value + (UNIT / 2 - 1)) / UNIT;
    let wrap = i32::from(high == (Q - 1) / UNIT);
    (high * (1 - wrap), value - high * UNIT - wrap)
}
pub(crate) fn decompose(x: i32, small: bool) -> (i32, i32) {
    if small {
        split::<190464>(x)
    } else {
        split::<523776>(x)
    }
}
