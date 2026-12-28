// SPDX-License-Identifier: MPL-2.0

//! Pure ML-DSA for explicit FIPS 204 parameter sets.
//! Use dedicated keys per protocol. The verifier chooses its expected profile.
//! Secret signing material is generated from a 32-byte seed. There is no
//! public API for signing precomputed representatives or selecting randomness.
use crate::{
    Error, Result, generate_seed,
    ring::{self, Batch, Poly},
    samples,
    sponge::{Stream, digest},
    wire,
};
use std::{io::Read, sync::Arc};
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Profile {
    Dsa44,
    Dsa65,
    Dsa87,
}
#[derive(Clone, Copy)]
struct Dimensions {
    k: usize,
    l: usize,
    eta: i32,
    tau: usize,
    omega: usize,
    tag: usize,
    oid: u8,
}
impl Profile {
    fn dims(self) -> Dimensions {
        let (k, l, eta, tau, omega, tag, oid) = match self {
            Self::Dsa44 => (4, 4, 2, 39, 80, 32, 17),
            Self::Dsa65 => (6, 5, 4, 49, 55, 48, 18),
            Self::Dsa87 => (8, 7, 2, 60, 75, 64, 19),
        };
        Dimensions {
            k,
            l,
            eta,
            tau,
            omega,
            tag,
            oid,
        }
    }
    pub fn public_key_len(self) -> usize {
        32 + 320 * self.dims().k
    }
    pub fn signature_len(self) -> usize {
        let p = self.dims();
        p.tag + p.l * 32 * p.width() + p.omega + p.k
    }
}
impl Dimensions {
    fn width(self) -> usize {
        if self.k == 4 { 18 } else { 20 }
    }
    fn gamma1(self) -> i32 {
        1 << (self.width() - 1)
    }
    fn gamma2(self) -> i32 {
        if self.k == 4 { 95232 } else { 261888 }
    }
    fn beta(self) -> i32 {
        self.eta * self.tau as i32
    }
    fn parts(self, x: i32) -> (i32, i32) {
        ring::decompose(x, self.k == 4)
    }
    fn high_width(self) -> usize {
        if self.k == 4 { 6 } else { 4 }
    }
}

/// Secret material. Deliberately does not implement Clone, Debug or Display.
pub struct SigningKey {
    public: VerificationKey,
    secrets: Secrets,
}
struct Secrets {
    key: Zeroizing<[u8; 32]>,
    // Spectral rows of s1, s2 and t0 in that order.
    spectral: Batch,
}
/// Public key with canonical raw encoding and cached public matrix.
#[derive(Clone)]
pub struct VerificationKey {
    profile: Profile,
    bytes: Vec<u8>,
    tr: [u8; 64],
    matrix: Arc<[Poly]>,
    shifted: Arc<[Poly]>,
}

fn representative(tr: &[u8; 64], ctx: &[u8], message: &[u8]) -> Result<[u8; 64]> {
    let n = u8::try_from(ctx.len()).map_err(|_| Error::Policy)?;
    Ok(digest(&[tr, &[0, n], ctx, message]))
}
fn stream_mu(tr: &[u8; 64], ctx: &[u8], reader: impl Read, max: u64) -> Result<[u8; 64]> {
    let n = u8::try_from(ctx.len()).map_err(|_| Error::Policy)?;
    crate::sponge::digest_reader(&[tr, &[0, n], ctx], reader, max)
}
fn shifted(bytes: &[u8]) -> Arc<[Poly]> {
    bytes[32..]
        .chunks_exact(320)
        .map(|src| {
            let mut row = [0; 256];
            wire::unpack(&mut row, src, 10, |n| n << 13);
            ring::forward(&mut row);
            row
        })
        .collect()
}
fn commitment(p: Dimensions, mu: &[u8; 64], high: &[Poly]) -> Zeroizing<Vec<u8>> {
    let mut encoded = Zeroizing::new(Vec::with_capacity(p.k * 32 * p.high_width()));
    for row in high {
        wire::pack(&mut encoded, row, p.high_width(), |x| x);
    }
    let mut tag = Zeroizing::new(vec![0; p.tag]);
    Stream::shake256(&[mu, &encoded]).fill(&mut tag);
    tag
}

impl SigningKey {
    pub fn generate(profile: Profile) -> Result<Self> {
        let seed = generate_seed()?;
        Self::from_seed_checked(profile, &seed)
    }
    /// Import a uniform secret seed and check the pair against a re-imported public key.
    /// Requires fresh OS randomness. This cannot authenticate the supplied seed.
    pub fn from_seed_checked(profile: Profile, seed: &[u8; 32]) -> Result<Self> {
        let key = Self::from_seed(profile, seed);
        let restored = VerificationKey::from_der(profile, &key.public.to_der())?;
        let ctx = b"YuClaw.ca/v11/key-check";
        let message = b"pairwise consistency";
        let sig = key.sign(message, ctx)?;
        restored
            .verify(message, ctx, &sig)
            .map_err(|_| Error::Signing)?;
        Ok(key)
    }
    /// Strict RFC 9881 seed-only DER, version 0, without attributes.
    /// Caller must protect and erase the input. Expanded and combined forms are unsupported.
    pub fn from_seed_der(profile: Profile, der: &[u8]) -> Result<Self> {
        let header = [
            0x30,
            0x34,
            2,
            1,
            0,
            0x30,
            0x0b,
            6,
            9,
            0x60,
            0x86,
            0x48,
            1,
            0x65,
            3,
            4,
            3,
            profile.dims().oid,
            4,
            0x22,
            0x80,
            0x20,
        ];
        let seed = der
            .strip_prefix(&header)
            .ok_or(Error::Key)?
            .try_into()
            .map_err(|_| Error::Key)?;
        Self::from_seed_checked(profile, seed)
    }
    /// Supply a uniformly random seed. Never use a password or reuse a seed across protocols.
    pub fn from_seed(profile: Profile, seed: &[u8; 32]) -> Self {
        let p = profile.dims();
        let mut stream = Stream::shake256(&[seed, &[p.k as u8, p.l as u8]]);
        let mut rho = [0; 32];
        let mut noise_seed = Zeroizing::new([0; 64]);
        let mut key = Zeroizing::new([0; 32]);
        stream.fill(&mut rho);
        stream.fill(noise_seed.as_mut());
        stream.fill(key.as_mut());
        let matrix = samples::matrix(&rho, p.k, p.l);
        let noise = samples::noise(noise_seed.as_ref(), p.k + p.l, p.eta);
        let mut split = ring::apply(&matrix, &noise[..p.l]);
        let mut bytes = Vec::with_capacity(profile.public_key_len());
        bytes.extend(rho);
        for (row, offset) in split.iter_mut().zip(&noise[p.l..]) {
            let mut high = [0; 256];
            for j in 0..256 {
                (high[j], row[j]) = ring::split13(row[j] + offset[j]);
            }
            wire::pack(&mut bytes, &high, 10, |x| x);
        }
        let public = VerificationKey {
            profile,
            tr: digest(&[&bytes]),
            shifted: shifted(&bytes),
            bytes,
            matrix: matrix.into(),
        };
        // Preallocate to avoid leaving secret coefficients in reallocated buffers.
        let mut spectral = ring::batch(p.l + 2 * p.k);
        spectral[..p.l + p.k].copy_from_slice(&noise);
        spectral[p.l + p.k..].copy_from_slice(&split);
        for row in spectral.iter_mut() {
            ring::forward(row);
        }
        Self {
            public,
            secrets: Secrets { key, spectral },
        }
    }
    pub fn public(&self) -> VerificationKey {
        self.public.clone()
    }
    /// Hedged signing with fresh OS randomness. Context length is at most 255 bytes.
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        let mu = Zeroizing::new(representative(&self.public.tr, context, message)?);
        self.sign_mu(mu)
    }
    /// Pure ML-DSA over the entire stream through EOF. Enforce a byte limit.
    /// Oversize input can consume one extra byte. Set I/O deadlines on live sources.
    pub fn sign_reader(
        &self,
        reader: impl Read,
        context: &[u8],
        max_bytes: u64,
    ) -> Result<Vec<u8>> {
        self.sign_mu(Zeroizing::new(stream_mu(
            &self.public.tr,
            context,
            reader,
            max_bytes,
        )?))
    }
    fn sign_mu(&self, mu: Zeroizing<[u8; 64]>) -> Result<Vec<u8>> {
        let coins = generate_seed()?;
        let mut result =
            self.secrets
                .issue(self.public.profile, &self.public.matrix, &mu, &coins)?;
        // Withhold signatures that fail a local consistency check.
        // This does not replace an independent verifier or fault evaluation.
        if self.public.validate(&mu, &result).is_err() {
            use zeroize::Zeroize;
            result.zeroize();
            return Err(Error::Signing);
        }
        Ok(result)
    }
}
impl Secrets {
    fn issue(
        &self,
        profile: Profile,
        matrix: &[Poly],
        mu: &[u8; 64],
        coins: &[u8; 32],
    ) -> Result<Vec<u8>> {
        let p = profile.dims();
        let mut seed = Zeroizing::new([0; 64]);
        Stream::shake256(&[self.key.as_ref(), coins, mu]).fill(seed.as_mut());
        let (first, tail) = self.spectral.split_at(p.l);
        let (second, remainder) = tail.split_at(p.k);
        // Every attempt consumes l unique little-endian 16-bit counters.
        // Stop before the counter namespace runs out, never wrap or reuse.
        for attempt in 0..(65536 / p.l) {
            let mut response = samples::masks(seed.as_ref(), attempt * p.l, p.l, p.width());
            let w = ring::apply(matrix, &response);
            let mut high = ring::batch(p.k);
            for (dst, row) in high.iter_mut().zip(w.iter()) {
                for j in 0..256 {
                    dst[j] = p.parts(row[j]).0;
                }
            }
            let tag = commitment(p, mu, &high);
            let c = samples::challenge(&tag, p.tau);
            let cs1 = ring::scale(first, &c);
            let cs2 = ring::scale(second, &c);
            let ct0 = ring::scale(remainder, &c);
            // Scan all coordinates before deciding whether to discard this attempt.
            let mut reject = false;
            for (row, delta) in response.iter_mut().zip(cs1.iter()) {
                for j in 0..256 {
                    row[j] += delta[j];
                    reject |= row[j].abs() >= p.gamma1() - p.beta();
                }
            }
            let mut flags = ring::batch(p.k);
            let mut weight = 0usize;
            for i in 0..p.k {
                for j in 0..256 {
                    let base = w[i][j] - cs2[i][j];
                    let correction = ct0[i][j];
                    let (target, low) = p.parts(base);
                    reject |= low.abs() >= p.gamma2() - p.beta();
                    reject |= correction.abs() >= p.gamma2();
                    let differs = target != p.parts(base + correction).0;
                    flags[i][j] = i32::from(differs);
                    weight += usize::from(differs);
                }
            }
            if reject || weight > p.omega {
                continue;
            }
            let mut out = Vec::with_capacity(profile.signature_len());
            out.extend_from_slice(&tag);
            for row in response.iter() {
                wire::pack(&mut out, row, p.width(), |x| p.gamma1() - x);
            }
            wire::put_hints(&mut out, &flags, p.omega);
            return Ok(out);
        }
        Err(Error::Signing)
    }
}
impl VerificationKey {
    pub fn profile(&self) -> Profile {
        self.profile
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn from_bytes(profile: Profile, bytes: &[u8]) -> Result<Self> {
        if bytes.len() != profile.public_key_len() {
            return Err(Error::Key);
        }
        let p = profile.dims();
        Ok(Self {
            profile,
            bytes: bytes.to_vec(),
            tr: digest(&[bytes]),
            matrix: samples::matrix(&bytes[..32], p.k, p.l).into(),
            shifted: shifted(bytes),
        })
    }
    pub fn from_der(profile: Profile, bytes: &[u8]) -> Result<Self> {
        let header = wire::header(profile.dims().oid, profile.public_key_len());
        let payload = bytes.strip_prefix(&header).ok_or(Error::Key)?;
        Self::from_bytes(profile, payload)
    }
    pub fn to_der(&self) -> Vec<u8> {
        let prefix = wire::header(self.profile.dims().oid, self.bytes.len());
        [&prefix[..], &self.bytes].concat()
    }
    pub fn verify(&self, message: &[u8], context: &[u8], signature: &[u8]) -> Result<()> {
        let mu = representative(&self.tr, context, message)?;
        self.validate(&mu, signature)
    }
    /// Verify through EOF, consuming at most max_bytes + 1 bytes.
    pub fn verify_reader(
        &self,
        reader: impl Read,
        context: &[u8],
        max_bytes: u64,
        sig: &[u8],
    ) -> Result<()> {
        if sig.len() != self.profile.signature_len() {
            return Err(Error::Signature);
        }
        let mu = Zeroizing::new(stream_mu(&self.tr, context, reader, max_bytes)?);
        self.validate(&mu, sig)
    }
    fn validate(&self, mu: &[u8; 64], sig: &[u8]) -> Result<()> {
        if sig.len() != self.profile.signature_len() {
            return Err(Error::Signature);
        }
        let p = self.profile.dims();
        let (tag, body) = sig.split_at(p.tag);
        let (encoded, hints) = body.split_at(p.l * 32 * p.width());
        let flags = wire::hints(hints, p.k, p.omega).ok_or(Error::Signature)?;
        let mut z = ring::batch(p.l);
        for (row, src) in z.iter_mut().zip(encoded.chunks_exact(32 * p.width())) {
            wire::unpack(row, src, p.width(), |n| p.gamma1() - n);
            if row.iter().any(|n| n.abs() >= p.gamma1() - p.beta()) {
                return Err(Error::Signature);
            }
        }
        let c = samples::challenge(tag, p.tau);
        let mut high = ring::residual(&self.matrix, &z, Some((&self.shifted, &c)));
        let classes = (ring::Q - 1) / (2 * p.gamma2());
        for i in 0..p.k {
            for j in 0..256 {
                let (h, low) = p.parts(high[i][j]);
                let direction = if low > 0 { 1 } else { -1 };
                high[i][j] = (h + flags[i][j] * direction).rem_euclid(classes);
            }
        }
        if commitment(p, mu, &high).as_slice() != tag {
            return Err(Error::Signature);
        }
        Ok(())
    }
}

// Test-only expanded key and internal message formats used by ACVP.
// Keep them outside the public API, even in debug builds.
#[cfg(test)]
pub(crate) mod vectors {
    use super::*;
    fn width(p: Dimensions) -> usize {
        if p.eta == 2 { 3 } else { 4 }
    }
    pub fn expanded(sk: &SigningKey) -> Zeroizing<Vec<u8>> {
        let p = sk.public.profile.dims();
        let mut out = Zeroizing::new(Vec::with_capacity(4896));
        out.extend_from_slice(&sk.public.bytes[..32]);
        out.extend_from_slice(sk.secrets.key.as_ref());
        out.extend_from_slice(&sk.public.tr);
        for (i, poly) in sk.secrets.spectral.iter().enumerate() {
            let mut row = Zeroizing::new(*poly);
            ring::inverse(&mut row);
            if i < p.k + p.l {
                wire::pack(&mut out, &row, width(p), |v| p.eta - v);
            } else {
                wire::pack(&mut out, &row, 13, |v| 4096 - v);
            }
        }
        out
    }
    pub fn sign(profile: Profile, bytes: &[u8], coins: &[u8; 32], msg: &[u8]) -> Vec<u8> {
        let p = profile.dims();
        let matrix = samples::matrix(&bytes[..32], p.k, p.l);
        let mut spectral = ring::batch(p.l + 2 * p.k);
        let mut remaining = &bytes[128..];
        for (i, row) in spectral.iter_mut().enumerate() {
            let (bits, limit) = if i < p.l + p.k {
                (width(p), p.eta)
            } else {
                (13, 4096)
            };
            let (src, tail) = remaining.split_at(32 * bits);
            wire::unpack(row, src, bits, |v| limit - v);
            ring::forward(row);
            remaining = tail;
        }
        assert!(remaining.is_empty());
        let secrets = Secrets {
            key: Zeroizing::new(bytes[32..64].try_into().unwrap()),
            spectral,
        };
        secrets
            .issue(profile, &matrix, &digest(&[&bytes[64..128], msg]), coins)
            .unwrap()
    }
    pub fn verify(key: &VerificationKey, msg: &[u8], sig: &[u8]) -> bool {
        key.validate(&digest(&[&key.tr, msg]), sig).is_ok()
    }
}
