// SPDX-License-Identifier: MPL-2.0

#![forbid(unsafe_code)]
//! YuClaw PQC engineering review. Experimental pure ML-DSA.
//! The application API is pinned to 87. See mldsa for explicit profiles.
//! No audit, certification or confidentiality claim.
use zeroize::Zeroizing;
pub mod guard;
pub mod mldsa;
mod ring;
mod samples;
mod sponge;
#[cfg(test)]
mod tests;
mod wire;

pub const MESSAGE_CONTEXT: &[u8] = b"YuClaw.ca/v11/message-v2/ML-DSA-87";
pub const SIGNATURE_LEN: usize = 4627;
const POLICY: mldsa::Profile = mldsa::Profile::Dsa87;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Entropy,
    Key,
    Signing,
    Signature,
    Policy,
    Data,
    Io,
}
pub type Result<T> = std::result::Result<T, Error>;
pub struct PrivateKey(mldsa::SigningKey);
pub struct PublicKey(mldsa::VerificationKey);

/// Return 32 bytes of OS randomness for protected key storage.
/// The caller is responsible for preventing secrets from being logged or copied.
pub fn generate_seed() -> Result<Zeroizing<[u8; 32]>> {
    let mut bytes = Zeroizing::new([0; 32]);
    getrandom::fill(bytes.as_mut()).map_err(|_| Error::Entropy)?;
    Ok(bytes)
}
impl PrivateKey {
    pub fn generate() -> Result<Self> {
        Ok(Self(mldsa::SigningKey::generate(POLICY)?))
    }
    /// Use a fresh, uniformly random 32-byte secret. Never derive it from a password.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(mldsa::SigningKey::from_seed(POLICY, seed))
    }
    pub fn from_seed_checked(seed: &[u8; 32]) -> Result<Self> {
        Ok(Self(mldsa::SigningKey::from_seed_checked(POLICY, seed)?))
    }
    pub fn sign_reader(&self, reader: impl std::io::Read, max_bytes: u64) -> Result<Vec<u8>> {
        self.0.sign_reader(reader, MESSAGE_CONTEXT, max_bytes)
    }
    pub fn public(&self) -> PublicKey {
        PublicKey(self.0.public())
    }
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        self.sign_context(message, MESSAGE_CONTEXT)
    }
    fn sign_context(&self, message: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        self.0.sign(message, ctx)
    }
}
impl PublicKey {
    pub fn from_der(bytes: &[u8]) -> Result<Self> {
        Ok(Self(mldsa::VerificationKey::from_der(POLICY, bytes)?))
    }
    pub fn to_der(&self) -> Result<Vec<u8>> {
        Ok(self.0.to_der())
    }
    pub fn verify(&self, message: &[u8], sig: &[u8]) -> Result<()> {
        self.verify_context(message, sig, MESSAGE_CONTEXT)
    }
    pub fn verify_reader(
        &self,
        reader: impl std::io::Read,
        max_bytes: u64,
        sig: &[u8],
    ) -> Result<()> {
        self.0
            .verify_reader(reader, MESSAGE_CONTEXT, max_bytes, sig)
    }
    fn verify_context(&self, message: &[u8], sig: &[u8], ctx: &[u8]) -> Result<()> {
        self.0.verify(message, ctx, sig)
    }
}

/// Explicit diagnostic using public NIST ACVP key generation cases 1, 26, 51.
/// Compares SHAKE256(pk, 32) against independently computed known answers.
/// Also performs randomized pairwise checks. No module validation is implied.
pub fn self_test() -> Result<()> {
    use mldsa::{Profile::*, SigningKey};
    let cases: [(mldsa::Profile, [u8; 32], [u8; 32]); 3] = [
        (
            Dsa44,
            [
                147, 239, 46, 110, 241, 251, 8, 153, 157, 20, 42, 190, 2, 149, 72, 35, 112, 211,
                244, 59, 219, 37, 74, 120, 226, 176, 213, 22, 142, 202, 6, 95,
            ],
            [
                223, 152, 240, 22, 10, 229, 209, 55, 81, 39, 37, 248, 157, 86, 59, 201, 161, 137,
                211, 29, 32, 179, 179, 200, 255, 170, 245, 228, 134, 231, 144, 81,
            ],
        ),
        (
            Dsa65,
            [
                112, 206, 251, 154, 237, 91, 104, 224, 24, 176, 121, 218, 130, 132, 185, 213, 202,
                213, 73, 158, 217, 194, 101, 255, 115, 88, 128, 5, 216, 92, 34, 92,
            ],
            [
                96, 201, 19, 68, 176, 198, 118, 76, 32, 78, 91, 141, 66, 70, 80, 190, 192, 107,
                158, 46, 98, 90, 240, 126, 35, 244, 149, 12, 162, 79, 180, 214,
            ],
        ),
        (
            Dsa87,
            [
                56, 53, 159, 188, 215, 149, 130, 207, 254, 96, 158, 19, 126, 226, 239, 232, 168,
                219, 203, 173, 24, 186, 146, 187, 67, 58, 180, 240, 155, 73, 41, 157,
            ],
            [
                201, 135, 128, 220, 209, 49, 75, 170, 41, 185, 184, 7, 117, 76, 71, 222, 93, 202,
                149, 64, 100, 242, 133, 40, 184, 21, 254, 39, 183, 154, 197, 6,
            ],
        ),
    ];
    for (profile, seed, expected) in cases {
        let key = SigningKey::from_seed_checked(profile, &seed)?;
        if sponge::digest::<32>(&[key.public().as_bytes()]) != expected {
            return Err(Error::Key);
        }
    }
    Ok(())
}
