// SPDX-License-Identifier: MPL-2.0

use Profile::*;
use yuclaw_pqc::{
    Error, PublicKey,
    mldsa::{Profile, SigningKey, VerificationKey},
};

#[test]
fn context_lengths_key_formats_and_invalid_inputs() {
    for (profile, pk_len, sig_len) in [
        (Dsa44, 1312, 2420),
        (Dsa65, 1952, 3309),
        (Dsa87, 2592, 4627),
    ] {
        let signer = SigningKey::generate(profile).unwrap();
        let raw = signer.public();
        assert_eq!(raw.as_bytes().len(), pk_len);
        let der = raw.to_der();
        let key = VerificationKey::from_der(profile, &der).unwrap();
        assert_eq!(key.as_bytes(), raw.as_bytes());
        assert_eq!(PublicKey::from_der(&der).is_ok(), profile == Dsa87);
        for wrong in [Dsa44, Dsa65, Dsa87] {
            if wrong != profile {
                assert!(VerificationKey::from_der(wrong, &der).is_err());
            }
        }
        for i in 0..22 {
            let mut changed = der.clone();
            changed[i] ^= 1;
            assert!(VerificationKey::from_der(profile, &changed).is_err());
        }
        let ctx = [0x80; 255];
        let sig = signer.sign(b"", &ctx).unwrap();
        assert_eq!(sig.len(), sig_len);
        key.verify(b"", &ctx, &sig).unwrap();
        assert_eq!(key.verify(b"", &ctx[..254], &sig), Err(Error::Signature));
        assert_eq!(key.verify(b"", &[0; 256], &sig), Err(Error::Policy));
        assert_eq!(signer.sign(b"", &[0; 256]), Err(Error::Policy));
        for i in 0..sig.len() {
            assert!(key.verify(b"", &ctx, &sig[..i]).is_err());
        }
        let mut long = sig.clone();
        long.push(0);
        assert!(key.verify(b"", &ctx, &long).is_err());
        for i in [0, sig_len / 2, sig_len - 1] {
            let mut damaged = sig.clone();
            damaged[i] ^= 1;
            assert!(key.verify(b"", &ctx, &damaged).is_err());
        }
        let fresh = signer.sign(b"test", b"").unwrap();
        key.verify(b"test", b"", &fresh).unwrap();
    }
}
