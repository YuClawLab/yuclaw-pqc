// SPDX-License-Identifier: MPL-2.0

use std::io::{self, ErrorKind, Read};
use yuclaw_pqc::{
    Error, PrivateKey,
    mldsa::{Profile::*, SigningKey},
};

struct Small<'a>(&'a [u8], bool);
impl Read for Small<'_> {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        if !self.1 {
            self.1 = true;
            return Err(ErrorKind::Interrupted.into());
        }
        let n = b.len().min(7);
        self.0.read(&mut b[..n])
    }
}
struct Failed;
impl Read for Failed {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(ErrorKind::Other.into())
    }
}

#[test]
fn known_answers_and_seed_import() {
    yuclaw_pqc::self_test().unwrap();
    for (profile, oid) in [(Dsa44, 17), (Dsa65, 18), (Dsa87, 19)] {
        let mut der = vec![
            48, 52, 2, 1, 0, 48, 11, 6, 9, 96, 134, 72, 1, 101, 3, 4, 3, oid, 4, 34, 128, 32,
        ];
        der.extend([42; 32]);
        let k = SigningKey::from_seed_der(profile, &der).unwrap();
        assert_eq!(
            k.public().as_bytes(),
            SigningKey::from_seed(profile, &[42; 32])
                .public()
                .as_bytes()
        );
        for i in 0..22 {
            der[i] ^= 1;
            assert!(matches!(
                SigningKey::from_seed_der(profile, &der),
                Err(Error::Key)
            ));
            der[i] ^= 1;
        }
        assert!(SigningKey::from_seed_der(profile, &der[..53]).is_err());
        der.push(0);
        assert!(SigningKey::from_seed_der(profile, &der).is_err());
    }
}

#[test]
fn streaming_matches_whole_messages() {
    for profile in [Dsa44, Dsa65, Dsa87] {
        let key = SigningKey::generate(profile).unwrap();
        let pk = key.public();
        for n in [0, 1, 70, 135, 136, 137, 16383, 16384, 16385, 65537] {
            let msg: Vec<u8> = (0..n).map(|x| x as u8).collect();
            let ctx = [0xa5; 255];
            let s = key.sign_reader(Small(&msg, false), &ctx, n).unwrap();
            pk.verify(&msg, &ctx, &s).unwrap();
            let s = key.sign(&msg, &ctx).unwrap();
            pk.verify_reader(Small(&msg, false), &ctx, u64::MAX, &s)
                .unwrap();
            assert_eq!(
                pk.verify_reader(msg.as_slice(), b"x", n, &s),
                Err(Error::Signature)
            );
        }
        assert_eq!(key.sign_reader(Failed, &[0; 256], 1), Err(Error::Policy));
    }
}
#[test]
fn never_sign_a_prefix() {
    let k = PrivateKey::generate().unwrap();
    let p = k.public();
    let sig = k.sign_reader(&b"abc"[..], 3).unwrap();
    p.verify(b"abc", &sig).unwrap();
    let mut infinite = io::repeat(42).take(1000000);
    assert_eq!(k.sign_reader(&mut infinite, 16384), Err(Error::Data));
    assert_eq!(infinite.limit(), 1000000 - 16385);
    assert_eq!(
        k.sign_reader((&b"abc"[..]).chain(Failed), 4),
        Err(Error::Io)
    );
    assert_eq!(
        p.verify_reader((&b"abc"[..]).chain(Failed), 4, &sig),
        Err(Error::Io)
    );
    assert_eq!(p.verify_reader(&b"abcd"[..], 3, &sig), Err(Error::Data));
    assert_eq!(
        p.verify_reader(&b"abcd"[..], 4, &sig),
        Err(Error::Signature)
    );
    assert_eq!(p.verify_reader(Failed, 0, &[]), Err(Error::Signature));
}
