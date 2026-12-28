// SPDX-License-Identifier: MPL-2.0

use crate::{
    mldsa::{Profile, SigningKey, VerificationKey, vectors},
    ring::*,
    sponge::Stream,
    wire,
};

struct Cases(&'static [u8]);
impl Cases {
    fn header(&mut self) -> (Profile, u8) {
        let (h, tail) = self.0.split_at(2);
        self.0 = tail;
        (
            match h[0] {
                44 => Profile::Dsa44,
                65 => Profile::Dsa65,
                87 => Profile::Dsa87,
                _ => panic!(),
            },
            h[1],
        )
    }
    fn field(&mut self) -> &'static [u8] {
        let size = u16::from_le_bytes(self.0[..2].try_into().unwrap()) as usize;
        let (field, tail) = self.0[2..].split_at(size);
        self.0 = tail;
        field
    }
}
#[test]
fn nist_keygen_75_public_and_expanded_secret() {
    let mut cases = Cases(include_bytes!("../tests/vectors/generate.bin"));
    for id in 1..=75 {
        let (profile, n) = cases.header();
        assert_eq!(n, id);
        let sk = SigningKey::from_seed(profile, cases.field().try_into().unwrap());
        assert!(sk.public().as_bytes() == cases.field(), "public case {n}");
        assert!(
            vectors::expanded(&sk).as_slice() == cases.field(),
            "secret case {n}"
        );
    }
    assert!(cases.0.is_empty());
}
#[test]
fn nist_sign_60_exact_signatures() {
    let mut cases = Cases(include_bytes!("../tests/vectors/sign.bin"));
    for id in 1..=60 {
        let (profile, n) = cases.header();
        assert_eq!(n, id);
        let sig = vectors::sign(
            profile,
            cases.field(),
            cases.field().try_into().unwrap(),
            cases.field(),
        );
        assert!(sig == cases.field(), "signature case {n}");
    }
    assert!(cases.0.is_empty());
}
#[test]
fn nist_verify_45_decisions() {
    let mut cases = Cases(include_bytes!("../tests/vectors/verify.bin"));
    for id in 1..=45 {
        let (profile, n) = cases.header();
        assert_eq!(n, id);
        let vk = VerificationKey::from_bytes(profile, cases.field()).unwrap();
        let actual = vectors::verify(&vk, cases.field(), cases.field());
        assert_eq!(actual, cases.field() == [1], "verification case {n}");
    }
    assert!(cases.0.is_empty());
}
#[test]
fn shake_matches_hashlib_across_rate_boundaries() {
    let mut reference = include_bytes!("../tests/vectors/xof.bin").chunks_exact(400);
    for n in [0, 1, 135, 136, 137, 167, 168, 169, 272, 336, 4097] {
        let msg: Vec<_> = (0..n).map(|x| x as u8).collect();
        let parts = [&msg[..n / 2], &msg[n / 2..]];
        for mut stream in [Stream::shake128(&parts), Stream::shake256(&parts)] {
            let mut result = [0; 400];
            stream.fill(&mut result[..100]);
            stream.fill(&mut result[100..]);
            assert_eq!(result.as_slice(), reference.next().unwrap());
        }
    }
}
#[test]
fn transform_and_negacyclic_product_match_direct_convolution() {
    for t in 0..12i32 {
        let a: Poly = std::array::from_fn(|i| centered((i as i32 * 39527 + t * 809) % Q));
        let b: Poly = std::array::from_fn(|i| centered(((255 - i) as i32 * 58031 + t * 6731) % Q));
        let mut expected = [0i64; 256];
        for (i, &x) in a.iter().enumerate() {
            for (j, &y) in b.iter().enumerate() {
                expected[(i + j) % 256] +=
                    i64::from(x) * i64::from(y) * if i + j < 256 { 1 } else { -1 };
            }
        }
        let mut freq = a;
        forward(&mut freq);
        let actual = apply(&[freq], &[b]);
        inverse(&mut freq);
        assert_eq!(a, freq);
        for (x, y) in actual[0].iter().zip(expected) {
            assert_eq!(*x, centered(y.rem_euclid(Q as i64) as i32));
        }
    }
}
#[test]
fn exhaustive_rounding() {
    for x in 0..Q {
        let (h, l) = split13(x);
        assert_eq!(x, (h << 13) + l);
        assert!((-4095..=4096).contains(&l));
        for small in [true, false] {
            let g = if small { 95232 } else { 261888 };
            let (h, l) = decompose(x, small);
            assert!((0..(Q - 1) / (2 * g)).contains(&h));
            assert!(l.abs() <= g && (l != -g || h == 0));
            assert_eq!(canonical(h * 2 * g + l), x);
        }
    }
}
#[test]
fn strict_hint_parser() {
    for bad in [
        [1, 1, 0, 2, 2],
        [2, 1, 0, 2, 2],
        [1, 0, 0, 0, 0],
        [0, 0, 0, 3, 2],
        [0, 0, 0, 0, 4],
    ] {
        assert!(wire::hints(&bad, 2, 3).is_none());
    }
    assert!(wire::hints(&[0, 255, 0, 2, 2], 2, 3).is_some());
}

#[test]
fn nist_external_pure_90_signatures_and_45_decisions() {
    for (generate, source, count) in [
        (
            true,
            &include_bytes!("../tests/vectors/external-sigGen.bin")[..],
            90,
        ),
        (
            false,
            &include_bytes!("../tests/vectors/external-sigVer.bin")[..],
            45,
        ),
    ] {
        let mut cases = Cases(source);
        let mut approved = 0;
        for _ in 0..count {
            let (profile, id) = cases.header();
            let pk = VerificationKey::from_bytes(profile, cases.field()).unwrap();
            let (message, ctx, sig) = (cases.field(), cases.field(), cases.field());
            let expected = if generate {
                // ACVP supplies expanded keys and coins. This adapter is test-only.
                let formatted = [&[0, ctx.len() as u8][..], ctx, message].concat();
                let actual = vectors::sign(
                    profile,
                    cases.field(),
                    cases.field().try_into().unwrap(),
                    &formatted,
                );
                assert!(actual == sig, "external signature {id}");
                true
            } else {
                cases.field() == [1]
            };
            approved += usize::from(expected);
            assert_eq!(
                pk.verify(message, ctx, sig).is_ok(),
                expected,
                "external case {id}"
            );
            assert_eq!(
                pk.verify_reader(message, ctx, message.len() as u64, sig)
                    .is_ok(),
                expected,
                "stream case {id}"
            );
        }
        assert!(cases.0.is_empty());
        assert_eq!(approved, if generate { 90 } else { 9 });
    }
}

#[test]
fn combined_transform_matches_separate_terms() {
    for (k, l) in [(4, 4), (6, 5), (8, 7)] {
        for t in 0..16i32 {
            let poly = |r: usize| -> Poly {
                std::array::from_fn(|i| {
                    centered((r as i32 * 1009 + i as i32 * 54547 + t * 30091) % Q)
                })
            };
            let matrix = transformed(&(0..k * l).map(poly).collect::<Vec<_>>());
            let basis = transformed(&(0..k).map(poly).collect::<Vec<_>>());
            let input = (0..l).map(poly).collect::<Vec<_>>();
            let mut factor = poly(57);
            forward(&mut factor);
            let joined = residual(&matrix, &input, Some((&basis, &factor)));
            let first = apply(&matrix, &input);
            let second = scale(&basis, &factor);
            for row in 0..k {
                for j in 0..256 {
                    assert_eq!(joined[row][j], centered(first[row][j] - second[row][j]));
                }
            }
        }
    }
}
