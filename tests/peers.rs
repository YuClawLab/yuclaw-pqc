// SPDX-License-Identifier: MPL-2.0

// Only public synthetic seeds. No application key import.
use std::{
    io::Write,
    process::{Command, Stdio},
};
use yuclaw_pqc::mldsa::{Profile::*, SigningKey};
#[test]
#[ignore = "External CIRCL or mldsa-native test adapter required"]
fn independent_peer() {
    let exe = std::env::var_os("YUCLAW_TEST_PEER").unwrap();
    for (level, profile) in [(44, Dsa44), (65, Dsa65), (87, Dsa87)] {
        for (id, (n, c)) in [
            (0, 0),
            (1, 1),
            (135, 17),
            (136, 128),
            (137, 254),
            (16384, 255),
            (65537, 0),
        ]
        .into_iter()
        .enumerate()
        {
            let seed = std::array::from_fn(|i| {
                (i as u8)
                    .wrapping_mul(17)
                    .wrapping_add(id as u8)
                    .wrapping_add(level)
            });
            let k = SigningKey::from_seed(profile, &seed);
            let ctx = vec![0xad; c];
            let m: Vec<u8> = (0..n).map(|i| i as u8).collect();
            let sig = k.sign_reader(m.as_slice(), &ctx, n).unwrap();
            let mut proc = Command::new(&exe)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut input = proc.stdin.take().unwrap();
            for part in [&[level, c as u8][..], &seed, &ctx, &sig, &m] {
                input.write_all(part).unwrap();
            }
            drop(input);
            let out = proc.wait_with_output().unwrap();
            assert!(out.status.success(), "peer failed {:?}", out.status);
            let (pk, other) = out.stdout.split_at(profile.public_key_len());
            assert_eq!(pk, k.public().as_bytes());
            k.public()
                .verify_reader(m.as_slice(), &ctx, n, other)
                .unwrap();
        }
        println!("PASS {profile:?} 7 keys and 14 cross-verifications");
    }
}
