// SPDX-License-Identifier: MPL-2.0

//! Optional test peer. Only public material touches disk. OpenSSL private
//! keys are passed in memory through stdin and cleared on drop.
#![cfg(unix)]
use std::{
    fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use yuclaw_pqc::mldsa::{Profile::*, SigningKey, VerificationKey};
use zeroize::Zeroizing;
struct Lab(PathBuf);
impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn openssl(dir: &Path, args: &[&str], data: &[u8]) -> Vec<u8> {
    let mut proc = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    proc.stdin.take().unwrap().write_all(data).unwrap();
    let r = proc.wait_with_output().unwrap();
    assert!(
        r.status.success(),
        "OpenSSL failed: {}",
        String::from_utf8_lossy(&r.stderr)
    );
    r.stdout
}
#[test]
#[ignore = "Requires an OpenSSL installation with ML-DSA and context-string support"]
fn both_directions_all_profiles() {
    let dir = std::env::temp_dir().join(format!(
        "yuclaw-interoperability-{}-{}",
        std::process::id(),
        getrandom::u64().unwrap()
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let _lab = Lab(dir.clone());
    let msg = b"YuClaw test invoice\0CAD 100";
    fs::write(dir.join("message"), msg).unwrap();
    for (profile, name) in [
        (Dsa44, "ML-DSA-44"),
        (Dsa65, "ML-DSA-65"),
        (Dsa87, "ML-DSA-87"),
    ] {
        let oid = match profile {
            Dsa44 => 17,
            Dsa65 => 18,
            Dsa87 => 19,
        };
        let mut input = Zeroizing::new(vec![
            48, 52, 2, 1, 0, 48, 11, 6, 9, 96, 134, 72, 1, 101, 3, 4, 3, oid, 4, 34, 128, 32,
        ]);
        input.reserve(32);
        input.extend_from_slice(yuclaw_pqc::generate_seed().unwrap().as_slice());
        let signer = SigningKey::from_seed_der(profile, &input).unwrap();
        let exported = openssl(
            &dir,
            &["pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
            &input,
        );
        assert_eq!(exported, signer.public().to_der());
        fs::write(dir.join("pin"), signer.public().to_der()).unwrap();
        let secret = Zeroizing::new(openssl(&dir, &["genpkey", "-algorithm", name], &[]));
        let pk = openssl(&dir, &["pkey", "-pubout", "-outform", "DER"], &secret);
        let peer = VerificationKey::from_der(profile, &pk).unwrap();
        for ctx in ["", "YuClaw/invoice/1"] {
            fs::write(
                dir.join("sig"),
                signer
                    .sign_reader(&msg[..], ctx.as_bytes(), msg.len() as u64)
                    .unwrap(),
            )
            .unwrap();
            let mut args = vec![
                "pkeyutl", "-verify", "-pubin", "-inkey", "pin", "-in", "message", "-sigfile",
                "sig", "-rawin",
            ];
            let opt = format!("context-string:{ctx}");
            if !ctx.is_empty() {
                args.extend(["-pkeyopt", &opt]);
            }
            openssl(&dir, &args, &[]);
            let mut args = vec![
                "pkeyutl",
                "-sign",
                "-inkey",
                "/dev/stdin",
                "-in",
                "message",
                "-rawin",
            ];
            if !ctx.is_empty() {
                args.extend(["-pkeyopt", &opt]);
            }
            let sig = openssl(&dir, &args, &secret);
            peer.verify_reader(&msg[..], ctx.as_bytes(), msg.len() as u64, &sig)
                .unwrap();
        }
        println!("PASS {name}, empty and nonempty contexts, both directions");
    }
}
