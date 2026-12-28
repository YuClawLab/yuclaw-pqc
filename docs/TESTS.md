# Local verification · 23 December 2026

Environment was macOS 26.5.1 arm64, Rust 1.100.0 and OpenSSL 4.0.3. Test data were public or fictional. The counts below describe functional results on this machine.

| Check | Result |
|---|---|
| NIST key generation | 75 of 75 exact raw public keys and expanded secret keys |
| NIST internal signature generation | 60 of 60 signatures matched byte for byte, 30 with zero randomness and 30 with specified random inputs |
| NIST internal signature verification | 45 of 45 decisions matched, including negative cases |
| NIST external pure signing | 90 of 90 signatures matched byte for byte and passed verification via both public message APIs |
| NIST external pure verification | 45 of 45 outcomes matched via both public APIs, including 36 expected rejections |
| CIRCL and mldsa-native | Each passed 21 public key comparisons and 42 cross-verifications |
| SHAKE | 22 outputs of 400 bytes compared with Python hashlib, including both sponge rates and split reads |
| Arithmetic | 12 transforms and products matched direct negacyclic convolution. Checked rounding and decomposition for all 8,380,417 residues under both parameter families |
| OpenSSL | All three parameter sets passed both directions with empty and nonempty contexts, 12 checks |
| Encoding and binding | Wrong profile, malformed DER headers, illegal hints, incorrect contexts, truncation, extra bytes and altered signatures rejected |
| Fixture workflow | One winner among eight concurrent attempts. Changed rows, mismatched pins, reused approvals and unknown scenarios denied |
| Independent consumer | Separate invoice project built using only the local YuClaw dependency and rejected a changed amount and wrong key |

The original 180 NIST examples use internal projections from revision 65370b8. The test-only code reproduces the internal formats. The standard application signer always requests fresh random bytes. These tests confer no NIST certificate.

## Repeat the included checks

Run from the yuclaw-pqc-alpha3 directory. The optional OpenSSL checks require a Unix installation with ML-DSA and context-string support. The explicit second command runs the OpenSSL test excluded by default.

```sh
cargo test --frozen --release
cargo test --frozen --release --test openssl -- --ignored --nocapture
cargo build --frozen --release
python3 scripts/acceptance.py target/release/yuclaw --openssl
cargo run --manifest-path integration/Cargo.toml --frozen --release
cargo tree --locked --offline
cargo run --frozen --release --example measure
```

The vectors are bundled. To regenerate, save NIST's [keyGen](https://github.com/usnistgov/ACVP-Server/blob/65370b8/gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json), [sigGen](https://github.com/usnistgov/ACVP-Server/blob/65370b8/gen-val/json-files/ML-DSA-sigGen-FIPS204/internalProjection.json) and [sigVer](https://github.com/usnistgov/ACVP-Server/blob/65370b8/gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json) JSON files separately. Run `python3 scripts/vectors.py KEYGEN SIGGEN SIGVER` with those paths. The script validates three pinned source hashes and regenerates the SHAKE reference outputs with hashlib.

The additional 135 external pure cases come from the [NIST ACVP-Server snapshot](https://github.com/usnistgov/ACVP-Server/tree/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files). Use internalProjection.json from ML-DSA-sigGen-FIPS204 and ML-DSA-sigVer-FIPS204 in that order with `python3 scripts/external.py sigGen.json sigVer.json`. Both file hashes are pinned. The extractor excludes prehash and internal groups. See [the AJ 3 report](ALPHA3.md) for scope and limitations.
