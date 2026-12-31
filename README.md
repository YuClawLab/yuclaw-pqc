# YuClaw PQC AJ 4 R3

## Urgent post-quantum migration update

[U.S. NIST accelerated its transition timeline](https://csrc.nist.gov/News/2026/accelerating-cryptographic-algorithm-transition) on December 30, 2026. On December 11, [Canada’s OSFI urged federally regulated financial institutions](https://www.osfi-bsif.gc.ca/en/guidance/guidance-library/osfi-expects-institutions-accelerate-post-quantum-cryptography-pqc-migration) to prioritize the highest PQC security level and prepare to replace cryptography quickly.

R3 makes ML-DSA-87 the default for new Rust signatures. Its strict TLS 1.3 profile checks both peers’ ML-DSA-87 certificate chains and combines ML-KEM-1024 with P-384 for key exchange.

**R3 source prerelease · breaking changes.** Use fresh keys and a separate approval ledger. The strict Go transport requires a prerelease toolchain. Use disposable keys and fictional data only.

[**R3 release notes**](https://github.com/YuClawLab/yuclaw-pqc/releases/tag/v11.0.0-alpha.4.r3) · [Tagged source](https://github.com/YuClawLab/yuclaw-pqc/tree/v11.0.0-alpha.4.r3)

Unix `prepare` and `admit` require the same private, canonical absolute directory in `YUCLAW_APPROVAL_LEDGER` outside every job tree. Create it once with mode 0700 under a trusted parent. The CLI enforces a 90-second window and shares one attempt across job copies. See [security limits](SECURITY.md).

Use [Client87 and Server87](transport/README.md) explicitly. Both roles passed with Go 1.28rc1 against OpenSSL 3.6.3 and 4.0.3. Retest with stable Go before deployment. Never retry through a compatibility profile. For earlier application signatures, preserve the original key, context and explicit profile.

## Application example

**Sign invoices in Rust. Test hybrid TLS between services in Go.**

A supplier signs a CAD 200 invoice. Someone changes the amount to CAD 250 before it reaches accounts payable. The original signature still travels with the invoice. **Will your application accept it?**

Run the [invoice example](integration/src/main.rs) to see the original pass and the altered amount fail. Then try a separate test at the connection boundary. The [Go transport](transport/README.md) refuses a peer that offers only classical key exchange.

[Try the payment example online](https://yuclaw.ca/security.html#pqc) · [Run locally](#run-locally) · [Standards](#standards) · [Performance](#performance) · [Security](SECURITY.md) · [MPL-2.0](LICENSE)

> **Community evaluation build** · Use fictional records and disposable keys. AJ 4 has no independent security audit, CAVP algorithm validation, FIPS 140-3 module validation or government approval.

## What you can evaluate

| Your question | What AJ 4 provides | What you can check |
| --- | --- | --- |
| Did the instruction change after signing? | Pure ML-DSA-44, 65 and 87 in Rust | Verify the exact bytes under a pinned public key and a purpose-specific context. Reject a changed amount or wrong key. |
| Can we process large records within a fixed memory budget? | Bounded streaming with a 16 KiB input buffer | Set a byte limit and confirm an oversized input fails instead of signing a prefix. |
| Did this service negotiate the required hybrid group? | Optional Go TLS 1.3 policy with mutual X.509 authentication | Set one group, check the peer name and public key pin, and inspect the negotiated group. |
| Can another implementation check our work? | Public test vectors, [interoperability tools](review/README.md) and [transport tests](transport/README.md) | Inspect the expected answers, replay the tests and compare results across libraries. |

Use either component independently. The Rust package has two direct dependencies, `getrandom` and `zeroize`. Its ML-DSA and SHAKE implementations are in this repository. The Go module uses the standard library for TLS and ML-KEM. It adds no third-party Go modules.

## Run locally

Use Git and stable Rust 1.90 or later. The initial fetch downloads locked dependencies. The example runs locally. The candidate carries Cargo version `11.0.0-alpha.4.r3` and is separate from the public **AJ 4** release. Cargo registry publication is disabled.

```sh
# From the unpacked R3 source directory
cargo fetch --locked
cargo fetch --locked --manifest-path integration/Cargo.toml
cargo run --release --frozen --manifest-path integration/Cargo.toml
```

Look for two `PASS` lines. The first covers the invoice, changed amount and wrong key. The second checks a separate one-use approval workflow with a fresh job. **The application supplies replay protection.** A valid signature alone does not establish freshness.

```sh
cargo test --release --frozen
cargo run --release --frozen -- self-test
cargo run --release --frozen --bin yuclaw -- demo
```

The default suite exercises [published test vectors](docs/TESTS.md). Two optional cross-library tests require separate tools. See [reproduction instructions](review/README.md).

### Optional service transport

With Go 1.28rc1 for this evaluation, run from the repository root.

```sh
cd transport
go test -count=1 -v ./...
cd ..
```

The HTTPS tests exercise `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`. Rejection cases include a wrong pin, missing client certificate and classical-only offers. The compatibility tests use ECDSA certificates. The strict profile requires ML-DSA-87 authentication through the trust anchor. Hybrid key establishment protects the negotiated connection. The Rust signature protects the message through later storage and forwarding. Signing a message does not hide its contents.

### Interoperability checks

In local tests with OpenSSL 4.0.3, YuClaw and OpenSSL verified each other's signatures across all three ML-DSA profiles. An OpenSSL client also completed TLS 1.3 handshakes with the Go test server for each of the three hybrid groups. These runs used test credentials on one machine. See the [test code](tests/openssl.rs) and [Go handshake checks](transport/openssl_test.go).

## Standards

| Reference | AJ 4 coverage |
| --- | --- |
| [US NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | All three pure ML-DSA signature parameter sets. [Local test evidence](docs/TESTS.md) includes 315 NIST example cases across key generation, signing and verification. |
| [US NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | The optional Go module uses ML-KEM-768 and ML-KEM-1024 as components of three hybrid TLS groups. ML-KEM-512 is outside this profile. |
| [Canadian Centre for Cyber Security, ITSP.40.111](https://www.cyber.gc.ca/en/guidance/cryptographic-algorithms-unclassified-protected-protected-b-information-itsp40111) | Sections 5.4 and 6.5 list the two ML-KEM and three ML-DSA parameter sets used here. Section 13 separately addresses implementation and module validation. |

Algorithm selection is one part of a deployment decision. Neither the TLS profile nor a particular system receives approval through this mapping. Consult the [NIST and Canadian CMVP](https://csrc.nist.gov/projects/cryptographic-module-validation-program) and the receiving organization's assurance requirements. See [transport decisions and local OpenSSL results](docs/ALPHA4.md).

## Performance

These timings describe the original AJ 4 build. R3 has a different default signature profile.

**36.4 µs per ML-DSA-65 verification** using one thread on an Apple M5 Pro (macOS arm64) with a reused public key. The table shows the median time per operation across 90 batches. Lower is faster.

| Signature profile | AJ 4 verification | AJ 4 checked signing |
|---|---:|---:|
| ML-DSA-44 | 27.6 µs | 296.3 µs |
| ML-DSA-65 | 36.4 µs | 471.4 µs |
| ML-DSA-87 | 50.0 µs | 508.0 µs |

Checked signing includes a local verification before the signature is returned. Measure each operation separately if your service signs once and verifies many times.

<details>
<summary>Measurement method and local timing example</summary>

On 28 December 2026 we used a Rust 1.100.0 release build with overflow checks, a 1 KiB synthetic message and a nine-byte context. Each of three runs discarded one warm-up batch and recorded 30 batches of 40 verifications or 20 checked signing operations. Verification includes signature decoding. Timings exclude key parsing and I/O. These measurements describe one machine and workload.

To measure the separate [CLI fixture workflow](examples/measure.rs) on your machine, fetch dependencies and run the following command. It measures key generation, approval and verification with CSV generation, so its results will differ from the table.

```sh
cargo run --release --frozen --example measure
```

</details>

## Use the signature API

For a local application next to this checkout, add the path dependency below. This evaluation release is distributed through GitHub. Cargo registry publication is disabled.

```toml
[dependencies]
yuclaw-pqc = { path = "../yuclaw-pqc" }
```

```rust
use yuclaw_pqc::{Result, mldsa::{Profile, SigningKey, VerificationKey}};

fn check_example() -> Result<()> {
    let profile = Profile::Dsa87;
    let key = SigningKey::generate(profile)?;
    let context = b"ExampleProduct/receipt/v1";
    let message = b"TEST-0042 CAD 200.00";
    let sig = key.sign(message, context)?;
    let pin = key.public().to_der();
    let verifier = VerificationKey::from_der(profile, &pin)?;
    verifier.verify(message, context, &sig)?;
    assert!(verifier.verify(b"TEST-0042 CAD 250.00", context, &sig).is_err());
    Ok(())
}
```

Provision the verifier's key independently of the artifact. Specify the expected profile and exact context at both ends. Never let an untrusted message supply the trust policy. A signature establishes integrity under that key. Identity verification, authorization, expiration and replay protection remain protocol responsibilities.

| Profile | Raw public key | Detached signature | Application use |
|---|---:|---:|---|
| ML-DSA-44 | 1,312 bytes | 2,420 bytes | Explicit API |
| ML-DSA-65 | 1,952 bytes | 3,309 bytes | Explicit API |
| ML-DSA-87 | 2,592 bytes | 4,627 bytes | Explicit API and R3 default |

The root PrivateKey and PublicKey types use the R3 application context. General-purpose callers can use the mldsa module with 0–255 context bytes. Keep each key dedicated to one purpose. Never expose a generic signing service with a fixture authority's key.

### Bound the size of a stream

```rust
use yuclaw_pqc::{PrivateKey, Result};
fn stream_example() -> Result<()> {
    yuclaw_pqc::self_test()?;
    let key = PrivateKey::generate()?;
    let record = b"FICTIONAL RECEIPT";
    let signature = key.sign_reader(&record[..], 4096)?;
    key.public().verify_reader(&record[..], 4096, &signature)
}
```

Set the maximum byte count from trusted policy. A 16 KiB read buffer keeps working storage independent of message size. The reader consumes up to one extra byte to detect overflow. Provide reliable EOF and I/O timeouts. For a length-framed protocol, separately require the expected byte count. An early clean EOF represents a shorter message. Verify the same immutable bytes you later consume and keep any output quarantined until verification succeeds.

Use generate or from_seed_checked for provisioning. The original from_seed constructor remains available without a consistency check. The new from_seed_der requires the correct profile and a protected seed-only input. It checks pair consistency and cannot verify key provenance. The self-test is an explicit diagnostic, separate from application startup.

## Inspect the source

| Module | Responsibility |
|---|---|
| [mldsa.rs](src/mldsa.rs) | Seed expansion, key generation, hedged signing, verification and profiles |
| [ring.rs](src/ring.rs) | Coefficients, modular products, forward and inverse NTT, matrix products and rounding |
| [samples.rs](src/samples.rs) | Public matrix, bounded secret sampling, masks and challenge |
| [sponge.rs](src/sponge.rs) | Keccak-f[1600], SHAKE128 and SHAKE256 |
| [wire.rs](src/wire.rs) | Packing, canonical hint decoding and DER public keys |
| [guard.rs](src/guard.rs) | One-use approvals for fictional test data |

AJ 4 uses getrandom for OS entropy and zeroize for memory cleanup. The library implements ML-DSA, polynomial operations and hashing in scalar Rust. The API excludes SIMD backends, general PKCS#8 private-key import, arbitrary message representatives and deterministic signing.

See [engineering review](docs/REVIEW.md), [verification](docs/TESTS.md), [dependencies](docs/dependencies.json), [notices](NOTICE.md) and [operating limits](SECURITY.md).

## Community license

YuClaw's original PQC source is available under MPL-2.0. If you distribute compiled versions, make the corresponding covered source, including your modifications, available to recipients under MPL-2.0 and tell them how to obtain it. Separate files containing no MPL-covered code can retain their own licenses. See [attribution and dependencies](NOTICE.md) and [Mozilla’s FAQ](https://www.mozilla.org/en-US/MPL/2.0/FAQ/).
