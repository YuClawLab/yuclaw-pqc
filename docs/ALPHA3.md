# YuClaw PQC AJ 3 · engineering review

23 December 2026 · Private engineering evaluation · Fictional data and public fixtures only

**Decision.** Continue as an experimental implementation of pure ML-DSA. This study establishes neither a global performance ranking nor greater cryptographic security. No third party audited this build.

## Three independent questions

### 1. Does the implementation match the specification?

315 cases passed in both debug and release. They comprise 75 key pairs, 60 internal signing examples, 45 internal verification decisions, 90 external pure signing examples and 45 external pure verification decisions. The 90 external signatures were reproduced byte for byte using test-only expanded keys and specified coins. Both ordinary and streaming verification checked the external cases, including all 36 expected rejections. These are local runs using [NIST ACVP fixtures](TESTS.md), without a certificate. The 315 count excludes repeat executions.

The [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) message format, contexts and parameter sets stay unchanged. The verifier caches public transformed coefficients and combines both public terms before the inverse transform. A separate equivalence test compares all resulting coefficients on 48 generated workloads with the former two-term computation. The cache adds 4, 6 or 8 KiB of polynomial storage respectively per distinct parsed key. Cloned keys now share both public arrays.

### 2. Can other implementations use the signatures?

| Independent implementation | Matched public keys | Signature checks in both directions combined |
|---|---:|---:|
| [Cloudflare CIRCL v1.6.5](https://github.com/cloudflare/circl/tree/v1.6.5/sign/mldsa) | 21 | 42 |
| [mldsa-native v2.1.0](https://github.com/pq-code-package/mldsa-native/tree/v2.1.0) | 21 | 42 |
| [OpenSSL 4.0.3](https://docs.openssl.org/master/man7/EVP_PKEY-ML-DSA/) | 3 | 12 |
| **Total for listed peers** | **45** | **96** |

All passed. Counts include reused public test inputs across peers. Each profile was checked in both directions. OpenSSL also parsed the same seed-only DER and produced an identical public key. The C and Go adapters check entire streams through 65,537 bytes. See [reproduction instructions](../review/README.md).

### 3. What should teams measure?

Measure signing, verification and key provisioning separately. For the latest local results, see [AJ 4 performance](../README.md#performance).

## What we learned from other teams

- [mldsa-native sign.c](https://github.com/pq-code-package/mldsa-native/blob/v2.1.0/mldsa/src/sign.c) has an optional key-pair check. YuClaw re-imports a serialized public key and verifies a dedicated test message after generation or checked import. This detects inconsistent pairs. An internally consistent replacement key still needs independent authentication.
- [CIRCL’s signing API](https://github.com/cloudflare/circl/blob/v1.6.5/sign/mldsa/mldsa65/dilithium.go) separates context handling from the message and offers a randomness choice. YuClaw keeps fresh randomness mandatory and streams the pure message with a size bound. No caller-supplied representative is accepted.
- [mlkem-native kem.c](https://github.com/pq-code-package/mlkem-native/blob/v2.1.0/mlkem/src/kem.c) illustrates a separate consistency check for key establishment. [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and [SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final) describe a distinct KEM use case. No KEM was implemented or benchmarked. Resident Guard continues to use AES-GCM for confidential records.
- [RFC 9881 §6](https://www.rfc-editor.org/rfc/rfc9881.html#section-6) describes multiple key forms. AJ 3 accepts only version-zero, seed-only private DER without attributes and with the expected profile. Expanded, combined and encrypted forms are outside this API. Protect the original seed and DER and erase caller buffers.
- [mldsa-native’s verification record](https://github.com/pq-code-package/mldsa-native/tree/v2.1.0#formal-verification) describes scoped C model checking. [Libcrux](https://docs.rs/crate/libcrux-ml-dsa/0.0.12/source/README.md) documents component-level proofs. [Ho et al.](https://arxiv.org/abs/2609.15648) describe extracting Rust models for machine-checked correctness. These are examples of assurance work still missing here. The arithmetic tests above cannot substitute for those proofs.

## Conditions for a production decision

1. Commission independent review of the exact source revision, randomness, memory handling, compiled targets, fault handling and side-channel assurance. Require a written scope and documented resolution of findings.
2. Establish reproducible independent builds and tests on arm64 and x86-64 with pinned toolchains. Track upstream errata, dependencies, release signatures and incident response. Prioritize checked signing performance only with repeatable evidence and unchanged checks.
3. Define the module, key custody, operator roles, recovery, revocation, and deployment boundaries. Verify residency and Canadian operational control separately. Local source control cannot establish those facts.
4. Map the intended system to [Canadian Cyber Centre ITSP.40.111 §§6.5 and 13](https://www.cyber.gc.ca/en/guidance/cryptographic-algorithms-unclassified-protected-protected-b-information-itsp40111). It lists the three ML-DSA profiles and recommends algorithm and module validation. This build has neither CAVP nor CMVP validation. For a government deployment, have the responsible authority confirm applicable requirements and the exact validated module and configuration.

Keep evaluation isolated from live resident data. External AI review can assist with source reading. It cannot issue validation or provide an independent laboratory assessment.
