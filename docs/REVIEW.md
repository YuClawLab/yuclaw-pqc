# YuClaw PQC · engineering review

This record describes the AJ 2 baseline. See the [AJ 3 engineering report](ALPHA3.md) and [AJ 4 transport report](ALPHA4.md) for subsequent work.

## Source review

YuClaw developers examined an upstream implementation before writing the standards-based code. This was not a clean-room process. The reviewed signing implementation is outside the AJ 4 dependency graph. See [implementation references](../NOTICE.md#implementation-references) for its terms. The review establishes no claim of exclusive ownership, Canadian key custody or operational control.

## What changed

| Area | AJ 2 design |
| --- | --- |
| Profiles | Three enumerated profiles with local dimensions and fixed policy for the application |
| Field and transforms | 256 signed integers per polynomial, 64-bit scalar products, compile-time powers, eight transform stages |
| Key storage | Cached public matrix, public encoding, private key component and transformed secret rows. The signing object does not retain the original seed for export |
| Signing | Hedged public signing, full candidate scans, local verification before return, separate test-only internal projection functions |
| Hash and sampling | Local byte-stream sponge and independently implemented scalar samplers |
| Wire format | Fixed bit widths per profile, canonical sparse hints and strict SPKI DER for the selected profile |

## Specification and review checkpoints

- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) defines the parameters, public and internal algorithms, sampling, representation and loop guidance. The downloaded PDF SHA-256 was `57239b9f84c03227eda3ca0991204dc7764c79af9ce2e6824eda774918d46b6b`. Track NIST's errata before any production review.
- [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final) specifies the SHAKE functions. YuClaw generates the 24 round constants at compile time and handles split input slices and repeated output blocks.
- [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) defines ML-DSA public key identifiers and encoding. YuClaw checks the exact profile identifier, absent parameters, BIT STRING representation and length. It does not validate certificates or a chain of trust.
- [Canadian Cyber Centre ITSP.40.111](https://www.cyber.gc.ca/en/guidance/cryptographic-algorithms-unclassified-protected-protected-b-information-itsp40111), sections 6.5 and 13, distinguishes recommended algorithms from assurance of products and modules. These three profiles are listed. The implementation has no CMVP validation.

## Invariants to preserve

1. Verification uses a trusted profile. Key and signature sizes must match exactly before parsing. Sparse hint indices must increase within each row. Unused bytes must be zero.
2. The public signing API uses the pure ML-DSA domain prefix, the one-byte context length and context followed by the exact message. It returns an error on OS entropy failure without changing modes.
3. A signing attempt consumes a distinct block of 16-bit mask counters. The loop terminates before reuse. Every candidate scans all response and hint coordinates before the accept decision. The returned signature must also pass local verification.
4. The application keeps separate contexts for general messages and test approvals. The verifier owns the one-time job and pin. The lower-level stateless verifier does not remember past messages.
5. The program never imports a customer database to create fictional test records. The CLI's source-side check handles only small inputs and reports a decision. Production storage, logs and other import routes remain separate responsibilities.

## Assurance still needed

Do not deploy this implementation with real signing keys or sensitive workloads. Before such use, obtain independent cryptographic engineering review, target-specific timing and fault evaluations, memory lifecycle and entropy review, and assurance for the chosen deployment. The compiler, processor, allocator, OS and operational boundary matter. No guarantee of constant-time behavior is made. Rejection sampling is variable, and the scalar 64-bit operations have not been assessed on embedded processors. Sensitive buffers use explicit cleanup where feasible. Compiler copies, registers, dumps and caller-owned seed copies remain outside that guarantee.
