# AJ 4 · transport decision and standards review

23 December 2026 · Private engineering candidate for fictional workloads

## Why this change

ML-DSA signs a message. Hybrid key establishment protects session secrets for an authenticated connection. These operations have different jobs. Under [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and [SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final), a KEM establishes a shared secret. The transport relies on a complete TLS implementation for authentication, key derivation and data protection. The Rust ML-DSA implementation remains unchanged.

[RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html), published in August 2026, defines three hybrid groups for TLS 1.3. The private profile selects exactly one group. Use X25519MLKEM768 as the first interoperability candidate and choose groups under the receiving organization’s policy. The strict profile refuses clients that cannot negotiate the configured group.

| TLS group | IANA value | Go HTTPS | OpenSSL 3.6.3 client | OpenSSL 4.0.3 client |
|---|---:|---|---|---|
| X25519MLKEM768 | 4588 | Pass | Pass | Pass |
| SecP256r1MLKEM768 | 4587 | Pass | Pass | Pass |
| SecP384r1MLKEM1024 | 4589 | Pass | Pass | Pass |

The Go 1.26.12 server checked the negotiated group, protocol, client name, public key pin and CA chain. Independent clients checked the server chain and host name over private Unix sockets. The test issuer and leaf originally had empty distinguished names. OpenSSL refused the certificate, so the disposable issuer and leaves received distinct subjects and verification remained enabled. All final cross-library runs passed. No test against a live customer, browser, Cloudflare or Microsoft service occurred.

## Canadian context and implementation choices

- [ITSP.40.111](https://www.cyber.gc.ca/en/guidance/cryptographic-algorithms-unclassified-protected-protected-b-information-itsp40111) lists ML-KEM-768 and ML-KEM-1024 among its recommended parameter sets. This does not approve a specific hybrid group, provider or deployment. The same guidance discusses module validation.
- [ITSP.40.062](https://www.cyber.gc.ca/en/guidance/guidance-securely-configuring-network-protocols-itsp40062) recommends mutual X.509 authentication when TLS protects the confidentiality or integrity of Protected A or B information. We require mutual authentication for this managed service experiment. No readiness for protected data is claimed.
- The [federal migration roadmap](https://www.cyber.gc.ca/en/guidance/roadmap-migration-post-quantum-cryptography-government-canada-itsm40001) provides planning context. Alberta determines its own requirements. Review key custody, assurance, algorithm policy, certificate lifecycle, procurement and service-specific interoperability with the receiving organization.
- [Cloudflare](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-cloudflare-products/) and [Microsoft](https://learn.microsoft.com/en-us/security/saf/foundations/tls-1-3) describe deployment on distinct network legs. Browser-to-edge, edge-to-origin and internal-service handshakes are independent. Our tests cover one managed link. They establish neither public web coverage nor a comparative product ranking.
- [Go release history](https://go.dev/doc/devel/release), [Go 1.26 release notes](https://go.dev/doc/go1.26) and [crypto/tls](https://pkg.go.dev/crypto/tls) informed provider selection. Use supported security patches. This experiment used Go 1.26.12 on macOS arm64. No Go binary or system toolchain is shipped.

## Scope for an evaluation release

The application must explicitly opt into the new [transport module](../transport/README.md). The Rust library has no new network dependencies. Production use requires independent security assessment, platform and certificate lifecycle testing, recovery drills, realistic latency and availability measurements and approval by the operator. The Go race detector and local negative tests do not establish security assurance or certify compliance.
