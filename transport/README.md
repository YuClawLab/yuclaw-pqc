# YuClaw PQC AJ 4 · hybrid TLS for managed services

## R3 strict authentication

Use `Policy.Client87` and `Policy.Server87` with `tls.SecP384r1MLKEM1024`, dedicated ML-DSA-87 credentials, private trust roots, independently installed peer pins, DNS names and an exact ALPN. Require a verified path with ML-DSA-87 keys and certificate signatures through the trust anchor. `PeerReport` separates the hybrid group from the certificate algorithm, verified depth and channel binding digest. Treat the digest as sensitive. Existing `Client`, `Server` and 384 methods are distinct compatibility policies. Never retry a failed strict connection on those paths.

**Mixed TLS results.** Go 1.27.5 failed the earlier mixed tests. With the Go 1.28rc1 module defaults, both roles passed with OpenSSL 3.6.3 and 4.0.3. See [Go issue 82536](https://github.com/golang/go/issues/82536) and [Go 1.28 changes](https://go.dev/doc/go1.28). Check the main module and any GODEBUG overrides. Keep normal certificate checks and require a stable toolchain retest before deployment.

### Retiring a trust policy

Assign `life := new(transport.Lifetime)` and `policy.Lifetime = life` before copying the policy. Close every connection after use. On an authorized trust change, stop application work, call `life.Retire()` and check its error. This closes pending and active tracked sockets and refuses new handshakes through copies sharing this pointer. Drain work before enabling a fresh policy. Previously buffered data and completed actions cannot be recalled. A nil pointer leaves lifetime management to the caller. Persist and authenticate the current trust generation separately across restarts.

## Offline transfer laboratory

The separate `custody` package uses Go HPKE with ML-KEM-1024 and ML-DSA-87 signatures. Provision a trusted deployment, purpose, epoch, expiry, sender, recipient and recovery root. The operator must persist the latest policy and prevent replay. `Advance` needs both the active signing key and a separate SLH-DSA-SHA2-256s signature verified by a trusted absolute OpenSSL executable. This covers planned replacement while the original signer is available. Use a separate operational recovery process for key loss. No desktop records are automatically wrapped. The ML-KEM HPKE profile is experimental.

YuClaw PQC transport source is licensed under [MPL-2.0](LICENSE).

This optional Go module wraps crypto/tls for authenticated service links. The Rust library continues to provide YuClaw ML-DSA signatures. Go supplies the TLS stack, classical ECDHE and ML-KEM. No third-party Go module or bespoke key combiner is required. Toolchains are external. Use a currently patched Go release meeting the go.mod minimum.

## Compatibility example

Provision a dedicated test CA, distinct endpoint keys and certificates with DNS names and role-appropriate extended key usage. Install each peer’s SHA-256 public key pin from a trusted channel. Never learn a pin from the connection being authenticated. Configure the two policies independently. Use an exact application protocol and one group supported by both peers.

```go
// Package import path: yuclaw.ca/pqc/transport
// raw is an existing net.Conn. ctx controls handshake cancellation.
policy := transport.Policy{
    Identity: localCertificate, Roots: privateTrustPool,
    PeerName: "audit.example.invalid", PeerSPKI: provisionedPin,
    Group: tls.X25519MLKEM768, Protocol: "yuclaw-witness/1",
}
secure, report, err := policy.Client(ctx, raw)
if err != nil { return err }
defer secure.Close()
// Set application deadlines. Use only secure for subsequent messages.
// The other endpoint uses its own policy.Server(ctx, accepted).
```

Client and Server close the supplied connection on failure. They require TLS 1.3, verified chains, the expected peer name, public key pin, separate endpoint keys and the configured ALPN protocol. Resumption is disabled. The returned report includes the actual negotiated group and cipher suite. The TLS implementation selects the cipher suite. A report describes one hop and cannot establish the state of another hop. Do not log raw TLS errors or untrusted names in a resident-facing service. Surface generic denial and keep diagnostics protected.

The handshake has a five-second ceiling or the caller’s earlier deadline. Applications must impose their own data and storage timeouts. A client completing its handshake alone does not prove the server accepted a request. Require positive application acknowledgement. Configure server and client roles, authorization, key rotation, revocation and network isolation externally. The compatibility fixtures use ephemeral ECDSA P-256 certificates. Authentication of these TLS endpoints remains classical. YuClaw ML-DSA signs separate application transactions.

## Offline tests

Run `go test -count=1 -v ./...` in this directory. TestHTTPS runs complete HTTP/1.1 request and response exchanges over in-memory TLS links with three named groups. TestReject covers 11 cases including classical-only offers, TLS 1.2, missing client certificates, wrong pins, untrusted CA, group and protocol mismatch. TestLocalConfiguration and TestTimeout check operator errors and an unresponsive peer.

On a Unix system with a recent compatible OpenSSL executable, run `YUCLAW_OPENSSL_TEST=1 go test -count=1 -run TestOpenSSL -v .`. This test creates a private temporary Unix socket, generates disposable credentials and sends PING/PONG with an OpenSSL client. The reverse-direction ML-DSA test also uses a temporary loopback TCP listener. The HTTP example tests controlled service traffic. An ordinary browser without a provisioned client certificate cannot use this profile. No CDN configuration or live website was changed.

## Optional P-384 migration profile · engineering review

Use `Policy.Client384(ctx, raw)` and `Policy.Server384(ctx, raw)` together. Provision `Group: tls.SecP384r1MLKEM1024`, a single application protocol and a dedicated CA. Keep separate leaf keys. Each method returns a TLS connection, a 32-byte binding digest and an error. Close on failure and stop. Never retry via a compatibility method. Existing Client and Server remain available to callers with a separate compatibility policy.

The review profile adds a local requirement for ECDSA P-384 public keys and ECDSA-with-SHA384 certificate signatures. It checks all configured local certificates and requires at least one fully verified peer path with those properties from leaf through CA anchor. This deliberately excludes directly trusted leaves. TLS peer authentication remains classical. The [hybrid group](https://www.rfc-editor.org/rfc/rfc10024.html) governs key establishment. TLS selects the symmetric cipher. The profile supplies no revocation service or validation certificate.

The digest is SHA-256 of the [RFC 9266](https://www.rfc-editor.org/rfc/rfc9266.html) tls-exporter channel binding. Bind exactly one application authentication exchange to that channel and close the link immediately afterward. Independently provision any application signing keys. The digest alone proves neither identity nor present authorization. Keep it out of logs.

TestBound384 uses fresh P-384 credentials. It checks agreement, freshness across connections, and rejection for incorrect group, protocol, peer pin, hostname and certificate type. TestPath384 exercises the additional path filter in isolation. TestOpenSSL uses the strict server for its P-384 case.
