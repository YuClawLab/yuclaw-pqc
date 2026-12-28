# YuClaw PQC AJ 4 · hybrid TLS for managed services

YuClaw PQC transport source is licensed under [MPL-2.0](LICENSE).

This optional Go module wraps crypto/tls for authenticated service links. The Rust library continues to provide YuClaw ML-DSA signatures. Go supplies the TLS stack, classical ECDHE and ML-KEM. No third-party Go module or bespoke key combiner is required. Toolchains are external. Use a currently patched Go release meeting the go.mod minimum.

## Connect two managed endpoints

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

The handshake has a five-second ceiling or the caller’s earlier deadline. Applications must impose their own data and storage timeouts. A client completing its handshake alone does not prove the server accepted a request. Require positive application acknowledgement. Configure server and client roles, authorization, key rotation, revocation and network isolation externally. Test certificates are ephemeral ECDSA P-256. Authentication of these TLS endpoints remains classical. YuClaw ML-DSA signs separate application transactions.

## Offline tests

Run `go test -count=1 -v ./...` in this directory. TestHTTPS runs complete HTTP/1.1 request and response exchanges over in-memory TLS links with three named groups. TestReject covers 11 cases including classical-only offers, TLS 1.2, missing client certificates, wrong pins, untrusted CA, group and protocol mismatch. TestLocalConfiguration and TestTimeout check operator errors and an unresponsive peer.

On a Unix system with a recent compatible OpenSSL executable, run `YUCLAW_OPENSSL_TEST=1 go test -count=1 -run TestOpenSSL -v .`. This test creates a private temporary Unix socket, generates disposable credentials and sends PING/PONG with an OpenSSL client. It opens no TCP listener. The HTTP example tests controlled service traffic. An ordinary browser without a provisioned client certificate cannot use this profile. No CDN configuration or live website was changed.
