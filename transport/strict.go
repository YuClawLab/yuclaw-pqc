// SPDX-License-Identifier: MPL-2.0

package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net"
)

// Client384 requires the P-384 + ML-KEM-1024 hybrid and P-384 mTLS.
// It returns a digest of the RFC 9266 channel binding for application proofs.
// The caller owns the successful connection and must enforce I/O deadlines.
func (p Policy) Client384(ctx context.Context, raw net.Conn) (*tls.Conn, [32]byte, error) {
	return p.bound384(ctx, raw, false)
}

// Server384 applies Client384's policy to an accepted connection.
func (p Policy) Server384(ctx context.Context, raw net.Conn) (*tls.Conn, [32]byte, error) {
	return p.bound384(ctx, raw, true)
}

func (p Policy) bound384(ctx context.Context, raw net.Conn, server bool) (*tls.Conn, [32]byte, error) {
	conn, _, err := p.open(ctx, raw, server, p.require384)
	if err != nil {
		return nil, [32]byte{}, err
	}
	state := conn.ConnectionState()
	binding, err := state.ExportKeyingMaterial("EXPORTER-Channel-Binding", nil, 32)
	if err != nil {
		_ = conn.NetConn().Close()
		return nil, [32]byte{}, ErrPolicy
	}
	return conn, sha256.Sum256(binding), nil
}

func cert384(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	k, ok := cert.PublicKey.(*ecdsa.PublicKey)
	return ok && k != nil && k.Curve == elliptic.P384() && cert.SignatureAlgorithm == x509.ECDSAWithSHA384
}

// Require a complete verified path, including its anchor. A certificate
// supplied alongside the chain cannot substitute for a verified issuer.
func path384(path []*x509.Certificate) bool {
	if len(path) < 2 || path[len(path)-1] == nil || !path[len(path)-1].IsCA {
		return false
	}
	for _, cert := range path {
		if !cert384(cert) {
			return false
		}
	}
	return true
}

func (p Policy) require384(cfg *tls.Config) error {
	if p.Group != tls.SecP384r1MLKEM1024 {
		return ErrPolicy
	}
	for i, der := range p.Identity.Certificate {
		cert, err := x509.ParseCertificate(der)
		if err != nil || !cert384(cert) || (i == 0 && cert.IsCA) {
			return ErrPolicy
		}
		if i == 0 {
			cfg.Certificates[0].Leaf = cert
		}
	}
	verify := cfg.VerifyConnection
	cfg.VerifyConnection = func(s tls.ConnectionState) error {
		if err := verify(s); err != nil {
			return err
		}
		for _, path := range s.VerifiedChains {
			if path384(path) {
				return nil
			}
		}
		return ErrPolicy
	}
	return nil
}
