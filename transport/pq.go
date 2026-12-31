// SPDX-License-Identifier: MPL-2.0
package transport

import (
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net"
)

// PeerReport records the single permitted identity scheme for the verified
// path, including its CA anchor. This is local telemetry. Group is the KEX.
type PeerReport struct {
	Report
	CertificateAlgorithm x509.SignatureAlgorithm
	VerifiedDepth        int
	Binding              [32]byte
}

func cert87(c *x509.Certificate) bool {
	if c == nil || c.SignatureAlgorithm != x509.MLDSA87 {
		return false
	}
	k, ok := c.PublicKey.(*mldsa.PublicKey)
	return ok && k != nil && k.Parameters() == mldsa.MLDSA87()
}
func verified87(s tls.ConnectionState) int {
	for _, path := range s.VerifiedChains {
		if len(path) < 2 || !path[len(path)-1].IsCA {
			continue
		}
		good := true
		for _, cert := range path {
			if !cert87(cert) {
				good = false
				break
			}
		}
		if good {
			return len(path)
		}
	}
	return 0
}
func (p Policy) require87(cfg *tls.Config) error {
	if p.Group != tls.SecP384r1MLKEM1024 {
		return ErrPolicy
	}
	for i, der := range p.Identity.Certificate {
		c, err := x509.ParseCertificate(der)
		if err != nil || !cert87(c) || (i == 0 && c.IsCA) {
			return ErrPolicy
		}
		if i == 0 {
			cfg.Certificates[0].Leaf = c
		}
	}
	cfg.Certificates[0].SupportedSignatureAlgorithms = []tls.SignatureScheme{tls.MLDSA87}
	base := cfg.VerifyConnection
	cfg.VerifyConnection = func(s tls.ConnectionState) error {
		if base(s) != nil || verified87(s) == 0 {
			return ErrPolicy
		}
		return nil
	}
	return nil
}

// Client87 requires ML-DSA-87 for both TLS identities and every certificate
// in a trusted path. The caller must never retry with a compatibility method.
func (p Policy) Client87(ctx context.Context, raw net.Conn) (*tls.Conn, PeerReport, error) {
	return p.open87(ctx, raw, false)
}
func (p Policy) Server87(ctx context.Context, raw net.Conn) (*tls.Conn, PeerReport, error) {
	return p.open87(ctx, raw, true)
}
func (p Policy) open87(ctx context.Context, raw net.Conn, server bool) (*tls.Conn, PeerReport, error) {
	c, r, err := p.open(ctx, raw, server, p.require87)
	if err != nil {
		return nil, PeerReport{}, err
	}
	st := c.ConnectionState()
	binding, err := st.ExportKeyingMaterial("EXPORTER-Channel-Binding", nil, 32)
	if err != nil {
		_ = c.NetConn().Close()
		return nil, PeerReport{}, ErrPolicy
	}
	return c, PeerReport{r, x509.MLDSA87, verified87(st), sha256.Sum256(binding)}, nil
}
