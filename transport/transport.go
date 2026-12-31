// SPDX-License-Identifier: MPL-2.0

// Package transport provides a strict TLS 1.3 profile for controlled service
// links. The Go standard library implements TLS, X.509 and hybrid ML-KEM.
package transport

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"time"
)

// Policy is provisioned out of band for one direction. Use a dedicated trust
// pool and distinct endpoint keys. Keep all inputs immutable during use.
type Policy struct {
	// Optional local revocation control. Always close the returned TLS
	// connection (or its NetConn) to release tracking after use.
	Lifetime *Lifetime
	Identity tls.Certificate
	Roots    *x509.CertPool
	PeerName string
	PeerSPKI [32]byte // SHA-256 digest of the expected leaf's DER SubjectPublicKeyInfo
	Group    tls.CurveID
	Protocol string // exactly one ALPN value
}

// Report describes one completed hop. It is local telemetry, not signed evidence.
type Report struct {
	Version     uint16
	Group       tls.CurveID
	CipherSuite uint16
	Protocol    string
}

var ErrPolicy = errors.New("transport policy denied")

func (p Policy) config(server bool) (*tls.Config, error) {
	switch p.Group {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
	default:
		return nil, ErrPolicy
	}
	if len(p.Identity.Certificate) == 0 || p.Identity.PrivateKey == nil || p.Roots == nil ||
		p.PeerSPKI == [32]byte{} || p.PeerName == "" || len(p.Protocol) == 0 || len(p.Protocol) > 255 {
		return nil, ErrPolicy
	}
	own, err := x509.ParseCertificate(p.Identity.Certificate[0])
	if err != nil || sha256.Sum256(own.RawSubjectPublicKeyInfo) == p.PeerSPKI {
		return nil, ErrPolicy
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{p.Identity},
		MinVersion:   tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{p.Group},
		NextProtos:             []string{p.Protocol},
		SessionTicketsDisabled: true,
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 || s.DidResume ||
				s.NegotiatedProtocol != p.Protocol || s.Version != tls.VersionTLS13 {
				return ErrPolicy
			}
			peer := s.PeerCertificates[0]
			if peer.IsCA || peer.VerifyHostname(p.PeerName) != nil ||
				sha256.Sum256(peer.RawSubjectPublicKeyInfo) != p.PeerSPKI {
				return ErrPolicy
			}
			return nil
		},
	}
	if server {
		cfg.ClientCAs = p.Roots.Clone()
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	} else {
		cfg.RootCAs = p.Roots.Clone()
		cfg.ServerName = p.PeerName
	}
	return cfg, nil
}

// Client takes ownership of raw, closing it on failure. The application must
// set deadlines on subsequent I/O and never fall back to a different channel.
func (p Policy) Client(ctx context.Context, raw net.Conn) (*tls.Conn, Report, error) {
	return p.open(ctx, raw, false, nil)
}

// Server applies the same policy to an accepted connection, including a
// required CA-verified, name-checked and pinned client certificate.
func (p Policy) Server(ctx context.Context, raw net.Conn) (*tls.Conn, Report, error) {
	return p.open(ctx, raw, true, nil)
}
func (p Policy) open(ctx context.Context, raw net.Conn, server bool, restrict func(*tls.Config) error) (*tls.Conn, Report, error) {
	if raw == nil {
		return nil, Report{}, ErrPolicy
	}
	ok := false
	defer func() {
		if !ok {
			_ = raw.Close()
		}
	}()
	raw, err := p.Lifetime.track(raw)
	if err != nil {
		return nil, Report{}, err
	}
	cfg, err := p.config(server)
	if err != nil {
		return nil, Report{}, err
	}
	if restrict != nil {
		if err := restrict(cfg); err != nil {
			return nil, Report{}, err
		}
	}
	var conn *tls.Conn
	if server {
		conn = tls.Server(raw, cfg)
	} else {
		conn = tls.Client(raw, cfg)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err = conn.HandshakeContext(ctx); err != nil {
		return nil, Report{}, err
	}
	s := conn.ConnectionState()
	if p.Lifetime.Retired() || !s.HandshakeComplete || s.CurveID != p.Group || cfg.VerifyConnection(s) != nil {
		return nil, Report{}, ErrPolicy
	}
	ok = true
	return conn, Report{s.Version, s.CurveID, s.CipherSuite, s.NegotiatedProtocol}, nil
}
