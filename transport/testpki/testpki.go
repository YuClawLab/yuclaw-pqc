// SPDX-License-Identifier: MPL-2.0

// Package testpki creates disposable certificates exclusively for synthetic
// tests. Never use an ephemeral test authority for persistent identities.
package testpki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"yuclaw.ca/pqc/transport"
)

func Pair(t *testing.T, group tls.CurveID, protocol string) (transport.Policy, transport.Policy, []byte) {
	t.Helper()
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	now := time.Now()
	caKey := key()
	ca := &x509.Certificate{Subject: pkix.Name{CommonName: "Fictional ephemeral test CA"}, SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	root, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(root)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	issue := func(n int64, name string, usage x509.ExtKeyUsage) tls.Certificate {
		k := key()
		leaf := &x509.Certificate{Subject: pkix.Name{CommonName: name}, SerialNumber: big.NewInt(n), DNSNames: []string{name}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter}
		der, e := x509.CreateCertificate(rand.Reader, leaf, ca, &k.PublicKey, caKey)
		if e != nil {
			t.Fatal(e)
		}
		parsed, e := x509.ParseCertificate(der)
		if e != nil {
			t.Fatal(e)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: parsed}
	}
	client := issue(2, "client.invalid", x509.ExtKeyUsageClientAuth)
	server := issue(3, "server.invalid", x509.ExtKeyUsageServerAuth)
	policy := func(own, peer tls.Certificate) transport.Policy {
		return transport.Policy{Identity: own, Roots: pool, PeerName: peer.Leaf.DNSNames[0], PeerSPKI: sha256.Sum256(peer.Leaf.RawSubjectPublicKeyInfo), Group: group, Protocol: protocol}
	}
	return policy(client, server), policy(server, client), root
}
