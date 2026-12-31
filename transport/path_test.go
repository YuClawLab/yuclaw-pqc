// SPDX-License-Identifier: MPL-2.0

package transport

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"testing"
)

func TestPath384(t *testing.T) {
	// Only test the extra path filter here. TestBound384 exercises x509.Verify.
	good := &x509.Certificate{PublicKey: &ecdsa.PublicKey{Curve: elliptic.P384()}, SignatureAlgorithm: x509.ECDSAWithSHA384}
	ca := *good
	ca.IsCA = true
	if !path384([]*x509.Certificate{good, &ca}) {
		t.Fatal("path")
	}
	other := ca
	other.PublicKey = &ecdsa.PublicKey{Curve: elliptic.P256()}
	wrongHash := ca
	wrongHash.SignatureAlgorithm = x509.ECDSAWithSHA256
	for _, p := range [][]*x509.Certificate{nil, {good}, {good, &other}, {good, &other, &ca}, {good, &wrongHash, &ca}, {good, nil}, {good, good}} {
		if path384(p) {
			t.Fatal("accepted path outside profile")
		}
	}
}
