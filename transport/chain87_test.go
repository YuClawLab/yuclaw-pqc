// SPDX-License-Identifier: MPL-2.0

package transport

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

// Each path must first pass ordinary X.509 validation. Then check the
// additional identity policy separately at every level of the verified path.
func TestVerifiedChain87(t *testing.T) {
	for i, name := range []string{"root", "intermediate", "leaf", "all87"} {
		t.Run(name, func(t *testing.T) {
			now := time.Now()
			var parent *x509.Certificate
			var signer crypto.Signer
			opts := x509.VerifyOptions{Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool(), CurrentTime: now, DNSName: "review.invalid"}
			for depth := 0; depth < 3; depth++ {
				var key crypto.Signer
				var err error
				if i == depth {
					key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				} else {
					key, err = mldsa.GenerateKey(mldsa.MLDSA87())
				}
				if err != nil {
					t.Fatal(err)
				}
				template := &x509.Certificate{Subject: pkix.Name{CommonName: []string{"Root", "Authority", "review.invalid"}[depth]}, SerialNumber: big.NewInt(int64(depth + 1)), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: depth < 2, KeyUsage: x509.KeyUsageCertSign}
				if depth == 2 {
					template.KeyUsage = x509.KeyUsageDigitalSignature
					template.DNSNames = []string{opts.DNSName}
					template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
				}
				if depth == 0 {
					parent, signer = template, key
				}
				der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
				if err != nil {
					t.Fatal(err)
				}
				parent, err = x509.ParseCertificate(der)
				if err != nil {
					t.Fatal(err)
				}
				signer = key
				if depth == 0 {
					opts.Roots.AddCert(parent)
				}
				if depth == 1 {
					opts.Intermediates.AddCert(parent)
				}
			}
			paths, err := parent.Verify(opts)
			if err != nil {
				t.Fatal(err)
			}
			want := 0
			if i == 3 {
				want = 3
			}
			if got := verified87(tls.ConnectionState{VerifiedChains: paths}); got != want {
				t.Fatalf("verified profile depth %d, want %d", got, want)
			}
		})
	}
}
