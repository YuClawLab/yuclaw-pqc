// SPDX-License-Identifier: MPL-2.0
package transport_test

import (
	"crypto/x509"
	"net"
	"testing"
	"time"
	"yuclaw.ca/pqc/transport"
	"yuclaw.ca/pqc/transport/testpki"
)

func TestMutual87(t *testing.T) {
	a, b, _ := testpki.Pair87(t, protocol)
	x, y, _ := testpki.Pair384(t, protocol)
	for _, name := range []string{"accepted", "old-local", "old-peer", "wrong-pin", "old-group"} {
		t.Run(name, func(t *testing.T) {
			p, q := a, b
			switch name {
			case "old-local":
				p = x
				q = y
			case "old-peer":
				p.Roots = x.Roots
				p.PeerSPKI = x.PeerSPKI
				q.Identity = y.Identity
			case "wrong-pin":
				p.PeerSPKI[0] ^= 1
			case "old-group":
				p.Group = groups[0]
				q.Group = p.Group
			}
			l, r := net.Pipe()
			d := time.Now().Add(3 * time.Second)
			_ = l.SetDeadline(d)
			_ = r.SetDeadline(d)
			done := make(chan transport.PeerReport, 1)
			go func() {
				defer r.Close()
				if name == "old-peer" {
					_, _, _ = q.Server(t.Context(), r)
					done <- transport.PeerReport{}
					return
				}
				_, rep, _ := q.Server87(t.Context(), r)
				done <- rep
			}()
			_, rep, err := p.Client87(t.Context(), l)
			l.Close()
			server := <-done
			if name != "accepted" {
				if err == nil || rep != (transport.PeerReport{}) {
					t.Fatal("policy did not reject")
				}
				return
			}
			if err != nil || rep != server || rep.VerifiedDepth != 2 || rep.CertificateAlgorithm != x509.MLDSA87 || rep.Binding == [32]byte{} {
				t.Fatal("identity or exporter mismatch", err)
			}
			t.Log(rep.Group, rep.CertificateAlgorithm, rep.VerifiedDepth)
		})
	}
}
