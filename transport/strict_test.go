// SPDX-License-Identifier: MPL-2.0

package transport_test

import (
	"crypto/tls"
	"net"
	"testing"
	"time"

	"yuclaw.ca/pqc/transport"
	"yuclaw.ca/pqc/transport/testpki"
)

func TestBound384(t *testing.T) {
	p, q, _ := testpki.Pair384(t, protocol)
	type result struct {
		key [32]byte
		err error
	}
	handshake := func(p, q transport.Policy, strictServer bool) (result, result) {
		a, b := net.Pipe()
		deadline := time.Now().Add(2 * time.Second)
		_ = a.SetDeadline(deadline)
		_ = b.SetDeadline(deadline)
		done := make(chan result, 1)
		go func() {
			defer b.Close()
			if !strictServer {
				_, _, err := q.Server(t.Context(), b)
				done <- result{err: err}
				return
			}
			_, key, err := q.Server384(t.Context(), b)
			done <- result{key, err}
		}()
		_, key, err := p.Client384(t.Context(), a)
		a.Close()
		return result{key, err}, <-done
	}
	var last [32]byte
	for range 2 {
		c, s := handshake(p, q, true)
		if c.err != nil || s.err != nil || c.key != s.key || c.key == last || c.key == [32]byte{} {
			t.Fatalf("channel binding mismatch or reuse %v %v", c.err, s.err)
		}
		last = c.key
	}
	for _, name := range []string{"group", "alpn", "pin", "hostname", "own-key", "peer-key"} {
		t.Run(name, func(t *testing.T) {
			a, b := p, q
			x, y, _ := testpki.Pair(t, tls.SecP384r1MLKEM1024, protocol)
			switch name {
			case "group":
				a.Group = tls.X25519MLKEM768
				b.Group = a.Group
			case "alpn":
				a.Protocol = "example/0"
			case "pin":
				a.PeerSPKI[0] ^= 1
			case "hostname":
				a.PeerName = "elsewhere.invalid"
			case "own-key":
				a = x
				b = y
			case "peer-key":
				// Both certificates have valid names, trusted issuers and pins.
				a.Roots = x.Roots
				a.PeerSPKI = x.PeerSPKI
				b.Identity = y.Identity
			}
			c, _ := handshake(a, b, name != "peer-key")
			if c.err == nil || c.key != [32]byte{} {
				t.Fatal("unexpected binding")
			}
		})
	}
}
