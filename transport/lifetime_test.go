// SPDX-License-Identifier: MPL-2.0

package transport_test

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"yuclaw.ca/pqc/transport"
	"yuclaw.ca/pqc/transport/testpki"
)

func connect87(t *testing.T, a, b transport.Policy) (*tls.Conn, *tls.Conn) {
	t.Helper()
	l, r := net.Pipe()
	dl := time.Now().Add(3 * time.Second)
	l.SetDeadline(dl)
	r.SetDeadline(dl)
	done := make(chan *tls.Conn, 1)
	go func() {
		c, _, err := b.Server87(t.Context(), r)
		if err != nil {
			t.Error(err)
		}
		done <- c
	}()
	c, _, err := a.Client87(t.Context(), l)
	s := <-done
	if err != nil || s == nil {
		t.Fatal("strict exchange", err)
	}
	t.Cleanup(func() { l.Close(); r.Close() })
	return c, s
}

func TestRetireTrust(t *testing.T) {
	a, b, root := testpki.Pair87(t, protocol)
	nextA, nextB, nextRoot := testpki.Pair87(t, protocol)
	a.Lifetime = new(transport.Lifetime)
	b.Lifetime = new(transport.Lifetime)
	oldCopy := a
	// Both sets of CA certificates are trusted during the transition.
	// The distinct leaf pins are still mandatory on each connection.
	pool := x509.NewCertPool()
	for _, der := range [][]byte{root, nextRoot} {
		ca, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		pool.AddCert(ca)
	}
	a.Roots = pool
	b.Roots = pool
	c, s := connect87(t, a, b)
	nextA.Lifetime = new(transport.Lifetime)
	nextB.Lifetime = new(transport.Lifetime)
	live, peer := connect87(t, nextA, nextB)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if err := a.Lifetime.Retire(); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if !oldCopy.Lifetime.Retired() {
		t.Fatal("stale policy copy")
	}
	if n, err := c.Write([]byte{1}); n != 0 || err == nil {
		t.Fatal("retired connection wrote")
	}
	if n, err := s.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Fatal("expected old peer shutdown")
	}
	x, y := net.Pipe()
	defer y.Close()
	if _, _, err := oldCopy.Client87(t.Context(), x); err != transport.ErrPolicy {
		t.Fatal("retired policy reopened", err)
	}
	result := make(chan error, 1)
	go func() { _, err := live.Write([]byte("OK")); result <- err }()
	var data [2]byte
	if _, err := io.ReadFull(peer, data[:]); err != nil || string(data[:]) != "OK" || <-result != nil {
		t.Fatal("new trust disrupted")
	}
	if live.ConnectionState().DidResume || peer.ConnectionState().DidResume {
		t.Fatal("unexpected resumption")
	}
}

func TestRetireDuringHandshake(t *testing.T) {
	a, _, _ := testpki.Pair87(t, protocol)
	a.Lifetime = new(transport.Lifetime)
	x, y := net.Pipe()
	defer y.Close()
	y.SetReadDeadline(time.Now().Add(time.Second * 3))
	done := make(chan error, 1)
	go func() { _, _, err := a.Client87(t.Context(), x); done <- err }()
	if _, err := io.ReadFull(y, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if err := a.Lifetime.Retire(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("retired handshake accepted")
		}
	case <-time.After(time.Second * 2):
		t.Fatal("retire did not interrupt handshake")
	}
}
