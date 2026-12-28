// SPDX-License-Identifier: MPL-2.0

package transport_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"yuclaw.ca/pqc/transport"
	"yuclaw.ca/pqc/transport/testpki"
)

var groups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

const protocol = "http/1.1"

func TestHTTPS(t *testing.T) {
	for _, group := range groups {
		t.Run(group.String(), func(t *testing.T) {
			client, server, _ := testpki.Pair(t, group, protocol)
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			deadline := time.Now().Add(4 * time.Second)
			_ = a.SetDeadline(deadline)
			_ = b.SetDeadline(deadline)
			done := make(chan error, 1)
			go func() {
				done <- func() error {
					c, r, err := server.Server(t.Context(), b)
					if err != nil {
						return err
					}
					if r.Group != group || r.Version != tls.VersionTLS13 || r.Protocol != protocol {
						return transport.ErrPolicy
					}
					req, err := http.ReadRequest(bufio.NewReader(c))
					if err != nil {
						return err
					}
					defer req.Body.Close()
					if req.Host != "server.invalid" || req.Method != "GET" || req.URL.Path != "/fictional" {
						return transport.ErrPolicy
					}
					_, err = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
					return err
				}()
			}()
			c, r, err := client.Client(t.Context(), a)
			if err != nil {
				t.Fatal(err)
			}
			if r.Group != group || r.Version != tls.VersionTLS13 || r.Protocol != protocol {
				t.Fatal(r)
			}
			req, err := http.NewRequest("GET", "https://server.invalid/fictional", nil)
			if err != nil {
				t.Fatal(err)
			}
			if err = req.Write(c); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(c), req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil || string(body) != "OK" || resp.StatusCode != 200 {
				t.Fatal("bad response")
			}
			if err = <-done; err != nil {
				t.Fatal(err)
			}
			t.Logf("TLS 1.3 %s %s %s mutual certificates", r.Group, tls.CipherSuiteName(r.CipherSuite), r.Protocol)
		})
	}
}
func TestReject(t *testing.T) {
	for _, name := range []string{"mismatched-group", "wrong-server-pin", "wrong-client-pin", "untrusted-CA", "wrong-server-name", "wrong-client-name", "wrong-protocol", "classical-only", "TLS12", "missing-client-cert", "missing-ALPN"} {
		t.Run(name, func(t *testing.T) {
			client, server, _ := testpki.Pair(t, tls.X25519MLKEM768, protocol)
			plain := &tls.Config{Certificates: []tls.Certificate{client.Identity}, RootCAs: client.Roots, ServerName: client.PeerName, NextProtos: []string{protocol}}
			custom := false
			switch name {
			case "mismatched-group":
				client.Group = tls.SecP384r1MLKEM1024
			case "wrong-server-pin":
				client.PeerSPKI[1] ^= 1
			case "wrong-client-pin":
				server.PeerSPKI[1] ^= 1
			case "untrusted-CA":
				client.Roots = x509.NewCertPool()
			case "wrong-server-name":
				client.PeerName = "other.invalid"
			case "wrong-client-name":
				server.PeerName = "other.invalid"
			case "wrong-protocol":
				client.Protocol = "other"
			case "classical-only":
				custom = true
				plain.CurvePreferences = []tls.CurveID{tls.X25519}
			case "TLS12":
				custom = true
				plain.MaxVersion = tls.VersionTLS12
			case "missing-client-cert":
				custom = true
				plain.Certificates = nil
			case "missing-ALPN":
				custom = true
				plain.NextProtos = nil
			}
			// The TLS endpoints can send handshake data and failure alerts
			// simultaneously. Give both directions independent copy buffers.
			a, left := net.Pipe()
			right, b := net.Pipe()
			defer left.Close()
			defer right.Close()
			go func() { _, _ = io.Copy(right, left); _ = right.Close() }()
			go func() { _, _ = io.Copy(left, right); _ = left.Close() }()
			deadline := time.Now().Add(time.Second * 2)
			_ = a.SetDeadline(deadline)
			_ = b.SetDeadline(deadline)
			done := make(chan error, 1)
			go func() {
				defer a.Close()
				if custom {
					done <- tls.Client(a, plain).HandshakeContext(t.Context())
					return
				}
				_, _, err := client.Client(t.Context(), a)
				done <- err
			}()
			conn, _, err := server.Server(t.Context(), b)
			_ = b.Close()
			peerErr := <-done
			if conn != nil || err == nil {
				t.Fatalf("server accepted %s", name)
			}
			if (name == "wrong-server-name" || name == "wrong-server-pin" || name == "untrusted-CA") && peerErr == nil {
				t.Fatal("client accepted wrong server")
			}
			if time.Now().After(deadline) {
				t.Fatal("unexpected timeout")
			}
		})
	}
}
func TestLocalConfiguration(t *testing.T) {
	client, _, _ := testpki.Pair(t, tls.X25519MLKEM768, protocol)
	for i, alter := range []func(*transport.Policy){
		func(p *transport.Policy) { p.Group = tls.X25519 }, func(p *transport.Policy) { p.Roots = nil },
		func(p *transport.Policy) { p.PeerSPKI = [32]byte{} }, func(p *transport.Policy) { p.Protocol = "" },
		func(p *transport.Policy) { p.PeerName = "" }, func(p *transport.Policy) { p.Identity = tls.Certificate{} },
	} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			p := client
			alter(&p)
			a, b := net.Pipe()
			defer b.Close()
			if c, _, err := p.Client(t.Context(), a); err != transport.ErrPolicy || c != nil {
				t.Fatal("policy accepted")
			}
		})
	}
}
func TestTimeout(t *testing.T) {
	client, _, _ := testpki.Pair(t, tls.X25519MLKEM768, protocol)
	a, b := net.Pipe()
	defer b.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
	defer cancel()
	if c, _, err := client.Client(ctx, a); err == nil || c != nil {
		t.Fatal("silent peer accepted")
	}
}
