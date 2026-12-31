// SPDX-License-Identifier: MPL-2.0

package transport_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"yuclaw.ca/pqc/transport/testpki"
)

// Independent TLS client over a private Unix-domain socket. No TCP listeners.
func TestOpenSSL(t *testing.T) {
	if os.Getenv("YUCLAW_OPENSSL_TEST") != "1" {
		t.Skip("optional OpenSSL 3.5+ Unix test")
	}
	for i, group := range append(append([]tls.CurveID(nil), groups...), tls.SecP384r1MLKEM1024) {
		name := group.String()
		pq := i == len(groups)
		if pq {
			name += "-MLDSA87"
		}
		t.Run(name, func(t *testing.T) {
			client, server, root := testpki.Pair(t, group, protocol)
			if pq {
				client, server, root = testpki.Pair87(t, protocol)
			} else if group == tls.SecP384r1MLKEM1024 {
				client, server, root = testpki.Pair384(t, protocol)
			}
			key, err := x509.MarshalPKCS8PrivateKey(client.Identity.PrivateKey)
			if err != nil {
				t.Fatal(err)
			}
			dir, err := os.MkdirTemp("/tmp", "yct-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			save := func(name, kind string, b []byte) string {
				f := filepath.Join(dir, name)
				if err := os.WriteFile(f, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}), 0600); err != nil {
					t.Fatal(err)
				}
				return f
			}
			sock := filepath.Join(dir, "s")
			l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			deadline := time.Now().Add(5 * time.Second)
			_ = l.SetDeadline(deadline)
			ctx, cancel := context.WithDeadline(t.Context(), deadline)
			defer cancel()
			cmd := exec.CommandContext(ctx, "openssl", "s_client", "-unix", sock, "-tls1_3", "-groups", group.String(),
				"-alpn", protocol, "-verify_return_error", "-verify_hostname", client.PeerName, "-servername", client.PeerName,
				"-CAfile", save("root", "CERTIFICATE", root), "-cert", save("client", "CERTIFICATE", client.Identity.Certificate[0]),
				"-key", save("key", "PRIVATE KEY", key), "-quiet", "-ign_eof")
			if pq {
				cmd.Args = append(cmd.Args, "-sigalgs", "mldsa87", "-client_sigalgs", "mldsa87", "-cert_chain", filepath.Join(dir, "root"))
			}
			cmd.Stdin = bytes.NewBufferString("PING")
			var out, log bytes.Buffer
			cmd.Stdout = &out
			cmd.Stderr = &log
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				cancel()
				if cmd.ProcessState == nil {
					_ = cmd.Wait()
				}
			}()
			raw, err := l.AcceptUnix()
			if err != nil {
				cancel()
				_ = cmd.Wait()
				t.Fatal(err, log.String())
			}
			defer raw.Close()
			_ = raw.SetDeadline(deadline)
			var c *tls.Conn
			if pq {
				c, _, err = server.Server87(ctx, raw)
			} else if group == tls.SecP384r1MLKEM1024 {
				c, _, err = server.Server384(ctx, raw)
			} else {
				c, _, err = server.Server(ctx, raw)
			}
			if err != nil || c.ConnectionState().CurveID != group {
				cancel()
				_ = cmd.Wait()
				t.Fatal(err, log.String())
			}
			var msg [4]byte
			if _, err = io.ReadFull(c, msg[:]); err != nil || string(msg[:]) != "PING" {
				t.Fatal("request", err)
			}
			if _, err = io.WriteString(c, "PONG"); err != nil {
				t.Fatal(err)
			}
			if err = c.Close(); err != nil {
				t.Fatal(err)
			}
			if err = cmd.Wait(); err != nil || out.String() != "PONG" {
				t.Fatal(err, log.String())
			}
			t.Logf("OpenSSL to Go TLS 1.3 %s", group)
		})
	}
}

// Exercise the opposite direction with a Go client and an OpenSSL server.
// Require a verified ML-DSA-87 client certificate before serving HTTP.
func TestOpenSSLServer87(t *testing.T) {
	if os.Getenv("YUCLAW_OPENSSL_TEST") != "1" {
		t.Skip("optional OpenSSL loopback test")
	}
	client, server, root := testpki.Pair87(t, protocol)
	dir, err := os.MkdirTemp("/tmp", "yc87-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	save := func(name, kind string, b []byte) string {
		f := filepath.Join(dir, name)
		if err := os.WriteFile(f, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}), 0600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	key, err := x509.MarshalPKCS8PrivateKey(server.Identity.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sock := listener.Addr().String()
	if err = listener.Close(); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "openssl", "s_server", "-state", "-accept", sock, "-www", "-naccept", "1", "-Verify", "1", "-verify_return_error", "-verify_hostname", "client.invalid", "-tls1_3", "-groups", server.Group.String(), "-alpn", protocol, "-no_ticket", "-num_tickets", "0", "-CAfile", save("root", "CERTIFICATE", root), "-cert", save("cert", "CERTIFICATE", server.Identity.Certificate[0]), "-key", save("key", "PRIVATE KEY", key))
	var log bytes.Buffer
	cmd.Stderr = &log
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		if cmd.ProcessState == nil {
			_ = cmd.Wait()
		}
		if t.Failed() {
			t.Log(log.String())
		}
	}()
	var raw net.Conn
	for range 200 {
		raw, err = net.DialTimeout("tcp4", sock, 200*time.Millisecond)
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(4 * time.Second))
	c, report, err := client.Client87(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(c, "GET / HTTP/1.0\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(io.LimitReader(c, 1<<19))
	if err != nil || !strings.HasPrefix(string(data), "HTTP/1.0 200") {
		t.Fatal("mutual TLS response", err)
	}
	// Complete the TLS shutdown before waiting for s_server to exit.
	if err = c.Close(); err != nil {
		t.Fatal(err)
	}
	if err = cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	t.Log("Go client to OpenSSL server", report.Group, report.CertificateAlgorithm)
}
