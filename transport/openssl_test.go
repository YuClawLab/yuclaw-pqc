// SPDX-License-Identifier: MPL-2.0

package transport_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"yuclaw.ca/pqc/transport/testpki"
)

// Independent TLS client over a private Unix-domain socket. No TCP listeners.
func TestOpenSSL(t *testing.T) {
	if os.Getenv("YUCLAW_OPENSSL_TEST") != "1" {
		t.Skip("optional OpenSSL 3.5+ Unix test")
	}
	for _, group := range groups {
		t.Run(group.String(), func(t *testing.T) {
			client, server, root := testpki.Pair(t, group, protocol)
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
			c, r, err := server.Server(ctx, raw)
			if err != nil || r.Group != group {
				cancel()
				_ = cmd.Wait()
				t.Fatal(err, r, log.String())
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
			t.Logf("OpenSSL to Go TLS 1.3 %s", r.Group)
		})
	}
}
