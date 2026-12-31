// SPDX-License-Identifier: MPL-2.0
package custody

import (
	"bytes"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestTransferAndRotation(t *testing.T) {
	bin := os.Getenv("YUCLAW_OPENSSL")
	if bin == "" {
		t.Skip("set YUCLAW_OPENSSL to an absolute OpenSSL 3.5+ executable")
	}
	dir := t.TempDir()
	run := func(args ...string) []byte {
		cmd := exec.CommandContext(t.Context(), bin, args...)
		cmd.Dir = dir
		b, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	run("genpkey", "-algorithm", "SLH-DSA-SHA2-256s", "-out", "root.pem")
	root := run("pkey", "-in", "root.pem", "-pubout", "-outform", "DER")
	gen := func() *mldsa.PrivateKey {
		k, e := mldsa.GenerateKey(mldsa.MLDSA87())
		if e != nil {
			t.Fatal(e)
		}
		return k
	}
	a, b := gen(), gen()
	dest, err := hpke.MLKEM1024().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	id := [32]byte{2}
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	p, err := Provision(id, 1, now.Unix()+86400, a.Public().(*mldsa.PublicKey), dest.PublicKey(), root)
	if err != nil {
		t.Fatal(err)
	}
	next, err := Provision(id, 2, now.Unix()+172800, b.Public().(*mldsa.PublicKey), dest.PublicKey(), root)
	if err != nil {
		t.Fatal(err)
	}
	for purpose := Request; purpose <= Backup; purpose++ {
		data := []byte("FICTIONAL-SECRET")
		packet, e := p.Seal(now, purpose, a, data)
		if e != nil || bytes.Contains(packet, data) {
			t.Fatal("seal", e)
		}
		plain, e := p.Open(now, purpose, dest, packet)
		if e != nil || !bytes.Equal(plain, data) {
			t.Fatal("open")
		}
		if _, e = p.Open(now, purpose%4+1, dest, packet); e == nil {
			t.Fatal("purpose")
		}
		if _, e = p.Open(now.Add(24*time.Hour), purpose, dest, packet); e == nil {
			t.Fatal("sunset")
		}
		if _, e = next.Open(now, purpose, dest, packet); e == nil {
			t.Fatal("epoch")
		}
		packet[len(packet)-1] ^= 1
		if _, e = p.Open(now, purpose, dest, packet); e == nil {
			t.Fatal("tamper")
		}
	}
	msg, e := p.TransitionBytes(next)
	if e != nil {
		t.Fatal(e)
	}
	sig, e := a.Sign(rand.Reader, msg, &mldsa.Options{})
	if e != nil {
		t.Fatal(e)
	}
	if os.WriteFile(filepath.Join(dir, "msg"), msg, 0600) != nil {
		t.Fatal("write")
	}
	recovery := run("pkeyutl", "-sign", "-inkey", "root.pem", "-rawin", "-in", "msg")
	if _, e = p.Advance(t.Context(), now, next, sig, recovery, bin); e != nil {
		t.Fatal("two approvals", len(recovery), e)
	}
	if _, e = next.Advance(t.Context(), now, p, sig, recovery, bin); e == nil {
		t.Fatal("rollback")
	}
	sig[10] ^= 1
	if _, e = p.Advance(t.Context(), now, next, sig, recovery, bin); e == nil {
		t.Fatal("bad active signature")
	}
	sig[10] ^= 1
	recovery[0] ^= 1
	if _, e = p.Advance(t.Context(), now, next, sig, recovery, bin); e == nil {
		t.Fatal("bad recovery")
	}
	report, e := p.Inventory([3]string{"fictional station", "fictional reviewer", "fictional custodian"})
	if e != nil || !json.Valid(report) {
		t.Fatal("inventory")
	}
	if path := os.Getenv("YUCLAW_SAMPLE_INVENTORY"); path != "" {
		f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		if _, e = f.Write(report); e != nil {
			t.Fatal(e)
		}
	}
}
