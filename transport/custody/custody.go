// SPDX-License-Identifier: MPL-2.0

// Package custody is a lab-only offline transfer profile. A trusted operator
// provisions the sender, recipient, recovery pin, deployment and policy epoch.
// Callers own durable policy storage, freshness and application replay checks.
package custody

import (
	"bytes"
	"context"
	"crypto"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
)

var ErrDenied = errors.New("custody operation denied")

const suite = "yuclaw/transfer/1/ML-DSA-87/ML-KEM-1024/SHAKE256/AES-256-GCM"
const maxPayload = 8 << 20

type Purpose byte

const (
	Request Purpose = 1 + iota
	Approval
	Checkpoint
	Backup
)

type Policy struct {
	deployment [32]byte
	epoch      uint64
	until      int64
	sender     *mldsa.PublicKey
	recipient  hpke.PublicKey
	recovery   []byte
}

func sum(b []byte) []byte { h := sha256.Sum256(b); return h[:] }

// Provision accepts a trusted FIPS 205 SLH-DSA-SHA2-256s SPKI in DER.
// No policy or trust root is learned from incoming files.
func Provision(id [32]byte, epoch uint64, until int64, sender *mldsa.PublicKey, recipient hpke.PublicKey, root []byte) (Policy, error) {
	if id == [32]byte{} || epoch == 0 || until <= 0 || sender == nil || sender.Parameters() != mldsa.MLDSA87() || recipient == nil || recipient.KEM() != hpke.MLKEM1024() {
		return Policy{}, ErrDenied
	}
	var spki struct {
		Algorithm struct{ OID asn1.ObjectIdentifier }
		Key       asn1.BitString
	}
	rest, err := asn1.Unmarshal(root, &spki)
	if err != nil || len(rest) != 0 || spki.Algorithm.OID.String() != "2.16.840.1.101.3.4.3.24" || spki.Key.BitLength != 512 {
		return Policy{}, ErrDenied
	}
	canonical, err := asn1.Marshal(spki)
	if err != nil || !bytes.Equal(root, canonical) {
		return Policy{}, ErrDenied
	}
	return Policy{id, epoch, until, sender, recipient, bytes.Clone(root)}, nil
}

func (p Policy) active(now time.Time) bool {
	return p.epoch > 0 && now.Unix() > 0 && now.Unix() < p.until
}

func (p Policy) header() []byte {
	b := append([]byte(suite), p.deployment[:]...)
	b = binary.BigEndian.AppendUint64(b, p.epoch)
	b = binary.BigEndian.AppendUint64(b, uint64(p.until))
	b = append(b, sum(p.sender.Bytes())...)
	b = append(b, sum(p.recipient.Bytes())...)
	return append(b, sum(p.recovery)...)
}

// Seal signs the encrypted object. A receiving service checks provenance
// before it asks its key provider to decrypt. Use separate keys per purpose.
func (p Policy) Seal(now time.Time, purpose Purpose, key crypto.Signer, data []byte) ([]byte, error) {
	if !p.active(now) || purpose < Request || purpose > Backup || key == nil || !p.sender.Equal(key.Public()) || len(data) == 0 || len(data) > maxPayload {
		return nil, ErrDenied
	}
	info := append(p.header(), byte(purpose))
	ct, err := hpke.Seal(p.recipient, hpke.SHAKE256(), hpke.AES256GCM(), info, data)
	if err != nil {
		return nil, ErrDenied
	}
	opts := &mldsa.Options{Context: suite}
	msg := append(info, ct...)
	sig, err := key.Sign(rand.Reader, msg, opts)
	if err != nil || mldsa.Verify(p.sender, msg, sig, opts) != nil {
		return nil, ErrDenied
	}
	return append(sig, ct...), nil
}

func (p Policy) Open(now time.Time, purpose Purpose, key hpke.PrivateKey, packet []byte) ([]byte, error) {
	if !p.active(now) || purpose < Request || purpose > Backup || key == nil || key.KEM() != hpke.MLKEM1024() || !bytes.Equal(key.PublicKey().Bytes(), p.recipient.Bytes()) {
		return nil, ErrDenied
	}
	n := mldsa.MLDSA87().SignatureSize()
	if len(packet) <= n || len(packet) > maxPayload+n+2048 {
		return nil, ErrDenied
	}
	info := append(p.header(), byte(purpose))
	if mldsa.Verify(p.sender, append(bytes.Clone(info), packet[n:]...), packet[:n], &mldsa.Options{Context: suite}) != nil {
		return nil, ErrDenied
	}
	plain, err := hpke.Open(key, hpke.SHAKE256(), hpke.AES256GCM(), info, packet[n:])
	if err != nil || len(plain) == 0 || len(plain) > maxPayload {
		return nil, ErrDenied
	}
	return plain, nil
}

// TransitionBytes binds both configurations. Only one-step replacements
// of the sender are permitted. Retirement of the previous epoch is explicit.
func (p Policy) TransitionBytes(next Policy) ([]byte, error) {
	if p.epoch == 0 || next.epoch == 0 || next.epoch != p.epoch+1 || next.deployment != p.deployment ||
		!bytes.Equal(p.recovery, next.recovery) || p.sender.Equal(next.sender) {
		return nil, ErrDenied
	}
	return append(append([]byte("YuClaw/rotation/1\x00"), p.header()...), next.header()...), nil
}

// Advance requires the current ML-DSA-87 signer and a separate SLH-DSA
// recovery signature. Pin an administrator-controlled OpenSSL 3.5+ binary
// by absolute path. The child receives public data only. Persist the returned
// policy atomically and enforce the high-water mark outside the archive.
func (p Policy) Advance(ctx context.Context, now time.Time, next Policy, currentSig, rootSig []byte, openssl string) (Policy, error) {
	msg, err := p.TransitionBytes(next)
	if err != nil || !p.active(now) || !next.active(now) || !filepath.IsAbs(openssl) || len(rootSig) != 29792 ||
		mldsa.Verify(p.sender, msg, currentSig, nil) != nil {
		return Policy{}, ErrDenied
	}
	dir, err := os.MkdirTemp("", "yuclaw-policy-")
	if err != nil {
		return Policy{}, ErrDenied
	}
	defer os.RemoveAll(dir)
	for name, data := range map[string][]byte{"root.der": p.recovery, "change.bin": msg, "root.sig": rootSig} {
		if os.WriteFile(filepath.Join(dir, name), data, 0600) != nil {
			return Policy{}, ErrDenied
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, openssl, "pkeyutl", "-verify", "-pubin", "-inkey", "root.der", "-keyform", "DER", "-rawin", "-in", "change.bin", "-sigfile", "root.sig")
	cmd.Dir = dir
	cmd.Env = []string{"OPENSSL_CONF=/dev/null"}
	if cmd.Run() != nil || ctx.Err() != nil {
		return Policy{}, ErrDenied
	}
	return next, nil
}

// Inventory exports public fingerprints and operator-declared ownership.
// It does not discover other services, credentials or unmanaged devices.
func (p Policy) Inventory(owners [3]string) ([]byte, error) {
	if p.epoch == 0 {
		return nil, ErrDenied
	}
	type entry struct{ Purpose, Algorithm, Owner, SHA256 string }
	var keys []entry
	for i, k := range [][]byte{p.sender.Bytes(), p.recipient.Bytes(), p.recovery} {
		if owners[i] == "" || len(owners[i]) > 128 {
			return nil, ErrDenied
		}
		keys = append(keys, entry{[]string{"sender", "recipient", "recovery"}[i], []string{"ML-DSA-87", "ML-KEM-1024", "SLH-DSA-SHA2-256s"}[i], owners[i], hex.EncodeToString(sum(k))})
	}
	return json.MarshalIndent(map[string]any{"profile": suite, "policy_epoch": p.epoch, "deployment": hex.EncodeToString(p.deployment[:]), "retire_by_unix": p.until, "keys": keys, "runtime": runtime.Version()}, "", "  ")
}
