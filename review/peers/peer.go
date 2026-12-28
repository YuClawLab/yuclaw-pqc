// SPDX-License-Identifier: MPL-2.0

// Standalone test helper. Inputs are public fixtures.
package main

import (
	a "github.com/cloudflare/circl/sign/mldsa/mldsa44"
	b "github.com/cloudflare/circl/sign/mldsa/mldsa65"
	c "github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"io"
	"os"
)

func main() {
	x, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	if err != nil || len(x) < 34 {
		panic("fixture")
	}
	seed := (*[32]byte)(x[2:34])
	ctx := x[34 : 34+int(x[1])]
	rest := x[34+len(ctx):]
	var pk, sig []byte
	switch x[0] {
	case 44:
		pub, key := a.NewKeyFromSeed(seed)
		msg := rest[a.SignatureSize:]
		if !a.Verify(pub, msg, ctx, rest[:a.SignatureSize]) {
			panic("verification")
		}
		pk = pub.Bytes()
		sig = make([]byte, a.SignatureSize)
		err = a.SignTo(key, msg, ctx, true, sig)
	case 65:
		pub, key := b.NewKeyFromSeed(seed)
		msg := rest[b.SignatureSize:]
		if !b.Verify(pub, msg, ctx, rest[:b.SignatureSize]) {
			panic("verification")
		}
		pk = pub.Bytes()
		sig = make([]byte, b.SignatureSize)
		err = b.SignTo(key, msg, ctx, true, sig)
	case 87:
		pub, key := c.NewKeyFromSeed(seed)
		msg := rest[c.SignatureSize:]
		if !c.Verify(pub, msg, ctx, rest[:c.SignatureSize]) {
			panic("verification")
		}
		pk = pub.Bytes()
		sig = make([]byte, c.SignatureSize)
		err = c.SignTo(key, msg, ctx, true, sig)
	default:
		panic("profile")
	}
	if err != nil {
		panic(err)
	}
	if _, err = os.Stdout.Write(append(pk, sig...)); err != nil {
		panic(err)
	}
}
