// SPDX-License-Identifier: MPL-2.0

package transport

import (
	"errors"
	"net"
	"sync"
)

// Lifetime is a one-way, in-process revocation switch. Share a pointer
// across all Policy copies that should retire together. Its zero value is
// active. Never copy it after first use. Only a trusted supervisor should
// create a new lifetime after verifying fresh policy and durable state.
type Lifetime struct {
	mu      sync.Mutex
	retired bool
	active  map[*tracked]struct{}
	once    sync.Once
	err     error
}

type tracked struct {
	net.Conn
	owner *Lifetime
	once  sync.Once
	err   error
}

func (c *tracked) Close() error {
	c.once.Do(func() {
		c.err = c.Conn.Close()
		c.owner.mu.Lock()
		delete(c.owner.active, c)
		c.owner.mu.Unlock()
	})
	return c.err
}

func (l *Lifetime) track(raw net.Conn) (net.Conn, error) {
	if l == nil {
		return raw, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.retired {
		return raw, ErrPolicy
	}
	if l.active == nil {
		l.active = make(map[*tracked]struct{})
	}
	c := &tracked{Conn: raw, owner: l}
	l.active[c] = struct{}{}
	return c, nil
}

// Retired reports whether admission is closed. A nil policy lifetime
// means the caller is managing connection lifetime independently.
func (l *Lifetime) Retired() bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.retired
}

// Retire permanently denies new handshakes and closes tracked sockets,
// including handshakes already in flight. Always check the returned error.
// Buffered plaintext and completed effects cannot be recalled. Stop and
// drain application work separately before switching trust generations.
func (l *Lifetime) Retire() error {
	if l == nil {
		return ErrPolicy
	}
	l.once.Do(func() {
		l.mu.Lock()
		l.retired = true
		closing := make([]*tracked, 0, len(l.active))
		for c := range l.active {
			closing = append(closing, c)
		}
		l.mu.Unlock()
		for _, c := range closing {
			if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				l.err = errors.Join(l.err, err)
			}
		}
	})
	return l.err
}
