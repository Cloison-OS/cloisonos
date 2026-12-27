// SPDX-License-Identifier: BSD-2-Clause

//go:build unix

package main

import (
	"context"
	"errors"
	"io"
	"os"

	"github.com/Cloison-OS/cloisonos/internal/console"
	"github.com/Cloison-OS/cloisonos/internal/term"
)

// ttyTerm : la console, lue octet par octet pour ne jamais prendre plus d'une
// ligne (cloison-totp lit ensuite le même terminal).
type ttyTerm struct {
	in  *os.File
	out *os.File
}

func newTTYTerm(in, out *os.File) *ttyTerm { return &ttyTerm{in: in, out: out} }

func (t *ttyTerm) Write(p []byte) (int, error) { return t.out.Write(p) }

// Clear efface l'écran et la mémoire de défilement des terminaux qui la gèrent
// (xterm, vt). Celle d'un client série ou le journal de l'hyperviseur restent
// hors de portée.
func (t *ttyTerm) Clear() { _, _ = io.WriteString(t.out, "\x1b[H\x1b[2J\x1b[3J") }

const maxLine = 256

// ErrTooLong : ligne trop longue.
var ErrTooLong = errors.New("saisie trop longue")

func (t *ttyTerm) readLine() ([]byte, error) {
	buf := make([]byte, 0, 64)
	var b [1]byte
	for {
		n, err := t.in.Read(b[:])
		if n == 1 {
			if b[0] == '\n' {
				break
			}
			if len(buf) >= maxLine {
				clear(buf)
				return nil, ErrTooLong
			}
			buf = append(buf, b[0])
			continue
		}
		if err != nil {
			clear(buf)
			return nil, err
		}
	}
	if l := len(buf); l > 0 && buf[l-1] == '\r' {
		buf = buf[:l-1]
	}
	return buf, nil
}

func (t *ttyTerm) read(ctx context.Context, secret bool) ([]byte, error) {
	if secret {
		if restore, err := term.NoEcho(t.in); err == nil {
			defer restore()
		}
	}
	type res struct {
		b   []byte
		err error
	}
	ch := make(chan res, 1)
	go func() {
		b, err := t.readLine()
		ch <- res{b, err}
	}()
	select {
	case r := <-ch:
		return r.b, r.err
	case <-ctx.Done():
		// La lecture en cours reste bloquée : le processus se termine ensuite.
		return nil, console.ErrAborted
	}
}

func (t *ttyTerm) ReadLine(ctx context.Context) (string, error) {
	b, err := t.read(ctx, false)
	return string(b), err
}

func (t *ttyTerm) ReadSecret(ctx context.Context) ([]byte, error) { return t.read(ctx, true) }
