// SPDX-License-Identifier: BSD-2-Clause

//go:build unix

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cloison-OS/cloisonos/internal/console"
)

// La lecture s'arrête à la fin de ligne : le reste appartient au lecteur suivant
// (cloison-totp lit le même terminal).
func TestReadLineDoesNotOverread(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := io.WriteString(w, "abc\r\nreste\n"+strings.Repeat("x", maxLine+1)+"\n"); err != nil {
		t.Fatal(err)
	}
	w.Close()
	term := newTTYTerm(r, os.Stdout)
	if l, err := term.ReadLine(context.Background()); err != nil || l != "abc" {
		t.Fatalf("ligne %q (%v)", l, err)
	}
	rest := make([]byte, 6)
	if _, err := io.ReadFull(r, rest); err != nil || string(rest) != "reste\n" {
		t.Fatalf("reste %q (%v)", rest, err)
	}
	if _, err := term.ReadLine(context.Background()); !errors.Is(err, ErrTooLong) {
		t.Fatalf("ligne trop longue : %v", err)
	}
}

func TestReadCanceled(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := newTTYTerm(r, os.Stdout).ReadSecret(ctx); !errors.Is(err, console.ErrAborted) {
		t.Fatalf("lecture annulée : %v", err)
	}
}

func TestTryLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "d", "lock")
	unlock, ok, err := tryLock(path)
	if err != nil || !ok {
		t.Fatalf("premier verrou : %v %v", ok, err)
	}
	if _, ok, err := tryLock(path); err != nil || ok {
		t.Fatalf("second verrou pris : %v %v", ok, err)
	}
	unlock()
	unlock2, ok, err := tryLock(path)
	if err != nil || !ok {
		t.Fatalf("verrou après libération : %v %v", ok, err)
	}
	unlock2()
}

func TestRootFingerprint(t *testing.T) {
	dir := t.TempDir()
	if _, ok := rootFingerprint(filepath.Join(dir, "absent")); ok {
		t.Error("empreinte sans fichier")
	}
	p := filepath.Join(dir, "root.crt")
	if err := os.WriteFile(p, []byte("pas un PEM"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := rootFingerprint(p); ok {
		t.Error("empreinte d'un fichier invalide")
	}
	if err := os.WriteFile(p, []byte("-----BEGIN CERTIFICATE-----\nAAEC\n-----END CERTIFICATE-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// SHA-256 de 00 01 02.
	fp, ok := rootFingerprint(p)
	if !ok || !strings.HasPrefix(fp, "AE:4B:32:80:") || len(fp) != 95 {
		t.Errorf("empreinte %q", fp)
	}
}
