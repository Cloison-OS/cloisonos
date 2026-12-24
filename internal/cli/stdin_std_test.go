// SPDX-License-Identifier: BSD-2-Clause

//go:build !e2e

package cli

import (
	"strings"
	"testing"

	"github.com/Cloison-OS/cloisonos/internal/session"
)

// Binaire livré : l'option -stdin n'existe pas, et rien n'est lu hors terminal.
func TestShippedBinaryReadsSecretsFromTerminalOnly(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	b.tty = false
	creds := goodPass + "\n" + goodCode + "\n"
	r := b.run(creds, "-stdin", "-user", "alice", "login")
	if r.code != ExitUsage || !strings.Contains(r.errOut, "flag provided but not defined: -stdin") {
		t.Fatalf("-stdin : code %d\n%s", r.code, r.errOut)
	}
	if r = b.run("", "-h"); strings.Contains(r.errOut, "stdin") {
		t.Fatal("-stdin dans l'aide du binaire livré")
	}
	r = b.run(creds, "-user", "alice", "login")
	if r.code != ExitFailure || !strings.Contains(r.errOut, "l'entrée n'est pas un terminal") {
		t.Fatalf("login hors terminal : code %d\n%s", r.code, r.errOut)
	}
	if strings.Contains(r.errOut, "Phrase de passe") || b.auth.calls.Load() != 0 || exists(b.file(t)) {
		t.Fatal("identifiants lus hors terminal")
	}
	if r = b.run("", "version"); r.code != ExitOK || r.out != "cloison test\n" {
		t.Fatalf("version : %q", r.out)
	}
}
