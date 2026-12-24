// SPDX-License-Identifier: BSD-2-Clause

//go:build e2e

package cli

import (
	"strings"
	"testing"

	"github.com/Cloison-OS/cloisonos/internal/session"
)

// Binaire de test : -stdin lit les identifiants hors terminal, et « version » le signale.
func TestTestBinaryReadsStdin(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	b.tty = false
	creds := goodPass + "\n" + goodCode + "\n"
	if r := b.run(creds, "-user", "alice", "login"); r.code != ExitFailure || b.auth.calls.Load() != 0 {
		t.Fatalf("sans -stdin : code %d\n%s", r.code, r.errOut)
	}
	if r := b.run(creds, "-stdin", "-user", "alice", "login"); r.code != ExitOK || !exists(b.file(t)) {
		t.Fatalf("-stdin : code %d\n%s", r.code, r.errOut)
	}
	if r := b.run("", "version"); !strings.Contains(r.out, "binaire de test") {
		t.Fatalf("version : %q", r.out)
	}
}
