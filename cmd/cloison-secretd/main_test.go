// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/Cloison-OS/cloisonos/internal/flavor"
	"github.com/Cloison-OS/cloisonos/internal/seal"
)

// Locked, ou binaire Locked : la KEK locale seule est refusée, clé locale non touchée.
func TestFactorsOf(t *testing.T) {
	for _, fl := range []flavor.Flavor{flavor.Locked, flavor.Flex} {
		dir := filepath.Join(t.TempDir(), "k")
		fs, err := factorsOf(fl, dir)
		if fl == flavor.Locked || flavor.Compiled == flavor.Locked {
			if !errors.Is(err, seal.ErrLocalRefused) || len(fs) != 0 {
				t.Errorf("%s : %v", fl, err)
			}
			if _, err := os.Stat(dir); err == nil {
				t.Errorf("%s : répertoire de la clé locale créé", fl)
			}
		} else if err != nil || len(fs) != 1 || fs[0].Kind() != seal.KindLocal {
			t.Errorf("%s : %v", fl, err)
		}
	}
}

// Le socket d'un démon mort est remplacé ; tout autre fichier est laissé.
func TestListen(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s")
	for range 2 {
		l, err := listen(p, -1, false)
		if err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o660 {
			t.Fatalf("droits : %v", err)
		}
		l.Close()
		if _, err := net.Dial("unix", p); err == nil {
			t.Fatal("socket fermé encore joignable")
		}
	}
	f := filepath.Join(t.TempDir(), "f")
	_ = os.WriteFile(f, []byte("x"), 0o600)
	if _, err := listen(f, -1, false); err == nil {
		t.Fatal("fichier ordinaire remplacé")
	}
}

func TestLookup(t *testing.T) {
	for _, n := range []string{"", "root", "inconnu-de-tous"} {
		if _, err := lookup(n); err == nil {
			t.Errorf("%q accepté", n)
		}
	}
}
