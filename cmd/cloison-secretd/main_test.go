// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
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

// Les adresses de mgmt s'ajoutent aux noms donnés ; sans état lisible, eux seuls.
func TestCertNames(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	if got := certNames("fw1, 10.0.3.15", p); !slices.Equal(got, []string{"fw1", "10.0.3.15"}) {
		t.Errorf("sans état : %v", got)
	}
	st := &enclavestate.File{Version: enclavestate.Version, UpdatedAt: time.Now(), Enclaves: []enclavestate.Enclave{
		{ID: 1, Name: enclavestate.Mgmt, Status: enclavestate.Up, Interfaces: []enclavestate.Interface{
			{Name: "vtnet1", Addresses: []netip.Prefix{netip.MustParsePrefix("10.0.3.15/24"), netip.MustParsePrefix("fd00::5/64"), netip.MustParsePrefix("203.0.113.1/24")}},
			{Name: "epair0a", EnclaveLink: true, Addresses: []netip.Prefix{netip.MustParsePrefix("fd6b::2/126")}}}}}}
	if err := enclavestate.Write(p, st); err != nil {
		t.Fatal(err)
	}
	if got := certNames("fw1, 10.0.3.15", p); !slices.Equal(got, []string{"fw1", "10.0.3.15", "fd00::5"}) {
		t.Errorf("avec état : %v", got)
	}
	// Relevé en échec : adresses du dernier relevé réussi, contrôlées de même ; sinon -hosts seul.
	st.Enclaves[0].Status, st.Enclaves[0].Error, st.Enclaves[0].Interfaces = enclavestate.Failed, "x", nil
	if err := enclavestate.Write(p, st); err != nil {
		t.Fatal(err)
	}
	if got := certNames("fw1", p); !slices.Equal(got, []string{"fw1"}) {
		t.Errorf("Enclave jamais relevée : %v", got)
	}
	note := filepath.Join(filepath.Dir(p), enclavestate.AdminNote)
	if err := os.WriteFile(note, []byte("10.0.3.15 fd00::5 203.0.113.1 fe80::1 10.0.3.15 nom.example"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := certNames("fw1", p); !slices.Equal(got, []string{"fw1", "10.0.3.15", "fd00::5"}) {
		t.Errorf("relevé en échec : %v", got)
	}
	_ = os.WriteFile(p, []byte("{"), 0o600)
	if got := certNames("fw1", p); !slices.Equal(got, []string{"fw1"}) {
		t.Errorf("état illisible : %v", got)
	}
}
