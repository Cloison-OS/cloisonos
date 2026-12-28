// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
)

func TestAdminInterfaces(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	if _, err := adminInterfaces(p); err == nil {
		t.Error("état absent accepté")
	}
	st := &enclavestate.File{Version: enclavestate.Version, UpdatedAt: time.Now(), Enclaves: []enclavestate.Enclave{
		{ID: 1, Name: enclavestate.Mgmt, Status: enclavestate.Up, Interfaces: []enclavestate.Interface{
			{Name: "epair0a", EnclaveLink: true, Addresses: []netip.Prefix{}}, {Name: "vtnet1", Addresses: []netip.Prefix{}}}}}}
	if err := enclavestate.Write(p, st); err != nil {
		t.Fatal(err)
	}
	if got, err := adminInterfaces(p); err != nil || !slices.Equal(got, []string{"vtnet1"}) {
		t.Errorf("%v %v", got, err)
	}
	st.Enclaves[0].Status, st.Enclaves[0].Error = enclavestate.Failed, "x"
	if err := enclavestate.Write(p, st); err != nil {
		t.Fatal(err)
	}
	if _, err := adminInterfaces(p); err == nil {
		t.Error("mgmt en échec : relais admis")
	}
}

func TestListenUnix(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "d")
	for range 2 { // un reste du processus précédent est remplacé
		l, err := listenUnix(p, -1)
		if err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o660 {
			t.Fatalf("droits : %v", err)
		}
		l.Close()
	}
	f := filepath.Join(dir, "f")
	_ = os.WriteFile(f, nil, 0o600)
	if _, err := listenUnix(f, -1); err == nil {
		t.Error("fichier ordinaire remplacé")
	}
}

func TestLookup(t *testing.T) {
	for _, n := range []string{"", "root", "inconnu-de-tous"} {
		if _, _, err := lookup(n); err == nil {
			t.Errorf("%q accepté", n)
		}
	}
}
