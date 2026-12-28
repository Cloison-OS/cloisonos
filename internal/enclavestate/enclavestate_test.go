// SPDX-License-Identifier: BSD-2-Clause

package enclavestate

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func sample() *File {
	return &File{Version: Version, UpdatedAt: time.Date(2026, 12, 28, 15, 0, 0, 0, time.UTC), Enclaves: []Enclave{
		{ID: 0, Name: System, Status: Up, Interfaces: []Interface{}},
		{ID: 1, Name: Mgmt, Status: Up, Interfaces: []Interface{{Name: "vtnet1", MAC: "52:54:00:12:34:57", Up: true,
			Addresses: []netip.Prefix{netip.MustParsePrefix("10.0.3.15/24")}}}},
		{ID: 2, Name: Edge, Status: Failed, Error: "interface introuvable", Interfaces: []Interface{}},
	}}
}

func TestWriteLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	if _, err := Load(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("fichier absent : %v", err)
	}
	if err := Write(p, sample()); err != nil {
		t.Fatal(err)
	}
	got, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, sample()) {
		t.Fatalf("relu différent : %+v", got)
	}
	if e, ok := got.Find(Mgmt); !ok || e.ID != 1 {
		t.Fatalf("mgmt : %+v %v", e, ok)
	}
}

func TestCheckRefuses(t *testing.T) {
	for name, alter := range map[string]func(*File){
		"version":            func(f *File) { f.Version = 2 },
		"date absente":       func(f *File) { f.UpdatedAt = time.Time{} },
		"identifiant double": func(f *File) { f.Enclaves[2].ID = 1 },
		"nom double":         func(f *File) { f.Enclaves[2].Name = Mgmt },
		"état inconnu":       func(f *File) { f.Enclaves[1].Status = "ok" },
		"échec sans cause":   func(f *File) { f.Enclaves[2].Error = "" },
		"cause sans échec":   func(f *File) { f.Enclaves[1].Error = "x" },
		"MAC":                func(f *File) { f.Enclaves[1].Interfaces[0].MAC = "zz" },
		"adresse":            func(f *File) { f.Enclaves[1].Interfaces[0].Addresses[0] = netip.Prefix{} },
		"interface double": func(f *File) {
			f.Enclaves[2].Interfaces = append(f.Enclaves[2].Interfaces, f.Enclaves[1].Interfaces[0])
		},
	} {
		f := sample()
		alter(f)
		if f.Check() == nil {
			t.Errorf("%s : accepté", name)
		}
	}
}
