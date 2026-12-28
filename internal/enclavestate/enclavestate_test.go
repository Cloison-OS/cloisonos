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

	"github.com/Cloison-OS/cloisonos/internal/cinit/ifsel"
)

const (
	u1 = "019b59e8-2c41-7e82-8a19-3c7b5d0f2a41"
	u2 = "019b59e8-2c41-7e82-8a19-3c7b5d0f2a42"
)

// full porte aussi les champs facultatifs.
func full() *File {
	f := sample()
	f.BootID = "089d1d1a350045acd1778dda7e09a578"
	f.Enclaves[1].UUID = u1
	i := &f.Enclaves[1].Interfaces[0]
	i.UUID, i.Selector, i.Source = u2, &ifsel.Selector{Kind: ifsel.ByOrder, Order: 0}, "default"
	return f
}

func TestOptional(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	if err := Write(p, full()); err != nil {
		t.Fatal(err)
	}
	if got, err := Load(p); err != nil || !reflect.DeepEqual(got, full()) {
		t.Fatalf("relu différent : %+v %v", got, err)
	}
	for name, alter := range map[string]func(*File, *Interface){
		"boot_id court":     func(f *File, _ *Interface) { f.BootID = "08" },
		"boot_id majuscule": func(f *File, _ *Interface) { f.BootID = "089D1D1A350045ACD1778DDA7E09A578" },
		"UUID v4":           func(f *File, _ *Interface) { f.Enclaves[1].UUID = "1b4e28ba-2fa1-41d2-883f-0016d3cca427" },
		"UUID court":        func(_ *File, i *Interface) { i.UUID = "019b59e82c417e828a193c7b5d0f2a41" },
		"variante":          func(_ *File, i *Interface) { i.UUID = "019b59e8-2c41-7e82-ca19-3c7b5d0f2a41" },
		"UUID en double":    func(_ *File, i *Interface) { i.UUID = u1 },
		"sélecteur vide":    func(_ *File, i *Interface) { i.Selector = &ifsel.Selector{} },
		"sélecteur":         func(_ *File, i *Interface) { i.Selector.Order = -1 },
		"origine":           func(_ *File, i *Interface) { i.Source = "Défaut" },
		"lien rattaché":     func(_ *File, i *Interface) { i.EnclaveLink = true },
	} {
		f := full()
		alter(f, &f.Enclaves[1].Interfaces[0])
		if f.Check() == nil {
			t.Errorf("%s : accepté", name)
		}
	}
}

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
