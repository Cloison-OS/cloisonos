// SPDX-License-Identifier: BSD-2-Clause

package enclaves

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
)

func sample() *enclavestate.File {
	return &enclavestate.File{Version: enclavestate.Version, UpdatedAt: time.Date(2026, 12, 28, 16, 0, 0, 0, time.FixedZone("", 3600)),
		Enclaves: []enclavestate.Enclave{
			{ID: 2, Name: Edge, Status: Up, Interfaces: []enclavestate.Interface{
				{Name: "vtnet0", MAC: "52-54-00-12-34-56", Up: true, Addresses: []netip.Prefix{netip.MustParsePrefix("2001:db8::1/64")}},
				{Name: "epair0b", Up: true, Link: true}}},
			{ID: 0, Name: System, Status: Up},
			{ID: 1, Name: Mgmt, Status: Up, Interfaces: []enclavestate.Interface{{Name: "vtnet1", MAC: "52:54:00:12:34:57", Up: true,
				Addresses: []netip.Prefix{netip.MustParsePrefix("10.0.3.15/24")}}}},
		}}
}

const (
	System = enclavestate.System
	Mgmt   = enclavestate.Mgmt
	Edge   = enclavestate.Edge
)

func TestBuild(t *testing.T) {
	st, err := build(sample())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(st)
	const want = `{"Enclaves":[` +
		`{"id":0,"name":"system","status":{"state":"up","interfaces":[],"observed_at":"2026-12-28T15:00:00Z"}},` +
		`{"id":1,"name":"mgmt","status":{"state":"up","interfaces":["vtnet1"],"observed_at":"2026-12-28T15:00:00Z"}},` +
		`{"id":2,"name":"edge","status":{"state":"up","interfaces":["epair0b","vtnet0"],"observed_at":"2026-12-28T15:00:00Z"}}],` +
		`"Interfaces":[` +
		`{"name":"epair0b","enclave":{"id":2,"name":"edge"},"status":{"up":true,"link":true,"addresses":[],"observed_at":"2026-12-28T15:00:00Z"}},` +
		`{"name":"vtnet0","enclave":{"id":2,"name":"edge"},"status":{"up":true,"link":false,"mac":"52:54:00:12:34:56","addresses":["2001:db8::1/64"],"observed_at":"2026-12-28T15:00:00Z"}},` +
		`{"name":"vtnet1","enclave":{"id":1,"name":"mgmt"},"status":{"up":true,"link":false,"mac":"52:54:00:12:34:57","addresses":["10.0.3.15/24"],"observed_at":"2026-12-28T15:00:00Z"}}]}`
	if string(b) != want {
		t.Fatalf("rendu\n%s\nattendu\n%s", b, want)
	}
}

// Une Enclave par défaut absente du fichier reste rendue, dans un état inconnu, sans
// liste d'interfaces ni date.
func TestDefaultsAlwaysThere(t *testing.T) {
	f := sample()
	f.Enclaves = f.Enclaves[1:] // sans edge
	st, err := build(f)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(st.Enclaves[2])
	if len(st.Enclaves) != 3 || string(b) != `{"id":2,"name":"edge","status":{"state":"unknown"}}` {
		t.Fatalf("%s", b)
	}
	b, _ = json.Marshal(Absent())
	if string(b) != `{"Enclaves":[{"id":0,"name":"system","status":{"state":"unknown"}},{"id":1,"name":"mgmt","status":{"state":"unknown"}},`+
		`{"id":2,"name":"edge","status":{"state":"unknown"}}],"Interfaces":null}` {
		t.Fatalf("%s", b)
	}
}

// Valeurs admises par le contrat, mais que l'API ne rend pas : le fichier entier est
// refusé.
func TestBuildRefuses(t *testing.T) {
	for name, alter := range map[string]func(*enclavestate.File){
		"nom hors d'une URL":      func(f *enclavestate.File) { f.Enclaves[0].Interfaces[0].Name = "../x" },
		"nom à séquence terminal": func(f *enclavestate.File) { f.Enclaves[0].Interfaces[0].Name = "v\x1b[2J" },
		"nom réservé":             func(f *enclavestate.File) { f.Enclaves[0].Interfaces[0].Name = "automatic" },
		"nom de 16 octets":        func(f *enclavestate.File) { f.Enclaves[0].Interfaces[0].Name = strings.Repeat("a", 16) },
		"MAC de 8 octets":         func(f *enclavestate.File) { f.Enclaves[0].Interfaces[0].MAC = "02:00:5e:10:00:00:00:01" },
		"Enclave mal nommée":      func(f *enclavestate.File) { f.Enclaves[0].ID, f.Enclaves[0].Name = 3, "Client A" },
		"identifiant de 17 bits":  func(f *enclavestate.File) { f.Enclaves[0].ID, f.Enclaves[0].Name = 1<<16, "client" },
		"edge déplacée":           func(f *enclavestate.File) { f.Enclaves[0].ID = 7 },
		"identifiant 2 usurpé":    func(f *enclavestate.File) { f.Enclaves[0].Name = "client" },
		"date hors RFC 3339": func(f *enclavestate.File) {
			f.UpdatedAt = time.Date(9999, 12, 31, 23, 59, 59, 0, time.FixedZone("", -3600))
		},
	} {
		f := sample()
		alter(f)
		if err := f.Check(); err != nil {
			t.Errorf("%s : refusé par le contrat déjà : %v", name, err)
		}
		if _, err := build(f); err == nil {
			t.Errorf("%s : accepté", name)
		}
	}
}

func TestReadAndProbe(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "state.json")
	probe := func(want Condition, cause string) {
		t.Helper()
		if c, got := Probe(p); c != want || !strings.Contains(got, cause) || (cause == "") != (got == "") {
			t.Errorf("%v %q, attendu %v %q", c, got, want, cause)
		}
	}
	if _, err := Read(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("absent : %v", err)
	}
	probe(Unmeasured, "")
	if c, _ := Probe(""); c != Unmeasured {
		t.Error("chemin vide mesuré")
	}
	for _, bad := range []string{"", "null", "[]", "{", `{"version":2}`, `{"version":1}`, "\x00", strings.Repeat("[", 1<<17),
		strings.Repeat(" ", 1<<19)} {
		if err := os.WriteFile(p, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Read(p); err == nil || errors.Is(err, os.ErrNotExist) {
			t.Errorf("%.10q : %v", bad, err)
		}
		probe(Doubtful, "état des Enclaves")
	}
	write := func(f *enclavestate.File) {
		t.Helper()
		if err := enclavestate.Write(p, f); err != nil {
			t.Fatal(err)
		}
	}
	write(sample())
	probe(Healthy, "")
	f := sample()
	f.Enclaves[0].Status, f.Enclaves[0].Error = Failed, "ifconfig :\x1b[2J\n\u202eabc"
	write(f)
	probe(Broken, "failed: edge")
	st, err := Read(p)
	if err != nil || st.Enclaves[2].Status.Error != "ifconfig :?[2J??abc" {
		t.Errorf("cause : %q %v", st.Enclaves[2].Status.Error, err)
	}
	f = sample()
	f.Enclaves = f.Enclaves[:2]
	write(f)
	probe(Doubtful, "unknown: mgmt")
}
