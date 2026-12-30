// SPDX-License-Identifier: BSD-2-Clause

package atomicfile

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestWrite(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	if err := Write(p, []byte("un"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(p, []byte("deux"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil || string(b) != "deux" {
		t.Fatalf("contenu : %q %v", b, err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("droits : %o", fi.Mode().Perm())
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Fatalf("fichier temporaire resté : %v", ents)
	}
}

func TestWriteIn(t *testing.T) {
	dir := t.TempDir()
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := r.Mkdir("d", 0o700); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"un", "deux"} {
		if err := WriteIn(r, "d/f", []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(filepath.Join(dir, "d", "f"))
	if err != nil || string(b) != "deux" {
		t.Fatalf("contenu : %q %v", b, err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "d", "f")); fi.Mode().Perm() != 0o644 {
		t.Fatalf("droits : %o", fi.Mode().Perm())
	}
	if ents, _ := os.ReadDir(filepath.Join(dir, "d")); len(ents) != 1 {
		t.Fatalf("fichier temporaire resté : %v", ents)
	}
	// Jamais hors du répertoire ouvert.
	if err := WriteIn(r, "../f", nil, 0o600); err == nil {
		t.Fatal("écriture hors du répertoire")
	}
}

func TestClean(t *testing.T) {
	dir := t.TempDir()
	put := func(name string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Le nom vient de l'appel de Write : le motif suit celui d'os.CreateTemp.
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	put(".tmp-0")
	put(".tmp-4294967295")
	if err := os.Mkdir(filepath.Join(dir, ".tmp-3"), 0o700); err != nil { // vide : os.Remove l'effacerait
		t.Fatal(err)
	}
	if err := os.Symlink("network.json", filepath.Join(dir, ".tmp-4")); err != nil {
		t.Fatal(err)
	}
	keep := []string{".tmp-", ".tmp-12a", ".tmp-12.json", ".tmp-12345678901", "a.tmp-1", "network.json", "root.crt"}
	for _, name := range keep {
		put(name)
	}
	if err := os.Mkdir(filepath.Join(dir, "sous"), 0o700); err != nil {
		t.Fatal(err)
	}
	put("sous/.tmp-5")

	if n, err := Clean(dir); n != 3 || err != nil {
		t.Errorf("effacés : %d %v", n, err)
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range ents {
		got = append(got, e.Name())
	}
	want := append([]string{".tmp-3", ".tmp-4", "sous"}, keep...)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("restent %q, attendu %q", got, want)
	}
	if _, err := os.Stat(filepath.Join(dir, "sous", ".tmp-5")); err != nil {
		t.Error(err)
	}
	if n, err := Clean(filepath.Join(dir, "absent")); n != 0 || err != nil {
		t.Errorf("répertoire absent : %d %v", n, err)
	}
}
