// SPDX-License-Identifier: BSD-2-Clause

package atomicfile

import (
	"os"
	"path/filepath"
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
