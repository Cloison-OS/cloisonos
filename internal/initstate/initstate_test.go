// SPDX-License-Identifier: BSD-2-Clause

package initstate

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReadWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "initialized")
	if _, reason := Read(path); reason != ReasonAbsent {
		t.Fatalf("absent : %q", reason)
	}
	if !Absent(path) || Initialized(path) {
		t.Fatal("marqueur absent pris pour présent")
	}
	m := Marker{Version: Version, Account: "cloisonos", InitializedAt: time.Now().UTC().Truncate(time.Second)}
	if err := Write(path, m); err != nil {
		t.Fatal(err)
	}
	got, reason := Read(path)
	if reason != "" || got.Account != m.Account || !got.InitializedAt.Equal(m.InitializedAt) {
		t.Fatalf("relu %+v (%q)", got, reason)
	}
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o644 {
		t.Errorf("droits %v", fi.Mode().Perm())
	}
	if Absent(path) || !Initialized(path) {
		t.Fatal("marqueur présent pris pour absent")
	}
}

func TestReadRejects(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "initialized")
	for content, want := range map[string]string{
		"":   ReasonInvalid,
		"{}": ReasonInvalid,
		`{"version":2,"account":"x","initialized_at":"2026-12-27T00:00:00Z"}`: ReasonInvalid,
		`{"version":1,"account":"","initialized_at":"2026-12-27T00:00:00Z"}`:  ReasonInvalid,
		`{"version":1,"account":"x"}`:                                         ReasonInvalid,
		"non json":                                                            ReasonInvalid,
		`{"version":1,"account":"x","initialized_at":"2026-12-27T00:00:00Z"}`: "",
	} {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, reason := Read(path); reason != want {
			t.Errorf("%q : motif %q, attendu %q", content, reason, want)
		}
	}
	// Inscriptible par d'autres : douteux.
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, reason := Read(path); reason != ReasonUntrusted {
		t.Errorf("0666 : %q", reason)
	}
	// Lien symbolique : jamais suivi ; présent, donc pas de nouveau parcours.
	link := filepath.Join(dir, "lien")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, reason := Read(link); reason != ReasonUnreadable {
		t.Errorf("lien : %q", reason)
	}
	if Absent(link) {
		t.Error("lien pris pour un marqueur absent")
	}
	// Répertoire.
	if _, reason := Read(dir); reason != ReasonUnreadable {
		t.Errorf("répertoire : %q", reason)
	}
}

func TestGate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "initialized")
	opened := 0
	g := &Gate{Path: path, Opened: func(m Marker) {
		if m.Account != "cloisonos" {
			t.Errorf("compte %q", m.Account)
		}
		opened++
	}}
	if g.Open() {
		t.Fatal("ouverte sans marqueur")
	}
	if err := Write(path, Marker{Version: Version, Account: "cloisonos", InitializedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if !g.Open() {
			t.Fatal("fermée avec le marqueur")
		}
	}
	// Une fois ouverte, elle le reste jusqu'au redémarrage.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if !g.Open() || opened != 1 {
		t.Errorf("ouverte %v, appel %d", g.Open(), opened)
	}
}
