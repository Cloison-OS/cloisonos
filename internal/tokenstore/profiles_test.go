// SPDX-License-Identifier: BSD-2-Clause

//go:build unix

package tokenstore

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProfilesRoundTrip(t *testing.T) {
	s := newStore(t)
	pf, err := s.LoadProfiles()
	if err != nil || len(pf.Profiles) != 0 || pf.Current != "" {
		t.Fatalf("fichier absent : %+v %v", pf, err)
	}
	pf.Profiles["demo1"] = Profile{API: "10.0.3.16:443", ServerName: "10.0.3.16"}
	pf.Profiles["demo0"] = Profile{API: "10.0.3.15:443", ServerName: "demo0", Fingerprint: "AA:BB", User: "alice"}
	pf.Current = "demo0"
	if err := s.SaveProfiles(pf); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(s.ProfilesPath()); fi.Mode().Perm() != 0o600 {
		t.Fatalf("fichier en %v", fi.Mode().Perm())
	}
	raw, _ := os.ReadFile(s.ProfilesPath())
	want := `{
  "version": 1,
  "current": "demo0",
  "profiles": {
    "demo0": {
      "api": "10.0.3.15:443",
      "server_name": "demo0",
      "fingerprint": "AA:BB",
      "user": "alice"
    },
    "demo1": {
      "api": "10.0.3.16:443",
      "server_name": "10.0.3.16"
    }
  }
}
`
	if string(raw) != want {
		t.Fatalf("contenu :\n%s", raw)
	}
	got, err := s.LoadProfiles()
	if err != nil || got.Current != "demo0" || got.Profiles["demo0"] != pf.Profiles["demo0"] ||
		strings.Join(got.Names(), ",") != "demo0,demo1" {
		t.Fatalf("%+v %v", got, err)
	}
	// Écriture refusée : nom invalide, profil courant inconnu, champ de contrôle.
	for name, bad := range map[string]Profiles{
		"nom":     {Profiles: map[string]Profile{"Demo": {API: "h"}}},
		"courant": {Current: "x", Profiles: map[string]Profile{}},
		"champ":   {Profiles: map[string]Profile{"a": {API: "h\x1b[2J"}}},
		"adresse": {Profiles: map[string]Profile{"a": {API: " "}}},
	} {
		if err := s.SaveProfiles(bad); err == nil {
			t.Errorf("%s : écriture admise", name)
		}
	}
	if raw2, _ := os.ReadFile(s.ProfilesPath()); string(raw2) != want {
		t.Fatal("fichier modifié par une écriture refusée")
	}
}

func TestProfilesRefused(t *testing.T) {
	s := newStore(t)
	if err := s.SaveProfiles(Profiles{}); err != nil {
		t.Fatal(err)
	}
	for _, content := range []string{"", "{", `{"version":1,"profiles":{}} {}`, `{"version":1,"profiles":{},"secret":"x"}`,
		`{"version":0,"profiles":{}}`, `{"version":1,"profiles":{"a":{"api":"h","token":"x"}}}`,
		`{"version":1,"profiles":{"nul":{"api":"h"}}}`, strings.Repeat(" ", maxProfiles+1)} {
		if err := os.WriteFile(s.ProfilesPath(), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := s.LoadProfiles(); !errors.Is(err, ErrProfiles) {
			t.Fatalf("%.40q : %v", content, err)
		}
		// Jamais supprimé d'office : c'est la configuration de l'utilisateur.
		if _, err := os.Stat(s.ProfilesPath()); err != nil {
			t.Fatal("fichier de profils supprimé")
		}
	}
	_ = s.SaveProfiles(Profiles{})
	_ = os.Chmod(s.ProfilesPath(), 0o640)
	if _, err := s.LoadProfiles(); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("0640 : %v", err)
	}
}

func TestValidProfileName(t *testing.T) {
	for _, ok := range []string{"demo0", "a", "pare-feu_1", strings.Repeat("a", 31)} {
		if err := ValidProfileName(ok); err != nil {
			t.Errorf("%q refusé : %v", ok, err)
		}
	}
	for _, bad := range []string{"", "Demo", "0demo", "-a", "a/b", "..", "a.b", "é", strings.Repeat("a", 32), "con", "lpt1", "nul"} {
		if ValidProfileName(bad) == nil {
			t.Errorf("%q admis", bad)
		}
	}
}

// Rangement d'un profil : sous-répertoire contrôlé, comme ses parents ; reprise
// du rangement par adresse ; suppression.
func TestProfileStore(t *testing.T) {
	s := saved(t) // session de keyA rangée par adresse
	pemRoot := []byte("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n")
	if err := s.SaveRoot(keyB, pemRoot); err != nil {
		t.Fatal(err)
	}
	p := s.Profile("demo0")
	if p.Dir != filepath.Join(s.Dir, "profiles", "demo0") {
		t.Fatal(p.Dir)
	}
	if moved, err := p.Move(p, keyA, keyB); err != nil || moved {
		t.Fatalf("rien à reprendre : %v %v", moved, err)
	}
	moved, err := s.Move(p, keyA, keyB)
	if err != nil || !moved {
		t.Fatalf("reprise : %v %v", moved, err)
	}
	for _, d := range []string{filepath.Dir(p.Dir), p.Dir} {
		if fi, _ := os.Stat(d); fi.Mode().Perm() != 0o700 {
			t.Fatalf("%s en %v", d, fi.Mode().Perm())
		}
	}
	if _, ok, _ := s.Load(keyA, now); ok {
		t.Fatal("session restée par adresse")
	}
	if got, ok, err := p.Load(keyA, now); !ok || err != nil || got.Token != "jeton-a" {
		t.Fatalf("session non reprise : %v %v", ok, err)
	}
	if raw, ok, _ := p.LoadRoot(keyB); !ok || string(raw) != string(pemRoot) {
		t.Fatal("racine non reprise")
	}
	// Un parent ouvert à d'autres suffit à refuser lecture et écriture.
	for _, d := range []string{s.Dir, filepath.Dir(p.Dir)} {
		_ = os.Chmod(d, 0o755)
		if _, _, err := p.Load(keyA, now); !errors.Is(err, ErrUnsafe) {
			t.Fatalf("%s en 0755, lecture : %v", d, err)
		}
		if err := p.Save(keyB, Session{Token: "x", ExpiresAt: now.Add(time.Minute)}); !errors.Is(err, ErrUnsafe) {
			t.Fatalf("%s en 0755, écriture : %v", d, err)
		}
		if err := p.Clear(); !errors.Is(err, ErrUnsafe) {
			t.Fatalf("%s en 0755, suppression : %v", d, err)
		}
		_ = os.Chmod(d, 0o700)
	}
	// Clear : fichiers de la CLI supprimés, puis le répertoire ; un autre fichier le garde.
	other := filepath.Join(p.Dir, "note.txt")
	_ = os.WriteFile(other, nil, 0o600)
	if err := p.Clear(); err == nil || !exists(other) {
		t.Fatalf("répertoire non vide supprimé : %v", err)
	}
	if exists(p.Path(keyA)) || exists(p.RootPath(keyB)) {
		t.Fatal("session ou racine gardée par Clear")
	}
	_ = os.Remove(other)
	if err := p.Clear(); err != nil || exists(p.Dir) {
		t.Fatalf("Clear : %v", err)
	}
	if err := s.Profile("absent").Clear(); err != nil {
		t.Fatalf("profil absent : %v", err)
	}
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}
