// SPDX-License-Identifier: BSD-2-Clause

//go:build unix

package tokenstore

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var (
	keyA = sha256.Sum256([]byte("a"))
	keyB = sha256.Sum256([]byte("b"))
	now  = time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
)

func newStore(t *testing.T) Store {
	t.Helper()
	return Store{Dir: filepath.Join(t.TempDir(), "cloison")}
}

func saved(t *testing.T) Store {
	t.Helper()
	s := newStore(t)
	if err := s.Save(keyA, Session{Token: "jeton-a", ExpiresAt: now.Add(15 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRoundTrip(t *testing.T) {
	s := newStore(t)
	if _, ok, err := s.Load(keyA, now); ok || err != nil {
		t.Fatalf("répertoire absent : %v %v", ok, err)
	}
	s = saved(t)
	if fi, _ := os.Stat(s.Dir); fi.Mode().Perm() != 0o700 {
		t.Fatalf("répertoire en %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(s.Path(keyA)); fi.Mode().Perm() != 0o600 {
		t.Fatalf("fichier en %v", fi.Mode().Perm())
	}
	got, ok, err := s.Load(keyA, now)
	if err != nil || !ok || got.Token != "jeton-a" || !got.ExpiresAt.Equal(now.Add(15*time.Minute)) {
		t.Fatalf("%+v %v %v", got, ok, err)
	}
	// Une session par appliance.
	if _, ok, _ := s.Load(keyB, now); ok {
		t.Fatal("session rendue pour une autre appliance")
	}
	// Remplacement atomique, sans fichier temporaire laissé.
	if err := s.Save(keyA, Session{Token: "jeton-2", ExpiresAt: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := s.Load(keyA, now); got.Token != "jeton-2" {
		t.Fatalf("%+v", got)
	}
	if names, _ := os.ReadDir(s.Dir); len(names) != 1 {
		t.Fatalf("%d fichiers dans le répertoire", len(names))
	}
	// Seuls le jeton et son expiration sont écrits.
	raw, _ := os.ReadFile(s.Path(keyA))
	if string(raw) != `{"token":"jeton-2","expires_at":"2026-12-24T10:01:00Z"}`+"\n" {
		t.Fatalf("contenu : %s", raw)
	}
	if err := s.Delete(keyA); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(keyA); err != nil {
		t.Fatalf("suppression d'une session absente : %v", err)
	}
	if _, ok, _ := s.Load(keyA, now); ok {
		t.Fatal("session rendue après suppression")
	}
}

func TestExpiredOrCorruptedIsRemoved(t *testing.T) {
	s := saved(t)
	if _, ok, err := s.Load(keyA, now.Add(15*time.Minute)); ok || err != nil {
		t.Fatalf("session expirée rendue : %v %v", ok, err)
	}
	if _, err := os.Stat(s.Path(keyA)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("fichier expiré non supprimé")
	}
	for _, content := range []string{"", "pas du JSON", `{"token":"","expires_at":"2099-01-01T00:00:00Z"}`,
		`{"token":"x","expires_at":"2099-01-01T00:00:00Z","password":"p"}`, strings.Repeat(" ", maxFile+1)} {
		if err := os.WriteFile(s.Path(keyA), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, ok, err := s.Load(keyA, now); ok || err != nil {
			t.Fatalf("%q : %v %v", content, ok, err)
		}
		if _, err := os.Stat(s.Path(keyA)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%q : fichier non supprimé", content)
		}
	}
}

func TestUnsafeRefused(t *testing.T) {
	refusedLoad := func(t *testing.T, s Store) {
		t.Helper()
		if got, ok, err := s.Load(keyA, now); !errors.Is(err, ErrUnsafe) || ok || got.Token != "" {
			t.Fatalf("lecture non refusée : %v %v", ok, err)
		}
	}
	t.Run("fichier lisible par d'autres", func(t *testing.T) {
		for _, mode := range []os.FileMode{0o640, 0o604, 0o660, 0o601} {
			s := saved(t)
			_ = os.Chmod(s.Path(keyA), mode)
			refusedLoad(t, s)
			// Un fichier refusé n'est pas supprimé : l'anomalie reste visible.
			if _, err := os.Stat(s.Path(keyA)); err != nil {
				t.Fatal("fichier refusé supprimé")
			}
		}
	})
	t.Run("répertoire accessible à d'autres", func(t *testing.T) {
		for _, mode := range []os.FileMode{0o750, 0o705, 0o755, 0o777} {
			s := saved(t)
			_ = os.Chmod(s.Dir, mode)
			refusedLoad(t, s)
			if err := s.Save(keyB, Session{Token: "x", ExpiresAt: now.Add(time.Minute)}); !errors.Is(err, ErrUnsafe) {
				t.Fatalf("écriture non refusée : %v", err)
			}
			if _, err := os.Stat(s.Path(keyB)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("jeton écrit dans un répertoire ouvert")
			}
		}
	})
	t.Run("lien symbolique à la place du fichier", func(t *testing.T) {
		s := saved(t)
		target := filepath.Join(t.TempDir(), "ailleurs")
		_ = os.Rename(s.Path(keyA), target)
		if err := os.Symlink(target, s.Path(keyA)); err != nil {
			t.Fatal(err)
		}
		refusedLoad(t, s)
	})
	t.Run("lien symbolique à la place du répertoire", func(t *testing.T) {
		s := saved(t)
		link := filepath.Join(t.TempDir(), "lien")
		if err := os.Symlink(s.Dir, link); err != nil {
			t.Fatal(err)
		}
		refusedLoad(t, Store{Dir: link})
	})
	t.Run("autre chose qu'un fichier", func(t *testing.T) {
		s := saved(t)
		_ = os.Remove(s.Path(keyA))
		if err := os.Mkdir(s.Path(keyA), 0o700); err != nil {
			t.Fatal(err)
		}
		refusedLoad(t, s)
	})
	t.Run("autre propriétaire", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("root requis pour changer le propriétaire")
		}
		s := saved(t)
		_ = os.Chown(s.Path(keyA), 65534, -1)
		refusedLoad(t, s)
		_ = os.Chown(s.Path(keyA), 0, -1)
		_ = os.Chown(s.Dir, 65534, -1)
		refusedLoad(t, s)
	})
}

func TestDefaultDir(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "/chemin/config")
	if d, err := DefaultDir(); err == nil && !strings.HasSuffix(d, "cloison") {
		t.Fatalf("%s", d)
	}
}

// Racine enregistrée : mêmes droits et mêmes refus qu'une session ; delete ne
// touche pas aux sessions.
func TestRoot(t *testing.T) {
	s := saved(t)
	if _, ok, err := s.LoadRoot(keyA); ok || err != nil {
		t.Fatalf("racine absente : %v %v", ok, err)
	}
	pemRoot := []byte("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n")
	if err := s.SaveRoot(keyA, pemRoot); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(s.RootPath(keyA)); fi.Mode().Perm() != 0o600 || s.RootPath(keyA) == s.Path(keyA) {
		t.Fatalf("racine en %v", fi.Mode().Perm())
	}
	if raw, ok, err := s.LoadRoot(keyA); !ok || err != nil || string(raw) != string(pemRoot) {
		t.Fatalf("%q %v %v", raw, ok, err)
	}
	if _, ok, _ := s.LoadRoot(keyB); ok {
		t.Fatal("racine rendue pour une autre API")
	}
	_ = os.Chmod(s.RootPath(keyA), 0o640)
	if _, _, err := s.LoadRoot(keyA); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("racine en 0640 : %v", err)
	}
	_ = os.Chmod(s.Dir, 0o755)
	if err := s.SaveRoot(keyB, pemRoot); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("répertoire en 0755 : %v", err)
	}
	_ = os.Chmod(s.Dir, 0o700)
	if err := s.DeleteRoot(keyA); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(s.RootPath(keyA)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if _, ok, _ := s.Load(keyA, now); !ok {
		t.Fatal("session supprimée avec la racine")
	}
}
