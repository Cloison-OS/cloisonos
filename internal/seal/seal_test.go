// SPDX-License-Identifier: BSD-2-Clause

package seal

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/Cloison-OS/cloisonos/internal/flavor"
)

// Paramètres minimaux admis, pour des tests rapides.
var testArgon = Argon2Params{Time: minTime, Memory: minMemory, Threads: 1}

func openDir(t *testing.T, path string) *os.Root {
	t.Helper()
	d, err := OpenDir(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func local(t *testing.T, dir string) *LocalFactor {
	t.Helper()
	if flavor.Compiled == flavor.Locked {
		t.Skip("KEK locale refusée dans un binaire Locked")
	}
	f, err := NewLocalFactor(openDir(t, filepath.Join(dir, "local")), flavor.Flex)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func operator(t *testing.T, pass string) *OperatorFactor {
	t.Helper()
	f, err := NewOperatorFactor([]byte(pass), testArgon)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestCreateOpen(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "seal")
	dir := openDir(t, path)
	lf := local(t, root)
	s, err := Create(dir, "1.0", lf)
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("donnée-témoin-en-clair-0123456789")
	if err := s.Put("pki.state", secret); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := s.Get("pki.state"); err == nil {
		t.Fatal("lecture après Close")
	}
	if _, err := Create(dir, "1.0", lf); !errors.Is(err, ErrExists) {
		t.Fatalf("second Create : %v", err)
	}

	s, err = Open(dir, lf)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got, err := s.Get("pki.state")
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("relecture : %q %v", got, err)
	}
	if _, err := s.Get("absent"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("objet absent : %v", err)
	}
	for _, n := range []string{"", "../x", "a/b", "A", ".x"} {
		if err := s.Put(n, nil); err == nil {
			t.Fatalf("nom %q accepté", n)
		}
	}
	if k, err := Kinds(dir); err != nil || len(k) != 1 || k[0] != KindLocal {
		t.Fatalf("Kinds : %v %v", k, err)
	}

	// Rien en clair sur le disque ; tout en 0600, répertoires en 0700.
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			t.Fatal(err)
		}
		fi, _ := d.Info()
		if d.IsDir() {
			if p != root && fi.Mode().Perm() != 0o700 {
				t.Errorf("%s en %o", p, fi.Mode().Perm())
			}
			return nil
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s en %o", p, fi.Mode().Perm())
		}
		b, _ := os.ReadFile(p)
		if bytes.Contains(b, secret) || bytes.Contains(b, secret[:16]) {
			t.Errorf("donnée en clair dans %s", p)
		}
		return nil
	})
}

func TestTamper(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "seal")
	dir := openDir(t, path)
	s, err := Create(dir, "1.0", local(t, root))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_ = s.Put("a", []byte("alpha"))
	_ = s.Put("b", []byte("bravo"))
	pa, pb := filepath.Join(path, objectsDir, "a"), filepath.Join(path, objectsDir, "b")

	// Un objet recopié sous un autre nom ne se déchiffre pas.
	ba, _ := os.ReadFile(pa)
	_ = os.WriteFile(pb, ba, 0o600)
	if _, err := s.Get("b"); err == nil {
		t.Fatal("objet déplacé accepté")
	}
	// Un octet modifié non plus.
	ba[len(ba)-1] ^= 1
	_ = os.WriteFile(pa, ba, 0o600)
	if _, err := s.Get("a"); err == nil {
		t.Fatal("objet altéré accepté")
	}
	// Droits trop larges : refus.
	_ = s.Put("c", []byte("charlie"))
	_ = os.Chmod(filepath.Join(path, objectsDir, "c"), 0o640)
	if _, err := s.Get("c"); err == nil {
		t.Fatal("objet en 0640 accepté")
	}
	_ = os.Chmod(filepath.Join(path, keystoreFile), 0o644)
	if _, err := Open(dir, local(t, root)); err == nil {
		t.Fatal("trousseau en 0644 accepté")
	}
}

// Un binaire Locked refuse la KEK locale, même si l'appelant se dit Flex.
func TestLocalLocked(t *testing.T) {
	for _, fl := range []flavor.Flavor{flavor.Locked, flavor.Flex} {
		_, err := NewLocalFactor(openDir(t, filepath.Join(t.TempDir(), "k")), fl)
		want := fl == flavor.Locked || flavor.Compiled == flavor.Locked
		if want != errors.Is(err, ErrLocalRefused) {
			t.Fatalf("%s (binaire %s) : %v", fl, flavor.Compiled, err)
		}
	}
}

func TestFactors(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "seal")
	dir := openDir(t, path)
	if _, err := NewOperatorFactor([]byte("x"), Argon2Params{Time: 1, Memory: 1024, Threads: 1}); err == nil {
		t.Fatal("Argon2id trop faible accepté")
	}
	op := operator(t, "correct horse battery staple")
	s, err := Create(dir, "1.0", op)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Put("x", []byte("x"))
	s.Close()

	if _, err := Open(dir, operator(t, "mauvaise phrase")); !errors.Is(err, ErrNoFactor) {
		t.Fatalf("mauvaise phrase : %v", err)
	}
	if _, err := Open(dir, local(t, root)); !errors.Is(err, ErrNoFactor) {
		t.Fatalf("facteur absent du trousseau : %v", err)
	}
	s, err = Open(dir, local(t, root), op)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	op.Wipe()
	if _, err := Open(dir, op); err == nil {
		t.Fatal("phrase effacée encore utilisable")
	}

	// Paramètres Argon2id du trousseau altérés : refus.
	kek := make([]byte, KeySize)
	sealed, err := operator(t, "p").Seal(kek)
	if err != nil {
		t.Fatal(err)
	}
	sealed[23] = 0 // mémoire ramenée à 0
	if err := operator(t, "p").Unseal(sealed, kek); err == nil {
		t.Fatal("paramètres altérés acceptés")
	}
}

func TestRotate(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "seal")
	dir := openDir(t, path)
	lf, op := local(t, root), operator(t, "phrase de l'opérateur")
	s, err := Create(dir, "1.0", lf)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Put("obj", []byte("contenu"))
	obj := filepath.Join(path, objectsDir, "obj")
	before, _ := os.ReadFile(obj)

	// Rotation vers le seul facteur opérateur : la KEK locale n'ouvre plus que
	// l'emplacement précédent.
	if err := s.Rotate("2.0", op); err != nil {
		t.Fatal(err)
	}
	if s.Generation() != 2 || s.OSVersion() != "2.0" {
		t.Fatalf("génération %d, version %s", s.Generation(), s.OSVersion())
	}
	if after, _ := os.ReadFile(obj); !bytes.Equal(before, after) {
		t.Fatal("objet rechiffré par la rotation")
	}
	s.Close()
	s, err = Open(dir, op)
	if err != nil || s.UsedPrevious() {
		t.Fatalf("ouverture par la KEK courante : %v", err)
	}
	if b, err := s.Get("obj"); err != nil || string(b) != "contenu" {
		t.Fatalf("objet après rotation : %q %v", b, err)
	}
	s.Close()
	s, err = Open(dir, lf)
	if err != nil || !s.UsedPrevious() {
		t.Fatalf("ouverture par la KEK précédente : %v", err)
	}
	// Ouvert par la précédente : la rotation remplace la courante, la précédente reste.
	if err := s.Rotate("2.0", op); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if s, err = Open(dir, lf); err != nil || !s.UsedPrevious() {
		t.Fatalf("précédente perdue : %v", err)
	}
	s.Close()

	// Deux rotations ordinaires : la plus ancienne KEK est oubliée.
	s, _ = Open(dir, op)
	_ = s.Rotate("2.0", op)
	_ = s.Rotate("2.0", op)
	if s.Generation() != 5 {
		t.Fatalf("génération %d", s.Generation())
	}
	s.Close()
	if _, err := Open(dir, lf); !errors.Is(err, ErrNoFactor) {
		t.Fatalf("KEK oubliée encore utilisable : %v", err)
	}
}

// external simule un facteur tenu ailleurs (connecteur externe) : le contrat de Factor
// suffit, sans rien changer au cache.
type external struct{ wrapped map[string][]byte }

func (*external) Kind() string { return "externe" }

func (e *external) Seal(kek []byte) ([]byte, error) {
	id := string(rune('a' + len(e.wrapped)))
	e.wrapped[id] = bytes.Clone(kek)
	return []byte(id), nil
}

func (e *external) Unseal(sealed, kek []byte) error {
	k, ok := e.wrapped[string(sealed)]
	if !ok {
		return errors.New("inconnu")
	}
	copy(kek, k)
	return nil
}

func TestExternalFactor(t *testing.T) {
	dir := openDir(t, filepath.Join(t.TempDir(), "seal"))
	e := &external{wrapped: map[string][]byte{}}
	s, err := Create(dir, "1.0", e)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Rotate("2.0", e); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(dir, e)
	if err != nil || s.UsedPrevious() || s.OSVersion() != "2.0" {
		t.Fatalf("réouverture : %v", err)
	}
	s.Close()
	if _, err := Open(dir, &external{}); !errors.Is(err, ErrNoFactor) {
		t.Fatalf("connecteur muet : %v", err)
	}
}

// Un répertoire ouvert à d'autres est refusé, comme un lien vers l'extérieur.
func TestOpenDirPrivate(t *testing.T) {
	d := t.TempDir()
	if err := os.Chmod(d, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDir(d); err == nil {
		t.Fatal("répertoire en 0750 accepté")
	}
	path := filepath.Join(t.TempDir(), "seal")
	dir := openDir(t, path)
	out := filepath.Join(t.TempDir(), "k")
	_ = os.WriteFile(out, []byte("{}"), 0o600)
	if err := os.Symlink(out, filepath.Join(path, keystoreFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := Kinds(dir); err == nil {
		t.Fatal("lien vers l'extérieur suivi")
	}
}
