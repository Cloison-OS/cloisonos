// SPDX-License-Identifier: BSD-2-Clause

package flavor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "flavor")
	check := func(want Flavor, wantReason string) {
		t.Helper()
		if Compiled == Locked {
			// L'étiquette locked l'emporte sur tout fichier.
			want, wantReason = Locked, ReasonCompiled
		}
		if got, reason := Read(path); got != want || reason != wantReason {
			t.Errorf("flavor = %s (%s), attendu %s (%s)", got, reason, want, wantReason)
		}
	}
	check(Locked, ReasonAbsent)
	for content, want := range map[string][2]string{
		"Flex\n": {"Flex", ""}, "Flex": {"Flex", ""}, "Locked\n": {"Locked", ""}, " Flex \n": {"Flex", ""},
		"flex\n": {"Locked", ReasonInvalid}, "": {"Locked", ReasonInvalid}, "Flex\nLocked\n": {"Locked", ReasonInvalid},
		strings.Repeat("x", 100): {"Locked", ReasonInvalid},
	} {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		check(Flavor(want[0]), want[1])
	}
	// Fichier que d'autres peuvent écrire : pas de confiance.
	if err := os.WriteFile(path, []byte("Flex\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o664); err != nil {
		t.Fatal(err)
	}
	check(Locked, ReasonUntrusted)
	// Lien symbolique : refusé.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(dir, "reel")
	if err := os.WriteFile(real, []byte("Flex\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, path); err != nil {
		t.Fatal(err)
	}
	check(Locked, ReasonUnreadable)
	// Répertoire à la place du fichier.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	check(Locked, ReasonUnreadable)
}
