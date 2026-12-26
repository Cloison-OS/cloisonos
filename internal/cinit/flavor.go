// SPDX-License-Identifier: BSD-2-Clause

package cinit

import (
	"io"
	"os"
	"strings"
	"syscall"

	"github.com/Cloison-OS/cloisonos/internal/flavor"
)

// Flavors de CloisonOS (ADR-0010).
const (
	Flex   = string(flavor.Flex)
	Locked = string(flavor.Locked)
)

// compiledLocked : binaire compilé avec l'étiquette « locked » (paquet flavor).
const compiledLocked = flavor.Compiled == flavor.Locked

// DefaultFlavorFile est le fichier de flavor posé par l'image : une ligne, « Flex »
// ou « Locked ». cloison-init ne lit pas os-release comme les autres binaires
// (paquet flavor) : /var/run/os-release est généré après le réseau, trop tard pour
// l'étape locale.
const DefaultFlavorFile = "/etc/cloison/flavor"

// ReadFlavor rend la flavor en vigueur et, si elle n'est pas lue telle quelle dans
// le fichier, le motif du repli. Tout doute donne Locked, la plus restrictive :
// fichier absent, illisible, mal formé, trop grand, qui n'appartient pas à root
// ou que d'autres peuvent écrire. Un binaire compilé avec l'étiquette « locked »
// est Locked quel que soit le fichier.
func ReadFlavor(path string) (flavor, reason string) {
	if compiledLocked {
		return Locked, "compiled"
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return Locked, "file_absent"
		}
		return Locked, "file_unreadable"
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return Locked, "file_unreadable"
	}
	if !trustedOwner(fi) || fi.Mode().Perm()&0o022 != 0 {
		return Locked, "file_untrusted"
	}
	b, err := io.ReadAll(io.LimitReader(f, 65))
	if err != nil || len(b) > 64 {
		return Locked, "file_invalid"
	}
	switch strings.TrimSpace(string(b)) {
	case Flex:
		return Flex, ""
	case Locked:
		return Locked, ""
	}
	return Locked, "file_invalid"
}

// trustedOwner : le fichier appartient à root, ou à l'utilisateur courant quand
// cloison-init ne tourne pas en root (essais).
func trustedOwner(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return st.Uid == 0 || int(st.Uid) == os.Geteuid()
}
