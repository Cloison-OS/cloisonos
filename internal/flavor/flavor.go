// SPDX-License-Identifier: BSD-2-Clause

// Package flavor dit si l'appliance est Flex ou Locked (ADR-0010). Il n'y a
// qu'une source : le fichier de flavor posé par l'image, /etc/cloison/flavor,
// lu par tous les binaires (cloison-init, cloison-apid). Tout doute donne
// Locked, la plus restrictive.
//
// La flavor compilée (étiquette de compilation « locked ») l'emporte : un
// binaire Locked reste Locked quel que soit le fichier.
package flavor

import (
	"io"
	"os"
	"strings"
	"syscall"
)

// Flavor est Flex ou Locked.
type Flavor string

const (
	Flex   Flavor = "Flex"
	Locked Flavor = "Locked"
)

// DefaultFile est le fichier de flavor posé par l'image : une ligne, « Flex » ou
// « Locked ». Il appartient à root et lui seul peut l'écrire.
const DefaultFile = "/etc/cloison/flavor"

// Motifs de repli sur Locked rendus par Read.
const (
	ReasonCompiled   = "compiled"        // binaire compilé avec l'étiquette locked
	ReasonAbsent     = "file_absent"     // fichier absent
	ReasonUnreadable = "file_unreadable" // illisible, lien symbolique, fichier spécial
	ReasonUntrusted  = "file_untrusted"  // n'appartient pas à root, ou d'autres peuvent l'écrire
	ReasonInvalid    = "file_invalid"    // contenu autre que Flex ou Locked
)

// Read rend la flavor en vigueur et, si elle n'est pas lue telle quelle dans le
// fichier, le motif du repli. Fichier absent, illisible, mal formé, trop grand,
// qui n'appartient pas à root ou que d'autres peuvent écrire : Locked. Un
// binaire compilé avec l'étiquette « locked » est Locked sans lire le fichier.
func Read(path string) (f Flavor, reason string) {
	if Compiled == Locked {
		return Locked, ReasonCompiled
	}
	fd, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return Locked, ReasonAbsent
		}
		return Locked, ReasonUnreadable
	}
	defer fd.Close()
	fi, err := fd.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return Locked, ReasonUnreadable
	}
	if !trustedOwner(fi) || fi.Mode().Perm()&0o022 != 0 {
		return Locked, ReasonUntrusted
	}
	b, err := io.ReadAll(io.LimitReader(fd, 65))
	if err != nil || len(b) > 64 {
		return Locked, ReasonInvalid
	}
	switch Flavor(strings.TrimSpace(string(b))) {
	case Flex:
		return Flex, ""
	case Locked:
		return Locked, ""
	}
	return Locked, ReasonInvalid
}

// trustedOwner : le fichier appartient à root, ou à l'utilisateur courant quand
// le binaire ne tourne pas en root sur un fichier à lui (essais).
func trustedOwner(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return st.Uid == 0 || int(st.Uid) == os.Geteuid()
}
