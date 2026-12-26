// SPDX-License-Identifier: BSD-2-Clause

//go:build unix

package tokenstore

import (
	"os"
	"syscall"
)

// openNoFollow ouvre path en lecture sans suivre un lien symbolique.
func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

func owned(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}

// checkDir exige un vrai répertoire, à l'utilisateur, fermé aux autres.
func checkDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	switch {
	case !fi.IsDir():
		return unsafe(dir, "n'est pas un répertoire")
	case !owned(fi):
		return unsafe(dir, "n'appartient pas à l'utilisateur")
	case fi.Mode().Perm()&0o077 != 0:
		return unsafe(dir, "est accessible à d'autres (attendu : 0700)")
	}
	return nil
}

// checkFile exige un fichier ordinaire, à l'utilisateur, fermé aux autres.
func checkFile(path string, fi os.FileInfo) error {
	switch {
	case !fi.Mode().IsRegular():
		return unsafe(path, "n'est pas un fichier ordinaire")
	case !owned(fi):
		return unsafe(path, "n'appartient pas à l'utilisateur")
	case fi.Mode().Perm()&0o077 != 0:
		return unsafe(path, "est accessible à d'autres (attendu : 0600)")
	}
	return nil
}
