// SPDX-License-Identifier: BSD-2-Clause

//go:build !unix

package tokenstore

import "os"

// Hors Unix (Windows), les bits de mode ne décrivent pas les droits : la
// protection est celle des ACL du profil local (%LocalAppData%), non contrôlée ici.

func openNoFollow(path string) (*os.File, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, unsafe(path, "n'est pas un fichier ordinaire")
	}
	return os.Open(path)
}

func checkDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return unsafe(dir, "n'est pas un répertoire")
	}
	return nil
}

func checkFile(path string, fi os.FileInfo) error {
	if !fi.Mode().IsRegular() {
		return unsafe(path, "n'est pas un fichier ordinaire")
	}
	return nil
}
