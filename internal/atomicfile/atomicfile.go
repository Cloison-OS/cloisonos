// SPDX-License-Identifier: BSD-2-Clause

// Package atomicfile écrit un fichier d'un seul coup : fichier temporaire dans le
// même répertoire, droits posés avant l'écriture, fsync, renommage, puis fsync du
// répertoire. Un lecteur voit l'ancien contenu ou le nouveau, jamais un mélange.
package atomicfile

import (
	"os"
	"path/filepath"
	"runtime"
)

// Write remplace path par data, avec les droits mode.
func Write(path string, data []byte, mode os.FileMode) (err error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	if err = f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if _, err = f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	// Le renommage n'est durable qu'une fois le répertoire synchronisé. Windows
	// ne synchronise pas un répertoire (la CLI y range sa session) : le
	// renommage y est journalisé par NTFS.
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
