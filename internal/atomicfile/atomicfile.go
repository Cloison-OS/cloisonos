// SPDX-License-Identifier: BSD-2-Clause

// Package atomicfile écrit un fichier d'un seul coup : fichier temporaire dans le
// même répertoire, droits posés avant l'écriture, fsync, renommage, puis fsync du
// répertoire. Un lecteur voit l'ancien contenu ou le nouveau, jamais un mélange.
package atomicfile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
)

// orphan : noms que Write donne à ses fichiers temporaires (os.CreateTemp, nombre décimal
// de 32 bits).
var orphan = regexp.MustCompile(`^\.tmp-[0-9]{1,10}$`)

// Clean efface de dir les fichiers temporaires de Write qu'un arrêt brutal y a laissés, et
// rend leur nombre. Fichiers réguliers seulement, sans descendre ni suivre de lien. À
// appeler avant toute écriture dans dir. Une erreur n'arrête pas l'effacement des autres.
func Clean(dir string) (n int, err error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil // premier démarrage
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !orphan.MatchString(e.Name()) {
			continue
		}
		if rerr := os.Remove(filepath.Join(dir, e.Name())); rerr != nil {
			err = errors.Join(err, rerr)
			continue
		}
		n++
	}
	return n, err
}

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

// WriteIn fait comme Write, sous root et sans jamais en sortir : tout passe par des
// descripteurs (openat, renameat), donc aussi dans un processus en mode capacité
// (Capsicum). name est relatif à root.
func WriteIn(root *os.Root, name string, data []byte, mode os.FileMode) (err error) {
	dir := path.Dir(name)
	var r [8]byte
	_, _ = rand.Read(r[:])
	tmp := path.Join(dir, ".tmp-"+hex.EncodeToString(r[:]))
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = root.Remove(tmp)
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
	if err = root.Rename(tmp, name); err != nil {
		return err
	}
	d, err := root.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
