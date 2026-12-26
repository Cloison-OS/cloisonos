// SPDX-License-Identifier: BSD-2-Clause

package cinit

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/Cloison-OS/cloisonos/internal/cinit/plan"
)

// writeFile applique une entrée de write_files. Le fichier est écrit de façon
// atomique ; un lien symbolique placé à la destination est remplacé, jamais suivi.
// En mode ajout, la destination doit être un fichier ordinaire.
func writeFile(f plan.WriteFile, lookup func(owner, group string) (uid, gid int, err error)) error {
	uid, gid, err := lookup(f.Owner, f.Group)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(f.Path), 0o755); err != nil {
		return err
	}
	mode := os.FileMode(f.Mode)
	if f.Append {
		fd, err := os.OpenFile(f.Path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, mode)
		if err != nil {
			return err
		}
		defer fd.Close()
		if fi, err := fd.Stat(); err != nil || !fi.Mode().IsRegular() {
			return errors.New("fichier ordinaire attendu")
		}
		if _, err := fd.Write(f.Content); err != nil {
			return err
		}
		if err := fd.Chmod(mode); err != nil {
			return err
		}
		return chown(fd, uid, gid)
	}
	tmp, err := os.CreateTemp(filepath.Dir(f.Path), ".cloison-init.*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	fail := func(err error) error {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if _, err := tmp.Write(f.Content); err != nil {
		return fail(err)
	}
	if err := tmp.Chmod(mode); err != nil {
		return fail(err)
	}
	if err := chown(tmp, uid, gid); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, f.Path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

// chown change le propriétaire, sauf hors root (essais) où il est déjà le bon.
func chown(f *os.File, uid, gid int) error {
	if os.Geteuid() != 0 && uid == os.Geteuid() {
		return nil
	}
	return f.Chown(uid, gid)
}

// lookupOwner résout un utilisateur et un groupe locaux (/etc/passwd, /etc/group).
func lookupOwner(owner, group string) (int, int, error) {
	u, err := user.Lookup(owner)
	if err != nil {
		return 0, 0, errors.New("utilisateur inconnu")
	}
	g, err := user.LookupGroup(group)
	if err != nil {
		return 0, 0, errors.New("groupe inconnu")
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(g.Gid)
	if err1 != nil || err2 != nil {
		return 0, 0, errors.New("identifiant invalide")
	}
	return uid, gid, nil
}
