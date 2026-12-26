// SPDX-License-Identifier: BSD-2-Clause

// Package tokenstore garde le jeton de session de la CLI entre deux commandes
// (ADR-0018, révision du 2026-12-24), et la racine de chaque API une fois
// vérifiée (arbitrage du 2026-12-26) : des fichiers propres à l'utilisateur, en
// 0600 dans un répertoire en 0700.
//
// Seuls le jeton et son expiration y sont écrits, jamais de phrase de passe ni de
// code. Un fichier ou un répertoire accessible à d'autres, ou qui n'appartient pas
// à l'utilisateur, est refusé : rien n'y est lu ni écrit.
package tokenstore

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// maxFile borne le fichier lu.
const maxFile = 4096

// ErrUnsafe : droits trop larges, mauvais propriétaire ou lien symbolique.
var ErrUnsafe = errors.New("stockage de session refusé")

// Session est le contenu du fichier : rien d'autre n'y figure.
type Session struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Store range les sessions dans Dir.
type Store struct{ Dir string }

// DefaultDir renvoie le répertoire des sessions de l'utilisateur :
//   - Linux, FreeBSD : $XDG_CONFIG_HOME/cloison, à défaut ~/.config/cloison ;
//   - macOS : ~/Library/Application Support/cloison, l'emplacement d'usage des
//     données d'une application, propre à l'utilisateur ;
//   - Windows : %LocalAppData%\cloison, profil local protégé par ses ACL, et non
//     %AppData% : le jeton ne doit pas suivre un profil itinérant vers d'autres postes.
func DefaultDir() (string, error) {
	if runtime.GOOS == "windows" {
		if d := os.Getenv("LocalAppData"); filepath.IsAbs(d) {
			return filepath.Join(d, "cloison"), nil
		}
		return "", errors.New("%LocalAppData% non défini")
	}
	d, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "cloison"), nil
}

// Path renvoie le fichier de la session de clé key (racine, adresse et nom
// vérifié de l'API) : un jeton n'est ainsi rendu qu'à l'API qui l'a émis.
func (s Store) Path(key [sha256.Size]byte) string {
	return filepath.Join(s.Dir, "session-"+hex.EncodeToString(key[:])+".json")
}

func unsafe(path, why string) error {
	return fmt.Errorf("%w : %s %s", ErrUnsafe, path, why)
}

// read lit path après contrôle du répertoire et du fichier ouvert ; ok est faux
// si l'un ou l'autre manque.
func (s Store) read(path string) (raw []byte, ok bool, err error) {
	if err := checkDir(s.Dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	f, err := openNoFollow(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, unsafe(path, "ne s'ouvre pas comme un fichier ordinaire")
	}
	defer f.Close()
	// Contrôle sur le descripteur ouvert : le fichier lu est celui qui a été contrôlé.
	fi, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if err := checkFile(path, fi); err != nil {
		return nil, false, err
	}
	raw, err = io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, false, err
	}
	return raw, true, nil
}

// Load renvoie la session gardée pour key, si elle existe et n'a pas expiré. Un
// fichier expiré ou illisible comme session est supprimé.
func (s Store) Load(key [sha256.Size]byte, now time.Time) (Session, bool, error) {
	path := s.Path(key)
	raw, ok, err := s.read(path)
	if !ok || err != nil {
		return Session{}, false, err
	}
	defer clear(raw)
	var sess Session
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if len(raw) > maxFile || dec.Decode(&sess) != nil || sess.Token == "" || !sess.ExpiresAt.After(now) {
		_ = os.Remove(path)
		return Session{}, false, nil
	}
	return sess, true, nil
}

// Save écrit la session de key, de façon atomique (fichier temporaire en 0600,
// puis renommage). Le répertoire est créé en 0700 s'il manque.
func (s Store) Save(key [sha256.Size]byte, sess Session) error {
	data, err := json.Marshal(sess)
	if err != nil {
		return err
	}
	defer clear(data)
	return s.write(s.Path(key), append(data, '\n'))
}

// write écrit path de façon atomique, en 0600, dans le répertoire contrôlé.
func (s Store) write(path string, data []byte) (err error) {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	if err := checkDir(s.Dir); err != nil {
		return err
	}
	f, err := os.CreateTemp(s.Dir, ".tmp-*") // créé en 0600
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	if err = f.Chmod(0o600); err != nil && runtime.GOOS != "windows" {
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
	return os.Rename(tmp, path)
}

// RootPath renvoie le fichier de la racine enregistrée pour l'API de clé key
// (adresse et nom vérifié).
func (s Store) RootPath(key [sha256.Size]byte) string {
	return filepath.Join(s.Dir, "root-"+hex.EncodeToString(key[:])+".pem")
}

// LoadRoot renvoie la racine enregistrée pour key (PEM), mêmes contrôles que
// pour une session. Son contenu n'est pas interprété ici.
func (s Store) LoadRoot(key [sha256.Size]byte) ([]byte, bool, error) {
	raw, ok, err := s.read(s.RootPath(key))
	if ok && len(raw) > maxFile {
		return nil, false, unsafe(s.RootPath(key), "est trop long")
	}
	return raw, ok, err
}

// SaveRoot enregistre la racine (PEM) de key, de façon atomique, en 0600.
func (s Store) SaveRoot(key [sha256.Size]byte, pemBytes []byte) error {
	return s.write(s.RootPath(key), pemBytes)
}

// DeleteRoot oublie la racine de key ; son absence n'est pas une erreur.
func (s Store) DeleteRoot(key [sha256.Size]byte) error {
	if err := os.Remove(s.RootPath(key)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Delete supprime la session de key ; son absence n'est pas une erreur.
func (s Store) Delete(key [sha256.Size]byte) error {
	if err := os.Remove(s.Path(key)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
